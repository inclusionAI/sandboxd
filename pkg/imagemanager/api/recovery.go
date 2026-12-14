// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/distillfs"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

// CheckMountPolicy runs at every reference-counted cache hit. A probe made
// before the acquire cannot tell whether another caller just mounted the same
// digest with a registry-backed daemon.
func CheckMountPolicy(ctx context.Context, service Service, image string) error {
	if ctx.Value(derivedNydusKey{}) != true {
		return nil
	}
	if s, ok := service.(*SharedOCIService); ok {
		service = s.Service
	}
	if checker, ok := service.(interface{ CheckDerivedMount(string) error }); ok {
		return checker.CheckDerivedMount(image)
	}
	return nil
}

func (w *HttpWorker) CheckDerivedMount(image string) error {
	if !distillfs.SupportsDerivedNydus(w.mgr, generateNydusID(image)) {
		return errors.New("existing lazy mount cannot satisfy staged Nydus policy")
	}
	return nil
}

type recoveryKey struct{}

// RecoveryReference is only for same-Pod restart. Old state stored the
// caller's tag, even when a live daemon was mounted under the suffixed tag.
// Recover the physical key before taking any root or volume references.
func RecoveryReference(ctx context.Context, service Service, image string) (context.Context, string, error) {
	if s, ok := service.(*SharedOCIService); ok {
		service = s.Service
	}
	if resolver, ok := service.(interface {
		RecoverImage(context.Context, string) (context.Context, string, error)
	}); ok {
		return resolver.RecoverImage(ctx, image)
	}
	return ctx, image, nil
}

func (w *HttpWorker) RecoverImage(ctx context.Context, image string) (context.Context, string, error) {
	if strings.Contains(image, "@") || w.mountStore == nil || w.nydusSuffix != conversion.NydusSuffix {
		return ctx, image, nil
	}
	record, err := w.mountStore.Get(image)
	if err != nil {
		return ctx, "", err
	}
	if record == nil {
		return ctx, "", fmt.Errorf("no saved provider for %s: %w", image, os.ErrNotExist)
	}
	if record.ImageURL != image || record.MountPoint == "" {
		return ctx, "", fmt.Errorf("cannot determine previously mounted provider for %s", image)
	}
	actual := image
	switch record.MountType {
	case "nydus":
		actual = record.NydusImageURL
		if actual != image && actual != image+w.nydusSuffix {
			tag, tagErr := name.NewTag(imageregistry.NormalizeImageRef(image))
			digest, digestErr := name.NewDigest(actual)
			if tagErr != nil || digestErr != nil || tag.Context().Name() != digest.Context().Name() {
				return ctx, "", fmt.Errorf("unexpected recovered Nydus reference for %s", image)
			}
		}
		if w.mgr == nil {
			return ctx, "", errors.New("missing Nydus manager during recovery")
		}
		d := w.mgr.GetDaemon(generateNydusID(actual))
		if d == nil {
			return ctx, "", fmt.Errorf("missing Nydus daemon for %s: %w", image, os.ErrNotExist)
		}
		if d.MountPoint() != record.MountPoint || (!d.IsAlive() && d.BootstrapPath() == "") {
			return ctx, "", fmt.Errorf("cannot recover original Nydus mount for %s", image)
		}
	case "oci":
	default:
		return ctx, "", fmt.Errorf("unknown saved mount provider for %s", image)
	}
	return context.WithValue(ctx, recoveryKey{}, record), actual, nil
}

// A live legacy mount must never be reselected from a mutable registry tag.
// In particular, changing the staging policy must not orphan its FUSE daemon.
func (w *HttpWorker) recoverMount(ctx context.Context, record *MountRecord) (*OCIMountResponse, error) {
	if record.MountType == "oci" {
		info, err := w.ociMgr.RecoverMount(ctx, record.ImageURL, record.MountPoint)
		if err != nil {
			return nil, err
		}
		return &OCIMountResponse{MountPath: info.MountPath, Env: info.Env, ImageProcess: info.ImageProcess}, nil
	}
	actual := record.NydusImageURL
	info, err := w.mountNydusContext(ctx, &NydusMountRequest{ImageURL: actual})
	if err != nil {
		return nil, err
	}
	if info.MountPoint != record.MountPoint {
		return nil, errors.New("recovered Nydus mount point changed")
	}
	if actual != record.ImageURL {
		w.recordMount(actual, "nydus", actual, info.MountPoint)
	}
	return &OCIMountResponse{MountPath: info.MountPoint, Env: info.Env, ImageProcess: info.ImageProcess}, nil
}
