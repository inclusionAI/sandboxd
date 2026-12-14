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
func CheckMountPolicy(ctx context.Context, service ManagedImageMounter, image, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s, ok := service.(*SharedOCIService); ok {
		service = s.Service
	}
	if saved, ok := ctx.Value(recoveryKey{}).(*MountRecord); ok && saved.MountPoint != path {
		return fmt.Errorf("cached mount point changed during recovery of %s", image)
	}
	derived := ctx.Value(derivedNydusKey{}) == true
	if w, ok := service.(*HttpWorker); ok {
		if err := w.checkCachedMount(image, path, derived); err != nil {
			return err
		}
	}
	if derived {
		if checker, ok := service.(interface{ CheckDerivedMount(string) error }); ok {
			if err := checker.CheckDerivedMount(image); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (w *HttpWorker) CheckDerivedMount(image string) error {
	if !distillfs.SupportsDerivedNydus(w.mgr, generateNydusID(image)) {
		return errors.New("existing lazy mount cannot satisfy staged Nydus policy")
	}
	return nil
}

// A format probe may succeed before a daemon exists. A cache hit must
// prove the original daemon is still serving the exact cached path.
func (w *HttpWorker) checkCachedMount(image, path string, derived bool) error {
	actual := image
	if w.mountStore != nil {
		rec, err := w.mountStore.Get(image)
		if err != nil {
			return err
		}
		if rec == nil || rec.ImageURL != image || rec.MountPoint != path {
			return fmt.Errorf("cached mount identity unavailable for %s", image)
		}
		if rec.MountType == "oci" && !derived {
			return nil
		}
		if rec.MountType != "nydus" || !w.validNydusReference(image, rec.NydusImageURL) {
			return fmt.Errorf("unexpected cached mount provider for %s", image)
		}
		actual = rec.NydusImageURL
	} else if !derived {
		if isNydus, _ := w.nydusCache.Get(image); !isNydus {
			return nil
		}
	}
	if w.mgr == nil || !distillfs.HealthyNydusMount(w.mgr, generateNydusID(actual), path) {
		return fmt.Errorf("cached Nydus mount unavailable for %s", image)
	}
	return nil
}

type recoveryKey struct{}

// IsMountRecovery identifies an existing filesystem. Failed adoption must
// leave the physical mount intact for pending owners and the next restart.
func IsMountRecovery(ctx context.Context) bool {
	_, ok := ctx.Value(recoveryKey{}).(*MountRecord)
	return ok
}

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

// OrphanRecoveryReference must not start a daemon or fetch a missing
// image. Unclaimed daemons are reconciled once all live owners are known.
func OrphanRecoveryReference(ctx context.Context, service Service, image string) (context.Context, string, error) {
	if s, ok := service.(*SharedOCIService); ok {
		service = s.Service
	}
	if w, ok := service.(*HttpWorker); ok {
		if w.mountStore == nil {
			return ctx, "", os.ErrNotExist
		}
		return w.recoveryReference(ctx, image, true)
	}
	return RecoveryReference(ctx, service, image)
}

func (w *HttpWorker) RecoverImage(ctx context.Context, image string) (context.Context, string, error) {
	if w.mountStore == nil {
		return ctx, image, nil
	}
	return w.recoveryReference(ctx, image, false)
}

// A pinned digest is already the physical identity. Only historical tag
// records may point at a sibling, even when the current suffix changed.
func (w *HttpWorker) validNydusReference(image, actual string) bool {
	if image == actual {
		return image != ""
	}
	if strings.Contains(image, "@") || actual == "" {
		return false
	}
	if actual == image+conversion.NydusSuffix || actual == image+w.nydusSuffix {
		return true
	}
	tag, tagErr := name.NewTag(imageregistry.NormalizeImageRef(image))
	digest, digestErr := name.NewDigest(actual)
	return tagErr == nil && digestErr == nil && tag.Context().Name() == digest.Context().Name()
}

func (w *HttpWorker) recoveryReference(ctx context.Context, image string, orphan bool) (context.Context, string, error) {
	record, err := w.mountStore.Get(image)
	if err != nil {
		return ctx, "", err
	}
	if record == nil || (orphan && record.MountType == "nydus") {
		return ctx, "", fmt.Errorf("no local overlay to recover for %s: %w", image, os.ErrNotExist)
	}
	return w.validateRecovery(ctx, image, record)
}

// Validate the same snapshot that will be adopted, including when a
// legacy caller resolves a saved tag inside MountOCI.
func (w *HttpWorker) validateRecovery(ctx context.Context, image string, record *MountRecord) (context.Context, string, error) {
	if record.ImageURL != image || record.MountPoint == "" {
		return ctx, "", fmt.Errorf("cannot determine previously mounted provider for %s", image)
	}
	actual := image
	switch record.MountType {
	case "nydus":
		actual = record.NydusImageURL
		if !w.validNydusReference(image, actual) {
			return ctx, "", fmt.Errorf("unexpected recovered Nydus reference for %s", image)
		}
		if actual != image {
			physical, err := w.mountStore.Get(actual)
			if err != nil {
				return ctx, "", err
			}
			if physical != nil && (physical.ImageURL != actual || physical.MountType != "nydus" ||
				physical.NydusImageURL != actual || physical.MountPoint != record.MountPoint) {
				return ctx, "", fmt.Errorf("conflicting physical mount for %s", image)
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
		physical := *record
		physical.ImageURL = actual
		if err := w.mountStore.Put(actual, &physical); err != nil {
			return nil, fmt.Errorf("save recovered physical mount: %w", err)
		}
	}
	return &OCIMountResponse{MountPath: info.MountPoint, Env: info.Env, ImageProcess: info.ImageProcess}, nil
}
