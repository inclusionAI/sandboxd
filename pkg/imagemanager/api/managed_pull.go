// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
)

func conversionTag(tag string, source name.Digest) (name.Tag, error) {
	hint, err := name.NewTag(tag, name.StrictValidation)
	if err != nil || hint.Context() != source.Context() {
		return name.Tag{}, fmt.Errorf("invalid conversion tag for %s", source.Name())
	}
	return hint, nil
}

// Only private tags are eligible. A missing sibling is an ordinary OCI
// pull, while a failed probe leaves the backend undecided.
func (w *HttpWorker) managedPullBackend(ctx context.Context, tag string, source name.Digest) (string, error) {
	if tag == "" || w.nydusClient == nil || w.nydusSuffix == "" || strings.HasSuffix(tag, w.nydusSuffix) {
		return source.Name(), nil
	}
	fetch := w.nydusClient.FetchImageWithFallback
	proxy := w.ociMgr.RegistryProxyURL()
	// A reused prefix may be prepared long after pull, even on another
	// node. A moved or deleted tag cannot identify the original sibling.
	hint, err := conversionTag(tag, source)
	if err != nil {
		return "", err
	}
	image, err := fetch(ctx, tag, proxy)
	if err != nil {
		if imageregistry.MissingManifest(err, hint) {
			return source.Name(), nil
		}
		return "", err
	}
	digest, err := image.Digest()
	if err != nil {
		return "", err
	}
	if digest.String() != source.DigestStr() {
		return source.Name(), nil
	}
	if isNydus, err := nydus.IsNydusImage(image); err != nil || isNydus {
		return source.Name(), err
	}
	sibling, err := name.NewTag(tag + w.nydusSuffix)
	if err != nil {
		return "", err
	}
	converted, err := fetch(ctx, sibling.Name(), proxy)
	if err != nil {
		if !imageregistry.MissingManifest(err, sibling) {
			return "", err
		}
		w.conversion.EnqueueMissing(tag, err)
		return source.Name(), nil
	}
	valid, err := nydus.IsNydusImage(converted)
	if err != nil {
		return "", err
	}
	if !valid {
		return "", fmt.Errorf("%s is not a Nydus image", sibling.Name())
	}
	pinned, err := converted.Digest()
	if err != nil {
		return "", err
	}
	return source.Context().Digest(pinned.String()).Name(), nil
}
