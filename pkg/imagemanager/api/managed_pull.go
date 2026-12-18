// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
)

// ManagedPullBackend is called only for operator-selected private repositories
// with immutable tags. Pin the selected platform manifest before mounting it.
func (w *HttpWorker) ManagedPullBackend(ctx context.Context, tag string, source name.Digest) string {
	if w.nydusClient == nil || w.nydusSuffix == "" || strings.HasSuffix(tag, w.nydusSuffix) {
		return source.Name()
	}
	fetch := w.nydusClient.FetchImageWithFallback
	proxy := w.ociMgr.RegistryProxyURL()
	image, err := fetch(ctx, tag, proxy)
	if err != nil {
		return source.Name()
	}
	digest, err := image.Digest()
	if err != nil || digest.String() != source.DigestStr() {
		return source.Name()
	}
	if isNydus, err := nydus.IsNydusImage(image); err != nil || isNydus {
		return source.Name()
	}
	converted, err := fetch(ctx, tag+w.nydusSuffix, proxy)
	if err != nil {
		w.conversion.EnqueueMissing(tag, err)
		return source.Name()
	}
	if valid, err := nydus.IsNydusImage(converted); err != nil || !valid {
		return source.Name()
	}
	pinned, err := converted.Digest()
	if err != nil {
		return source.Name()
	}
	return source.Context().Digest(pinned.String()).Name()
}
