// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/distillfs"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/nydus"
)

// RootfsPlan is resolved before sharing a rootfs. Only a derived Nydus
// image can have a fallback, which must be the original OCI manifest.
type RootfsPlan struct {
	ImageURL    string
	FallbackOCI string
}

type RootfsResolver interface {
	ResolveRootfs(context.Context, string) (RootfsPlan, error)
}

func (s *SharedOCIService) ResolveRootfs(ctx context.Context, image string) (RootfsPlan, error) {
	if r, ok := s.Service.(RootfsResolver); ok {
		return r.ResolveRootfs(ctx, image)
	}
	return RootfsPlan{ImageURL: image}, nil
}

type derivedNydusKey struct{}

// OptionalNydusContext leaves time for an OCI retry within the same start.
func OptionalNydusContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx = context.WithValue(ctx, derivedNydusKey{}, true)
	if deadline, ok := ctx.Deadline(); ok {
		return context.WithTimeout(ctx, time.Until(deadline)/2)
	}
	return context.WithCancel(ctx)
}

// ResolveRootfs applies lazy conversion only to new sandbox image roots.
// Never enqueue a conversion for a volume, a restore, or an explicit digest.
func (w *HttpWorker) ResolveRootfs(ctx context.Context, image string) (RootfsPlan, error) {
	original := RootfsPlan{ImageURL: image}
	if w.nydusClient == nil || w.nydusSuffix != conversion.NydusSuffix || strings.Contains(image, "@") || strings.HasSuffix(image, w.nydusSuffix) {
		return original, nil
	}
	tag, err := name.NewTag(imageregistry.NormalizeImageRef(image))
	if err != nil || len(tag.TagStr())+len(w.nydusSuffix) > 128 {
		return original, nil
	}

	// Concurrent starts share only the in-flight probes. A completed miss
	// must not hide a newly published sibling from the next start.
	for {
		if err := ctx.Err(); err != nil {
			return RootfsPlan{}, err
		}
		result := w.rootfsProbes.DoChan(tag.Name(), func() (any, error) {
			plan, err := w.resolveTag(ctx, tag)
			if ctx.Err() != nil {
				return nil, errProbeCanceled
			}
			return plan, err
		})
		select {
		case <-ctx.Done():
			return RootfsPlan{}, ctx.Err()
		case r := <-result:
			if r.Err == errProbeCanceled {
				continue
			}
			if r.Err != nil {
				return RootfsPlan{}, r.Err
			}
			return r.Val.(RootfsPlan), nil
		}
	}
}

// A canceled leader must not cancel callers that still have time to retry.
var errProbeCanceled = errors.New("rootfs probe owner canceled")

func (w *HttpWorker) resolveTag(ctx context.Context, tag name.Tag) (RootfsPlan, error) {
	// Resolve the tag once. Both FROM and the OCI fallback must use exactly
	// the source manifest whose format was checked, even if the tag moves.
	proxy := w.ociMgr.RegistryProxyURL()
	sourceCtx, cancelSource := context.WithTimeout(ctx, 30*time.Second)
	source, err := w.nydusClient.InspectImage(sourceCtx, tag.Name(), proxy)
	cancelSource()
	if err != nil {
		return RootfsPlan{}, err
	}
	ref := tag.Context().Digest(source.Digest.String()).Name()
	w.nydusCache.Set(ref, source.Nydus)
	// FROM would execute ONBUILD instructions, changing the filesystem.
	if source.Nydus || len(source.Config.OnBuild) > 0 {
		return RootfsPlan{ImageURL: ref}, nil
	}

	// Recheck the sibling on new starts even while an OCI root is in use.
	// A registry outage, authentication failure or malformed sibling is
	// not evidence that the tag is available to publish.
	candidate := tag.Name() + w.nydusSuffix
	budget := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)/2)
	}
	probeCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	converted, err := w.nydusClient.InspectImage(probeCtx, candidate, proxy)
	if ctx.Err() != nil {
		return RootfsPlan{}, ctx.Err()
	}
	if err != nil {
		if w.conversion != nil && missingManifest(err, tag.TagStr()+w.nydusSuffix) {
			w.enqueueConversion(ref, tag)
		}
		return RootfsPlan{ImageURL: ref}, nil
	}
	// Older, independently published siblings follow the existing naming
	// convention. Never run a marked derivative after its source tag moved.
	origin := converted.Config.Labels[conversion.SourceLabel]
	if staleSibling(converted, source) {
		w.enqueueConversion(ref, tag)
	}
	if !converted.Nydus || (origin != "" && origin != source.Digest.String()) {
		return RootfsPlan{ImageURL: ref}, nil
	}
	nydusRef := tag.Context().Digest(converted.Digest.String()).Name()
	// A shared root may bypass the mount callback entirely.
	if !distillfs.SupportsDerivedNydus(w.mgr, generateNydusID(nydusRef)) {
		return RootfsPlan{ImageURL: ref}, nil
	}
	w.nydusCache.Set(nydusRef, true)
	return RootfsPlan{ImageURL: nydusRef, FallbackOCI: ref}, nil
}

// Only replace a Nydus sibling with a well-formed ownership marker.
// An unrelated image or a malformed marker is never a free destination.
func staleSibling(converted, source nydus.ManifestInfo) bool {
	origin, err := v1.NewHash(converted.Config.Labels[conversion.SourceLabel])
	return converted.Nydus && err == nil && origin.Algorithm == "sha256" && origin != source.Digest
}

func (w *HttpWorker) enqueueConversion(ref string, tag name.Tag) {
	// A queued job can outlive the request and its registry observations.
	// Recheck at the origin, bypassing any proxy's cached tag resolution.
	client := w.nydusClient
	w.conversion.Enqueue(ref, tag.Name(), func(ctx context.Context) (bool, error) {
		source, err := client.InspectImage(ctx, tag.Name(), "")
		if err != nil {
			return false, err
		}
		if source.Nydus || len(source.Config.OnBuild) > 0 || tag.Context().Digest(source.Digest.String()).Name() != ref {
			return false, nil
		}
		sibling, err := client.InspectImage(ctx, tag.Name()+conversion.NydusSuffix, "")
		if err != nil {
			if missingManifest(err, tag.TagStr()+conversion.NydusSuffix) {
				return true, nil
			}
			return false, err
		}
		return staleSibling(sibling, source), nil
	})
}

func missingManifest(err error, tag string) bool {
	var response *transport.Error
	if !errors.As(err, &response) || response.StatusCode != http.StatusNotFound || len(response.Errors) == 0 ||
		response.Request == nil || response.Request.URL == nil ||
		!strings.HasSuffix(response.Request.URL.Path, "/manifests/"+tag) {
		return false
	}
	for _, diagnostic := range response.Errors {
		if diagnostic.Code != transport.ManifestUnknownErrorCode {
			return false
		}
	}
	return true
}
