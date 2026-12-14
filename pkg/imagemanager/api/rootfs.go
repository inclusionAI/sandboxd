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

// ReadOnlyResolver resolves the selected physical image without giving
// volume and checkpoint callers permission to publish a conversion.
type ReadOnlyResolver interface {
	ResolveReadOnly(context.Context, string) (RootfsPlan, error)
}

func (s *SharedOCIService) ResolveReadOnly(ctx context.Context, image string) (RootfsPlan, error) {
	if r, ok := s.Service.(ReadOnlyResolver); ok {
		return r.ResolveReadOnly(ctx, image)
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
	return w.resolve(ctx, image, true)
}

func (w *HttpWorker) ResolveReadOnly(ctx context.Context, image string) (RootfsPlan, error) {
	return w.resolve(ctx, image, false)
}

// A read-only caller may lead a shared probe. Decide whether to submit
// outside singleflight so only a live sandbox root request can enqueue.
type tagResolution struct {
	plan    RootfsPlan
	convert bool
}

func (w *HttpWorker) resolve(ctx context.Context, image string, allowConversion bool) (RootfsPlan, error) {
	original := RootfsPlan{ImageURL: image}
	// A configured read-only suffix also needs a physical key. Otherwise
	// a new base tag and an adopted suffixed tag could own one daemon
	// through independent reference counters.
	if w.nydusClient == nil || w.nydusSuffix == "" || strings.Contains(image, "@") {
		return original, nil
	}
	tag, err := name.NewTag(imageregistry.NormalizeImageRef(image))
	if err != nil {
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
			if err := ctx.Err(); err != nil {
				return RootfsPlan{}, err
			}
			resolved := r.Val.(tagResolution)
			if allowConversion && resolved.convert && w.conversion != nil && w.nydusSuffix == conversion.NydusSuffix {
				w.enqueueConversion(resolved.plan.ImageURL, tag)
			}
			return resolved.plan, nil
		}
	}
}

// A canceled leader must not cancel callers that still have time to retry.
var errProbeCanceled = errors.New("rootfs probe owner canceled")

func (w *HttpWorker) resolveTag(ctx context.Context, tag name.Tag) (tagResolution, error) {
	// Resolve the tag once. Both FROM and the OCI fallback must use exactly
	// the source manifest whose format was checked, even if the tag moves.
	// A proxy can serve a consistent but stale pair of tags. Resolve
	// both at the origin. Digest-addressed downloads can use the proxy.
	sourceCtx, cancelSource := context.WithTimeout(ctx, 30*time.Second)
	source, err := w.nydusClient.InspectImage(sourceCtx, tag.Name(), "")
	cancelSource()
	if err != nil {
		return tagResolution{}, err
	}
	ref := tag.Context().Digest(source.Digest.String()).Name()
	w.nydusCache.Set(ref, source.Nydus)
	selected := tagResolution{plan: RootfsPlan{ImageURL: ref}}
	// FROM would execute ONBUILD instructions, changing the filesystem.
	if source.Artifact || source.Nydus || len(source.Config.OnBuild) > 0 || strings.HasSuffix(tag.TagStr(), w.nydusSuffix) ||
		len(tag.TagStr())+len(w.nydusSuffix) > 128 {
		return selected, nil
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
	converted, err := w.nydusClient.InspectImage(probeCtx, candidate, "")
	if ctx.Err() != nil {
		return tagResolution{}, ctx.Err()
	}
	if err != nil {
		selected.convert = source.SingleManifest() && missingManifest(err, tag.TagStr()+w.nydusSuffix)
		return selected, nil
	}
	// Older, independently published siblings follow the existing naming
	// convention. Never run a marked derivative after its source tag moved.
	if converted.Artifact || !converted.Nydus || !source.Platform.Equals(converted.Platform) {
		return selected, nil
	}
	if origin, marked := converted.Config.Labels[conversion.SourceLabel]; marked && origin != source.Digest.String() {
		selected.convert = staleSibling(converted, source)
		return selected, nil
	}
	nydusRef := tag.Context().Digest(converted.Digest.String()).Name()
	// A shared root may bypass the mount callback entirely.
	if !distillfs.SupportsDerivedNydus(w.mgr, generateNydusID(nydusRef)) {
		return selected, nil
	}
	w.nydusCache.Set(nydusRef, true)
	return tagResolution{plan: RootfsPlan{ImageURL: nydusRef, FallbackOCI: ref}}, nil
}

// Only replace a Nydus sibling with a well-formed ownership marker.
// An unrelated image or a malformed marker is never a free destination.
func staleSibling(converted, source nydus.ManifestInfo) bool {
	origin, err := v1.NewHash(converted.Config.Labels[conversion.SourceLabel])
	return source.SingleManifest() && converted.SingleManifest() && converted.Nydus &&
		source.Platform.Equals(converted.Platform) && err == nil && origin.Algorithm == "sha256" && origin != source.Digest
}

func (w *HttpWorker) enqueueConversion(ref string, tag name.Tag) {
	// A queued job can outlive the request and its registry observations.
	// Recheck at the origin, bypassing any proxy's cached tag resolution.
	client := w.nydusClient
	w.conversion.Enqueue(ref, tag.Name(), func(ctx context.Context) (bool, error) {
		return conversionStillNeeded(ctx, client, tag, ref)
	})
}

func conversionStillNeeded(ctx context.Context, client *nydus.RegistryClient, tag name.Tag, ref string) (bool, error) {
	source, err := client.InspectImage(ctx, tag.Name(), "")
	if err != nil {
		return false, err
	}
	if !source.SingleManifest() || source.Nydus || len(source.Config.OnBuild) > 0 || tag.Context().Digest(source.Digest.String()).Name() != ref {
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
