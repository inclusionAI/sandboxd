// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package nydus

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

const referrerType = "application/vnd.akernel.nydus.v1"

// FindReferrer returns an empty backend only for an authoritative miss.
// Never follow repository names or blob URLs supplied by the referrer.
func (c *RegistryClient) FindReferrer(ctx context.Context, source name.Digest) (string, error) {
	refs, err := c.shared.Referrers(ctx, source)
	if err != nil {
		return "", err
	}
	// Independent conversions can produce different digests for one subject.
	// Only a complete listing without candidates is a miss.
	var candidateErr error
	for i := range refs {
		d := &refs[i]
		if d.MediaType == "" || d.Digest.Validate() != nil || d.Size <= 0 {
			candidateErr = fmt.Errorf("invalid referrer descriptor")
			continue
		}
		if d.ArtifactType != referrerType {
			continue
		}
		backend, err := c.verifyReferrer(ctx, source, d)
		if err == nil {
			return backend, nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		candidateErr = err
	}
	return "", candidateErr
}

func (c *RegistryClient) verifyReferrer(ctx context.Context, source name.Digest, candidate *v1.Descriptor) (string, error) {
	if candidate.MediaType != v1.MediaTypeImageManifest || !validMetadata(*candidate) {
		return "", fmt.Errorf("invalid Nydus descriptor")
	}
	backend := source.Context().Digest(candidate.Digest.String())
	raw, _, err := c.shared.Metadata(ctx, backend.Name(), "manifests", false)
	if err != nil {
		return "", err
	}
	var m v1.Manifest
	if int64(len(raw)) != candidate.Size || json.Unmarshal(raw, &m) != nil ||
		m.SchemaVersion != 2 || m.ArtifactType != referrerType || m.MediaType != v1.MediaTypeImageManifest ||
		m.Config.MediaType != v1.MediaTypeImageConfig || !validMetadata(m.Config) || len(m.Layers) == 0 {
		return "", fmt.Errorf("invalid Nydus referrer for %s", source.Name())
	}
	if m.Subject == nil || m.Subject.Digest.String() != source.DigestStr() ||
		!types.MediaType(m.Subject.MediaType).IsImage() || m.Subject.Size <= 0 {
		return "", fmt.Errorf("Nydus subject does not match %s", source.Name())
	}
	bootstrap := m.Layers[len(m.Layers)-1].Annotations
	if !isV5Bootstrap(bootstrap) {
		return "", fmt.Errorf("expected a RAFS v5 bootstrap")
	}
	config, _, err := c.shared.Metadata(ctx, source.Context().Digest(m.Config.Digest.String()).Name(), "blobs", false)
	if err != nil {
		return "", err
	}
	var img v1.Image
	if int64(len(config)) != m.Config.Size || json.Unmarshal(config, &img) != nil || img.OS != runtime.GOOS || img.Architecture != runtime.GOARCH {
		return "", fmt.Errorf("invalid Nydus platform for %s", source.Name())
	}
	if img.Config.Labels["io.akernel.nydus.source-digest"] != source.DigestStr() {
		return "", fmt.Errorf("Nydus source label does not match %s", source.Name())
	}
	return backend.Name(), nil
}

func isV5Bootstrap(annotations map[string]string) bool {
	return annotations[LayerAnnotationNydusBootstrap] == "true" && annotations["containerd.io/snapshot/nydus-fs-version"] == "5"
}

func validMetadata(d v1.Descriptor) bool {
	return d.Digest.Validate() == nil && d.Digest.Algorithm() == digest.SHA256 && d.Size > 0 && d.Size <= imageregistry.MaxMetadataBytes
}
