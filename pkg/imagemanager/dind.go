// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package imagemanager

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

type registryJSON struct {
	body  []byte
	media string
}

// Remember small immutable responses between Docker's HEAD and GET requests.
// Scope hits by collection because resolving a manifest also records its chain.
func (m *Module) remember(owner string, ref name.Digest, body []byte, media string) {
	if len(body) <= 256<<10 {
		m.metadata.Add(owner+ref.Name(), registryJSON{body, media})
	}
}

func (m *Module) DinDMetadata(ctx context.Context, owner string, ref name.Reference, blob, convert bool) ([]byte, string, error) {
	if cached, ok := m.metadata.Get(owner + ref.Name()); ok && (cached.media == "application/octet-stream") == blob {
		return cached.body, cached.media, nil
	}
	if blob {
		data, media, err := m.registry.ConfigBlob(ctx, ref.Name(), m.ociMgr.RegistryProxyURL())
		if err != nil {
			return nil, "", err
		}
		var cfg ocispec.Image
		if json.Unmarshal(data, &cfg) != nil || cfg.RootFS.Type != "layers" {
			return nil, "", fmt.Errorf("expected an image config")
		}
		return data, media, nil
	}
	// Resolve on HEAD too. Docker may already have a prefix snapshot and
	// skip both the following GET and the normal unpack-time Prepare.
	desc, err := m.registry.Manifest(ctx, ref, m.ociMgr.RegistryProxyURL())
	if err != nil {
		return nil, "", err
	}
	img, err := desc.Image()
	if err != nil {
		return nil, "", err
	}
	manifest, err := img.Manifest()
	if err != nil {
		return nil, "", err
	}
	if manifest.Config.Size <= 0 || manifest.Config.Size > imageregistry.MaxMetadataBytes {
		return nil, "", fmt.Errorf("invalid config size")
	}
	raw, err := img.RawConfigFile()
	if err != nil {
		return nil, "", err
	}
	var cfg ocispec.Image
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, "", err
	}
	chain := identity.ChainID(cfg.RootFS.DiffIDs)
	if chain.Validate() != nil || chain.Algorithm() != digest.SHA256 || len(cfg.RootFS.DiffIDs) != len(manifest.Layers) {
		return nil, "", fmt.Errorf("invalid image chain")
	}
	source, err := img.Digest()
	if err != nil {
		return nil, "", err
	}
	tag := ""
	_, pinned := ref.(name.Digest)
	if _, ok := ref.(name.Tag); ok && convert {
		tag = ref.Name()
	}
	repo := ref.Context()
	if err := m.worker.RegisterDinD(ctx, owner, chain.String(), repo.Digest(source.String()).Name(), tag, convert && pinned); err != nil {
		return nil, "", err
	}
	m.remember(owner, repo.Digest(desc.Digest.String()), desc.Manifest, string(desc.MediaType))
	m.remember(owner, repo.Digest(manifest.Config.Digest.String()), raw, "application/octet-stream")
	return desc.Manifest, string(desc.MediaType), nil
}

func (m *Module) DinDMounts(owner string) (map[string]api.DinDMount, error) {
	return m.worker.DinDMounts(owner)
}

func (m *Module) DinDImages(owner string, includeUnprepared bool) (map[string]api.DinDMount, error) {
	return m.worker.DinDImages(owner, includeUnprepared)
}

func (m *Module) PrepareDinD(ctx context.Context, owner, chain string, fallback bool, bind func(string) error) error {
	return m.worker.PrepareDinD(ctx, owner, chain, fallback, bind)
}

func (m *Module) RestoreDinD(owner, chain string, image api.DinDMount) error {
	return m.worker.RestoreDinD(owner, chain, image)
}
