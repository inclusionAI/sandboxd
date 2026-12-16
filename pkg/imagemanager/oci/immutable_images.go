// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageconfig"
	"github.com/sirupsen/logrus"
	bolt "go.etcd.io/bbolt"
)

// OCI identities never contain a cache version. The store and journals
// retain opaque string keys so old mount records can still be released.
type layerDigest string
type chainID string
type lowerdirKey string

func (id layerDigest) key() string { return materializedCachePrefix + string(id) }

func (id layerDigest) repeatKey(occurrence int) lowerdirKey {
	return lowerdirKey(fmt.Sprintf("%srepeat:%s:%d", materializedCachePrefix, id, occurrence))
}

func layerStorageKeys(ids []layerDigest) []string {
	keys := make([]string, len(ids))
	for i, id := range ids {
		if id != "" {
			keys[i] = id.key()
		}
	}
	return keys
}

// Only immutable references retain process/layer metadata after a mount is
// released. The existing ROFS layer cache and its GC still own all file bytes.
// This record holds no layer references and cannot prevent their collection.
type immutableImageRecord struct {
	ImageURL     string               `json:"image_url"`
	LayerDigests []layerDigest        `json:"layer_digests"`
	ChainIDs     []chainID            `json:"chain_ids"`
	Env          []string             `json:"env"`
	ImageProcess *imageconfig.Process `json:"image_process"`
}

type resolvedImageLayers struct {
	immutableImageRecord
	LayerKeys  []string
	LayerPaths []string
}

func identifierStrings[T ~string](ids []T) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

// ListMountedDetails exposes OCI identifiers in image order. Never resolve a
// mutable tag again or report the keys of repeat copies and directory views.
func (m *Manager) mountedIdentifiers(rec *OciMountRecord) ([]string, []string) {
	if id := rec.Identity; id != nil {
		return identifierStrings(id.LayerDigests), identifierStrings(id.ChainIDs)
	}
	// Original records used raw digests. The v2 layout prefixed both lists.
	layers := slices.Clone(rec.LayerDigests)
	chains := slices.Clone(rec.ChainIDs)
	for i, key := range layers {
		version, digest, _ := strings.Cut(key, ":")
		switch version {
		case "v2":
			layers[i] = digest
		case "v3", "v4", "v5", "v6", "v7":
			layers[i] = digest
			chains = nil
		}
	}
	for i, key := range chains {
		chains[i] = strings.TrimPrefix(key, "v2:")
	}
	// Interim direct-layer records stored only physical reservations. Use
	// the immutable index only if it describes the same ordered blobs.
	if len(chains) == 0 && immutableReference(rec.ImageURL) {
		cached, err := m.store.getImmutableImage(rec.ImageURL)
		if err == nil && validImmutableRecord(cached, rec.ImageURL) && slices.Equal(layers, identifierStrings(cached.LayerDigests)) {
			chains = identifierStrings(cached.ChainIDs)
		}
	}
	return layers, chains
}

func immutableReference(value string) bool {
	_, err := name.NewDigest(value)
	return err == nil
}

func (s *metadataStore) putImmutableImage(record *immutableImageRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(immutableImagesBucket).Put([]byte(record.ImageURL), data) })
}

func (s *metadataStore) getImmutableImage(imageURL string) (*immutableImageRecord, error) {
	var record *immutableImageRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		data := tx.Bucket(immutableImagesBucket).Get([]byte(imageURL))
		if data == nil {
			return nil
		}
		record = &immutableImageRecord{}
		return json.Unmarshal(data, record)
	})
	return record, err
}

func validDigest(id string) bool {
	h, err := v1.NewHash(id)
	return err == nil && h.Algorithm == "sha256" && len(h.Hex) == 64
}

func validImmutableRecord(record *immutableImageRecord, imageURL string) bool {
	if record == nil || record.ImageURL != imageURL || record.ImageProcess == nil || len(record.LayerDigests) == 0 || len(record.ChainIDs) != len(record.LayerDigests) {
		return false
	}
	for i, digest := range record.LayerDigests {
		if !validDigest(string(digest)) || !validDigest(string(record.ChainIDs[i])) {
			return false
		}
	}
	return true
}

func (m *Manager) reserveCachedImage(ctx context.Context, imageURL string) (*resolvedImageLayers, error) {
	if !immutableReference(imageURL) {
		return nil, nil
	}
	record, err := m.store.getImmutableImage(imageURL)
	if err != nil || !validImmutableRecord(record, imageURL) {
		return nil, nil
	}
	var reserved, paths []string
	for _, id := range record.LayerDigests {
		key := id.key()
		unlock, err := m.acquireLayerLockWithContext(ctx, key)
		if err != nil {
			m.rollbackReservedLayerRefs(reserved)
			return nil, err
		}
		layer, err := m.store.getLayer(key)
		if err == nil && layer != nil && layerReady(layer.Path) {
			layer, err = m.store.incrementLayerRef(key, m.now().Unix())
		} else {
			layer = nil
		}
		unlock()
		if err != nil || layer == nil {
			m.rollbackReservedLayerRefs(reserved)
			return nil, nil // GC/missing bytes: use the normal authenticated registry path.
		}
		reserved = append(reserved, key)
		paths = append(paths, layer.Path)
	}
	logrus.Infof("OCI immutable metadata cache hit: image=%s layers=%d", imageURL, len(paths))
	return &resolvedImageLayers{immutableImageRecord: *record, LayerKeys: reserved, LayerPaths: paths}, nil
}

func (m *Manager) resolveImageLayers(ctx context.Context, imageURL string, stage func(string, time.Duration)) (*resolvedImageLayers, error) {
	started := time.Now()
	if cached, err := m.reserveCachedImage(ctx, imageURL); err != nil {
		return nil, err
	} else if cached != nil {
		stage("reuse_immutable_metadata_layers", time.Since(started))
		return cached, nil
	}
	img, err := m.fetchImage(ctx, imageURL)
	if err != nil {
		return nil, err
	}
	stage("fetch_image", time.Since(started))
	cfg, err := img.ConfigFile()
	if err != nil {
		return nil, fmt.Errorf("read image config for %s: %w", imageURL, err)
	}
	if cfg == nil {
		return nil, fmt.Errorf("missing image config for %s", imageURL)
	}
	started = time.Now()
	layers, err := img.Layers()
	if err != nil {
		return nil, err
	}
	if len(layers) == 0 {
		return nil, fmt.Errorf("image %s has no layers", imageURL)
	}
	stage("list_layers", time.Since(started))
	started = time.Now()
	diffIDs, err := resolveImageLayerDiffIDs(img, layers)
	if err != nil {
		return nil, err
	}
	chains, err := buildChainIDs(diffIDs)
	if err != nil {
		return nil, err
	}
	stage("build_chain_ids", time.Since(started))
	started = time.Now()
	digests, paths, err := m.extractLayersWithWorkers(ctx, layers)
	if err != nil {
		return nil, err
	}
	stage("extract_layers", time.Since(started))
	return &resolvedImageLayers{immutableImageRecord: immutableImageRecord{ImageURL: imageURL, LayerDigests: digests, ChainIDs: chains, Env: cfg.Config.Env, ImageProcess: imageconfig.FromOCI(cfg.Config)}, LayerKeys: layerStorageKeys(digests), LayerPaths: paths}, nil
}
