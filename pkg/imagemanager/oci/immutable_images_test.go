// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"archive/tar"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/require"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageconfig"
)

func seedImmutable(t *testing.T, manager *Manager, image string, count int) *immutableImageRecord {
	t.Helper()
	record := &immutableImageRecord{ImageURL: image, Env: []string{"CASE=original"}, ImageProcess: &imageconfig.Process{Cmd: []string{"serve"}, Cwd: "/app"}}
	for i := range count {
		digest := layerDigest("sha256:" + strings.Repeat(string(rune('a'+i)), 64))
		path := filepath.Join(manager.layersDir, string(rune('a'+i)), "fs")
		if err := os.MkdirAll(path, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "original"), []byte("shared"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := newDirectoryIndex().save(filepath.Dir(path)); err != nil {
			t.Fatal(err)
		}
		if err := manager.store.putLayer(&LayerRecord{Digest: digest.key(), Path: path}); err != nil {
			t.Fatal(err)
		}
		record.LayerDigests = append(record.LayerDigests, digest)
		record.ChainIDs = append(record.ChainIDs, chainID("sha256:"+strings.Repeat(string(rune('c'+i)), 64)))
	}
	if err := manager.store.putImmutableImage(record); err != nil {
		t.Fatal(err)
	}
	return record
}

func TestImmutableMetadataSurvivesUnmountAndStoreReopen(t *testing.T) {
	m := newTestManager(t)
	image := "registry.example/base@sha256:" + strings.Repeat("1", 64)
	record := seedImmutable(t, m, image, 2)
	// The fixture has no registry client. Any network fallback would fail here.
	for round := 0; round < 2; round++ {
		_, env, process, err := m.MountImageConfigWithContext(context.Background(), image)
		if err != nil {
			t.Fatal(err)
		}
		if len(env) != 1 || env[0] != "CASE=original" || process.Cwd != "/app" {
			t.Fatalf("image identity changed: %v %+v", env, process)
		}
		if err := m.UnmountImage(image); err != nil {
			t.Fatal(err)
		}
		for _, digest := range record.LayerDigests {
			layer, err := m.store.getLayer(digest.key())
			if err != nil || layer.RefCount != 0 {
				t.Fatalf("metadata cache pins layers: %+v %v", layer, err)
			}
		}
		if round == 0 {
			path := m.store.db.Path()
			if err := m.store.close(); err != nil {
				t.Fatal(err)
			}
			store, err := openMetadataStore(path)
			if err != nil {
				t.Fatal(err)
			}
			m.store = store
		}
	}
}

func TestMissingCachedLayerReleasesPartialReservations(t *testing.T) {
	m := newTestManager(t)
	image := "registry.example/base@sha256:" + strings.Repeat("1", 64)
	record := seedImmutable(t, m, image, 2)
	layer, _ := m.store.getLayer(record.LayerDigests[1].key())
	if err := os.RemoveAll(layer.Path); err != nil {
		t.Fatal(err)
	}
	got, err := m.reserveCachedImage(context.Background(), image)
	if err != nil || got != nil {
		t.Fatalf("GC'd cache must fall back: %+v %v", got, err)
	}
	first, _ := m.store.getLayer(record.LayerDigests[0].key())
	if first.RefCount != 0 {
		t.Fatal("partial reservation leaked")
	}
}

func TestMutableTagsNeverUseImmutableMetadata(t *testing.T) {
	m := newTestManager(t)
	image := "registry.example/base:latest"
	seedImmutable(t, m, image, 1)
	got, err := m.reserveCachedImage(context.Background(), image)
	if got != nil || err != nil {
		t.Fatalf("mutable tag was cached: %+v %v", got, err)
	}
}

func TestLegacyImageCacheKeepsMountsWithoutReusingOldLayers(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()
	image := "registry.example/base@sha256:" + strings.Repeat("1", 64)
	digest := "sha256:" + strings.Repeat("2", 64)
	chain := "sha256:" + strings.Repeat("3", 64)
	layerDir, err := mgr.store.getOrCreateLayerDir(digest)
	if err != nil {
		t.Fatal(err)
	}
	layerPath := filepath.Join(mgr.layersDir, layerDir, "fs")
	if err := os.MkdirAll(layerPath, 0755); err != nil {
		t.Fatal(err)
	}
	if err := mgr.store.putLayer(&LayerRecord{Digest: digest, Path: layerPath, RefCount: 1}); err != nil {
		t.Fatal(err)
	}
	record := &immutableImageRecord{
		ImageURL: image, LayerDigests: []layerDigest{layerDigest(digest)}, ChainIDs: []chainID{chainID(chain)},
		ImageProcess: &imageconfig.Process{Cmd: []string{"serve"}},
	}
	if err := mgr.store.putImmutableImage(record); err != nil {
		t.Fatal(err)
	}
	if cached, err := mgr.reserveCachedImage(context.Background(), image); err != nil || cached != nil {
		t.Fatalf("legacy image cache should miss: %+v %v", cached, err)
	}

	hash, err := v1.NewHash(digest)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := mgr.ensureLayerExtracted(sleepLayer{digest: hash})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Path == layerPath {
		t.Fatal("new extraction reused a legacy layer directory")
	}
	if legacy, err := mgr.store.getLayer(digest); err != nil || legacy == nil || legacy.RefCount != 1 {
		t.Fatalf("legacy layer reference changed: %+v %v", legacy, err)
	}
	if _, err := os.Stat(layerPath); err != nil {
		t.Fatal(err)
	}
}

func TestV7LayerUpgradePreservesMountAndRebuildsAfterRelease(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	image := "registry.example/base@sha256:" + strings.Repeat("1", 64)
	layer := archiveLayer(t,
		tar.Header{Name: "config", Mode: 0644},
		tar.Header{Name: "alias", Typeflag: tar.TypeLink, Linkname: "config"},
	)
	digest, err := layer.Digest()
	require.NoError(t, err)
	diffID, err := layer.DiffID()
	require.NoError(t, err)
	id := layerDigest(digest.String())
	oldKey := "v7:" + string(id)
	dir, err := m.store.getOrCreateLayerDir(oldKey)
	require.NoError(t, err)
	oldPath := filepath.Join(m.layersDir, dir, "fs")
	target := filepath.Join(m.mountsDir, generateContainerID(image), "merged")
	require.NoError(t, os.MkdirAll(oldPath, 0755))
	require.NoError(t, os.MkdirAll(target, 0755))
	// A missing directory index would force a cache miss even without a version bump.
	require.NoError(t, newDirectoryIndex().save(filepath.Dir(oldPath)))
	require.NoError(t, m.store.putLayer(&LayerRecord{Digest: oldKey, Path: oldPath, RefCount: 1}))
	require.NoError(t, m.store.putImmutableImage(&immutableImageRecord{
		ImageURL: image, LayerDigests: []layerDigest{id}, ChainIDs: []chainID{chainID(diffID.String())},
		ImageProcess: &imageconfig.Process{Cmd: []string{"serve"}},
	}))
	require.NoError(t, m.store.putMount(&OciMountRecord{
		ImageURL: image, MountPath: target, LayerDigests: []string{oldKey}, LowerDirs: []string{oldPath},
	}))
	m.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		return map[string]*mountinfo.Info{target: {Options: "ro"}}, true, nil
	}

	require.NoError(t, m.reconcileState())
	path, _, err := m.MountImage(image)
	require.NoError(t, err)
	require.Equal(t, target, path)
	require.Equal(t, []string{oldKey}, m.getContainer(image).LayerDigests)
	require.NoError(t, m.UnmountImage(image))
	old, err := m.store.getLayer(oldKey)
	require.NoError(t, err)
	require.NotNil(t, old)
	require.Zero(t, old.RefCount)
	require.True(t, layerReady(oldPath))

	// Neither the digest-pinned lookup nor the per-layer lookup may reuse v7.
	cached, err := m.reserveCachedImage(t.Context(), image)
	require.NoError(t, err)
	require.Nil(t, cached)
	fresh, err := m.ensureLayerExtracted(layer)
	require.NoError(t, err)
	defer m.rollbackReservedLayerRefs([]string{fresh.Digest})
	require.Equal(t, id.key(), fresh.Digest)
	require.NotEqual(t, oldPath, fresh.Path)
	require.FileExists(t, filepath.Join(fresh.Path, "alias"))
}

func TestMountedIdentifiersOfEarlierLayouts(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	image := "registry.example/base@sha256:" + strings.Repeat("1", 64)
	original := seedImmutable(t, m, image, 1)
	digest := string(original.LayerDigests[0])
	chain := string(original.ChainIDs[0])
	list := func(rec *OciMountRecord) ([]string, []string) {
		t.Helper()
		if err := m.store.putMount(rec); err != nil {
			t.Fatal(err)
		}
		details, err := m.ListMountedDetails()
		if err != nil || len(details) != 1 {
			t.Fatalf("list: %v %v", details, err)
		}
		stored, err := m.store.getMount(rec.ImageURL)
		if err != nil || stored == nil || !slices.Equal(stored.LayerDigests, rec.LayerDigests) || !slices.Equal(stored.ChainIDs, rec.ChainIDs) {
			t.Fatalf("storage keys changed: %v %v", stored, err)
		}
		if err := m.store.deleteMount(rec.ImageURL); err != nil {
			t.Fatal(err)
		}
		return details[0].LayerDigests, details[0].ChainIDs
	}
	for _, prefix := range []string{"", "v2:", "v3:", "v4:", "v5:", "v6:", "v7:", materializedCachePrefix} {
		rec := &OciMountRecord{ImageURL: image, LayerDigests: []string{prefix + digest}, ChainIDs: []string{prefix + chain}}
		direct := prefix != "" && prefix != "v2:"
		if direct {
			rec.ChainIDs = []string{prefix + "dirs:false:local"}
		}
		layers, chains := list(rec)
		if !slices.Equal(layers, []string{digest}) || !slices.Equal(chains, []string{chain}) {
			t.Fatalf("layout %q: %v %v", prefix, layers, chains)
		}
		if direct {
			rec.ImageURL = "registry.example/base:latest"
			layers, chains = list(rec)
			if !slices.Equal(layers, []string{digest}) || len(chains) != 0 {
				t.Fatalf("invented tag ancestry for %q: %v %v", prefix, layers, chains)
			}
		}
	}
}

func TestLegacyMountDrainsBeforeDirectLayerReuse(t *testing.T) {
	for _, prefix := range []string{"", "v2:"} {
		t.Run(prefix+"legacy", func(t *testing.T) {
			m := newTestManager(t)
			defer m.store.close()
			image := "registry.example/base@sha256:" + strings.Repeat("1", 64)
			r := seedImmutable(t, m, image, 1)
			oldKey, chainKey := prefix+string(r.LayerDigests[0]), prefix+string(r.ChainIDs[0])
			oldLayer := filepath.Join(m.layersDir, "old", "fs")
			oldChain := filepath.Join(m.chainsDir, "old", "fs")
			target := filepath.Join(m.mountsDir, generateContainerID(image), "merged")
			for _, dir := range []string{oldLayer, oldChain, target} {
				if err := os.MkdirAll(dir, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.store.putLayer(&LayerRecord{Digest: oldKey, Path: oldLayer}); err != nil {
				t.Fatal(err)
			}
			if err := m.store.putChain(&ChainRecord{ChainID: chainKey, Path: oldChain}); err != nil {
				t.Fatal(err)
			}
			if err := m.store.putMount(&OciMountRecord{ImageURL: image, MountPath: target, LayerDigests: []string{oldKey}, ChainIDs: []string{chainKey}, LowerDirs: []string{oldChain}, Env: []string{"CASE=legacy"}}); err != nil {
				t.Fatal(err)
			}
			m.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
				return map[string]*mountinfo.Info{target: {Options: "ro"}}, true, nil
			}
			if err := m.reconcileState(); err != nil {
				t.Fatal(err)
			}
			if path, env, err := m.MountImage(image); err != nil || path != target || len(env) != 1 || env[0] != "CASE=legacy" {
				t.Fatalf("legacy reuse: %q %v %v", path, env, err)
			}
			if err := m.UnmountImage(image); err != nil {
				t.Fatal(err)
			}
			old, err := m.store.getLayer(oldKey)
			if err != nil || old == nil || old.RefCount != 0 || old.RefZeroAtUnix == 0 {
				t.Fatalf("legacy layer: %+v %v", old, err)
			}
			chain, err := m.store.getChain(chainKey)
			if err != nil || chain == nil || chain.RefCount != 0 || chain.RefZeroAtUnix == 0 {
				t.Fatalf("legacy chain: %+v %v", chain, err)
			}
			if _, _, err := m.MountImage(image); err != nil {
				t.Fatal(err)
			}
			current := m.getContainer(image)
			if len(current.ChainIDs) != 0 || len(current.LowerDirs) != 1 || current.LowerDirs[0] != filepath.Join(m.layersDir, "a", "fs") {
				t.Fatalf("new mount: %+v", current)
			}
			m.now = func() time.Time { return time.Unix(old.RefZeroAtUnix, 0).Add(m.layerTTL + time.Minute) }
			if err := m.gcLayersByTTL(); err != nil {
				t.Fatal(err)
			}
			if err := m.gcChainsByTTL(); err != nil {
				t.Fatal(err)
			}
			for _, dir := range []string{oldLayer, oldChain} {
				if _, err := os.Stat(dir); !os.IsNotExist(err) {
					t.Fatalf("legacy path %s persisted: %v", dir, err)
				}
			}
			if _, err := os.Stat(current.LowerDirs[0]); err != nil {
				t.Fatal(err)
			}
			if err := m.UnmountImage(image); err != nil {
				t.Fatal(err)
			}
		})
	}
}
