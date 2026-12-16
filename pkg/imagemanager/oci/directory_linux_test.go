// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"archive/tar"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/require"
)

func kernelRegistry(t *testing.T) (*Manager, func(...v1.Layer) string) {
	t.Helper()
	if os.Getenv("SANDBOXD_OCI_OVERLAY_MOUNT_TEST") != "1" {
		t.Skip("run make oci-mount-test")
	}
	server := httptest.NewServer(registry.New())
	t.Cleanup(server.Close)
	host := server.Listener.Addr().String()
	m := newTestManager(t)
	m.mountFn, m.unmountFn = defaultOverlayMount, defaultOverlayUnmount
	m.readMnts = func() (map[string]*mountinfo.Info, bool, error) { return readManagedMounts(m.mountsDir) }
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	client, err := imageregistry.NewClientWithRegistrySchemes("", map[string]string{host: "http"})
	require.NoError(t, err)
	m.registry = client
	return m, func(layers ...v1.Layer) string {
		t.Helper()
		img, err := mutate.AppendLayers(empty.Image, layers...)
		require.NoError(t, err)
		tag, err := name.NewTag(host+"/test/dirs:latest", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.Write(tag, img))
		digest, err := img.Digest()
		require.NoError(t, err)
		return tag.Context().Name() + "@" + digest.String()
	}
}

func reopenMounts(t *testing.T, m *Manager) {
	t.Helper()
	db := m.store.db.Path()
	require.NoError(t, m.store.close())
	store, err := openMetadataStore(db)
	require.NoError(t, err)
	m.store = store
	require.NoError(t, m.reconcileState())
}

func TestDirectoryInheritanceKernelMount(t *testing.T) {
	m, push := kernelRegistry(t)
	base := func(mode int64) v1.Layer {
		tmp := dirHeader("tmp", mode)
		tmp.Gid = 1234
		return archiveLayer(t, dirHeader("./", 01755), tmp, dirHeader("tmp/sub", 02770), tar.Header{Name: "tmp/orig", Mode: 0600})
	}
	a, b := base(01777), base(02775)
	added := archiveLayer(t, tar.Header{Name: "tmp/new", Mode: 0644})
	deletion := archiveLayer(t, tar.Header{Name: "tmp/.wh.orig", Mode: 0600})
	opaque := archiveLayer(t, tar.Header{Name: "tmp/.wh..wh..opq", Mode: 0600}, tar.Header{Name: "tmp/kept", Mode: 0644})
	first, second := push(a, added), push(b, added)
	one, _, err := m.MountImage(first)
	require.NoError(t, err)
	two, _, err := m.MountImage(second)
	require.NoError(t, err)
	assertDir(t, one, 01755, 0, archiveTime)
	assertDir(t, filepath.Join(one, "tmp"), 01777, 1234, archiveTime)
	assertDir(t, filepath.Join(two, "tmp"), 02775, 1234, archiveTime)
	require.FileExists(t, filepath.Join(one, "tmp/new"))
	require.Equal(t, m.getContainer(first).LowerDirs[1], m.getContainer(second).LowerDirs[1])
	require.NoFileExists(t, filepath.Join(m.getContainer(first).LowerDirs[0], "tmp/new"))
	reopenMounts(t, m)
	require.NotNil(t, m.getContainer(first))
	m.diskUsage = func(string) (float64, error) { return 0.95, nil }
	require.NoError(t, m.gcLayers())
	require.NoError(t, m.UnmountImage(second))
	require.NoError(t, m.gcLayers())
	require.FileExists(t, filepath.Join(one, "tmp/new"))
	require.NoError(t, m.UnmountImage(first))
	for _, tc := range []struct {
		name            string
		layers          []v1.Layer
		mode            uint32
		gid             int
		present, absent string
	}{
		{"whiteout", []v1.Layer{a, deletion}, 01777, 1234, "tmp/sub", "tmp/orig"},
		{"opaque", []v1.Layer{a, opaque}, 01777, 1234, "tmp/kept", "tmp/orig"},
		{"explicit wins", []v1.Layer{a, added, archiveLayer(t, dirHeader("tmp", 0700))}, 0700, 0, "tmp/new", ""},
		{"opaque barrier", []v1.Layer{a, opaque, archiveLayer(t, tar.Header{Name: "tmp/sub/file", Mode: 0644})}, 01777, 1234, "tmp/sub/file", "tmp/orig"},
		{"whiteout barrier", []v1.Layer{a, archiveLayer(t, tar.Header{Name: ".wh.tmp", Mode: 0600}), added}, 0755, 0, "tmp/new", "tmp/orig"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := push(tc.layers...)
			path, _, err := m.MountImage(ref)
			require.NoError(t, err)
			defer func() { require.NoError(t, m.UnmountImage(ref)) }()
			assertDir(t, filepath.Join(path, "tmp"), tc.mode, tc.gid, 0)
			if tc.name == "opaque barrier" {
				assertDir(t, filepath.Join(path, "tmp/sub"), 0755, 0, 0)
			}
			_, err = os.Stat(filepath.Join(path, tc.present))
			require.NoError(t, err)
			if tc.absent != "" {
				_, err = os.Stat(filepath.Join(path, tc.absent))
				require.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}

func TestLegacyDrainAndColdUpgradeKernelMount(t *testing.T) {
	m, push := kernelRegistry(t)
	base := archiveLayer(t, dirHeader("tmp", 01777))
	top := archiveLayer(t, tar.Header{Name: "tmp/file", Mode: 0644})
	image := push(base, top)
	// Start with only the old layer and lowerdir records for this digest.
	var oldKeys, oldChains, oldPaths []string
	for i, l := range []v1.Layer{base, top} {
		digest, err := l.Digest()
		require.NoError(t, err)
		key := digest.String()
		layerDir, err := m.store.getOrCreateLayerDir(key)
		require.NoError(t, err)
		layer := filepath.Join(m.layersDir, layerDir, "fs")
		chainKey := "sha256:" + strings.Repeat([]string{"a", "b"}[i], 64)
		chainDir, err := m.store.getOrCreateChainDir(chainKey)
		require.NoError(t, err)
		chain := filepath.Join(m.chainsDir, chainDir, "fs")
		for _, p := range []string{layer, chain} {
			require.NoError(t, os.MkdirAll(filepath.Join(p, "tmp"), 0755))
		}
		require.NoError(t, m.store.putLayer(&LayerRecord{Digest: key, Path: layer, RefCount: 1}))
		require.NoError(t, m.store.putChain(&ChainRecord{ChainID: chainKey, Path: chain, RefCount: 1}))
		oldKeys = append(oldKeys, key)
		oldChains = append(oldChains, chainKey)
		oldPaths = append(oldPaths, chain)
	}
	target := filepath.Join(m.mountsDir, generateContainerID(image), "merged")
	require.NoError(t, os.MkdirAll(target, 0755))
	require.NoError(t, defaultOverlayMount(target, reverseCopy(oldPaths)))
	require.NoError(t, m.store.putMount(&OciMountRecord{ImageURL: image, MountPath: target, LayerDigests: oldKeys, ChainIDs: oldChains, LowerDirs: reverseCopy(oldPaths)}))
	reopenMounts(t, m)
	m.diskUsage = func(string) (float64, error) { return 0.95, nil }
	require.NoError(t, m.gcLayers())
	for range 2 {
		path, _, err := m.MountImage(image)
		require.NoError(t, err)
		assertDir(t, filepath.Join(path, "tmp"), 0755, 0, 0)
	}
	require.NoError(t, m.UnmountImage(image))
	failure := errors.New("interrupted publication")
	m.mountFn = func(string, []string) error { return failure }
	_, _, err := m.MountImage(image)
	require.ErrorIs(t, err, failure)
	for _, get := range []func() error{m.gcChainsByDiskPressure, m.gcLayersByDiskPressure} {
		require.NoError(t, get())
	}
	layers, err := m.store.listLayers()
	require.NoError(t, err)
	require.Empty(t, layers)
	chains, err := m.store.listChains()
	require.NoError(t, err)
	require.Empty(t, chains)
	m.mountFn = defaultOverlayMount
	path, _, err := m.MountImage(image)
	require.NoError(t, err)
	assertDir(t, filepath.Join(path, "tmp"), 01777, 0, archiveTime)
	require.FileExists(t, filepath.Join(path, "tmp/file"))
	require.NoError(t, m.UnmountImage(image))
	m.registry = nil
	reopenMounts(t, m)
	_, _, err = m.MountImage(image)
	require.NoError(t, err)
}

// The metadata tree must not consume the last OverlayFS lowerdir slot.
func TestFullLayerListKernelMount(t *testing.T) {
	if os.Getenv("SANDBOXD_OCI_OVERLAY_MOUNT_TEST") != "1" {
		t.Skip("run make oci-mount-test")
	}
	m := newTestManager(t)
	defer m.store.close()
	// Keep mountinfo below its scanner limit even with a long test TMPDIR.
	root, err := os.MkdirTemp("", "full-")
	require.NoError(t, err)
	defer os.RemoveAll(root)
	var layers []string
	var ids []layerDigest
	for i := 0; i < 500; i++ {
		p := filepath.Join(root, strconv.Itoa(i), "fs")
		require.NoError(t, os.MkdirAll(p, 0755))
		idx := newDirectoryIndex()
		idx.implicit["."] = true
		if i == 0 || i == 499 {
			dir := filepath.Join(p, "tmp")
			require.NoError(t, os.Mkdir(dir, 0755))
			if i == 0 {
				require.NoError(t, os.Chmod(dir, os.ModeSticky|0777))
			} else {
				idx.implicit["tmp"] = true
				require.NoError(t, os.WriteFile(filepath.Join(dir, "last"), []byte("ok"), 0644))
			}
		}
		if i == 251 {
			require.NoError(t, os.WriteFile(filepath.Join(p, "middle"), nil, 0644))
		}
		require.NoError(t, idx.save(filepath.Dir(p)))
		ids = append(ids, layerDigest(strconv.Itoa(i)))
		layers = append(layers, p)
	}
	// Repeat the top layer earlier. Folding must not allocate a second,
	// unused full copy or hold a reservation for it.
	ids[1], layers[1] = ids[499], layers[499]
	paths, refs, err := m.ensureChainLowerDirs(t.Context(), ids, layers)
	require.NoError(t, err)
	defer m.rollbackReservedChainRefs(refs)
	require.Len(t, paths, 500)
	require.Len(t, refs, 1)
	target := filepath.Join(root, "merged")
	require.NoError(t, os.Mkdir(target, 0755))
	defer defaultOverlayUnmount(target)
	require.NoError(t, defaultOverlayMount(target, reverseCopy(paths)))
	assertDir(t, filepath.Join(target, "tmp"), 01777, 0, 0)
	require.FileExists(t, filepath.Join(target, "tmp/last"))
	require.FileExists(t, filepath.Join(target, "middle"))
}
