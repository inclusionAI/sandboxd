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
		{"opaque with implicit child", []v1.Layer{a, archiveLayer(t, tar.Header{Name: "tmp/.wh..wh..opq"}, tar.Header{Name: "tmp/sub/.wh.old"})}, 01777, 1234, "tmp/sub", "tmp/orig"},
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
			if tc.name == "opaque barrier" || tc.name == "opaque with implicit child" {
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

func TestDirectoryViewAfterGCKernelMount(t *testing.T) {
	m, push := kernelRegistry(t)
	base := archiveLayer(t, dirHeader("tmp", 01777))
	added := archiveLayer(t, tar.Header{Name: "tmp/added", Mode: 0600})
	forward, reverse := push(base, added), push(added, base)
	m.diskUsage = func(string) (float64, error) { return 0.95, nil }
	for _, image := range []string{forward, reverse, forward} {
		path, _, err := m.MountImage(image)
		require.NoError(t, err)
		assertDir(t, filepath.Join(path, "tmp"), 01777, os.Getgid(), archiveTime)
		require.FileExists(t, filepath.Join(path, "tmp/added"))
		view := m.getContainer(image).ChainIDs
		if image == forward {
			require.Len(t, view, 1)
		} else {
			require.Empty(t, view)
		}
		require.NoError(t, m.UnmountImage(image))
		require.NoError(t, m.gcLayers())
		chains, err := m.store.listChains()
		require.NoError(t, err)
		require.Empty(t, chains)
	}
}

func TestSameLayerWhiteoutKernelMount(t *testing.T) {
	m, push := kernelRegistry(t)
	old := dirHeader("tmp/", 0700)
	old.Gid = 1234
	base := archiveLayer(t, old, tar.Header{Name: "tmp/old", Mode: 0600})
	marker := tar.Header{Name: ".wh.tmp", Mode: 0600}
	dir := dirHeader("tmp/", 01777)
	child := tar.Header{Name: "tmp/new", Mode: 0644}
	file := tar.Header{Name: "tmp", Mode: 0640}
	for _, tc := range []struct {
		name    string
		entries []tar.Header
		mode    uint32
	}{
		{"explicit-first", []tar.Header{marker, dir, child}, 01777},
		{"explicit-last", []tar.Header{dir, child, marker}, 01777},
		{"implicit-first", []tar.Header{marker, child}, 0755},
		{"implicit-last", []tar.Header{child, marker}, 0755},
		{"file-first", []tar.Header{marker, file}, 0},
		{"file-last", []tar.Header{file, marker}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := push(base, archiveLayer(t, tc.entries...))
			path, _, err := m.MountImage(ref)
			require.NoError(t, err)
			defer func() { require.NoError(t, m.UnmountImage(ref)) }()
			target := filepath.Join(path, "tmp")
			if tc.mode == 0 {
				info, err := os.Stat(target)
				require.NoError(t, err)
				require.Equal(t, os.FileMode(0640), info.Mode())
				return
			}
			assertDir(t, target, tc.mode, os.Getgid(), 0)
			require.FileExists(t, filepath.Join(target, "new"))
			_, err = os.Stat(filepath.Join(target, "old"))
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestFileReplacesWhiteoutParentKernelMount(t *testing.T) {
	m, push := kernelRegistry(t)
	base := archiveLayer(t, dirHeader("app/", 0755), tar.Header{Name: "app/old", Mode: 0600},
		dirHeader("other/", 0755), tar.Header{Name: "other/old", Mode: 0600})
	marker := tar.Header{Name: "app/.wh.old"}
	file := tar.Header{Name: "app", Mode: 0640}
	for _, tc := range []struct {
		name          string
		first, second tar.Header
	}{
		{"marker-first", marker, file},
		{"file-first", file, marker},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const content = "replacement"
			top := archiveLayerWithContents(t, map[string]string{"app": content}, tc.first, tc.second, tar.Header{Name: "other/.wh.old"})
			ref := push(base, top)
			path, _, err := m.MountImage(ref)
			require.NoError(t, err)
			defer func() { require.NoError(t, m.UnmountImage(ref)) }()
			target := filepath.Join(path, "app")
			info, err := os.Lstat(target)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0640), info.Mode())
			data, err := os.ReadFile(target)
			require.NoError(t, err)
			require.Equal(t, content, string(data))
			_, err = os.Lstat(filepath.Join(path, "other/old"))
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestSymlinkReplacesWhiteoutParentKernelMount(t *testing.T) {
	m, push := kernelRegistry(t)
	base := archiveLayer(t, dirHeader("app/", 0755), tar.Header{Name: "app/old", Mode: 0600},
		dirHeader("real/", 0755), tar.Header{Name: "real/old", Mode: 0600})
	top := archiveLayer(t, dirHeader("real/", 0755), tar.Header{Name: "app/.wh.old"},
		tar.Header{Name: "app", Typeflag: tar.TypeSymlink, Linkname: "real"})
	ref := push(base, top)
	path, _, err := m.MountImage(ref)
	require.NoError(t, err)
	defer func() { require.NoError(t, m.UnmountImage(ref)) }()
	link, err := os.Readlink(filepath.Join(path, "app"))
	require.NoError(t, err)
	require.Equal(t, "real", link)
	require.FileExists(t, filepath.Join(path, "real/old"))
	require.FileExists(t, filepath.Join(path, "app/old"))
}

func TestRedundantWhiteoutsKernelMount(t *testing.T) {
	m, push := kernelRegistry(t)
	base := archiveLayer(t, dirHeader("tmp/", 0700), tar.Header{Name: "tmp/old", Mode: 0600})
	parent := tar.Header{Name: ".wh.tmp", Mode: 0600}
	child := tar.Header{Name: "tmp/.wh.old", Mode: 0600}
	opaque := tar.Header{Name: "tmp/.wh..wh..opq", Mode: 0600}
	for _, markers := range [][]tar.Header{{parent, child}, {child, parent}, {parent, opaque}, {opaque, parent}} {
		ref := push(base, archiveLayer(t, markers...))
		path, _, err := m.MountImage(ref)
		require.NoError(t, err)
		_, statErr := os.Stat(filepath.Join(path, "tmp"))
		require.NoError(t, m.UnmountImage(ref))
		require.ErrorIs(t, statErr, os.ErrNotExist, "markers %v", markers)
	}
}

func TestRootWhiteoutsKernelMount(t *testing.T) {
	m, push := kernelRegistry(t)
	base := archiveLayer(t, dirHeader(".", 01755), tar.Header{Name: "old", Mode: 0600})
	added := tar.Header{Name: "new", Mode: 0644}
	opaque := archiveLayer(t, tar.Header{Name: ".wh..wh..opq", Mode: 0600}, added)
	deleted := archiveLayer(t, tar.Header{Name: ".wh.old", Mode: 0600}, added)
	for _, tc := range []struct {
		name   string
		layers []v1.Layer
	}{
		{"single whiteout", []v1.Layer{deleted}},
		{"opaque root", []v1.Layer{base, opaque}},
		{"hidden repeat", []v1.Layer{base, base, opaque, archiveLayer(t, tar.Header{Name: "other", Mode: 0600})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := push(tc.layers...)
			path, _, err := m.MountImage(ref)
			require.NoError(t, err)
			defer func() { require.NoError(t, m.UnmountImage(ref)) }()
			reopenMounts(t, m)
			mount := m.getContainer(ref)
			require.NotNil(t, mount)
			require.Len(t, mount.LayerDigests, len(tc.layers))
			require.Len(t, mount.ChainIDs, 1)
			require.FileExists(t, filepath.Join(path, "new"))
			_, err = os.Lstat(filepath.Join(path, "old"))
			require.ErrorIs(t, err, os.ErrNotExist)
			if len(tc.layers) > 1 {
				assertDir(t, path, 01755, os.Getgid(), archiveTime)
			}
		})
	}
}

func TestWhiteoutDirectoryListingKernelMount(t *testing.T) {
	m, push := kernelRegistry(t)
	top := archiveLayer(t, tar.Header{Name: "sub/.wh.old"}, tar.Header{Name: "sub/new", Mode: 0644})
	unrelated := archiveLayer(t, tar.Header{Name: "other", Mode: 0644})
	for _, layers := range [][]v1.Layer{{top}, {unrelated, top}, {top, top}} {
		ref := push(layers...)
		path, _, err := m.MountImage(ref)
		require.NoError(t, err)
		assertWhiteoutListing(t, filepath.Join(path, "sub"))
		require.NoError(t, m.UnmountImage(ref))
	}
}

func assertWhiteoutListing(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "new", entries[0].Name())
	_, err = os.Lstat(filepath.Join(dir, "old"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestFileWhiteoutKernelMount(t *testing.T) {
	if os.Getenv("SANDBOXD_OCI_OVERLAY_MOUNT_TEST") != "1" {
		t.Skip("run make oci-mount-test")
	}
	top, base, merged := t.TempDir(), t.TempDir(), t.TempDir()
	root, err := os.OpenRoot(top)
	require.NoError(t, err)
	defer root.Close()
	require.NoError(t, root.Mkdir("sub", 0755))
	for _, dir := range []string{".", "sub"} {
		require.NoError(t, createFileWhiteout(root, filepath.Join(dir, "old")))
		marker, err := getXattr(filepath.Join(top, dir, "old"), "trusted.overlay.whiteout")
		require.NoError(t, err)
		require.Equal(t, "y", string(marker))
		flag, err := getXattr(filepath.Join(top, dir), "trusted.overlay.opaque")
		require.NoError(t, err)
		require.Equal(t, "x", string(flag))
	}
	require.NoError(t, os.WriteFile(filepath.Join(top, "sub/new"), nil, 0644))
	require.NoError(t, defaultOverlayMount(merged, []string{top, base}))
	defer func() { require.NoError(t, defaultOverlayUnmount(merged)) }()
	// Older kernels only understand device whiteouts. Check the encoded
	// attributes above on all kernels and the merged listing where supported.
	if _, err := os.Lstat(filepath.Join(merged, "old")); err == nil {
		t.Skip("kernel lacks regular-file whiteouts")
	} else {
		require.ErrorIs(t, err, os.ErrNotExist)
	}
	entries, err := os.ReadDir(merged)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "sub", entries[0].Name())
	assertWhiteoutListing(t, filepath.Join(merged, "sub"))
}

func TestMountIdentifiersKernelMount(t *testing.T) {
	m, push := kernelRegistry(t)
	base := archiveLayer(t, dirHeader("tmp/", 01777))
	added := archiveLayer(t, tar.Header{Name: "tmp/added", Mode: 0644})
	for _, tc := range []struct {
		name   string
		layers []v1.Layer
	}{
		{"single", []v1.Layer{base}},
		{"directory view", []v1.Layer{base, added}},
		{"repeat", []v1.Layer{base, base}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := push(tc.layers...)
			tag := strings.Split(ref, "@")[0] + ":latest"
			var blobs []string
			var diffs []v1.Hash
			for _, layer := range tc.layers {
				blob, err := layer.Digest()
				require.NoError(t, err)
				diff, err := layer.DiffID()
				require.NoError(t, err)
				blobs = append(blobs, blob.String())
				diffs = append(diffs, diff)
			}
			chains, err := buildChainIDs(diffs)
			require.NoError(t, err)
			verify := func() {
				t.Helper()
				details, err := m.ListMountedDetails()
				require.NoError(t, err)
				require.Len(t, details, 1)
				require.Equal(t, blobs, details[0].LayerDigests)
				require.Equal(t, identifierStrings(chains), details[0].ChainIDs)
				require.Nil(t, details[0].Identity)
			}

			// Capture the real pre-publication journal while mounting.
			var pending *OciMountTxnRecord
			m.mountFn = func(path string, lowers []string) error {
				pending, err = m.store.getMountTxn(tag)
				if err != nil {
					return err
				}
				return defaultOverlayMount(path, lowers)
			}
			_, _, err = m.MountImage(tag)
			require.NoError(t, err)
			defer func() { require.NoError(t, m.UnmountImage(tag)) }()
			require.NotNil(t, pending)
			verify()
			push(added)
			reopenMounts(t, m)
			verify()
			require.NoError(t, m.store.deleteMount(tag))
			require.NoError(t, m.store.putMountTxn(pending))
			reopenMounts(t, m)
			verify()
			require.NotNil(t, m.getContainer(tag).ImageProcess)

			// A legacy process upgrade must retain the original identity.
			rec, err := m.store.getMount(tag)
			require.NoError(t, err)
			rec.ImageProcess = nil
			require.NoError(t, m.store.putMount(rec))
			reopenMounts(t, m)
			_, err = m.ImageProcessWithContext(t.Context(), tag)
			require.NoError(t, err)
			verify()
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
