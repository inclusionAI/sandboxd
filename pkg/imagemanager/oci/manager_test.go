// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

type panicUncompressedLayer struct {
	digest v1.Hash
}

func (l panicUncompressedLayer) Digest() (v1.Hash, error) {
	return l.digest, nil
}

func (l panicUncompressedLayer) DiffID() (v1.Hash, error) {
	return l.digest, nil
}

func (l panicUncompressedLayer) Compressed() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

func (l panicUncompressedLayer) Uncompressed() (io.ReadCloser, error) {
	return nil, fmt.Errorf("unexpected uncompressed call")
}

func (l panicUncompressedLayer) Size() (int64, error) {
	return 0, nil
}

func (l panicUncompressedLayer) MediaType() (types.MediaType, error) {
	return types.OCIUncompressedLayer, nil
}

type sleepLayer struct {
	digest v1.Hash
	delay  time.Duration
}

func (l sleepLayer) Digest() (v1.Hash, error) {
	return l.digest, nil
}

func (l sleepLayer) DiffID() (v1.Hash, error) {
	return l.digest, nil
}

func (l sleepLayer) Compressed() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

func (l sleepLayer) Uncompressed() (io.ReadCloser, error) {
	time.Sleep(l.delay)

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	content := []byte("layer-data")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "etc/config",
		Typeflag: tar.TypeReg,
		Mode:     0644,
		Size:     int64(len(content)),
	}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(content); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
}

func (l sleepLayer) Size() (int64, error) {
	return 0, nil
}

func (l sleepLayer) MediaType() (types.MediaType, error) {
	return types.OCIUncompressedLayer, nil
}

type observedSleepLayer struct {
	digest    v1.Hash
	delay     time.Duration
	inFlight  *int32
	maxFlight *int32
}

func (l observedSleepLayer) Digest() (v1.Hash, error) {
	return l.digest, nil
}

func (l observedSleepLayer) DiffID() (v1.Hash, error) {
	return l.digest, nil
}

func (l observedSleepLayer) Compressed() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

func (l observedSleepLayer) Uncompressed() (io.ReadCloser, error) {
	cur := atomic.AddInt32(l.inFlight, 1)
	for {
		prev := atomic.LoadInt32(l.maxFlight)
		if cur <= prev || atomic.CompareAndSwapInt32(l.maxFlight, prev, cur) {
			break
		}
	}
	defer atomic.AddInt32(l.inFlight, -1)

	time.Sleep(l.delay)

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	content := []byte("layer-data")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "etc/config",
		Typeflag: tar.TypeReg,
		Mode:     0644,
		Size:     int64(len(content)),
	}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(content); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
}

func (l observedSleepLayer) Size() (int64, error) {
	return 0, nil
}

func (l observedSleepLayer) MediaType() (types.MediaType, error) {
	return types.OCIUncompressedLayer, nil
}

type blockLayer struct {
	digest  v1.Hash
	started chan<- struct{}
	unblock <-chan struct{}
}

func (l blockLayer) Digest() (v1.Hash, error) {
	return l.digest, nil
}

func (l blockLayer) DiffID() (v1.Hash, error) {
	return l.digest, nil
}

func (l blockLayer) Compressed() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

func (l blockLayer) Uncompressed() (io.ReadCloser, error) {
	select {
	case l.started <- struct{}{}:
	default:
	}
	<-l.unblock

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	content := []byte("layer-data")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "etc/config",
		Typeflag: tar.TypeReg,
		Mode:     0644,
		Size:     int64(len(content)),
	}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(content); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
}

func (l blockLayer) Size() (int64, error) {
	return 0, nil
}

func (l blockLayer) MediaType() (types.MediaType, error) {
	return types.OCIUncompressedLayer, nil
}

type errorLayer struct {
	digest v1.Hash
	err    error
}

func (l errorLayer) Digest() (v1.Hash, error) {
	return l.digest, nil
}

func (l errorLayer) DiffID() (v1.Hash, error) {
	return l.digest, nil
}

func (l errorLayer) Compressed() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

func (l errorLayer) Uncompressed() (io.ReadCloser, error) {
	if l.err != nil {
		return nil, l.err
	}
	return nil, fmt.Errorf("error layer")
}

func (l errorLayer) Size() (int64, error) {
	return 0, nil
}

func (l errorLayer) MediaType() (types.MediaType, error) {
	return types.OCIUncompressedLayer, nil
}

func TestExtractLayerTar_HandlesOCIWhiteouts(t *testing.T) {
	dst := t.TempDir()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)

	writeDir := func(name string) {
		t.Helper()
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0755}); err != nil {
			t.Fatalf("write dir %s: %v", name, err)
		}
	}
	writeReg := func(name, content string) {
		t.Helper()
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(content))}); err != nil {
			t.Fatalf("write file header %s: %v", name, err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("write file body %s: %v", name, err)
		}
	}

	writeDir("etc")
	writeReg("etc/config", "v1")
	writeReg("etc/.wh.config", "")
	writeDir("var")
	writeReg("var/.wh..wh..opq", "")

	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}

	if _, err := extractLayerTar(bytes.NewReader(buf.Bytes()), dst); err != nil {
		t.Fatalf("extractLayerTar() error: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dst, "etc", ".wh.config")); !os.IsNotExist(err) {
		t.Fatalf(".wh.config should not exist as plain whiteout marker, err=%v", err)
	}
	if data, err := os.ReadFile(filepath.Join(dst, "etc", "config")); err != nil || string(data) != "v1" {
		t.Fatalf("whiteout removed same-layer file: %q, err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(dst, "var", ".wh..wh..opq")); !os.IsNotExist(err) {
		t.Fatalf(".wh..wh..opq should not exist as plain file, err=%v", err)
	}
}

func TestExtractLayerTar_PreservesModeRegardlessOfUmask(t *testing.T) {
	dst := t.TempDir()

	oldUmask := syscall.Umask(0077)
	defer syscall.Umask(oldUmask)

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)

	if err := tw.WriteHeader(&tar.Header{
		Name:     "bin",
		Typeflag: tar.TypeDir,
		Mode:     0755,
	}); err != nil {
		t.Fatalf("write dir header: %v", err)
	}

	content := []byte("echo test\n")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "bin/run.sh",
		Typeflag: tar.TypeReg,
		Mode:     0777,
		Size:     int64(len(content)),
	}); err != nil {
		t.Fatalf("write file header: %v", err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("write file content: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}

	if _, err := extractLayerTar(bytes.NewReader(buf.Bytes()), dst); err != nil {
		t.Fatalf("extractLayerTar() error: %v", err)
	}

	dirInfo, err := os.Stat(filepath.Join(dst, "bin"))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if got, want := dirInfo.Mode().Perm(), os.FileMode(0755); got != want {
		t.Fatalf("dir mode mismatch: got %04o want %04o", got, want)
	}

	fileInfo, err := os.Stat(filepath.Join(dst, "bin", "run.sh"))
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if got, want := fileInfo.Mode().Perm(), os.FileMode(0777); got != want {
		t.Fatalf("file mode mismatch: got %04o want %04o", got, want)
	}
}

func TestExtractLayerTar_RejectsAbsoluteSymlinkInHardlinkSource(t *testing.T) {
	dst, err := filepath.Abs(t.TempDir())
	require.NoError(t, err)
	// Keep the fixture inside dst. A rooted lookup must reject an absolute
	// symlink even when an unrestricted lookup would find the same file.
	require.NoError(t, os.WriteFile(filepath.Join(dst, "config"), nil, 0600))
	require.NoError(t, os.Symlink(dst, filepath.Join(dst, "absolute")))

	layer := archiveLayer(t, tar.Header{Name: "alias", Typeflag: tar.TypeLink, Linkname: "absolute/config"})
	r, err := layer.Uncompressed()
	require.NoError(t, err)
	defer r.Close()

	_, err = extractLayerTar(r, dst)
	require.ErrorContains(t, err, "failed to create hardlink")
	_, err = os.Lstat(filepath.Join(dst, "alias"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestOCILowerDirPreservesArchiveModesAndLinks(t *testing.T) {
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	for _, hdr := range []tar.Header{
		{Name: "tmp/", Typeflag: tar.TypeDir, Mode: 01777},
		{Name: "group/", Typeflag: tar.TypeDir, Mode: 03775},
		{Name: "group/config", Typeflag: tar.TypeReg, Mode: 0640},
		{Name: "alias", Typeflag: tar.TypeLink, Linkname: "group/config"},
		{Name: "program", Typeflag: tar.TypeReg, Mode: 06755},
		{Name: "pipe", Typeflag: tar.TypeFifo, Mode: 0600},
	} {
		hdr.Uid, hdr.Gid = os.Getuid(), os.Getgid()
		if err := writer.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	extracted, chain := t.TempDir(), t.TempDir()
	if _, err := extractLayerTar(&archive, extracted); err != nil {
		t.Fatal(err)
	}
	if err := copyLayerTree(t.Context(), extracted, chain); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{extracted, chain} {
		for name, want := range map[string]uint32{"tmp": 01777, "group": 03775, "program": 0755, "group/config": 0640, "alias": 0640, "pipe": 0600} {
			var st syscall.Stat_t
			if err := syscall.Stat(filepath.Join(dir, name), &st); err != nil {
				t.Fatal(err)
			}
			if got := uint32(st.Mode) & 07777; got != want {
				t.Errorf("%s/%s mode = %#o, want %#o", dir, name, got, want)
			}
			if (name == "alias" || name == "group/config") && st.Nlink != 2 {
				t.Errorf("%s/%s nlink = %d", dir, name, st.Nlink)
			}
			if name == "pipe" && st.Nlink != 1 {
				t.Errorf("%s/pipe nlink = %d", dir, st.Nlink)
			}
		}
	}
}

func TestReconcileState_FixesMountAndLayerRefs(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	layer1Path := filepath.Join(mgr.layersDir, "sha256_a", "fs")
	layer2Path := filepath.Join(mgr.layersDir, "sha256_b", "fs")
	if err := os.MkdirAll(layer1Path, 0755); err != nil {
		t.Fatalf("mkdir layer1: %v", err)
	}
	if err := os.MkdirAll(layer2Path, 0755); err != nil {
		t.Fatalf("mkdir layer2: %v", err)
	}

	if err := mgr.store.putLayer(&LayerRecord{Digest: "sha256:a", Path: layer1Path, RefCount: 0}); err != nil {
		t.Fatalf("put layer1: %v", err)
	}
	if err := mgr.store.putLayer(&LayerRecord{Digest: "sha256:b", Path: layer2Path, RefCount: 99}); err != nil {
		t.Fatalf("put layer2: %v", err)
	}

	mountPath := filepath.Join(mgr.mountsDir, "mount-1", "merged")
	if err := os.MkdirAll(mountPath, 0755); err != nil {
		t.Fatalf("mkdir mount path: %v", err)
	}
	if err := mgr.store.putMount(&OciMountRecord{
		ImageURL:     "docker.io/library/alpine:latest",
		MountID:      "mount-1",
		MountPath:    mountPath,
		LayerDigests: []string{"sha256:a", "sha256:b"},
	}); err != nil {
		t.Fatalf("put mount: %v", err)
	}

	mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		return map[string]*mountinfo.Info{mountPath: {}}, true, nil
	}

	if err := mgr.reconcileState(); err != nil {
		t.Fatalf("reconcileState() error: %v", err)
	}

	mount, err := mgr.store.getMount("docker.io/library/alpine:latest")
	if err != nil {
		t.Fatalf("get mount: %v", err)
	}
	if mount == nil {
		t.Fatalf("mount should be kept after reconcile")
	}
	if _, ok := mgr.containers["docker.io/library/alpine:latest"]; !ok {
		t.Fatalf("in-memory containers should be restored from DB")
	}

	layer1, err := mgr.store.getLayer("sha256:a")
	if err != nil || layer1 == nil {
		t.Fatalf("get layer1 failed: err=%v", err)
	}
	layer2, err := mgr.store.getLayer("sha256:b")
	if err != nil || layer2 == nil {
		t.Fatalf("get layer2 failed: err=%v", err)
	}
	if layer1.RefCount != 1 || layer2.RefCount != 1 {
		t.Fatalf("layer refcounts not fixed, got %d and %d", layer1.RefCount, layer2.RefCount)
	}
}

func TestReconcileState_FixesChainRefsForRecoveredMount(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	layer1Path := filepath.Join(mgr.layersDir, "sha256_chain_a", "fs")
	layer2Path := filepath.Join(mgr.layersDir, "sha256_chain_b", "fs")
	chain1Path := filepath.Join(mgr.chainsDir, "c1", "fs")
	chain2Path := filepath.Join(mgr.chainsDir, "c2", "fs")
	for _, path := range []string{layer1Path, layer2Path, chain1Path, chain2Path} {
		if err := os.MkdirAll(path, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
	}

	if err := mgr.store.putLayer(&LayerRecord{Digest: "sha256:a", Path: layer1Path, RefCount: 0}); err != nil {
		t.Fatalf("put layer1: %v", err)
	}
	if err := mgr.store.putLayer(&LayerRecord{Digest: "sha256:b", Path: layer2Path, RefCount: 99}); err != nil {
		t.Fatalf("put layer2: %v", err)
	}
	if err := mgr.store.putChain(&ChainRecord{ChainID: "sha256:c1", Path: chain1Path, RefCount: 0}); err != nil {
		t.Fatalf("put chain1: %v", err)
	}
	if err := mgr.store.putChain(&ChainRecord{ChainID: "sha256:c2", Path: chain2Path, RefCount: 99}); err != nil {
		t.Fatalf("put chain2: %v", err)
	}

	mountPath := filepath.Join(mgr.mountsDir, "mount-chain", "merged")
	if err := os.MkdirAll(mountPath, 0755); err != nil {
		t.Fatalf("mkdir mount path: %v", err)
	}
	if err := mgr.store.putMount(&OciMountRecord{
		ImageURL:     "docker.io/library/alpine:chain",
		MountID:      "mount-chain",
		MountPath:    mountPath,
		LayerDigests: []string{"sha256:a", "sha256:b"},
		ChainIDs:     []string{"sha256:c1", "sha256:c2"},
		LowerDirs:    []string{chain2Path, chain1Path},
	}); err != nil {
		t.Fatalf("put mount: %v", err)
	}

	mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		return map[string]*mountinfo.Info{
			mountPath: {Root: "/", FSType: "overlay", VFSOptions: "ro,lowerdir=" + chain2Path + ":" + chain1Path},
		}, true, nil
	}

	if err := mgr.reconcileState(); err != nil {
		t.Fatalf("reconcileState() error: %v", err)
	}

	mount, err := mgr.store.getMount("docker.io/library/alpine:chain")
	if err != nil {
		t.Fatalf("get mount: %v", err)
	}
	if mount == nil {
		t.Fatalf("mount should be kept after reconcile")
	}
	if len(mount.ChainIDs) != 2 || mount.ChainIDs[0] != "sha256:c1" || mount.ChainIDs[1] != "sha256:c2" {
		t.Fatalf("mount chain ids not preserved, got %+v", mount.ChainIDs)
	}
	info, ok := mgr.containers["docker.io/library/alpine:chain"]
	if !ok {
		t.Fatalf("in-memory containers should be restored from DB")
	}
	if len(info.ChainIDs) != 2 || info.ChainIDs[0] != "sha256:c1" || info.ChainIDs[1] != "sha256:c2" {
		t.Fatalf("in-memory chain ids not restored, got %+v", info.ChainIDs)
	}

	chain1, err := mgr.store.getChain("sha256:c1")
	if err != nil || chain1 == nil {
		t.Fatalf("get chain1 failed: err=%v", err)
	}
	chain2, err := mgr.store.getChain("sha256:c2")
	if err != nil || chain2 == nil {
		t.Fatalf("get chain2 failed: err=%v", err)
	}
	if chain1.RefCount != 1 || chain2.RefCount != 1 {
		t.Fatalf("chain refcounts not fixed, got %d and %d", chain1.RefCount, chain2.RefCount)
	}
}

func TestReconcileState_DropsPersistedMountWhenMountMissing(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	layerPath := filepath.Join(mgr.layersDir, "sha256_stale_mount", "fs")
	if err := os.MkdirAll(layerPath, 0755); err != nil {
		t.Fatalf("mkdir layer path: %v", err)
	}
	if err := mgr.store.putLayer(&LayerRecord{Digest: "sha256:stale-mount", Path: layerPath, RefCount: 0}); err != nil {
		t.Fatalf("put layer: %v", err)
	}

	mountPath := filepath.Join(mgr.mountsDir, "stale-mount", "merged")
	if err := os.MkdirAll(mountPath, 0755); err != nil {
		t.Fatalf("mkdir mount path: %v", err)
	}
	if err := mgr.store.putMount(&OciMountRecord{
		ImageURL:     "docker.io/library/alpine:stale-mount",
		MountID:      "stale-mount",
		MountPath:    mountPath,
		LayerDigests: []string{"sha256:stale-mount"},
	}); err != nil {
		t.Fatalf("put mount: %v", err)
	}

	mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		return map[string]*mountinfo.Info{}, true, nil
	}

	if err := mgr.reconcileState(); err != nil {
		t.Fatalf("reconcileState() error: %v", err)
	}

	mount, err := mgr.store.getMount("docker.io/library/alpine:stale-mount")
	if err != nil {
		t.Fatalf("get mount: %v", err)
	}
	if mount != nil {
		t.Fatalf("stale persisted mount should be removed when no live mount exists")
	}
	if _, ok := mgr.containers["docker.io/library/alpine:stale-mount"]; ok {
		t.Fatalf("stale persisted mount should not be restored in memory")
	}
}

func TestGCLayersByDiskPressure_RemovesUnreferencedLayers(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	layer0Path := filepath.Join(mgr.layersDir, "sha256_unused", "fs")
	layer1Path := filepath.Join(mgr.layersDir, "sha256_used", "fs")
	if err := os.MkdirAll(layer0Path, 0755); err != nil {
		t.Fatalf("mkdir layer0: %v", err)
	}
	if err := os.MkdirAll(layer1Path, 0755); err != nil {
		t.Fatalf("mkdir layer1: %v", err)
	}

	if err := mgr.store.putLayer(&LayerRecord{Digest: "sha256:unused", Path: layer0Path, RefCount: 0, LastUsedUnix: 1}); err != nil {
		t.Fatalf("put layer0: %v", err)
	}
	if err := mgr.store.putLayer(&LayerRecord{Digest: "sha256:used", Path: layer1Path, RefCount: 1, LastUsedUnix: 2}); err != nil {
		t.Fatalf("put layer1: %v", err)
	}

	calls := 0
	mgr.diskUsage = func(string) (float64, error) {
		calls++
		if calls == 1 {
			return 0.9, nil
		}
		return 0.7, nil
	}

	if err := mgr.gcLayersByDiskPressure(); err != nil {
		t.Fatalf("gcLayersByDiskPressure() error: %v", err)
	}

	unused, err := mgr.store.getLayer("sha256:unused")
	if err != nil {
		t.Fatalf("get unused layer: %v", err)
	}
	if unused != nil {
		t.Fatalf("unused layer should be deleted by gc")
	}
	used, err := mgr.store.getLayer("sha256:used")
	if err != nil {
		t.Fatalf("get used layer: %v", err)
	}
	if used == nil {
		t.Fatalf("used layer should remain")
	}
}

func TestGCChainsByDiskPressure_RemovesUnreferencedLowerdirs(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	chain0Path := filepath.Join(mgr.chainsDir, "c-unused", "fs")
	chain1Path := filepath.Join(mgr.chainsDir, "c-used", "fs")
	if err := os.MkdirAll(chain0Path, 0755); err != nil {
		t.Fatalf("mkdir chain0: %v", err)
	}
	if err := os.MkdirAll(chain1Path, 0755); err != nil {
		t.Fatalf("mkdir chain1: %v", err)
	}

	if err := mgr.store.putChain(&ChainRecord{ChainID: "sha256:unused-chain", Path: chain0Path, RefCount: 0, LastUsedUnix: 1}); err != nil {
		t.Fatalf("put chain0: %v", err)
	}
	if err := mgr.store.putChain(&ChainRecord{ChainID: "sha256:used-chain", Path: chain1Path, RefCount: 1, LastUsedUnix: 2}); err != nil {
		t.Fatalf("put chain1: %v", err)
	}

	calls := 0
	mgr.diskUsage = func(string) (float64, error) {
		calls++
		if calls == 1 {
			return 0.9, nil
		}
		return 0.7, nil
	}

	if err := mgr.gcChainsByDiskPressure(); err != nil {
		t.Fatalf("gcChainsByDiskPressure() error: %v", err)
	}

	unused, err := mgr.store.getChain("sha256:unused-chain")
	if err != nil {
		t.Fatalf("get unused chain: %v", err)
	}
	if unused != nil {
		t.Fatalf("unused chain should be deleted by gc")
	}
	used, err := mgr.store.getChain("sha256:used-chain")
	if err != nil {
		t.Fatalf("get used chain: %v", err)
	}
	if used == nil {
		t.Fatalf("used chain should remain")
	}
}

func TestGCRetriesRetirementAfterRecheckingRefs(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	m.diskUsage = func(string) (float64, error) { return 0.95, nil }
	layer := &LayerRecord{Digest: "sha256:layer", Path: filepath.Join(m.layersDir, "sha256_legacy", "fs")}
	chain := &ChainRecord{ChainID: "sha256:chain", Path: filepath.Join(m.chainsDir, "c1", "fs")}
	require.NoError(t, m.store.putLayer(layer))
	require.NoError(t, m.store.putChain(chain))
	paths := []string{layer.Path, chain.Path}
	for _, path := range paths {
		require.NoError(t, os.MkdirAll(path, 0755))
		require.NoError(t, os.WriteFile(filepath.Join(path, "data"), []byte("original"), 0644))
		// Block the rename even when running as root.
		blocker := filepath.Join(filepath.Dir(path), fmt.Sprintf("tmp-gc-%d", m.now().UnixNano()))
		require.NoError(t, os.MkdirAll(filepath.Join(blocker, "partial"), 0755))
	}
	require.NoError(t, m.gcLayers())
	for _, path := range paths {
		require.FileExists(t, filepath.Join(path, "data"))
	}

	// The failed pass must leave the records usable. A stale GC snapshot
	// must not retire either tree once a new mount has reserved it.
	now := m.now().Add(time.Second)
	m.now = func() time.Time { return now }
	_, err := m.store.incrementLayerRef(layer.Digest, now.Unix())
	require.NoError(t, err)
	_, err = m.store.incrementChainRef(chain.ChainID, now.Unix())
	require.NoError(t, err)
	deleted, err := m.tryDeleteLayerCandidate(layer, now, 0, false, "during GC")
	require.NoError(t, err)
	require.False(t, deleted)
	deleted, err = m.tryDeleteChainCandidate(chain, now, 0, false, "during GC")
	require.NoError(t, err)
	require.False(t, deleted)
	for _, path := range paths {
		require.FileExists(t, filepath.Join(path, "data"))
	}

	m.rollbackReservedLayerRefs([]string{layer.Digest})
	m.rollbackReservedChainRefs([]string{chain.ChainID})
	require.NoError(t, m.gcLayers())
	for _, path := range paths {
		require.NoDirExists(t, filepath.Dir(path))
	}
}

func TestReconcileStateDiscardsRetiredCacheTrees(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	layer := &LayerRecord{Digest: "sha256:layer", Path: filepath.Join(m.layersDir, "l1", "fs")}
	chain := &ChainRecord{ChainID: "sha256:chain", Path: filepath.Join(m.chainsDir, "c1", "fs")}
	require.NoError(t, m.store.putLayer(layer))
	require.NoError(t, m.store.putChain(chain))
	// Simulate a stop after rename, before recursive deletion and Bolt cleanup.
	for _, path := range []string{layer.Path, chain.Path} {
		require.NoError(t, os.MkdirAll(filepath.Join(filepath.Dir(path), "tmp-gc-1", "partial"), 0755))
	}
	require.NoError(t, m.reconcileState())
	for _, path := range []string{layer.Path, chain.Path} {
		require.NoDirExists(t, filepath.Join(filepath.Dir(path), "tmp-gc-1"))
		require.NoDirExists(t, path)
	}
	layers, err := m.store.listLayers()
	require.NoError(t, err)
	require.Empty(t, layers)
	chains, err := m.store.listChains()
	require.NoError(t, err)
	require.Empty(t, chains)
}

func TestGCRetriesRetiredTreesAfterRepublish(t *testing.T) {
	for _, phase := range []string{"startup", "runtime"} {
		t.Run(phase, func(t *testing.T) {
			m := newTestManager(t)
			defer m.store.close()
			layer := &LayerRecord{Digest: "sha256:layer", Path: filepath.Join(m.layersDir, "l1", "fs")}
			chain := &ChainRecord{ChainID: "sha256:chain", Path: filepath.Join(m.chainsDir, "c1", "fs")}
			require.NoError(t, m.store.putLayer(layer))
			require.NoError(t, m.store.putChain(chain))
			roots := []string{filepath.Dir(layer.Path), filepath.Dir(chain.Path)}
			retired := fmt.Sprintf("tmp-gc-%d", m.now().UnixNano())
			initial := "fs"
			if phase == "startup" {
				initial = retired
			}
			for _, root := range roots {
				require.NoError(t, os.MkdirAll(filepath.Join(root, initial, "old"), 0755))
			}

			// Fail both direct cleanup and orphan lowerdir removal.
			m.removeAll = func(string) error { return syscall.EIO }
			if phase == "startup" {
				require.NoError(t, m.reconcileState())
				layers, err := m.store.listLayers()
				require.NoError(t, err)
				require.Empty(t, layers)
				chains, err := m.store.listChains()
				require.NoError(t, err)
				require.Empty(t, chains)
			} else {
				m.diskUsage = func(string) (float64, error) { return 0.99, nil }
				require.NoError(t, m.gcLayers())
				m.diskUsage = func(string) (float64, error) { return 0, nil }
			}

			for _, root := range roots {
				require.NoDirExists(t, filepath.Join(root, "fs"))
				require.NoError(t, os.MkdirAll(filepath.Join(root, "fs", "new"), 0755))
				require.NoError(t, os.MkdirAll(filepath.Join(root, "tmp-42"), 0755))
			}
			layer.RefCount, chain.RefCount = 1, 1
			require.NoError(t, m.store.putLayer(layer))
			require.NoError(t, m.store.putChain(chain))
			require.NoError(t, m.gcLayers())
			for _, root := range roots {
				require.DirExists(t, filepath.Join(root, retired, "old"))
			}
			m.removeAll = os.RemoveAll
			require.NoError(t, m.gcLayers())
			for _, root := range roots {
				require.NoDirExists(t, filepath.Join(root, retired))
				require.DirExists(t, filepath.Join(root, "fs", "new"))
				require.DirExists(t, filepath.Join(root, "tmp-42"))
			}
			require.Empty(t, m.pendingRetiredTrees)
		})
	}
}

func TestReconcileState_RecoversMountFromTxn(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	layerPath := filepath.Join(mgr.layersDir, "sha256_txn", "fs")
	if err := os.MkdirAll(layerPath, 0755); err != nil {
		t.Fatalf("mkdir layer: %v", err)
	}
	if err := mgr.store.putLayer(&LayerRecord{Digest: "sha256:txn", Path: layerPath, RefCount: 0}); err != nil {
		t.Fatalf("put layer: %v", err)
	}

	mountPath := filepath.Join(mgr.mountsDir, "txn-mount", "merged")
	if err := os.MkdirAll(mountPath, 0755); err != nil {
		t.Fatalf("mkdir mount path: %v", err)
	}
	if err := mgr.store.putMountTxn(&OciMountTxnRecord{
		ImageURL:     "docker.io/library/busybox:latest",
		MountID:      "txn-mount",
		MountPath:    mountPath,
		LayerDigests: []string{"sha256:txn"},
	}); err != nil {
		t.Fatalf("put mount txn: %v", err)
	}

	mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		return map[string]*mountinfo.Info{mountPath: {}}, true, nil
	}

	if err := mgr.reconcileState(); err != nil {
		t.Fatalf("reconcileState() error: %v", err)
	}

	mount, err := mgr.store.getMount("docker.io/library/busybox:latest")
	if err != nil {
		t.Fatalf("get mount: %v", err)
	}
	if mount == nil {
		t.Fatalf("mount record should be recovered from txn")
	}
	txn, err := mgr.store.getMountTxn("docker.io/library/busybox:latest")
	if err != nil {
		t.Fatalf("get mount txn: %v", err)
	}
	if txn != nil {
		t.Fatalf("mount txn should be removed after recovery")
	}
	layer, err := mgr.store.getLayer("sha256:txn")
	if err != nil || layer == nil {
		t.Fatalf("get layer: err=%v", err)
	}
	if layer.RefCount != 1 {
		t.Fatalf("recovered mount should set refcount to 1, got %d", layer.RefCount)
	}
}

func TestReconcileState_RecoversMountFromTxnWithChainIDs(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	layerPath := filepath.Join(mgr.layersDir, "sha256_txn_chain", "fs")
	chainPath := filepath.Join(mgr.chainsDir, "c1", "fs")
	for _, path := range []string{layerPath, chainPath} {
		if err := os.MkdirAll(path, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
	}
	if err := mgr.store.putLayer(&LayerRecord{Digest: "sha256:txn-chain", Path: layerPath, RefCount: 0}); err != nil {
		t.Fatalf("put layer: %v", err)
	}
	if err := mgr.store.putChain(&ChainRecord{ChainID: "sha256:chain-txn", Path: chainPath, RefCount: 0}); err != nil {
		t.Fatalf("put chain: %v", err)
	}

	mountPath := filepath.Join(mgr.mountsDir, "txn-chain-mount", "merged")
	if err := os.MkdirAll(mountPath, 0755); err != nil {
		t.Fatalf("mkdir mount path: %v", err)
	}
	if err := mgr.store.putMountTxn(&OciMountTxnRecord{
		ImageURL:     "docker.io/library/busybox:chain",
		MountID:      "txn-chain-mount",
		MountPath:    mountPath,
		LayerDigests: []string{"sha256:txn-chain"},
		ChainIDs:     []string{"sha256:chain-txn"},
		LowerDirs:    []string{chainPath},
	}); err != nil {
		t.Fatalf("put mount txn: %v", err)
	}

	mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		return map[string]*mountinfo.Info{mountPath: {Options: "ro", VFSOptions: "rw"}}, true, nil
	}

	if err := mgr.reconcileState(); err != nil {
		t.Fatalf("reconcileState() error: %v", err)
	}

	mount, err := mgr.store.getMount("docker.io/library/busybox:chain")
	if err != nil {
		t.Fatalf("get mount: %v", err)
	}
	if mount == nil {
		t.Fatalf("mount record should be recovered from txn")
	}
	if len(mount.ChainIDs) != 1 || mount.ChainIDs[0] != "sha256:chain-txn" {
		t.Fatalf("recovered mount chain ids mismatch, got %+v", mount.ChainIDs)
	}
	txn, err := mgr.store.getMountTxn("docker.io/library/busybox:chain")
	if err != nil {
		t.Fatalf("get mount txn: %v", err)
	}
	if txn != nil {
		t.Fatalf("mount txn should be removed after recovery")
	}
	layer, err := mgr.store.getLayer("sha256:txn-chain")
	if err != nil || layer == nil {
		t.Fatalf("get layer: err=%v", err)
	}
	if layer.RefCount != 1 {
		t.Fatalf("recovered mount should set layer refcount to 1, got %d", layer.RefCount)
	}
	chain, err := mgr.store.getChain("sha256:chain-txn")
	if err != nil || chain == nil {
		t.Fatalf("get chain: err=%v", err)
	}
	if chain.RefCount != 1 {
		t.Fatalf("recovered mount should set chain refcount to 1, got %d", chain.RefCount)
	}
}

func TestReconcileState_DropsTxnMountWhenLayersMissing(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	mountPath := filepath.Join(mgr.mountsDir, "txn-missing", "merged")
	if err := os.MkdirAll(mountPath, 0755); err != nil {
		t.Fatalf("mkdir mount path: %v", err)
	}
	if err := mgr.store.putMountTxn(&OciMountTxnRecord{
		ImageURL:     "docker.io/library/missing:latest",
		MountID:      "txn-missing",
		MountPath:    mountPath,
		LayerDigests: []string{"sha256:missing"},
	}); err != nil {
		t.Fatalf("put mount txn: %v", err)
	}

	unmounted := false
	mgr.unmountFn = func(target string) error {
		if target == mountPath {
			unmounted = true
		}
		return nil
	}
	mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		return map[string]*mountinfo.Info{mountPath: {}}, true, nil
	}

	if err := mgr.reconcileState(); err != nil {
		t.Fatalf("reconcileState() error: %v", err)
	}

	mount, err := mgr.store.getMount("docker.io/library/missing:latest")
	if err != nil {
		t.Fatalf("get mount: %v", err)
	}
	if mount != nil {
		t.Fatalf("mount record should not be recovered when layers are missing")
	}
	txn, err := mgr.store.getMountTxn("docker.io/library/missing:latest")
	if err != nil {
		t.Fatalf("get mount txn: %v", err)
	}
	if txn != nil {
		t.Fatalf("mount txn should be removed when layers are missing")
	}
	if !unmounted {
		t.Fatalf("orphan txn mount should be unmounted when layers are missing")
	}
}

func TestReconcileState_CleansOrphanOverlayMounts(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	orphanMountPath := filepath.Join(mgr.mountsDir, "orphan", "merged")
	if err := os.MkdirAll(orphanMountPath, 0755); err != nil {
		t.Fatalf("mkdir orphan mount: %v", err)
	}

	called := false
	mgr.unmountFn = func(target string) error {
		if target == orphanMountPath {
			called = true
		}
		return nil
	}
	mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		return map[string]*mountinfo.Info{orphanMountPath: {}}, true, nil
	}

	if err := mgr.reconcileState(); err != nil {
		t.Fatalf("reconcileState() error: %v", err)
	}
	if !called {
		t.Fatalf("orphan overlay mount should be unmounted during reconcile")
	}
	if _, err := os.Stat(filepath.Dir(orphanMountPath)); !os.IsNotExist(err) {
		t.Fatalf("orphan mount directory should be removed, err=%v", err)
	}
}

func TestReconcileState_CleansStaleLayerTmpDirs(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	layerRoot := filepath.Join(mgr.layersDir, "sha256_stale")
	tmpPath := filepath.Join(layerRoot, "tmp-123")
	fsPath := filepath.Join(layerRoot, "fs")
	if err := os.MkdirAll(tmpPath, 0755); err != nil {
		t.Fatalf("mkdir tmp path: %v", err)
	}
	if err := os.MkdirAll(fsPath, 0755); err != nil {
		t.Fatalf("mkdir fs path: %v", err)
	}
	if err := newDirectoryIndex().save(layerRoot); err != nil {
		t.Fatal(err)
	}

	if err := mgr.reconcileState(); err != nil {
		t.Fatalf("reconcileState() error: %v", err)
	}

	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("stale layer tmp dir should be removed, err=%v", err)
	}
	if !layerReady(fsPath) {
		t.Fatal("complete tree and index should remain recoverable")
	}
}

func TestImageLock_SameImageSerializes(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	assertSameKeySerializes(t, mgr.acquireImageLock, "docker.io/library/alpine:latest")
}

func TestImageLock_DifferentImagesCanRunConcurrently(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	assertDifferentKeysRunConcurrently(t, mgr.acquireImageLock, "docker.io/library/alpine:latest", "docker.io/library/busybox:latest")
}

func TestLayerLock_SameLayerSerializes(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	assertSameKeySerializes(t, mgr.acquireLayerLock, "sha256:same")
}

func TestLayerLock_DifferentLayersCanRunConcurrently(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	assertDifferentKeysRunConcurrently(t, mgr.acquireLayerLock, "sha256:a", "sha256:b")
}

func TestEnsureLayerExtracted_RecoversMetadataFromExistingPath(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	hash, err := v1.NewHash("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("new hash: %v", err)
	}

	layerDir, err := mgr.store.getOrCreateLayerDir(layerDigest(hash.String()).key())
	if err != nil {
		t.Fatalf("getOrCreateLayerDir: %v", err)
	}
	layerPath := filepath.Join(mgr.layersDir, layerDir, "fs")
	if err := os.MkdirAll(filepath.Join(layerPath, "etc"), 0755); err != nil {
		t.Fatalf("mkdir layer path: %v", err)
	}
	content := []byte("hello")
	if err := os.WriteFile(filepath.Join(layerPath, "etc", "config"), content, 0644); err != nil {
		t.Fatalf("write file: %v", err)
	}

	if err := newDirectoryIndex().save(filepath.Dir(layerPath)); err != nil {
		t.Fatal(err)
	}
	rec, err := mgr.ensureLayerExtracted(panicUncompressedLayer{digest: hash})
	if err != nil {
		t.Fatalf("ensureLayerExtracted() error: %v", err)
	}
	if rec == nil {
		t.Fatalf("expected layer record")
	}
	if rec.Path != layerPath {
		t.Fatalf("unexpected recovered path: got %s want %s", rec.Path, layerPath)
	}
	if rec.SizeBytes <= 0 {
		t.Fatalf("expected recovered layer size > 0, got %d", rec.SizeBytes)
	}

	stored, err := mgr.store.getLayer(layerDigest(hash.String()).key())
	if err != nil {
		t.Fatalf("get recovered layer: %v", err)
	}
	if stored == nil {
		t.Fatalf("expected recovered layer metadata in store")
	}
	if stored.RefCount != 1 {
		t.Fatalf("expected recovered layer refcount = 1, got %d", stored.RefCount)
	}
	if stored.RefZeroAtUnix != 0 {
		t.Fatalf("expected recovered layer ref-zero timestamp cleared, got %d", stored.RefZeroAtUnix)
	}
}

func TestEnsureLayerExtracted_KeepRecordedLayerPath(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	hash, err := v1.NewHash("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	if err != nil {
		t.Fatalf("new hash: %v", err)
	}

	legacyPath := filepath.Join(mgr.layersDir, "legacy-path", "fs")
	if err := os.MkdirAll(filepath.Join(legacyPath, "etc"), 0755); err != nil {
		t.Fatalf("mkdir legacy path: %v", err)
	}
	if err := os.WriteFile(filepath.Join(legacyPath, "etc", "config"), []byte("legacy"), 0644); err != nil {
		t.Fatalf("write legacy file: %v", err)
	}

	key := layerDigest(hash.String()).key()
	layerDir, err := mgr.store.getOrCreateLayerDir(key)
	if err != nil {
		t.Fatalf("getOrCreateLayerDir: %v", err)
	}
	mappedPath := filepath.Join(mgr.layersDir, layerDir, "fs")

	if err := mgr.store.putLayer(&LayerRecord{
		Digest:        key,
		Path:          legacyPath,
		RefCount:      0,
		RefZeroAtUnix: 0,
		LastUsedUnix:  0,
	}); err != nil {
		t.Fatalf("put legacy layer: %v", err)
	}

	if err := newDirectoryIndex().save(filepath.Dir(legacyPath)); err != nil {
		t.Fatal(err)
	}
	rec, err := mgr.ensureLayerExtracted(panicUncompressedLayer{digest: hash})
	if err != nil {
		t.Fatalf("ensureLayerExtracted() error: %v", err)
	}
	if rec.Path != legacyPath {
		t.Fatalf("legacy layer path should be kept, got %s want %s", rec.Path, legacyPath)
	}
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("legacy path should still exist, err=%v", err)
	}
	if _, err := os.Stat(mappedPath); !os.IsNotExist(err) {
		t.Fatalf("mapped path should not be created by online migration, err=%v", err)
	}
	if rec.RefCount != 1 {
		t.Fatalf("expected reserved layer refcount = 1, got %d", rec.RefCount)
	}
	if rec.RefZeroAtUnix != 0 {
		t.Fatalf("expected ref-zero timestamp to be cleared while reserved, got %d", rec.RefZeroAtUnix)
	}
}

func TestExtractLayersWithWorkers_RollsBackReservedRefsOnError(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()
	mgr.layerWorkers = 2

	goodHash, err := v1.NewHash("sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
	if err != nil {
		t.Fatalf("new good hash: %v", err)
	}
	badHash, err := v1.NewHash("sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")
	if err != nil {
		t.Fatalf("new bad hash: %v", err)
	}

	_, _, err = mgr.extractLayersWithWorkers(context.Background(), []v1.Layer{
		sleepLayer{digest: goodHash},
		errorLayer{digest: badHash, err: fmt.Errorf("boom")},
	})
	if err == nil {
		t.Fatalf("extractLayersWithWorkers() error = nil, want non-nil")
	}

	layer, err := mgr.store.getLayer(layerDigest(goodHash.String()).key())
	if err != nil {
		t.Fatalf("get good layer: %v", err)
	}
	if layer == nil {
		t.Fatalf("expected extracted good layer metadata to remain for cache reuse")
	}
	if layer.RefCount != 0 {
		t.Fatalf("expected reserved ref to be rolled back, got %d", layer.RefCount)
	}
	if layer.RefZeroAtUnix == 0 {
		t.Fatalf("expected rolled back layer to have ref-zero timestamp set")
	}
}

func TestExtractLayersWithWorkers_ConcurrentAndOrdered(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()
	mgr.layerWorkers = 2

	const layerCount = 4
	firstGate := make(chan struct{})
	otherGate := make(chan struct{})
	close(otherGate)
	var release sync.Once
	releaseFirst := func() { release.Do(func() { close(firstGate) }) }

	layers := make([]v1.Layer, 0, layerCount)
	wantDigests := make([]layerDigest, 0, layerCount)
	started := make([]chan struct{}, layerCount)
	for i := 0; i < layerCount; i++ {
		hash, err := v1.NewHash(fmt.Sprintf("sha256:%064x", i+1))
		if err != nil {
			t.Fatalf("new hash %d: %v", i, err)
		}
		started[i] = make(chan struct{}, 1)
		gate := otherGate
		if i == 0 {
			gate = firstGate
		}
		layers = append(layers, blockLayer{
			digest:  hash,
			started: started[i],
			unblock: gate,
		})
		wantDigests = append(wantDigests, layerDigest(hash.String()))
	}

	type extractionResult struct {
		digests []layerDigest
		paths   []string
		err     error
	}
	results := make(chan extractionResult, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		digests, paths, err := mgr.extractLayersWithWorkers(context.Background(), layers)
		results <- extractionResult{digests: digests, paths: paths, err: err}
	}()
	defer func() {
		releaseFirst()
		<-finished
	}()

	// Keep layer zero blocked until a second worker has completed layer one
	// and begun layer two. This proves overlap and out-of-order completion
	// without treating CPU scheduling or metadata fsync time as a speed gate.
	for _, i := range []int{0, 2} {
		select {
		case <-started[i]:
		case <-time.After(10 * time.Second):
			t.Fatalf("layer %d did not start while layer zero was blocked", i)
		}
	}
	releaseFirst()
	var result extractionResult
	select {
	case result = <-results:
	case <-time.After(10 * time.Second):
		t.Fatal("layer extraction did not finish after release")
	}
	if result.err != nil {
		t.Fatalf("extractLayersWithWorkers() error: %v", result.err)
	}
	gotDigests, gotPaths := result.digests, result.paths

	for i := 0; i < layerCount; i++ {
		if gotDigests[i] != wantDigests[i] {
			t.Fatalf("digest order mismatch at %d: got %s want %s", i, gotDigests[i], wantDigests[i])
		}
		if gotPaths[i] == "" {
			t.Fatalf("expected non-empty layer path at %d", i)
		}
		if _, err := os.Stat(gotPaths[i]); err != nil {
			t.Fatalf("layer path should exist at %d: %v", i, err)
		}
		layerDir := filepath.Base(filepath.Dir(gotPaths[i]))
		if len(layerDir) > 8 || layerDir == "" || layerDir[0] != 'l' {
			t.Fatalf("expected compact mapped layer dir, got %s", layerDir)
		}
	}
}

func TestExtractLayersWithWorkers_UseGlobalWorkerLimit(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()
	mgr.layerWorkers = 2

	var inFlight int32
	var maxFlight int32

	buildLayers := func(offset int) []v1.Layer {
		layers := make([]v1.Layer, 0, 3)
		for i := 0; i < 3; i++ {
			hash, err := v1.NewHash(fmt.Sprintf("sha256:%064x", offset+i+1))
			if err != nil {
				t.Fatalf("new hash: %v", err)
			}
			layers = append(layers, observedSleepLayer{
				digest:    hash,
				delay:     180 * time.Millisecond,
				inFlight:  &inFlight,
				maxFlight: &maxFlight,
			})
		}
		return layers
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	run := func(offset int) {
		defer wg.Done()
		_, _, err := mgr.extractLayersWithWorkers(context.Background(), buildLayers(offset))
		errCh <- err
	}

	wg.Add(2)
	go run(0)
	go run(100)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("extractLayersWithWorkers() error: %v", err)
		}
	}

	if got := atomic.LoadInt32(&maxFlight); got > int32(mgr.layerWorkers) {
		t.Fatalf("expected global max concurrency <= %d, got %d", mgr.layerWorkers, got)
	}
	if got := atomic.LoadInt32(&maxFlight); got < 2 {
		t.Fatalf("expected observed concurrency >= 2, got %d", got)
	}
}

func TestEnsureChainLowerDirs_CreatesDockerStyleLowerdirs(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	hash1, err := v1.NewHash(fmt.Sprintf("sha256:%064x", 1))
	if err != nil {
		t.Fatalf("new hash1: %v", err)
	}
	hash2, err := v1.NewHash(fmt.Sprintf("sha256:%064x", 2))
	if err != nil {
		t.Fatalf("new hash2: %v", err)
	}

	layers := []v1.Layer{
		sleepLayer{digest: hash1},
		sleepLayer{digest: hash2},
		sleepLayer{digest: hash2},
	}

	layerDigests, layerPaths, err := mgr.extractLayersWithWorkers(context.Background(), layers)
	if err != nil {
		t.Fatalf("extractLayersWithWorkers() error: %v", err)
	}
	if layerDigests[1] != layerDigests[2] {
		t.Fatalf("expected duplicate digests, got %s and %s", layerDigests[1], layerDigests[2])
	}
	if layerPaths[1] != layerPaths[2] {
		t.Fatalf("expected duplicate cache paths before materialization, got %s and %s", layerPaths[1], layerPaths[2])
	}

	diffIDs := []v1.Hash{hash1, hash2, hash2}
	chainIDs, err := buildChainIDs(diffIDs)
	if err != nil {
		t.Fatalf("buildChainIDs() error: %v", err)
	}
	if chainIDs[1] == chainIDs[2] {
		t.Fatalf("expected duplicate layer occurrence to produce distinct chainIDs, got %s", chainIDs[1])
	}

	gotPaths, refs, err := mgr.ensureChainLowerDirs(t.Context(), layerDigests, layerPaths)
	if err != nil {
		t.Fatalf("ensureChainLowerDirs() error: %v", err)
	}
	gotPathsAgain, _, err := mgr.ensureChainLowerDirs(t.Context(), layerDigests, layerPaths)
	if err != nil {
		t.Fatalf("ensureChainLowerDirs() second call error: %v", err)
	}
	if gotPathsAgain[1] != gotPaths[1] || gotPathsAgain[2] != gotPaths[2] {
		t.Fatalf("expected stable chain lowerdir mapping, got %v then %v", gotPaths, gotPathsAgain)
	}

	if gotPaths[0] != layerPaths[0] || gotPaths[1] != layerPaths[1] {
		t.Fatalf("first occurrences must reuse extracted paths, got %v", gotPaths)
	}
	if len(refs) != 1 || refs[0] != string(layerDigests[2].repeatKey(2)) {
		t.Fatalf("unexpected reservations: %v", refs)
	}
	if gotPaths[2] == layerPaths[2] {
		t.Fatalf("expected repeated occurrence to use chain lowerdir path, got %s", gotPaths[2])
	}
	if !strings.HasPrefix(gotPaths[2], mgr.chainsDir) {
		t.Fatalf("expected chain lowerdir path %s to live under %s", gotPaths[2], mgr.chainsDir)
	}
	if _, err := os.Stat(filepath.Join(gotPaths[2], "etc", "config")); err != nil {
		t.Fatalf("duplicate occurrence content missing: %v", err)
	}
	sourceInfo, err := os.Stat(filepath.Join(layerPaths[1], "etc", "config"))
	if err != nil {
		t.Fatalf("stat source config: %v", err)
	}
	targetInfo, err := os.Stat(filepath.Join(gotPaths[2], "etc", "config"))
	if err != nil {
		t.Fatalf("stat chain config: %v", err)
	}
	if os.SameFile(sourceInfo, targetInfo) {
		t.Fatal("chain file shares its inode with the extracted layer")
	}
}

func TestEnsureChainLowerDirs_RollsBackReservedRefsOnError(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	firstHash, err := v1.NewHash(fmt.Sprintf("sha256:%064x", 11))
	if err != nil {
		t.Fatalf("new hash1: %v", err)
	}
	secondHash, err := v1.NewHash(fmt.Sprintf("sha256:%064x", 12))
	if err != nil {
		t.Fatalf("new hash2: %v", err)
	}

	firstPath := filepath.Join(mgr.layersDir, "first", "fs")
	if err := os.MkdirAll(filepath.Join(firstPath, "etc"), 0755); err != nil {
		t.Fatalf("mkdir first path: %v", err)
	}
	if err := os.WriteFile(filepath.Join(firstPath, "etc", "config"), []byte("first"), 0644); err != nil {
		t.Fatalf("write first config: %v", err)
	}

	first, second := layerDigest(firstHash.String()), layerDigest(secondHash.String())
	missing := filepath.Join(mgr.layersDir, "missing", "fs")
	// Both indexes must be readable to reach the second copy failure
	// after the first repeat has been reserved.
	for _, layer := range []string{firstPath, missing} {
		if err := os.MkdirAll(filepath.Dir(layer), 0755); err != nil {
			t.Fatal(err)
		}
		if err := newDirectoryIndex().save(filepath.Dir(layer)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := mgr.ensureChainLowerDirs(t.Context(), []layerDigest{first, first, second, second}, []string{firstPath, firstPath, missing, missing}); err == nil {
		t.Fatalf("ensureChainLowerDirs() error = nil, want non-nil")
	}

	firstChain, err := mgr.store.getChain(string(first.repeatKey(2)))
	if err != nil {
		t.Fatalf("get first chain: %v", err)
	}
	if firstChain == nil {
		t.Fatalf("expected first chain metadata to exist")
	}
	if firstChain.RefCount != 0 {
		t.Fatalf("expected first chain ref rollback to restore refcount 0, got %d", firstChain.RefCount)
	}
	if firstChain.RefZeroAtUnix == 0 {
		t.Fatalf("expected first chain ref-zero timestamp to be set after rollback")
	}
}

func TestMaterializeChainLowerDirPreservesLogicalLinkCounts(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()
	source, target := filepath.Join(t.TempDir(), "layer"), filepath.Join(t.TempDir(), "chain")
	if err := os.Mkdir(source, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"model", "config"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte(name), 0640); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(source, "config"), filepath.Join(source, "config-alias")); err != nil {
		t.Fatal(err)
	}
	if err := mgr.materializeChainLowerDir(t.Context(), source, target); err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		name, content string
		links         uint64
	}{
		{"model", "model", 1},
		{"config", "config", 2},
		{"config-alias", "config", 2},
	} {
		path := filepath.Join(target, entry.name)
		content, err := os.ReadFile(path)
		if err != nil || string(content) != entry.content {
			t.Fatalf("read %s: got %q, err = %v, want %q", path, content, err, entry.content)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := uint64(info.Sys().(*syscall.Stat_t).Nlink); got != entry.links {
			t.Errorf("%s link count = %d, want %d", path, got, entry.links)
		}
		if mode := info.Mode().Perm(); mode != 0640 {
			t.Errorf("%s mode = %v, want 0640", path, mode)
		}
	}
}

func TestMaterializeChainLowerDir_UsesManagerClockForTempDir(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	fixedNow := time.Unix(1700000000, 123456789)
	mgr.now = func() time.Time { return fixedNow }

	sourcePath := filepath.Join(mgr.layersDir, "clock-source", "fs")
	targetPath := filepath.Join(mgr.chainsDir, "clock-target", "fs")
	if err := os.MkdirAll(filepath.Join(sourcePath, "etc"), 0755); err != nil {
		t.Fatalf("mkdir source path: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sourcePath, "etc", "config"), []byte("clock"), 0644); err != nil {
		t.Fatalf("write source file: %v", err)
	}

	expectedTmpPath := filepath.Join(filepath.Dir(targetPath), fmt.Sprintf("tmp-%d", fixedNow.UnixNano()))
	if err := os.MkdirAll(expectedTmpPath, 0755); err != nil {
		t.Fatalf("mkdir stale tmp path: %v", err)
	}
	if err := os.WriteFile(filepath.Join(expectedTmpPath, "stale"), []byte("old"), 0644); err != nil {
		t.Fatalf("write stale tmp file: %v", err)
	}

	if err := mgr.materializeChainLowerDir(t.Context(), sourcePath, targetPath); err != nil {
		t.Fatalf("materializeChainLowerDir() error: %v", err)
	}

	if _, err := os.Stat(expectedTmpPath); !os.IsNotExist(err) {
		t.Fatalf("expected manager-clock temp path to be removed, err=%v", err)
	}
	content, err := os.ReadFile(filepath.Join(targetPath, "etc", "config"))
	if err != nil {
		t.Fatalf("read target file: %v", err)
	}
	if string(content) != "clock" {
		t.Fatalf("target file content = %q, want %q", string(content), "clock")
	}
}

func TestGCChainsByTTL_RemovesExpiredUnreferencedLowerdirs(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	now := time.Unix(1700000000, 0)
	mgr.now = func() time.Time { return now }
	mgr.layerTTL = 30 * time.Minute

	expiredPath := filepath.Join(mgr.chainsDir, "c1", "fs")
	freshPath := filepath.Join(mgr.chainsDir, "c2", "fs")
	for _, p := range []string{expiredPath, freshPath} {
		if err := os.MkdirAll(p, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(filepath.Join(p, "data"), []byte("x"), 0644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	if err := mgr.store.putChain(&ChainRecord{
		ChainID:       "sha256:expired",
		Path:          expiredPath,
		RefCount:      0,
		RefZeroAtUnix: now.Add(-31 * time.Minute).Unix(),
		LastUsedUnix:  now.Add(-31 * time.Minute).Unix(),
	}); err != nil {
		t.Fatalf("put expired chain: %v", err)
	}
	if err := mgr.store.putChain(&ChainRecord{
		ChainID:       "sha256:fresh",
		Path:          freshPath,
		RefCount:      0,
		RefZeroAtUnix: now.Add(-10 * time.Minute).Unix(),
		LastUsedUnix:  now.Add(-10 * time.Minute).Unix(),
	}); err != nil {
		t.Fatalf("put fresh chain: %v", err)
	}

	if err := mgr.gcChainsByTTL(); err != nil {
		t.Fatalf("gcChainsByTTL() error: %v", err)
	}

	if _, err := os.Stat(expiredPath); !os.IsNotExist(err) {
		t.Fatalf("expired chain path should be removed, err=%v", err)
	}
	if _, err := os.Stat(freshPath); err != nil {
		t.Fatalf("fresh chain path should remain, err=%v", err)
	}
	rec, err := mgr.store.getChain("sha256:expired")
	if err != nil {
		t.Fatalf("get expired chain: %v", err)
	}
	if rec != nil {
		t.Fatalf("expired chain metadata should be removed, got %+v", rec)
	}
}

func TestGCLayersByTTL_RemovesExpiredUnreferencedLayers(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	now := time.Unix(1700000000, 0)
	mgr.now = func() time.Time { return now }
	mgr.layerTTL = 30 * time.Minute

	expiredPath := filepath.Join(mgr.layersDir, "sha256_expired", "fs")
	freshPath := filepath.Join(mgr.layersDir, "sha256_fresh", "fs")
	usedPath := filepath.Join(mgr.layersDir, "sha256_used", "fs")
	for _, p := range []string{expiredPath, freshPath, usedPath} {
		if err := os.MkdirAll(p, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(filepath.Join(p, "data"), []byte("x"), 0644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	if err := mgr.store.putLayer(&LayerRecord{
		Digest:        "sha256:expired",
		Path:          expiredPath,
		RefCount:      0,
		RefZeroAtUnix: now.Add(-31 * time.Minute).Unix(),
		LastUsedUnix:  now.Add(-31 * time.Minute).Unix(),
	}); err != nil {
		t.Fatalf("put expired layer: %v", err)
	}
	if err := mgr.store.putLayer(&LayerRecord{
		Digest:        "sha256:fresh",
		Path:          freshPath,
		RefCount:      0,
		RefZeroAtUnix: now.Add(-10 * time.Minute).Unix(),
		LastUsedUnix:  now.Add(-10 * time.Minute).Unix(),
	}); err != nil {
		t.Fatalf("put fresh layer: %v", err)
	}
	if err := mgr.store.putLayer(&LayerRecord{
		Digest:        "sha256:used",
		Path:          usedPath,
		RefCount:      1,
		RefZeroAtUnix: 0,
		LastUsedUnix:  now.Unix(),
	}); err != nil {
		t.Fatalf("put used layer: %v", err)
	}

	if err := mgr.gcLayers(); err != nil {
		t.Fatalf("gcLayers() error: %v", err)
	}

	expiredRec, err := mgr.store.getLayer("sha256:expired")
	if err != nil {
		t.Fatalf("get expired layer: %v", err)
	}
	if expiredRec != nil {
		t.Fatalf("expired layer should be deleted")
	}
	if _, err := os.Stat(expiredPath); !os.IsNotExist(err) {
		t.Fatalf("expired layer path should be removed, err=%v", err)
	}

	freshRec, err := mgr.store.getLayer("sha256:fresh")
	if err != nil {
		t.Fatalf("get fresh layer: %v", err)
	}
	if freshRec == nil {
		t.Fatalf("fresh layer should not be deleted by TTL")
	}

	usedRec, err := mgr.store.getLayer("sha256:used")
	if err != nil {
		t.Fatalf("get used layer: %v", err)
	}
	if usedRec == nil {
		t.Fatalf("referenced layer should not be deleted by TTL")
	}
}

func TestClose_WaitsForInFlightLayerWorker(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	hash, err := v1.NewHash("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("new hash: %v", err)
	}

	started := make(chan struct{}, 1)
	unblock := make(chan struct{})
	layer := blockLayer{
		digest:  hash,
		started: started,
		unblock: unblock,
	}

	extractDone := make(chan error, 1)
	go func() {
		_, _, err := mgr.extractLayersWithWorkers(context.Background(), []v1.Layer{layer})
		extractDone <- err
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatalf("worker did not start layer extraction in time")
	}

	closeDone := make(chan struct{})
	go func() {
		_ = mgr.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
		t.Fatalf("Close() returned before in-flight worker finished")
	case <-time.After(120 * time.Millisecond):
	}

	close(unblock)

	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("Close() did not finish after worker unblocked")
	}

	select {
	case <-extractDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("extract call did not finish")
	}
}

func TestListMountedImageURLs(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	if err := mgr.store.putMount(&OciMountRecord{
		ImageURL:     "docker.io/library/z:latest",
		MountID:      "m1",
		MountPath:    filepath.Join(mgr.mountsDir, "m1", "merged"),
		LayerDigests: []string{"sha256:a"},
	}); err != nil {
		t.Fatalf("put mount m1: %v", err)
	}
	if err := mgr.store.putMount(&OciMountRecord{
		ImageURL:     "docker.io/library/a:latest",
		MountID:      "m2",
		MountPath:    filepath.Join(mgr.mountsDir, "m2", "merged"),
		LayerDigests: []string{"sha256:b"},
	}); err != nil {
		t.Fatalf("put mount m2: %v", err)
	}

	got, err := mgr.ListMountedImageURLs()
	if err != nil {
		t.Fatalf("ListMountedImageURLs() error: %v", err)
	}

	want := []string{
		"docker.io/library/a:latest",
		"docker.io/library/z:latest",
	}
	if len(got) != len(want) {
		t.Fatalf("ListMountedImageURLs() length = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ListMountedImageURLs()[%d] = %s, want %s", i, got[i], want[i])
		}
	}
}

func TestListMountedDetails(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()

	if err := mgr.store.putMount(&OciMountRecord{
		ImageURL:      "docker.io/library/z:latest",
		MountID:       "m1",
		MountPath:     filepath.Join(mgr.mountsDir, "m1", "merged"),
		LayerDigests:  []string{"sha256:z1", "sha256:z2"},
		ChainIDs:      []string{"sha256:cz1", "sha256:cz2"},
		LowerDirs:     []string{"/layers/lz1", "/layers/lz2"},
		CreatedAtUnix: 100,
	}); err != nil {
		t.Fatalf("put mount m1: %v", err)
	}
	if err := mgr.store.putMount(&OciMountRecord{
		ImageURL:      "docker.io/library/a:latest",
		MountID:       "m2",
		MountPath:     filepath.Join(mgr.mountsDir, "m2", "merged"),
		LayerDigests:  []string{"sha256:a1"},
		ChainIDs:      []string{"sha256:ca1"},
		LowerDirs:     []string{"/layers/la1"},
		CreatedAtUnix: 200,
	}); err != nil {
		t.Fatalf("put mount m2: %v", err)
	}

	got, err := mgr.ListMountedDetails()
	if err != nil {
		t.Fatalf("ListMountedDetails() error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ListMountedDetails() length = %d, want %d", len(got), 2)
	}
	if got[0].ImageURL != "docker.io/library/a:latest" || got[1].ImageURL != "docker.io/library/z:latest" {
		t.Fatalf("ListMountedDetails() sorting unexpected: %+v", got)
	}
	if got[0].MountID != "m2" || got[0].MountPath == "" {
		t.Fatalf("ListMountedDetails()[0] invalid detail: %+v", got[0])
	}

	// Mutating returned slices must not affect persisted records.
	got[1].LayerDigests[0] = "mutated"
	got[1].ChainIDs[0] = "mutated"
	got[1].LowerDirs[0] = "mutated"
	again, err := mgr.ListMountedDetails()
	if err != nil {
		t.Fatalf("ListMountedDetails() second call error: %v", err)
	}
	if again[1].LayerDigests[0] == "mutated" || again[1].ChainIDs[0] == "mutated" || again[1].LowerDirs[0] == "mutated" {
		t.Fatalf("ListMountedDetails() should return deep-copied slices")
	}
}

func TestBuildOverlayMountData(t *testing.T) {
	tests := []struct {
		name      string
		lowerDirs []string
		want      string
		wantErr   bool
	}{
		{
			name:      "single lowerdir",
			lowerDirs: []string{"/tmp/layers/l1/fs"},
			want:      "lowerdir=/tmp/layers/l1/fs",
		},
		{
			name:      "multiple lowerdirs",
			lowerDirs: []string{"/tmp/layers/l2/fs", "/tmp/layers/l1/fs"},
			want:      "lowerdir=/tmp/layers/l2/fs:/tmp/layers/l1/fs",
		},
		{
			name:      "escaped lowerdir delimiters",
			lowerDirs: []string{`/top:one`, `/bottom,two\three`},
			want:      `lowerdir=/top\:one:/bottom\,two\\three`,
		},
		{
			name:      "empty lowerdirs",
			lowerDirs: nil,
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildOverlayMountData(tt.lowerDirs)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("buildOverlayMountData() expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("buildOverlayMountData() unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("buildOverlayMountData() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestVerifyOverlayMount(t *testing.T) {
	layers := []string{`/top:1`, `/base,2`} // Top first.
	for _, tc := range []struct {
		name    string
		root    string
		options string
		wantErr bool
	}{
		{name: "legacy", root: "/", options: `ro,lowerdir=/top\134:1:/base\134\0542`},
		{name: "structured", root: "/", options: `ro,lowerdir+=/top\0721,lowerdir+=/base\0542`},
		{name: "truncated", root: "/", options: `ro,lowerdir+=/top\0721`, wantErr: true},
		{name: "reordered", root: "/", options: `ro,lowerdir+=/base\0542,lowerdir+=/top\0721`, wantErr: true},
		{name: "subdirectory bind", root: "/subdir", options: `ro,lowerdir+=/top\0721,lowerdir+=/base\0542`, wantErr: true},
		{name: "writable", root: "/", options: `rw,lowerdir+=/top\0721,lowerdir+=/base\0542`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := &mountinfo.Info{Root: tc.root, FSType: "overlay", VFSOptions: tc.options}
			if err := verifyOverlayMount(info, "/merged", layers); (err != nil) != tc.wantErr {
				t.Fatalf("verifyOverlayMount() = %v, want error %t", err, tc.wantErr)
			}
		})
	}
}

func TestReconcileIncompleteOverlay(t *testing.T) {
	for _, published := range []bool{true, false} {
		t.Run(fmt.Sprintf("published=%t", published), func(t *testing.T) {
			mgr := newTestManager(t)
			defer mgr.store.close()
			const imageURL = "docker.io/library/busybox:latest"
			digests := []string{"sha256:top", "sha256:base"}
			var layers []string
			for _, digest := range digests {
				layer := filepath.Join(mgr.layersDir, digest, "fs")
				if err := os.MkdirAll(layer, 0755); err != nil {
					t.Fatal(err)
				}
				if err := mgr.store.putLayer(&LayerRecord{Digest: digest, Path: layer, RefCount: 1}); err != nil {
					t.Fatal(err)
				}
				layers = append(layers, layer)
			}
			path := filepath.Join(mgr.mountsDir, "incomplete", "merged")
			if err := os.MkdirAll(path, 0755); err != nil {
				t.Fatal(err)
			}
			if published {
				if err := mgr.store.putMount(&OciMountRecord{ImageURL: imageURL, MountPath: path, LayerDigests: digests, LowerDirs: layers}); err != nil {
					t.Fatal(err)
				}
			} else if err := mgr.store.putMountTxn(&OciMountTxnRecord{ImageURL: imageURL, MountPath: path, LayerDigests: digests, LowerDirs: layers}); err != nil {
				t.Fatal(err)
			}
			mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
				return map[string]*mountinfo.Info{
					path: {Root: "/", FSType: "overlay", VFSOptions: "ro,lowerdir=" + mountInfoEscape.Replace(layers[0])},
				}, true, nil
			}
			unmounts := 0
			mgr.unmountFn = func(target string) error {
				if target != path {
					t.Fatalf("unexpected unmount target %s", target)
				}
				unmounts++
				return nil
			}
			if err := mgr.reconcileState(); err != nil {
				t.Fatal(err)
			}
			if mgr.getContainer(imageURL) != nil {
				t.Fatal("incomplete overlay was adopted")
			}
			if published {
				if _, _, err := mgr.MountImage(imageURL); err == nil || !strings.Contains(err.Error(), "expected 2 lowerdirs") {
					t.Fatalf("incomplete persisted overlay was reusable: %v", err)
				}
				if unmounts != 0 {
					t.Fatal("reconciliation unmounted a previously published image")
				}
				for _, digest := range digests {
					layer, err := mgr.store.getLayer(digest)
					if err != nil || layer == nil || layer.RefCount != 1 {
						t.Fatalf("published layer %s lost its reference: %v, %v", digest, layer, err)
					}
				}
				return
			}
			if unmounts != 1 {
				t.Fatalf("got %d unmounts, want 1", unmounts)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("discarded mount target still present: %v", err)
			}
			if txn, err := mgr.store.getMountTxn(imageURL); err != nil || txn != nil {
				t.Fatalf("discarded transaction still present: %v, %v", txn, err)
			}
		})
	}
}

func TestReconcileBindChecksPerMountReadOnly(t *testing.T) {
	for _, published := range []bool{false, true} {
		for _, readOnly := range []bool{false, true} {
			t.Run(fmt.Sprintf("published=%t/read-only=%t", published, readOnly), func(t *testing.T) {
				mgr := newTestManager(t)
				defer mgr.store.close()
				const imageURL = "docker.io/library/busybox:bind"
				const digest = "sha256:bind"
				layer := filepath.Join(mgr.layersDir, "bind", "fs")
				target := filepath.Join(mgr.mountsDir, "bind", "merged")
				for _, path := range []string{layer, target} {
					if err := os.MkdirAll(path, 0755); err != nil {
						t.Fatal(err)
					}
				}
				if err := mgr.store.putLayer(&LayerRecord{Digest: digest, Path: layer, RefCount: 1}); err != nil {
					t.Fatal(err)
				}
				lowerDirs := []string{layer}
				digests := []string{digest}
				if published {
					if err := mgr.store.putMount(&OciMountRecord{ImageURL: imageURL, MountPath: target, LayerDigests: digests, LowerDirs: lowerDirs}); err != nil {
						t.Fatal(err)
					}
				} else if err := mgr.store.putMountTxn(&OciMountTxnRecord{ImageURL: imageURL, MountPath: target, LayerDigests: digests, LowerDirs: lowerDirs}); err != nil {
					t.Fatal(err)
				}
				options := "rw,relatime"
				if readOnly {
					options = "ro,relatime"
				}
				mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
					// The underlying filesystem is writable even for a read-only bind.
					return map[string]*mountinfo.Info{target: {Options: options, VFSOptions: "rw"}}, true, nil
				}
				unmounts := 0
				mgr.unmountFn = func(path string) error {
					if path != target {
						t.Fatalf("unexpected unmount target %s", path)
					}
					unmounts++
					return nil
				}
				if err := mgr.reconcileState(); err != nil {
					t.Fatal(err)
				}
				if adopted := mgr.getContainer(imageURL) != nil; adopted != readOnly {
					t.Errorf("bind adoption = %t, want %t", adopted, readOnly)
				}
				if readOnly || published {
					if _, err := mgr.readVerifiedMount(imageURL); (err == nil) != readOnly {
						t.Errorf("persisted bind verification: read-only=%t, error=%v", readOnly, err)
					}
				}
				wantUnmounts, wantRefs := 0, 1
				if !published && !readOnly {
					wantUnmounts, wantRefs = 1, 0
				}
				if unmounts != wantUnmounts {
					t.Errorf("unmounts = %d, want %d", unmounts, wantUnmounts)
				}
				if layer, err := mgr.store.getLayer(digest); err != nil || layer == nil || layer.RefCount != wantRefs {
					t.Errorf("layer after reconciliation: %v, %v, want %d references", layer, err, wantRefs)
				}
				if record, err := mgr.store.getMount(imageURL); err != nil || (record != nil) != (readOnly || published) {
					t.Errorf("unexpected mount record: %v, %v", record, err)
				}
				if txn, err := mgr.store.getMountTxn(imageURL); err != nil || txn != nil {
					t.Errorf("reconciliation kept the pending bind journal: %v, %v", txn, err)
				}
			})
		}
	}
}

func TestUnmountImagePreservesStackedMount(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()
	const imageURL = "docker.io/library/busybox:latest"
	const digest = "sha256:base"
	path := filepath.Join(mgr.mountsDir, "stacked", "merged")
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatal(err)
	}
	sibling := filepath.Join(filepath.Dir(path), "keep")
	if err := os.WriteFile(sibling, []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := mgr.store.putLayer(&LayerRecord{Digest: digest, RefCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.store.putMount(&OciMountRecord{ImageURL: imageURL, MountPath: path, LayerDigests: []string{digest}}); err != nil {
		t.Fatal(err)
	}
	stacked := true
	var mountInfoErr error
	mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		if mountInfoErr != nil {
			return nil, true, mountInfoErr
		}
		if stacked {
			return map[string]*mountinfo.Info{path: nil}, true, nil
		}
		return map[string]*mountinfo.Info{path: {}}, true, nil
	}
	var unmounts int
	var unmountErr error
	mgr.unmountFn = func(string) error {
		unmounts++
		return unmountErr
	}
	if err := mgr.UnmountImage(imageURL); err == nil || !strings.Contains(err.Error(), "stacked") {
		t.Fatalf("unmount stacked image: %v", err)
	}
	if rec, err := mgr.store.getMount(imageURL); err != nil || rec == nil || unmounts != 0 {
		t.Fatalf("stacked image lost mount record: %v, %v, %d unmounts", rec, err, unmounts)
	}
	if layer, err := mgr.store.getLayer(digest); err != nil || layer == nil || layer.RefCount != 1 {
		t.Fatalf("stacked image lost layer reference: %v, %v", layer, err)
	}

	stacked = false
	mountInfoErr = errors.New("mountinfo unavailable")
	if err := mgr.UnmountImage(imageURL); !errors.Is(err, mountInfoErr) || unmounts != 0 {
		t.Fatalf("unmount while mountinfo is unavailable: %v, %d unmounts", err, unmounts)
	}
	mountInfoErr = nil
	unmountErr = syscall.EINVAL
	if err := mgr.UnmountImage(imageURL); !errors.Is(err, syscall.EINVAL) || unmounts != 1 {
		t.Fatalf("EINVAL from an observed mount: %v, %d unmounts", err, unmounts)
	}
	unmountErr = nil
	if err := mgr.UnmountImage(imageURL); err != nil || unmounts != 2 {
		t.Fatalf("unmount after stack cleared: %v, %d unmounts", err, unmounts)
	}
	if data, err := os.ReadFile(sibling); err != nil || string(data) != "keep" {
		t.Fatalf("mount cleanup removed unrelated sibling contents: %q, %v", data, err)
	}
}

func TestUnmountImageRetriesMetadataReleaseWithoutReusingDetachedMount(t *testing.T) {
	mgr := newTestManager(t)
	defer mgr.store.close()
	const imageURL = "docker.io/library/busybox:latest"
	const digest = "sha256:shared"
	const chainID = "sha256:chain"
	path := filepath.Join(mgr.mountsDir, "retry", "merged")
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatal(err)
	}
	if err := mgr.store.putLayer(&LayerRecord{Digest: digest, RefCount: 2}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.store.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(chainRecordsBucket).Put([]byte(chainID), []byte("invalid chain record"))
	}); err != nil {
		t.Fatal(err)
	}
	record := OciMountRecord{ImageURL: imageURL, MountPath: path, LayerDigests: []string{digest}, ChainIDs: []string{chainID}}
	if err := mgr.store.putMount(&record); err != nil {
		t.Fatal(err)
	}
	if err := mgr.store.putMountTxn(&OciMountTxnRecord{ImageURL: imageURL, MountPath: path, LayerDigests: []string{digest}}); err != nil {
		t.Fatal(err)
	}
	mgr.setContainer(imageURL, &ContainerInfo{MountPath: path, LayerDigests: record.LayerDigests, ChainIDs: record.ChainIDs})
	mounted := true
	mgr.readMnts = func() (map[string]*mountinfo.Info, bool, error) {
		if mounted {
			return map[string]*mountinfo.Info{path: {}}, true, nil
		}
		return nil, true, nil
	}
	mgr.unmountFn = func(string) error {
		if !mounted {
			return syscall.EINVAL
		}
		mounted = false
		return nil
	}
	if err := mgr.UnmountImage(imageURL); err == nil || mounted {
		t.Fatalf("first unmount should detach then report metadata failure: %v (mounted=%t)", err, mounted)
	}
	if rec, err := mgr.store.getMount(imageURL); err != nil || rec == nil {
		t.Fatalf("failed metadata update lost the mount record: %v, %v", rec, err)
	}
	if layer, err := mgr.store.getLayer(digest); err != nil || layer == nil || layer.RefCount != 2 {
		t.Fatalf("failed metadata update partially released the shared layer: %v, %v", layer, err)
	}
	if _, _, err := mgr.MountImage(imageURL); err == nil || !strings.Contains(err.Error(), "is not mounted at") {
		t.Fatalf("reused a detached mount while release was pending: %v", err)
	}

	if err := mgr.store.putChain(&ChainRecord{ChainID: chainID, RefCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.UnmountImage(imageURL); err != nil {
		t.Fatalf("retry release: %v", err)
	}
	if rec, err := mgr.store.getMount(imageURL); err != nil || rec != nil {
		t.Fatalf("successful release kept the mount record: %v, %v", rec, err)
	}
	if pending, err := mgr.store.getMountTxn(imageURL); err != nil || pending != nil {
		t.Fatalf("successful release kept an old journal: %v, %v", pending, err)
	}
	if layer, err := mgr.store.getLayer(digest); err != nil || layer == nil || layer.RefCount != 1 {
		t.Fatalf("retry did not release the mount's shared layer reference: %v, %v", layer, err)
	}
}

func assertSameKeySerializes(t *testing.T, acquire func(string) func(), key string) {
	t.Helper()

	firstLocked := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondTrying := make(chan struct{})
	secondLocked := make(chan struct{})
	done := make(chan struct{}, 2)

	go func() {
		unlock := acquire(key)
		close(firstLocked)
		<-releaseFirst
		unlock()
		done <- struct{}{}
	}()

	waitForSignal(t, firstLocked, "first lock was not acquired")

	go func() {
		close(secondTrying)
		unlock := acquire(key)
		close(secondLocked)
		unlock()
		done <- struct{}{}
	}()

	waitForSignal(t, secondTrying, "second lock attempt did not start")
	assertNotSignaled(t, secondLocked, "same key lock should serialize")

	close(releaseFirst)

	waitForSignal(t, secondLocked, "second lock did not acquire after the first lock was released")
	waitForSignal(t, done, "first lock holder did not finish")
	waitForSignal(t, done, "second lock holder did not finish")
}

func assertDifferentKeysRunConcurrently(t *testing.T, acquire func(string) func(), firstKey string, secondKey string) {
	t.Helper()

	firstLocked := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondLocked := make(chan struct{})
	releaseSecond := make(chan struct{})
	done := make(chan struct{}, 2)

	go func() {
		unlock := acquire(firstKey)
		close(firstLocked)
		<-releaseFirst
		unlock()
		done <- struct{}{}
	}()

	waitForSignal(t, firstLocked, "first lock was not acquired")

	go func() {
		unlock := acquire(secondKey)
		close(secondLocked)
		<-releaseSecond
		unlock()
		done <- struct{}{}
	}()

	waitForSignal(t, secondLocked, "different keys should acquire locks independently")

	close(releaseSecond)
	close(releaseFirst)

	waitForSignal(t, done, "first lock holder did not finish")
	waitForSignal(t, done, "second lock holder did not finish")
}

func waitForSignal(t *testing.T, ch <-chan struct{}, failureMsg string) {
	t.Helper()

	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal(failureMsg)
	}
}

func assertNotSignaled(t *testing.T, ch <-chan struct{}, failureMsg string) {
	t.Helper()

	select {
	case <-ch:
		t.Fatal(failureMsg)
	default:
	}
}

func newTestManager(t *testing.T) *Manager {
	t.Helper()

	root := t.TempDir()
	layersDir := filepath.Join(root, "layers")
	chainsDir := filepath.Join(root, "lowerdirs")
	mountsDir := filepath.Join(root, "mounts")
	if err := os.MkdirAll(layersDir, 0755); err != nil {
		t.Fatalf("mkdir layers dir: %v", err)
	}
	if err := os.MkdirAll(chainsDir, 0755); err != nil {
		t.Fatalf("mkdir lowerdirs dir: %v", err)
	}
	if err := os.MkdirAll(mountsDir, 0755); err != nil {
		t.Fatalf("mkdir mounts dir: %v", err)
	}

	store, err := openMetadataStore(filepath.Join(root, "metadata.db"))
	if err != nil {
		t.Fatalf("open metadata store: %v", err)
	}

	mgr := &Manager{
		root:         root,
		layersDir:    layersDir,
		chainsDir:    chainsDir,
		mountsDir:    mountsDir,
		store:        store,
		containers:   make(map[string]*ContainerInfo),
		imageLocks:   make(map[string]*imageLockEntry),
		layerLocks:   make(map[string]*imageLockEntry),
		chainLocks:   make(map[string]*imageLockEntry),
		stopCh:       make(chan struct{}),
		now:          func() time.Time { return time.Unix(1700000000, 0) },
		mountFn:      func(string, []string) error { return nil },
		unmountFn:    func(string) error { return nil },
		readMnts:     func() (map[string]*mountinfo.Info, bool, error) { return map[string]*mountinfo.Info{}, false, nil },
		removeAll:    os.RemoveAll,
		diskUsage:    func(string) (float64, error) { return 0, nil },
		layerWorkers: defaultGlobalLayerWorkers,
		layerTTL:     DefaultLayerZeroRefTTL,
	}
	t.Cleanup(func() {
		mgr.layerPoolMu.Lock()
		mgr.stopOnce.Do(func() {
			close(mgr.stopCh)
		})
		mgr.layerPoolWG.Wait()
		mgr.layerPoolMu.Unlock()
	})
	return mgr
}

func TestMissingLowerDirDoesNotReplacePinnedReservation(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	const key lowerdirKey = materializedCachePrefix + "empty"
	build := func(path string) error { return os.Mkdir(path, 0755) }
	path, err := m.getOrCreateChainLowerDir(t.Context(), key, build)
	require.NoError(t, err)
	require.NoError(t, os.Remove(path))

	_, err = m.getOrCreateChainLowerDir(t.Context(), key, build)
	require.Error(t, err)
	require.NoDirExists(t, path)
	rec, err := m.store.getChain(string(key))
	require.NoError(t, err)
	require.Equal(t, 1, rec.RefCount)

	m.rollbackReservedChainRefs([]string{string(key)})
	rebuilt, err := m.getOrCreateChainLowerDir(t.Context(), key, build)
	require.NoError(t, err)
	require.Equal(t, path, rebuilt)
	require.DirExists(t, rebuilt)
}

func TestStartupRetiredLayerRetryPreservesNewIndex(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	root := filepath.Join(m.layersDir, "fixture")
	retired := filepath.Join(root, "tmp-gc-1")
	require.NoError(t, os.MkdirAll(retired, 0755))
	require.NoError(t, newDirectoryIndex().save(root))
	m.removeAll = func(string) error { return syscall.EIO }
	require.NoError(t, m.reconcileState())
	require.NoFileExists(t, filepath.Join(root, directoryIndexName))
	require.DirExists(t, retired)

	tree := filepath.Join(root, "fs")
	require.NoError(t, os.Mkdir(tree, 0755))
	require.NoError(t, newDirectoryIndex().save(root))
	m.removeAll = os.RemoveAll
	require.NoError(t, m.gcLayers())
	require.NoDirExists(t, retired)
	require.True(t, layerReady(tree))
}
