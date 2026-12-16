// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

const archiveTime = 1700000000

func dirHeader(name string, mode int64) tar.Header {
	return tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: mode, Uid: os.Getuid(), Gid: os.Getgid(), ModTime: time.Unix(archiveTime, 0)}
}

func archiveLayer(t *testing.T, entries ...tar.Header) v1.Layer {
	t.Helper()
	return archiveLayerWithContents(t, nil, entries...)
}

func archiveLayerWithContents(t *testing.T, contents map[string]string, entries ...tar.Header) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, h := range entries {
		data, ok := contents[h.Name]
		if ok {
			h.Size = int64(len(data))
		}
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if len(data) != 0 {
			if _, err := w.Write([]byte(data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	l, err := tarball.LayerFromReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func assertDir(t *testing.T, name string, mode uint32, gid int, mtime int64) {
	t.Helper()
	info, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	s := info.Sys().(*syscall.Stat_t)
	if uint32(s.Mode)&07777 != mode || int(s.Gid) != gid || (mtime != 0 && info.ModTime().Unix() != mtime) {
		t.Errorf("%s mode=%#o gid=%d mtime=%d, want %#o %d %d", name, s.Mode&07777, s.Gid, info.ModTime().Unix(), mode, gid, mtime)
	}
}

func TestDirectoryHeadersAreOrderIndependent(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	root := dirHeader("./", 01755)
	group := dirHeader("group/", 02775)
	if os.Getuid() == 0 {
		group.Gid = 1234
	}
	child := tar.Header{Name: "group/implicit/file", Mode: 0644}
	for _, headers := range [][]tar.Header{{root, group, child}, {child, group, root}} {
		rec, err := m.ensureLayerExtracted(archiveLayer(t, headers...))
		if err != nil {
			t.Fatal(err)
		}
		assertDir(t, rec.Path, 01755, root.Gid, archiveTime)
		assertDir(t, filepath.Join(rec.Path, "group"), 02775, group.Gid, archiveTime)
		assertDir(t, filepath.Join(rec.Path, "group/implicit"), 0755, os.Getgid(), 0)
	}
}

func TestWhiteoutUnderNonDirectory(t *testing.T) {
	for _, tc := range []struct {
		name        string
		replacement tar.Header
	}{
		{"file", tar.Header{Name: "opt/app", Typeflag: tar.TypeReg, Mode: 0644}},
		{"symlink", tar.Header{Name: "opt/app", Typeflag: tar.TypeSymlink, Linkname: "real"}},
	} {
		for _, marker := range []string{"app/.wh.old", "app/deep/.wh.old", "app/.wh..wh..opq"} {
			t.Run(tc.name+"/"+marker, func(t *testing.T) {
				m := newTestManager(t)
				defer m.store.close()
				layer := archiveLayer(t, dirHeader("opt", 0755), dirHeader("opt/real", 0755),
					tc.replacement, tar.Header{Name: "opt/" + marker})
				rec, err := m.ensureLayerExtracted(layer)
				if err != nil {
					t.Fatal(err)
				}
				idx, err := readDirectoryIndex(rec.Path)
				if err != nil {
					t.Fatal(err)
				}
				if idx.hasWhiteout || len(idx.opaque) != 0 || len(idx.implicit) != 1 || !idx.implicit["."] {
					t.Fatalf("masked marker changed directory index: %+v", idx)
				}
				if entries, err := os.ReadDir(filepath.Join(rec.Path, "opt/real")); err != nil || len(entries) != 0 {
					t.Fatalf("marker affected sibling directory: %v, %v", entries, err)
				}
			})
		}
	}
}

func TestRepeatSharesCopyAcrossParentChains(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	a := archiveLayer(t, tar.Header{Name: "model", Mode: 0644})
	var previous string
	for _, name := range []string{"one", "two"} {
		layers := []v1.Layer{a, archiveLayer(t, tar.Header{Name: name, Mode: 0644}), a}
		keys, paths, err := m.extractLayersWithWorkers(context.Background(), layers)
		if err != nil {
			t.Fatal(err)
		}
		copies, refs, err := m.ensureChainLowerDirs(t.Context(), keys, paths)
		if err != nil {
			t.Fatal(err)
		}
		if len(copies) != 3 || len(refs) != 1 || copies[0] == copies[2] || (previous != "" && copies[2] != previous) {
			t.Fatalf("repeat %v, previous %q", copies, previous)
		}
		previous = copies[2]
		m.rollbackReservedLayerRefs(layerStorageKeys(keys))
		m.rollbackReservedChainRefs(refs)
	}
}

func TestInterruptedCollectionDoesNotReusePartialTrees(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	layer := archiveLayer(t, dirHeader("tmp/", 01777))
	reserve := func() (string, string) {
		t.Helper()
		ids, paths, err := m.extractLayersWithWorkers(t.Context(), []v1.Layer{layer, layer})
		if err != nil {
			t.Fatal(err)
		}
		paths, refs, err := m.ensureChainLowerDirs(t.Context(), ids, paths)
		if err != nil {
			t.Fatal(err)
		}
		m.rollbackReservedChainRefs(refs)
		m.rollbackReservedLayerRefs(layerStorageKeys(ids))
		return paths[0], paths[1]
	}
	first, repeat := reserve()
	for _, path := range []string{first, repeat} {
		retired := filepath.Join(filepath.Dir(path), "tmp-gc-1")
		if err := os.Rename(path, retired); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(retired, "tmp")); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.reconcileState(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(first), directoryIndexName)); !os.IsNotExist(err) {
		t.Fatalf("orphan index left behind after GC: %v", err)
	}
	first, repeat = reserve()
	for _, path := range []string{first, repeat} {
		assertDir(t, filepath.Join(path, "tmp"), 01777, os.Getgid(), archiveTime)
		if _, err := os.Stat(filepath.Join(filepath.Dir(path), "tmp-gc-1")); !os.IsNotExist(err) {
			t.Fatalf("retired tree left behind: %v", err)
		}
	}
}

func TestIncompleteIndexDoesNotReplacePinnedLayer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(string) error
	}{
		{"missing", os.Remove},
		{"empty", func(path string) error { return os.Truncate(path, 0) }},
		{"valid prefix", func(path string) error { return os.Truncate(path, 3) }},
		{"corrupt", func(path string) error { return os.WriteFile(path, make([]byte, 35), 0600) }},
	} {
		t.Run(tc.name, func(t *testing.T) { checkIncompleteIndex(t, tc.damage) })
	}
}

func checkIncompleteIndex(t *testing.T, damage func(string) error) {
	m := newTestManager(t)
	defer m.store.close()
	layer := archiveLayer(t, dirHeader("tmp/", 01777))
	rec, err := m.ensureLayerExtracted(layer)
	if err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(filepath.Dir(rec.Path), directoryIndexName)
	if err := damage(index); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ensureLayerExtracted(layer); err == nil {
		t.Fatal("replaced an incomplete pinned layer")
	}
	assertDir(t, filepath.Join(rec.Path, "tmp"), 01777, os.Getgid(), archiveTime)
	m.rollbackReservedLayerRefs([]string{rec.Digest})
	fresh, err := m.ensureLayerExtracted(layer)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := readDirectoryIndex(fresh.Path)
	if err != nil || !idx.implicit["."] || idx.implicit["tmp"] {
		t.Fatalf("rebuilt index %+v %v", idx, err)
	}
}
