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
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, h := range entries {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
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
	var s syscall.Stat_t
	if err := syscall.Stat(name, &s); err != nil {
		t.Fatal(err)
	}
	if uint32(s.Mode)&07777 != mode || int(s.Gid) != gid || (mtime != 0 && int64(s.Mtim.Sec) != mtime) {
		t.Errorf("%s mode=%#o gid=%d mtime=%d, want %#o %d %d", name, s.Mode&07777, s.Gid, s.Mtim.Sec, mode, gid, mtime)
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

func TestMissingIndexDoesNotReplacePinnedLayer(t *testing.T) {
	m := newTestManager(t)
	defer m.store.close()
	layer := archiveLayer(t, dirHeader("tmp/", 01777))
	rec, err := m.ensureLayerExtracted(layer)
	if err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(filepath.Dir(rec.Path), directoryIndexName)
	if err := os.Remove(index); err != nil {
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
