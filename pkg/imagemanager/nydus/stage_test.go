// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package nydus

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/imageregistry"
)

func writeV5Bootstrap(t *testing.T, dir string, ids ...string) {
	t.Helper()
	buf := make([]byte, 8192)
	le := binary.LittleEndian
	le.PutUint32(buf, 0x52414653)
	le.PutUint32(buf[4:], 0x500)
	le.PutUint32(buf[8:], 8192)
	le.PutUint64(buf[48:], 8192)
	for i, id := range ids {
		if i != 0 {
			buf = append(buf, 0)
		}
		buf = append(buf, make([]byte, 8)...)
		buf = append(buf, id...)
	}
	for len(buf)%8 != 0 {
		buf = append(buf, 0)
	}
	le.PutUint32(buf[64:], uint32(len(buf)-8192))
	if err := os.WriteFile(bootstrapOutputPath(dir), buf, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestStageNydusBlobRepair(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "blobs")
	tmp := filepath.Join(dir, ".blobs.staging")
	require.NoError(t, os.Mkdir(local, 0700))
	var layers []v1.Descriptor
	var names []string
	for _, data := range []string{"cached", "corrupt", "missing"} {
		id, size, err := v1.SHA256(strings.NewReader(data))
		require.NoError(t, err)
		names = append(names, id.Hex)
		layers = append(layers, v1.Descriptor{Digest: id, Size: size, MediaType: MediaTypeNydusBlob})
	}
	writeV5Bootstrap(t, dir, names...)
	cached := filepath.Join(local, names[0])
	damaged := filepath.Join(local, names[1])
	missing := filepath.Join(local, names[2])
	require.NoError(t, os.WriteFile(cached, []byte("cached"), 0400))
	require.NoError(t, os.WriteFile(damaged, []byte("bad"), 0400))
	original, err := os.Stat(cached)
	require.NoError(t, err)
	bootID, _, _ := v1.SHA256(strings.NewReader("boot"))
	manifest, err := json.Marshal(v1.Manifest{
		SchemaVersion: 2, MediaType: types.OCIManifestSchema1,
		Config: v1.Descriptor{Digest: bootID, Size: 4},
		Layers: append(layers, v1.Descriptor{Digest: bootID, Size: 4, Annotations: map[string]string{LayerAnnotationNydusBootstrap: "true"}}),
	})
	require.NoError(t, err)
	digest, _, _ := v1.SHA256(bytes.NewReader(manifest))
	var healthy atomic.Bool
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
		case "/v2/test/image/manifests/" + digest.String():
			w.Header().Set("Content-Type", string(types.OCIManifestSchema1))
			w.Write(manifest)
		case "/v2/test/image/blobs/" + layers[1].Digest.String():
			if !healthy.Load() {
				w.Write([]byte("invalid"))
				return
			}
			reads.Add(1)
			w.Write([]byte("corrupt"))
		case "/v2/test/image/blobs/" + layers[2].Digest.String():
			if healthy.Load() {
				reads.Add(1)
			}
			w.Write([]byte("missing"))
		default:
			t.Errorf("unexpected fetch %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	shared, err := imageregistry.NewClientWithRegistrySchemes("", map[string]string{host: "http"})
	require.NoError(t, err)
	client := NewRegistryClientFromShared(shared)
	// Only two blocks are available, so downloading the intact blob would fail.
	client.stageStatfsFn = testStageStatfs
	ref := host + "/test/image@" + digest.String()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	check := func(path, expected string) {
		t.Helper()
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, expected, string(data))
	}
	require.Error(t, client.StageNydusBlobs(ctx, ref, dir, ""))
	check(damaged, "bad")
	require.NoFileExists(t, missing)
	require.NoDirExists(t, tmp)
	require.Zero(t, client.reservedBlocks)
	healthy.Store(true)
	// Concurrent recoveries share the repaired directory. No second request
	// fetches new bytes or removes another repair's scratch files.
	results := make(chan error, 8)
	for range cap(results) {
		go func() { results <- client.StageNydusBlobs(ctx, ref, dir, "") }()
	}
	for range cap(results) {
		require.NoError(t, <-results)
	}
	require.EqualValues(t, 2, reads.Load())
	check(damaged, "corrupt")
	check(missing, "missing")
	current, err := os.Stat(cached)
	require.NoError(t, err)
	require.True(t, os.SameFile(original, current))
	require.NoDirExists(t, tmp)
	require.Zero(t, client.reservedBlocks)
	server.Close()
	require.NoError(t, os.Mkdir(tmp, 0700))
	require.NoError(t, client.StageNydusBlobs(ctx, ref, dir, ""))
	require.NoDirExists(t, tmp)
}

// Fixed capacity keeps tests independent of worker free space.
func testStageStatfs(_ string, fs *unix.Statfs_t) error {
	*fs = unix.Statfs_t{Blocks: 100, Bavail: 12, Bsize: 4096}
	return nil
}

func TestStageSpaceReservation(t *testing.T) {
	client := &RegistryClient{stageStatfsFn: testStageStatfs}
	sizes := map[v1.Hash]int64{{}: 4097} // consumes the two blocks above the GC threshold
	release, err := client.reserveStageSpace("", sizes, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.reserveStageSpace("", sizes, nil); err == nil {
		t.Fatal("concurrent staging oversubscribed disk")
	}
	release()
	if client.reservedBlocks != 0 {
		t.Fatal("reservation leaked")
	}
	client.stageStatfsFn = func(_ string, fs *unix.Statfs_t) error {
		*fs = unix.Statfs_t{Blocks: 100, Bavail: 8, Bsize: 4096}
		return nil
	}
	if _, err := client.reserveStageSpace("", sizes, nil); err == nil {
		t.Fatal("staging allowed on disk under pressure")
	}
}

func TestStageNydusBlobs(t *testing.T) {
	const payload = "verified RAFS blob"
	id, size, _ := v1.SHA256(strings.NewReader(payload))
	bootID, _, _ := v1.SHA256(strings.NewReader("boot"))
	for _, tc := range []string{"ok", "corrupt", "cancel", "oversized", "foreign", "missing", "unsafe-path"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			writeV5Bootstrap(t, dir, id.Hex)
			d := v1.Descriptor{Digest: id, Size: size, MediaType: MediaTypeNydusBlob}
			switch tc {
			case "oversized":
				d.Size = math.MaxInt64 - 1
			case "foreign":
				d.URLs = []string{"http://127.0.0.1:1/should-not-fetch"}
			case "missing":
				writeV5Bootstrap(t, dir, id.Hex, strings.Repeat("a", 64))
			case "unsafe-path":
				writeV5Bootstrap(t, dir, "../"+strings.Repeat("a", 61))
			}
			manifest, err := json.Marshal(v1.Manifest{
				SchemaVersion: 2,
				MediaType:     types.OCIManifestSchema1,
				Config:        v1.Descriptor{Digest: bootID, Size: 4},
				Layers:        []v1.Descriptor{d, {Digest: bootID, Size: 4, Annotations: map[string]string{LayerAnnotationNydusBootstrap: "true"}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			digest, _, _ := v1.SHA256(bytes.NewReader(manifest))
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v2/":
				case "/v2/test/image/manifests/" + digest.String():
					w.Header().Set("Content-Type", string(types.OCIManifestSchema1))
					w.Write(manifest)
				case "/v2/test/image/blobs/" + id.String():
					switch tc {
					case "ok":
						w.Write([]byte(payload))
					case "corrupt":
						w.Write([]byte(strings.Repeat("!", int(size))))
					case "cancel":
						w.Write([]byte(payload[:2]))
						w.(http.Flusher).Flush()
						cancel()
						<-r.Context().Done()
					default:
						t.Errorf("unexpected blob fetch %s", tc)
						w.WriteHeader(400)
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			host := strings.TrimPrefix(server.URL, "http://")
			shared, err := imageregistry.NewClientWithRegistrySchemes("", map[string]string{host: "http"})
			if err != nil {
				t.Fatal(err)
			}
			client := NewRegistryClientFromShared(shared)
			client.stageStatfsFn = testStageStatfs
			ref := host + "/test/image@" + digest.String()
			err = client.StageNydusBlobs(ctx, ref, dir, "")
			if client.reservedBlocks != 0 {
				t.Fatal("staging leaked disk budget")
			}
			if _, statErr := os.Lstat(filepath.Join(dir, ".blobs.staging")); !os.IsNotExist(statErr) {
				t.Fatal("temporary blobs left behind")
			}
			target := filepath.Join(dir, "blobs")
			if tc != "ok" {
				if err == nil || tc == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatalf("unexpected staging result: %v", err)
				}
				if _, err := os.Stat(target); !os.IsNotExist(err) {
					t.Fatal("failed attempt published a directory")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			server.Close()
			path := filepath.Join(target, id.Hex)
			data, err := os.ReadFile(path)
			if err != nil || string(data) != payload {
				t.Fatalf("staged file: %q %v", data, err)
			}
			if err := client.StageNydusBlobs(ctx, ref, dir, ""); err != nil {
				t.Fatalf("offline recovery failed: %v", err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("corrupt"), 0400); err != nil {
				t.Fatal(err)
			}
			if err := client.StageNydusBlobs(ctx, ref, dir, ""); err == nil {
				t.Error("corrupt staged file reused")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(bootstrapOutputPath(dir), path); err != nil {
				t.Fatal(err)
			}
			if err := client.StageNydusBlobs(ctx, ref, dir, ""); err == nil {
				t.Error("symlink accepted as blob")
			}
		})
	}
}
