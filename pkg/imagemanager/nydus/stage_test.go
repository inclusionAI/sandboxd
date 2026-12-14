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
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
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
