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

//go:build linux

package oci

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"
)

func TestReadonlyOverlayLegacyByteLimit(t *testing.T) {
	const pageSize = 4096
	const prefix = "lowerdir=/top:/"
	for _, tc := range []struct {
		name       string
		legacySize int
		structured bool
	}{
		{name: "last legacy byte", legacySize: pageSize - 1},
		{name: "requires structured options", legacySize: pageSize, structured: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Use UTF-8 to catch character counts masquerading as byte counts.
			paddingBytes := tc.legacySize - len(prefix)
			bottom := "/" + strings.Repeat("界", paddingBytes/len("界")) + strings.Repeat("x", paddingBytes%len("界"))
			lowerDirs := []string{"/top", bottom}
			calls := 0
			legacy := func(target, opts string) error {
				calls++
				if tc.structured || target != "/merged" || opts != prefix+strings.TrimPrefix(bottom, "/") {
					t.Fatalf("unexpected legacy call with %d bytes at %s", len(opts), target)
				}
				return nil
			}
			structured := func(target string, layers []string) error {
				calls++
				if !tc.structured || target != "/merged" || !slices.Equal(layers, lowerDirs) {
					t.Fatalf("unexpected structured call at %s with %d layers", target, len(layers))
				}
				return unix.ENOSYS
			}
			err := mountReadonlyOverlayWith("/merged", lowerDirs, pageSize, legacy, structured)
			if tc.structured {
				if !errors.Is(err, unix.ENOSYS) || !strings.Contains(err.Error(), "4096 bytes, exceeding the legacy mount limit of 4095 bytes") {
					t.Fatalf("expected byte limit and original error, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatalf("got %d mount attempts, want 1", calls)
			}
		})
	}
}

// Run in a private mount namespace with SANDBOXD_OCI_OVERLAY_MOUNT_TEST=1.
func TestReadonlyOCIOverlayKernelMount(t *testing.T) {
	if os.Getenv("SANDBOXD_OCI_OVERLAY_MOUNT_TEST") != "1" {
		t.Skip("requires explicit opt-in inside a private mount namespace")
	}
	for _, tc := range []struct {
		name       string
		layerCount int
		structured bool
	}{
		{name: "bind", layerCount: 1},
		{name: "legacy", layerCount: 2},
		{name: "structured", structured: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.structured && os.Getpagesize() >= 64*1024 {
				t.Skip("the mountinfo line limit is smaller than the legacy option page on this host")
			}
			work := t.TempDir()
			merged := filepath.Join(work, "merged")
			if err := os.Mkdir(merged, 0755); err != nil {
				t.Fatal(err)
			}
			layerCount := tc.layerCount
			// Exceed one page in aggregate without making any single
			// fsconfig value depend on the length of the test temp root.
			const minPathBytes = 128
			padding := strings.Repeat("x", max(0, minPathBytes-len(work)))
			if tc.structured {
				layerCount = os.Getpagesize()/minPathBytes + 1
			}
			layers := make([]string, 0, layerCount)
			for i := range layerCount {
				name := fmt.Sprintf("layer-%03d-%s", i, padding)
				if i == layerCount-1 {
					name += `:,\`
				}
				layer := filepath.Join(work, name)
				if err := os.Mkdir(layer, 0755); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{fmt.Sprintf("marker-%03d", i), "precedence"} {
					if err := os.WriteFile(filepath.Join(layer, name), fmt.Appendf(nil, "%d", i), 0644); err != nil {
						t.Fatal(err)
					}
				}
				layers = append(layers, layer)
			}
			data, err := buildOverlayMountData(layers)
			if err != nil {
				t.Fatal(err)
			}
			if (len(data) >= os.Getpagesize()) != tc.structured {
				t.Fatalf("%d bytes do not select the %s mount path", len(data), tc.name)
			}
			t.Cleanup(func() {
				if err := unmountOverlay(merged); err != nil && !isNotMountedError(err) {
					t.Error(err)
				}
			})
			if err := defaultOverlayMount(merged, layers); err != nil {
				t.Fatal(err)
			}
			assertFile := func(name, want string) {
				t.Helper()
				got, err := os.ReadFile(filepath.Join(merged, name))
				if err != nil || string(got) != want {
					t.Fatalf("%s = %q, %v, want %q", name, got, err, want)
				}
			}
			for i := range layers {
				assertFile(fmt.Sprintf("marker-%03d", i), fmt.Sprint(i))
			}
			assertFile("precedence", "0")
			if err := os.WriteFile(filepath.Join(merged, "unexpected-write"), nil, 0644); !errors.Is(err, unix.EROFS) {
				t.Fatalf("write to OCI overlay: %v, want EROFS", err)
			}
			if err := defaultOverlayUnmount(merged); err != nil {
				t.Fatal(err)
			}
			if entries, err := os.ReadDir(merged); err != nil || len(entries) != 0 {
				t.Fatalf("expected empty mountpoint after unmount, got %v, %v", entries, err)
			}
		})
	}
}

// Exercise the actual bind/overlay, restart and release paths with shared bytes.
func TestOCIDirectAndRepeatedKernelMounts(t *testing.T) {
	if os.Getenv("SANDBOXD_OCI_OVERLAY_MOUNT_TEST") != "1" {
		t.Skip("requires explicit opt-in inside a private mount namespace")
	}
	m := newTestManager(t)
	defer m.Close()
	m.mountFn, m.unmountFn = defaultOverlayMount, defaultOverlayUnmount
	m.readMnts = func() (map[string]*mountinfo.Info, bool, error) { return readManagedMounts(m.mountsDir) }
	single := "registry.example/base@sha256:" + strings.Repeat("1", 64)
	repeated := "registry.example/repeated@sha256:" + strings.Repeat("2", 64)
	seedImmutable(t, m, single, 1)
	r := seedImmutable(t, m, repeated, 3)
	r.LayerDigests[2] = r.LayerDigests[0]
	if err := m.store.putImmutableImage(r); err != nil {
		t.Fatal(err)
	}
	key := materializedCacheKey(r.LayerDigests[0])
	layer, err := m.store.getLayer(key)
	if err != nil || layer == nil {
		t.Fatalf("shared layer: %+v %v", layer, err)
	}
	if err := os.Link(filepath.Join(layer.Path, "original"), filepath.Join(layer.Path, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layer.Path, "model"), []byte("weights"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, image := range []string{single, repeated} {
		path, _, err := m.MountImage(image)
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]uint64{"model": 1, "original": 2, "alias": 2} {
			var st unix.Stat_t
			if err := unix.Stat(filepath.Join(path, name), &st); err != nil || uint64(st.Nlink) != want {
				t.Fatalf("stat %s: nlink=%d want %d err=%v", name, st.Nlink, want, err)
			}
		}
		if err := os.WriteFile(filepath.Join(path, "new"), nil, 0644); !errors.Is(err, unix.EROFS) {
			t.Fatalf("write: %v", err)
		}
	}
	if err := m.reconcileState(); err != nil {
		t.Fatal(err)
	}
	rec := m.getContainer(repeated)
	if rec == nil || len(rec.ChainIDs) != 1 || len(rec.LowerDirs) != 3 || rec.LowerDirs[2] != layer.Path || rec.LowerDirs[0] == layer.Path {
		t.Fatalf("recovered mount: %+v", rec)
	}
	for i, want := range []int{3, 2, 0} {
		got, err := m.store.getLayer(key)
		if err != nil || got == nil || got.RefCount != want {
			t.Fatalf("layer refs: %+v want %d err=%v", got, want, err)
		}
		if i < 2 {
			if err := m.UnmountImage([]string{single, repeated}[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	chain, err := m.store.getChain(rec.ChainIDs[0])
	if err != nil || chain == nil || chain.RefCount != 0 {
		t.Fatalf("chain refs: %+v err=%v", chain, err)
	}
}
