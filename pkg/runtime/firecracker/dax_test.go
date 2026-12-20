// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/inclusionAI/sandboxd/internal/firecrackerproto"
)

func TestDAXContractManifest(t *testing.T) {
	d := daxRootContract{Device: "virtio-pmem", Format: daxFormat, VeritySHA256: strings.Repeat("a", 64), Size: 2 << 20, ReadOnly: true}
	rw := d
	rw.ReadOnly = false
	unknown := d
	unknown.Format = "future"
	for _, tc := range []struct {
		name         string
		version      int
		contract     *daxRootContract
		virtiofs, ok bool
	}{
		{"legacy", 2, nil, false, true}, {"pmem", 3, &d, false, true}, {"missing", 3, nil, false, false}, {"downgrade", 2, &d, false, false}, {"writable", 3, &rw, false, false}, {"format", 3, &unknown, false, false}, {"virtiofs", 3, &d, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			m := firecrackerCheckpointManifest{Version: tc.version, DAXRoot: tc.contract, VirtioFS: tc.virtiofs, SnapshotType: "Full", MemorySize: 2 << 20}
			bytes, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "manifest.json"), bytes, 0600); err != nil {
				t.Fatal(err)
			}
			_, err = readFirecrackerCheckpointManifest(t.Context(), root)
			if (err == nil) != tc.ok {
				t.Fatalf("read manifest: %v", err)
			}
		})
	}
}

func TestDAXDriveNumbers(t *testing.T) {
	p := firecrackerStoragePlan{configure: firecrackerproto.ConfigureRequest{
		Mounts: []firecrackerproto.MountSpec{{FSType: "erofs", Device: "/dev/vdc"}, {FSType: "tmpfs"}, {FSType: "erofs", Device: "/dev/vdd"}},
	}}
	p.useDAX(&daxRootContract{})
	if p.configure.RootDevice != "/dev/pmem0" || p.configure.OverlayDevice != "/dev/vda" || !p.rootDrive.Pmem || p.configure.Mounts[0].Device != "/dev/vdb" || p.configure.Mounts[1].Device != "" || p.configure.Mounts[2].Device != "/dev/vdc" {
		t.Fatal(p.configure)
	}
}

func TestDAXRejectsUnprotectedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(p, 2<<20); err != nil {
		t.Fatal(err)
	}
	for _, set := range []map[string]struct{}{nil, {strings.Repeat("a", 64): {}}} {
		f, _, err := openWarmDAXRoot(p, set)
		if err == nil || f != nil {
			t.Fatal("unprotected file admitted")
		}
	}
}

func BenchmarkDAXQualification(b *testing.B) {
	p, d := os.Getenv("SANDBOXD_DAX_BENCH_IMAGE"), os.Getenv("SANDBOXD_DAX_BENCH_VERITY")
	if p == "" || d == "" {
		b.Skip("requires prepared resident fs-verity image")
	}
	allow := map[string]struct{}{d: {}}
	b.ReportAllocs()
	for b.Loop() {
		f, _, err := openWarmDAXRoot(p, allow)
		if err != nil {
			b.Fatal(err)
		}
		if err := f.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDAXPinsQualifiedInodeAcrossReplacement(t *testing.T) {
	image, digest := os.Getenv("SANDBOXD_DAX_BENCH_IMAGE"), os.Getenv("SANDBOXD_DAX_BENCH_VERITY")
	if image == "" || digest == "" {
		t.Skip("requires a private writable fs-verity test pool")
	}
	dir, err := os.MkdirTemp(filepath.Dir(image), "dax-pin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "image")
	if err := os.Link(image, path); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]struct{}{digest: {}}
	pinned, _, err := openWarmDAXRoot(path, allowed)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	replacement := filepath.Join(dir, "replacement")
	if err := os.WriteFile(replacement, []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(image)
	if err != nil {
		t.Fatal(err)
	}
	held, err := pinned.Stat()
	if err != nil || !os.SameFile(original, held) {
		t.Fatalf("verified FD lost its inode: %v", err)
	}
	if newFD, _, err := openWarmDAXRoot(path, allowed); err == nil {
		newFD.Close()
		t.Fatal("unqualified replacement admitted")
	}
}

func TestDAXFallbackRequiresCompleteRollback(t *testing.T) {
	fail := fmt.Errorf("%w: unsupported device", errDAXUnavailable)
	cleanup := errors.New("failed to stop old VMM")
	if !retryableDAXFailure(errors.Join(errors.Join(fail, nil), nil)) {
		t.Fatal("clean rollback must permit block fallback")
	}
	for _, err := range []error{nil, cleanup, errors.Join(fail, cleanup)} {
		if retryableDAXFailure(err) {
			t.Fatalf("unexpected retry after %v", err)
		}
	}
}
