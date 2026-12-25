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

package firecracker

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/inclusionAI/sandboxd/pkg/errord"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func writeReflinkFixture(t *testing.T, path string, size int) {
	t.Helper()
	content := make([]byte, size)
	for i := range content {
		content[i] = byte(i)
	}
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatalf("write reflink fixture: %v", err)
	}
}

func requireSameContent(t *testing.T, source, destination string) {
	t.Helper()
	sourceContent, err := os.ReadFile(source)
	if err != nil {
		t.Fatalf("read reflink source: %v", err)
	}
	destinationContent, err := os.ReadFile(destination)
	if err != nil {
		t.Fatalf("read reflink destination: %v", err)
	}
	if string(sourceContent) != string(destinationContent) {
		t.Fatalf("clone content diverged: %d vs %d bytes",
			len(sourceContent), len(destinationContent))
	}
}

func TestCloneFileFallsBackWhenReflinkRejected(t *testing.T) {
	original := cloneFileIoctl
	cloneFileIoctl = func(_, _ *os.File) error { return syscall.EOPNOTSUPP }
	defer func() { cloneFileIoctl = original }()

	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	writeReflinkFixture(t, source, 3<<20)

	reflinked, err := cloneFile(source, filepath.Join(dir, "clone"))
	if err != nil {
		t.Fatalf("cloneFile fallback: %v", err)
	}
	if reflinked {
		t.Fatal("cloneFile reported reflink on injected EOPNOTSUPP")
	}
	requireSameContent(t, source, filepath.Join(dir, "clone"))
}

func TestCloneFileFallbackRejectsInsufficientSpaceAndRecovers(t *testing.T) {
	origIoctl := cloneFileIoctl
	origStatfs := statfsFile
	defer func() {
		cloneFileIoctl = origIoctl
		statfsFile = origStatfs
	}()

	dir := t.TempDir()
	source := filepath.Join(dir, "source.ext4")
	const sourceSize = 4 << 20
	writeReflinkFixture(t, source, sourceSize)

	const blockSize = 4096
	var physicalFree uint64
	statfsFile = func(_ *os.File, stat *syscall.Statfs_t) error {
		stat.Bsize = blockSize
		stat.Blocks = (512 << 20) / blockSize
		stat.Bavail = physicalFree / blockSize
		return nil
	}

	// Reflink success must bypass the full-copy space check so CoW clones
	// remain viable even when available space is smaller than sourceSize.
	cloneFileIoctl = func(_, _ *os.File) error { return nil }
	physicalFree = 1 << 20
	reflinkDst := filepath.Join(dir, "reflink-ok.ext4")
	reflinked, err := cloneFileNoSync(source, reflinkDst)
	if err != nil {
		t.Fatalf("reflink path failed under low free space: %v", err)
	}
	if !reflinked {
		t.Fatal("expected reflinked=true when FICLONE succeeds")
	}

	// Force full-copy fallback: insufficient destination space must fail fast
	// with ErrResourceExhausted (gRPC ResourceExhausted) and leave no destination file.
	cloneFileIoctl = func(_, _ *os.File) error { return syscall.EOPNOTSUPP }
	physicalFree = 2 << 20
	fallbackDst := filepath.Join(dir, "fallback.ext4")
	reflinked, err = cloneFileNoSync(source, fallbackDst)
	if reflinked {
		t.Fatal("expected reflinked=false on forced fallback")
	}
	if !errors.Is(err, errord.ErrResourceExhausted) {
		t.Fatalf("cloneFileNoSync low-space error = %v, want ErrResourceExhausted", err)
	}
	if gotCode := status.Code(errord.ToGRPC(err)); gotCode != codes.ResourceExhausted {
		t.Fatalf("gRPC code = %v, want %v", gotCode, codes.ResourceExhausted)
	}
	if _, statErr := os.Lstat(fallbackDst); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed fallback left destination file behind: statErr=%v", statErr)
	}

	// Once enough physical free space is available, the forced fallback succeeds.
	physicalFree = 8 << 20
	reflinked, err = cloneFileNoSync(source, fallbackDst)
	if err != nil {
		t.Fatalf("cloneFileNoSync recovery failed: %v", err)
	}
	if reflinked {
		t.Fatal("expected reflinked=false on forced fallback recovery")
	}
	requireSameContent(t, source, fallbackDst)
}

func TestCloneFileFailsOnUnexpectedIoctlError(t *testing.T) {
	original := cloneFileIoctl
	cloneFileIoctl = func(_, _ *os.File) error { return syscall.EIO }
	defer func() { cloneFileIoctl = original }()

	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	writeReflinkFixture(t, source, 4096)

	if _, err := cloneFile(source, filepath.Join(dir, "clone")); err == nil {
		t.Fatal("cloneFile swallowed an unexpected ioctl error")
	}
}

func TestCloneFileRequiresFreshDestination(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	writeReflinkFixture(t, source, 4096)
	destination := filepath.Join(dir, "clone")
	writeReflinkFixture(t, destination, 4096)

	if _, err := cloneFile(source, destination); err == nil {
		t.Fatal("cloneFile overwrote an existing destination")
	}
}

// TestCloneFileRealReflink exercises the true ioctl on whatever filesystem
// backs the test directory (the default test filesystem is usually not
// reflink-capable, so both outcomes are valid as long as the content
// matches). Point SANDBOXD_TEST_REFLINK_DIR at an XFS mount to also assert
// that the reflink path engages.
func TestCloneFileRealReflink(t *testing.T) {
	base := t.TempDir()
	if configured := os.Getenv("SANDBOXD_TEST_REFLINK_DIR"); configured != "" {
		base = filepath.Join(configured, "reflink-test")
		if err := os.MkdirAll(base, 0700); err != nil {
			t.Fatalf("create reflink test dir on %s: %v", configured, err)
		}
		defer os.RemoveAll(base)
	}
	source := filepath.Join(base, "source")
	writeReflinkFixture(t, source, 8<<20)

	destination := filepath.Join(base, "clone")
	reflinked, err := cloneFile(source, destination)
	if err != nil {
		t.Fatalf("cloneFile: %v", err)
	}
	requireSameContent(t, source, destination)
	t.Logf("cloneFile reflinked=%v", reflinked)

	if configured := os.Getenv("SANDBOXD_TEST_REFLINK_DIR"); configured != "" && !reflinked {
		t.Fatalf("reflink did not engage on %s", configured)
	}
}
