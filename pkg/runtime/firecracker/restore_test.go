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
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/inclusionAI/sandboxd/pkg/errord"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// sealV2ArtifactFixture writes a complete, sealed v2 checkpoint directory with
// a 1 MiB memory image and returns its opened artifact view.
func sealV2ArtifactFixture(t *testing.T, dir string) *firecrackerCheckpointArtifact {
	t.Helper()
	sealV2ArtifactFixtureMemSize(t, dir, 1<<20)
	artifact, err := openFirecrackerCheckpoint(dir)
	if err != nil {
		t.Fatalf("open sealed v2 checkpoint: %v", err)
	}
	return artifact
}

func TestInstantiateCheckpointV2UsesArtifactInPlace(t *testing.T) {
	root := t.TempDir()
	artifact := sealV2ArtifactFixture(t, filepath.Join(root, "gen1"))
	overlayCopy := filepath.Join(root, "storage", "overlay.ext4")
	if err := os.Mkdir(filepath.Dir(overlayCopy), 0700); err != nil {
		t.Fatalf("create storage dir: %v", err)
	}

	files, memorySize, err := instantiateFirecrackerCheckpoint(
		context.Background(),
		artifact,
		&checkpointDigestCache{},
		filepath.Join(root, "gen1"),
		filepath.Join(root, "state"),
		overlayCopy,
	)
	if err != nil {
		t.Fatalf("instantiate v2 checkpoint: %v", err)
	}
	// State and memory are used directly from the caller-owned artifact; only
	// the writable layer is instantiated into sandbox-owned storage.
	if files.State != artifact.Files.State || files.Memory != artifact.Files.Memory {
		t.Fatalf("v2 restore copies components: %+v", files)
	}
	if memorySize != 1<<20 {
		t.Fatalf("memory size %d, want %d", memorySize, 1<<20)
	}
	if _, err := os.Lstat(files.State); err != nil {
		t.Fatalf("artifact state vanished: %v", err)
	}
	overlayContent, err := os.ReadFile(overlayCopy)
	if err != nil {
		t.Fatalf("read instantiated overlay: %v", err)
	}
	artifactOverlay, err := os.ReadFile(artifact.Files.Overlay)
	if err != nil {
		t.Fatalf("read artifact overlay: %v", err)
	}
	if string(overlayContent) != string(artifactOverlay) {
		t.Fatal("instantiated overlay diverged from the artifact")
	}
	// The writable layer is a private copy: mutating it must not leak into the
	// caller-owned checkpoint.
	writeArtifactComponent(t, overlayCopy, 16<<10)
	after, err := os.ReadFile(artifact.Files.Overlay)
	if err != nil {
		t.Fatalf("re-read artifact overlay: %v", err)
	}
	if string(after) != string(artifactOverlay) {
		t.Fatal("writable-layer writes leaked into the checkpoint artifact")
	}
}

func TestInstantiateCheckpointV2ForcedFallbackRejectsInsufficientSpaceAndRecovers(t *testing.T) {
	origIoctl := cloneFileIoctl
	origStatfs := statfsFile
	defer func() {
		cloneFileIoctl = origIoctl
		statfsFile = origStatfs
	}()

	root := t.TempDir()
	dir := filepath.Join(root, "gen1")
	artifact := sealV2ArtifactFixture(t, dir)
	info, err := os.Stat(artifact.Files.Overlay)
	if err != nil {
		t.Fatalf("stat fixture overlay: %v", err)
	}
	overlaySize := uint64(info.Size())

	overlayCopy := filepath.Join(root, "storage", "overlay.ext4")
	if err := os.Mkdir(filepath.Dir(overlayCopy), 0700); err != nil {
		t.Fatalf("create storage dir: %v", err)
	}

	const blockSize = 4096
	physicalFree := overlaySize / 2
	cloneFileIoctl = func(_, _ *os.File) error { return syscall.EOPNOTSUPP }
	statfsFile = func(_ *os.File, stat *syscall.Statfs_t) error {
		stat.Bsize = blockSize
		stat.Blocks = (512 << 20) / blockSize
		stat.Bavail = physicalFree / blockSize
		return nil
	}

	_, _, err = instantiateFirecrackerCheckpoint(
		context.Background(),
		artifact,
		&checkpointDigestCache{},
		dir,
		filepath.Join(root, "state"),
		overlayCopy,
	)
	if !errors.Is(err, errord.ErrResourceExhausted) {
		t.Fatalf("instantiateFirecrackerCheckpoint low-space error = %v, want ErrResourceExhausted", err)
	}
	if gotCode := status.Code(errord.ToGRPC(err)); gotCode != codes.ResourceExhausted {
		t.Fatalf("gRPC code = %v, want %v", gotCode, codes.ResourceExhausted)
	}
	if _, statErr := os.Lstat(overlayCopy); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("rejected fallback left overlay copy behind: %v", statErr)
	}

	// Free space to fit the overlay copy and verify recovery succeeds.
	physicalFree = overlaySize + (4 << 20)
	files, memorySize, err := instantiateFirecrackerCheckpoint(
		context.Background(),
		artifact,
		&checkpointDigestCache{},
		dir,
		filepath.Join(root, "state"),
		overlayCopy,
	)
	if err != nil {
		t.Fatalf("instantiateFirecrackerCheckpoint recovery failed: %v", err)
	}
	if memorySize != 1<<20 || files.Overlay != overlayCopy {
		t.Fatalf("unexpected recovery result: files=%+v memorySize=%d", files, memorySize)
	}
	requireSameContent(t, artifact.Files.Overlay, overlayCopy)
}

func TestInstantiateCheckpointV2RejectsTamperedArtifact(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "gen1")
	artifact := sealV2ArtifactFixture(t, dir)
	writeArtifactComponent(t, artifact.Files.State, 16<<10)

	_, _, err := instantiateFirecrackerCheckpoint(
		context.Background(),
		artifact,
		&checkpointDigestCache{},
		dir,
		filepath.Join(root, "state"),
		filepath.Join(root, "overlay"),
	)
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("tampered artifact passed verification: %v", err)
	}
}

func TestInstantiateCheckpointV1ArchiveExtracts(t *testing.T) {
	root := t.TempDir()
	source := firecrackerCheckpointFiles{
		State:   filepath.Join(root, "source-state"),
		Memory:  filepath.Join(root, "source-memory"),
		Overlay: filepath.Join(root, "source-overlay"),
	}
	writeArtifactComponent(t, source.State, 8<<10)
	writeArtifactComponent(t, source.Memory, 1<<20)
	writeArtifactComponent(t, source.Overlay, 32<<10)
	archiveDir := filepath.Join(root, "v1-artifact")
	if err := os.Mkdir(archiveDir, 0700); err != nil {
		t.Fatalf("create v1 artifact dir: %v", err)
	}
	if err := createFirecrackerCheckpointArchive(
		context.Background(), filepath.Join(archiveDir, checkpointImageName), false, source,
	); err != nil {
		t.Fatalf("create v1 archive: %v", err)
	}
	artifact, err := openFirecrackerCheckpoint(archiveDir)
	if err != nil {
		t.Fatalf("open v1 checkpoint: %v", err)
	}

	stateDir := filepath.Join(root, "state")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatalf("create state dir: %v", err)
	}
	overlayPath := filepath.Join(root, "overlay")
	files, memorySize, err := instantiateFirecrackerCheckpoint(
		context.Background(), artifact, &checkpointDigestCache{}, archiveDir, stateDir, overlayPath,
	)
	if err != nil {
		t.Fatalf("instantiate v1 checkpoint: %v", err)
	}
	if files.State != filepath.Join(stateDir, firecrackerCheckpointStateName) ||
		files.Memory != filepath.Join(stateDir, firecrackerCheckpointMemoryName) {
		t.Fatalf("v1 restore did not extract into the state dir: %+v", files)
	}
	if memorySize != 1<<20 {
		t.Fatalf("memory size %d, want %d", memorySize, 1<<20)
	}
	for _, path := range []string{files.State, files.Memory, overlayPath} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("v1 component %s missing after extraction: %v", path, err)
		}
	}
}

func TestInstantiateCheckpointV1ArchiveRejectsInsufficientSpaceAndRecovers(t *testing.T) {
	t.Run("dense_overlay", func(t *testing.T) {
		origStatfs := statfsFile
		defer func() { statfsFile = origStatfs }()

		root := t.TempDir()
		source := firecrackerCheckpointFiles{
			State:   filepath.Join(root, "source-state"),
			Memory:  filepath.Join(root, "source-memory"),
			Overlay: filepath.Join(root, "source-overlay"),
		}
		writeArtifactComponent(t, source.State, 8<<10)
		writeArtifactComponent(t, source.Memory, 1<<20)
		writeArtifactComponent(t, source.Overlay, 128<<10)

		archiveDir := filepath.Join(root, "v1-dense")
		if err := os.Mkdir(archiveDir, 0700); err != nil {
			t.Fatalf("create v1 archive dir: %v", err)
		}
		if err := createFirecrackerCheckpointArchive(
			context.Background(), filepath.Join(archiveDir, checkpointImageName), false, source,
		); err != nil {
			t.Fatalf("create dense v1 archive: %v", err)
		}
		artifact, err := openFirecrackerCheckpoint(archiveDir)
		if err != nil {
			t.Fatalf("open dense v1 checkpoint: %v", err)
		}

		stateDir := filepath.Join(root, "state")
		if err := os.Mkdir(stateDir, 0700); err != nil {
			t.Fatalf("create state dir: %v", err)
		}
		overlayPath := filepath.Join(root, "storage", "overlay.ext4")
		if err := os.Mkdir(filepath.Dir(overlayPath), 0700); err != nil {
			t.Fatalf("create storage dir: %v", err)
		}

		const blockSize = 4096
		physicalFree := uint64(64 << 10)
		statfsFile = func(_ *os.File, stat *syscall.Statfs_t) error {
			stat.Bsize = blockSize
			stat.Blocks = (512 << 20) / blockSize
			stat.Bavail = physicalFree / blockSize
			return nil
		}

		_, _, err = instantiateFirecrackerCheckpoint(
			context.Background(), artifact, &checkpointDigestCache{}, archiveDir, stateDir, overlayPath,
		)
		if !errors.Is(err, errord.ErrResourceExhausted) {
			t.Fatalf("dense v1 low-space error = %v, want ErrResourceExhausted", err)
		}
		if gotCode := status.Code(errord.ToGRPC(err)); gotCode != codes.ResourceExhausted {
			t.Fatalf("gRPC code = %v, want %v", gotCode, codes.ResourceExhausted)
		}
		entries, readErr := os.ReadDir(stateDir)
		if readErr != nil {
			t.Fatalf("read state dir: %v", readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("rejected v1 restore left files in state dir: %v", entries)
		}
		if _, statErr := os.Lstat(overlayPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("rejected v1 restore left overlay behind: %v", statErr)
		}

		// Free space to match the dense overlay size and verify retry succeeds.
		physicalFree = 128 << 10
		files, memorySize, err := instantiateFirecrackerCheckpoint(
			context.Background(), artifact, &checkpointDigestCache{}, archiveDir, stateDir, overlayPath,
		)
		if err != nil {
			t.Fatalf("dense v1 recovery failed: %v", err)
		}
		if memorySize != 1<<20 || files.Overlay != overlayPath {
			t.Fatalf("unexpected recovery result: files=%+v memorySize=%d", files, memorySize)
		}
		requireSameContent(t, source.Overlay, overlayPath)
	})

	t.Run("sparse_overlay_uses_stored_extents", func(t *testing.T) {
		origStatfs := statfsFile
		defer func() { statfsFile = origStatfs }()

		root := t.TempDir()
		archiveDir := filepath.Join(root, "v1-sparse")
		if err := os.Mkdir(archiveDir, 0700); err != nil {
			t.Fatalf("create sparse v1 archive dir: %v", err)
		}

		const (
			logicalOverlaySize = int64(4 << 20)
			extent0Offset      = int64(0)
			extent0Len         = int64(64 << 10)
			extent1Offset      = int64(2 << 20)
			extent1Len         = int64(16 << 10)
			storedOverlayBytes = uint64(extent0Len + extent1Len) // 80 KiB
		)
		extent0Data := bytes.Repeat([]byte{0x3c}, int(extent0Len))
		extent1Data := bytes.Repeat([]byte{0x7e}, int(extent1Len))
		writeSparseV1ArchiveFixture(
			t,
			filepath.Join(archiveDir, checkpointImageName),
			logicalOverlaySize,
			[]firecrackerSparseExtent{
				{Offset: extent0Offset, Length: extent0Len},
				{Offset: extent1Offset, Length: extent1Len},
			},
			[][]byte{extent0Data, extent1Data},
		)

		artifact, err := openFirecrackerCheckpoint(archiveDir)
		if err != nil {
			t.Fatalf("open sparse v1 checkpoint: %v", err)
		}

		stateDir := filepath.Join(root, "state")
		if err := os.Mkdir(stateDir, 0700); err != nil {
			t.Fatalf("create state dir: %v", err)
		}
		overlayPath := filepath.Join(root, "storage", "overlay.ext4")
		if err := os.Mkdir(filepath.Dir(overlayPath), 0700); err != nil {
			t.Fatalf("create storage dir: %v", err)
		}

		const blockSize = 4096
		// Below stored extent bytes (64 KiB < 80 KiB): must reject early with no leftovers.
		physicalFree := uint64(64 << 10)
		statfsFile = func(_ *os.File, stat *syscall.Statfs_t) error {
			stat.Bsize = blockSize
			stat.Blocks = (512 << 20) / blockSize
			stat.Bavail = physicalFree / blockSize
			return nil
		}

		_, _, err = instantiateFirecrackerCheckpoint(
			context.Background(), artifact, &checkpointDigestCache{}, archiveDir, stateDir, overlayPath,
		)
		if !errors.Is(err, errord.ErrResourceExhausted) {
			t.Fatalf("sparse v1 low-space error = %v, want ErrResourceExhausted", err)
		}
		if gotCode := status.Code(errord.ToGRPC(err)); gotCode != codes.ResourceExhausted {
			t.Fatalf("gRPC code = %v, want %v", gotCode, codes.ResourceExhausted)
		}
		entries, readErr := os.ReadDir(stateDir)
		if readErr != nil {
			t.Fatalf("read state dir: %v", readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("rejected sparse v1 restore left files in state dir: %v", entries)
		}
		if _, statErr := os.Lstat(overlayPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("rejected sparse v1 restore left overlay behind: %v", statErr)
		}

		// Between stored extent bytes (80 KiB) and logical size (4 MiB): must succeed.
		physicalFree = storedOverlayBytes + (16 << 10)
		files, memorySize, err := instantiateFirecrackerCheckpoint(
			context.Background(), artifact, &checkpointDigestCache{}, archiveDir, stateDir, overlayPath,
		)
		if err != nil {
			t.Fatalf("sparse v1 recovery failed with %d free >= %d stored bytes: %v", physicalFree, storedOverlayBytes, err)
		}
		if memorySize != 1<<20 || files.Overlay != overlayPath {
			t.Fatalf("unexpected sparse recovery result: files=%+v memorySize=%d", files, memorySize)
		}
		info, err := os.Stat(overlayPath)
		if err != nil {
			t.Fatalf("stat restored sparse overlay: %v", err)
		}
		if info.Size() != logicalOverlaySize {
			t.Fatalf("restored sparse overlay logical size = %d, want %d", info.Size(), logicalOverlaySize)
		}
		restored, err := os.Open(overlayPath)
		if err != nil {
			t.Fatalf("open restored sparse overlay: %v", err)
		}
		defer restored.Close()

		got0 := make([]byte, extent0Len)
		if _, err := io.ReadFull(io.NewSectionReader(restored, extent0Offset, extent0Len), got0); err != nil {
			t.Fatalf("read extent0: %v", err)
		}
		if !bytes.Equal(got0, extent0Data) {
			t.Fatal("restored sparse overlay extent0 mismatch")
		}
		gotHole := make([]byte, 4096)
		if _, err := io.ReadFull(io.NewSectionReader(restored, 1<<20, int64(len(gotHole))), gotHole); err != nil {
			t.Fatalf("read hole region: %v", err)
		}
		if !bytes.Equal(gotHole, make([]byte, len(gotHole))) {
			t.Fatal("restored sparse overlay hole region is non-zero")
		}
		got1 := make([]byte, extent1Len)
		if _, err := io.ReadFull(io.NewSectionReader(restored, extent1Offset, extent1Len), got1); err != nil {
			t.Fatalf("read extent1: %v", err)
		}
		if !bytes.Equal(got1, extent1Data) {
			t.Fatal("restored sparse overlay extent1 mismatch")
		}
	})
}

func TestWrapStorageSpaceErrorMapsENOSPCAndEDQUOT(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want codes.Code
	}{
		{name: "enospc", err: syscall.ENOSPC, want: codes.ResourceExhausted},
		{name: "edquot", err: syscall.EDQUOT, want: codes.ResourceExhausted},
		{name: "joined_enospc", err: errors.Join(errors.New("write failed"), syscall.ENOSPC), want: codes.ResourceExhausted},
		{name: "unrelated_eio", err: syscall.EIO, want: codes.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := wrapStorageSpaceError("extract Firecracker checkpoint component overlay.ext4", tc.err)
			if tc.want == codes.ResourceExhausted {
				if !errors.Is(wrapped, errord.ErrResourceExhausted) {
					t.Fatalf("wrapped %s error = %v, want ErrResourceExhausted", tc.name, wrapped)
				}
			} else if errors.Is(wrapped, errord.ErrResourceExhausted) {
				t.Fatalf("wrapped %s error unexpectedly matched ErrResourceExhausted: %v", tc.name, wrapped)
			}
			if gotCode := status.Code(errord.ToGRPC(wrapped)); gotCode != tc.want {
				t.Fatalf("gRPC code = %v, want %v (err=%v)", gotCode, tc.want, wrapped)
			}
		})
	}
}

func writeSparseV1ArchiveFixture(
	t *testing.T,
	archivePath string,
	logicalOverlaySize int64,
	extents []firecrackerSparseExtent,
	extentPayloads [][]byte,
) {
	t.Helper()
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatalf("create sparse v1 archive: %v", err)
	}
	defer f.Close()

	tw := tar.NewWriter(f)
	if err := writeFirecrackerCheckpointFormat(tw); err != nil {
		t.Fatalf("write format marker: %v", err)
	}

	writeEntry := func(name string, payload []byte, pax map[string]string) {
		if err := tw.WriteHeader(&tar.Header{
			Name:       name,
			Mode:       0600,
			Size:       int64(len(payload)),
			Typeflag:   tar.TypeReg,
			PAXRecords: pax,
		}); err != nil {
			t.Fatalf("write tar header %s: %v", name, err)
		}
		if _, err := tw.Write(payload); err != nil {
			t.Fatalf("write tar payload %s: %v", name, err)
		}
	}

	writeEntry(firecrackerCheckpointStateName, bytes.Repeat([]byte{0x11}, 8<<10), nil)
	writeEntry(firecrackerCheckpointMemoryName, bytes.Repeat([]byte{0x22}, 1<<20), nil)

	var combined bytes.Buffer
	for _, chunk := range extentPayloads {
		combined.Write(chunk)
	}
	writeEntry(firecrackerCheckpointOverlayName, combined.Bytes(), map[string]string{
		firecrackerSparseSizePAX: strconv.FormatInt(logicalOverlaySize, 10),
		firecrackerSparseMapPAX:  formatFirecrackerSparseExtents(extents),
	})

	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
}

func TestInstantiateCheckpointRejectsUnalignedMemory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "gen1")
	sealV2ArtifactFixtureMemSize(t, dir, 64<<10)
	artifact, err := openFirecrackerCheckpoint(dir)
	if err != nil {
		t.Fatalf("open v2 checkpoint: %v", err)
	}
	_, _, err = instantiateFirecrackerCheckpoint(
		context.Background(),
		artifact,
		&checkpointDigestCache{},
		dir,
		filepath.Join(root, "state"),
		filepath.Join(root, "overlay"),
	)
	if err == nil || !strings.Contains(err.Error(), "not MiB-aligned") {
		t.Fatalf("sub-MiB memory accepted: %v", err)
	}
}

// sealV2ArtifactFixtureMemSize seals a v2 checkpoint whose manifest records an
// arbitrary memory size, for negative validation paths.
func sealV2ArtifactFixtureMemSize(t *testing.T, dir string, memorySize int64) firecrackerCheckpointFiles {
	t.Helper()
	files, err := prepareFirecrackerCheckpointV2(dir, "", memorySize)
	if err != nil {
		t.Fatalf("prepare v2 checkpoint: %v", err)
	}
	writeArtifactComponent(t, files.State, 8<<10)
	writeArtifactComponent(t, files.Memory, int(memorySize))
	writeArtifactComponent(t, files.Overlay, 32<<10)
	if err := finalizeFirecrackerCheckpointV2(context.Background(), files, &firecrackerCheckpointManifest{
		SnapshotType: firecrackerSnapshotTypeSoftDirty,
		MemorySize:   memorySize,
	}); err != nil {
		t.Fatalf("finalize v2 checkpoint: %v", err)
	}
	return files
}
