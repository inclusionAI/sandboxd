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

package runsc

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

func reconstructFromIndexed(t *testing.T, indexFile *os.File, packFiles []*os.File) []byte {
	t.Helper()
	raw, err := os.ReadFile(indexFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if string(raw[0:8]) != pagesIndexMagic {
		t.Fatalf("bad magic: %q", string(raw[0:8]))
	}
	numPages := int(binary.LittleEndian.Uint64(raw[16:24]))
	out := make([]byte, numPages*casPageSize)
	for i := 0; i < numPages; i++ {
		base := pagesIndexHeaderSize + i*pagesIndexEntrySize
		pIdx := binary.LittleEndian.Uint16(raw[base : base+2])
		flags := binary.LittleEndian.Uint16(raw[base+2 : base+4])
		storedLen := binary.LittleEndian.Uint32(raw[base+4 : base+8])
		packOff := binary.LittleEndian.Uint64(raw[base+8 : base+16])
		dst := out[i*casPageSize : (i+1)*casPageSize]
		if flags&pageFlagZero != 0 {
			continue
		}
		buf := make([]byte, storedLen)
		if _, err := packFiles[pIdx].ReadAt(buf, int64(packOff)); err != nil {
			t.Fatalf("read pack %d page %d: %v", pIdx, i, err)
		}
		if flags&pageFlagLZ4 != 0 {
			n, err := decompressLZ4Block(dst, buf)
			if err != nil || n != casPageSize {
				t.Fatalf("decompress page %d: n=%d err=%v", i, n, err)
			}
		} else {
			copy(dst, buf)
		}
	}
	return out
}

func TestCASPagesMultiGenerationDedupCompactionAndTenantIsolation(t *testing.T) {
	casPool := t.TempDir()
	cacheA := newTenantCASCache(100000)

	// Build a 128-page (512 KiB) synthetic workload:
	// 8 zero pages, 80 static compressible pages, 20 static random pages, 20 mutating pages.
	const numPages = 128
	baseMem := make([]byte, numPages*casPageSize)
	for p := 0; p < numPages; p++ {
		dst := baseMem[p*casPageSize : (p+1)*casPageSize]
		switch {
		case p < 8:
			// zero
		case p < 88:
			pat := []byte("akernel-static-code-page-")
			for off := 0; off < casPageSize; off += len(pat) {
				copy(dst[off:], pat)
			}
			binary.LittleEndian.PutUint64(dst[0:8], uint64(p))
		case p < 108:
			if _, err := rand.Read(dst); err != nil {
				t.Fatal(err)
			}
		default:
			binary.LittleEndian.PutUint64(dst[0:8], uint64(p))
			copy(dst[8:], bytes.Repeat([]byte("heap-v0-"), 200))
		}
	}

	// Simulate 12 consecutive generations with MaxPacksPerSnapshot=4.
	var genDirs []string
	var genMems [][]byte
	for gen := 0; gen < 12; gen++ {
		mem := append([]byte(nil), baseMem...)
		// Mutate 6 pages per generation (leaving ~95% identical to prior gens).
		for m := 0; m < 6; m++ {
			p := 108 + (gen*3+m)%20
			dst := mem[p*casPageSize : (p+1)*casPageSize]
			binary.LittleEndian.PutUint64(dst[0:8], uint64(gen*1000+p))
			copy(dst[16:], bytes.Repeat([]byte{byte(gen + 1), byte(p)}, 512))
		}
		srcPath := filepath.Join(t.TempDir(), "pages.img")
		if err := os.WriteFile(srcPath, mem, 0600); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(t.TempDir(), "gen")
		if err := os.MkdirAll(outDir, 0700); err != nil {
			t.Fatal(err)
		}
		refs, err := PublishMemoryPagesCAS(cacheA, casPool, "tenant-alpha", "sess-a", srcPath, outDir, "lz4", 4)
		if err != nil {
			t.Fatalf("gen %d publish failed: %v", gen, err)
		}
		if len(refs.Memory.Packs) > 4 {
			t.Fatalf("gen %d exceeded MaxPacksPerSnapshot: got %d", gen, len(refs.Memory.Packs))
		}
		if gen > 0 && refs.Memory.ReusedBytes == 0 {
			t.Fatalf("gen %d expected page reuse, got 0", gen)
		}
		genDirs = append(genDirs, outDir)
		genMems = append(genMems, mem)
	}

	// Cross-node restore simulation: fresh empty cache on Node B restores every generation
	// out of order and verifies exact byte identity.
	cacheB := newTenantCASCache(100000)
	for _, gen := range []int{11, 0, 5, 8, 2} {
		idxF, packFs, _, ok, err := OpenIndexedRestoreFiles(cacheB, genDirs[gen], casPool, "tenant-alpha")
		if err != nil || !ok {
			t.Fatalf("restore gen %d failed: ok=%t err=%v", gen, ok, err)
		}
		got := reconstructFromIndexed(t, idxF, packFs)
		_ = idxF.Close()
		closeFiles(packFs)
		if !bytes.Equal(got, genMems[gen]) {
			t.Fatalf("gen %d reconstructed memory mismatch", gen)
		}
	}

	// Verify Node B's warmed cache now deduplicates a child branch generation against Node A's packs!
	branchMem := append([]byte(nil), genMems[5]...)
	branchMem[120*casPageSize] ^= 0xff // mutate 1 page
	srcBranch := filepath.Join(t.TempDir(), "pages.img")
	if err := os.WriteFile(srcBranch, branchMem, 0600); err != nil {
		t.Fatal(err)
	}
	branchDir := filepath.Join(t.TempDir(), "branch")
	if err := os.MkdirAll(branchDir, 0700); err != nil {
		t.Fatal(err)
	}
	branchRefs, err := PublishMemoryPagesCAS(cacheB, casPool, "tenant-alpha", "sess-b", srcBranch, branchDir, "lz4", 4)
	if err != nil {
		t.Fatalf("branch publish on node B failed: %v", err)
	}
	if len(branchRefs.Memory.Packs) > 4 {
		t.Fatalf("branch exceeded MaxPacksPerSnapshot=4: got %d", len(branchRefs.Memory.Packs))
	}
	if branchRefs.Memory.ReusedBytes < 100*casPageSize {
		t.Fatalf("expected cross-node branch dedup to reuse >= 100 pages, got %d bytes", branchRefs.Memory.ReusedBytes)
	}
	// With ample pack budget (16), a 1-page mutation writes only the 1 mutated page (plus any low-ratio compaction).
	branchDir2 := filepath.Join(t.TempDir(), "branch2")
	if err := os.MkdirAll(branchDir2, 0700); err != nil {
		t.Fatal(err)
	}
	branchMem2 := append([]byte(nil), branchMem...)
	branchMem2[119*casPageSize] ^= 0xaa
	srcBranch2 := filepath.Join(t.TempDir(), "pages2.img")
	if err := os.WriteFile(srcBranch2, branchMem2, 0600); err != nil {
		t.Fatal(err)
	}
	branchRefs2, err := PublishMemoryPagesCAS(cacheB, casPool, "tenant-alpha", "sess-b", srcBranch2, branchDir2, "lz4", 16)
	if err != nil {
		t.Fatalf("second branch publish failed: %v", err)
	}
	if branchRefs2.Memory.ReusedBytes < 110*casPageSize {
		t.Fatalf("expected >= 110 reused pages on second branch, got %d bytes", branchRefs2.Memory.ReusedBytes)
	}

	// Tenant isolation: tenant-beta MUST be rejected when attempting to restore tenant-alpha's snapshot.
	if _, _, _, _, err := OpenIndexedRestoreFiles(cacheB, genDirs[0], casPool, "tenant-beta"); err == nil {
		t.Fatalf("expected cross-tenant restore to be rejected")
	}
}

type boundedPagesReader struct {
	*bytes.Reader
}

func (r boundedPagesReader) ReadAt(p []byte, off int64) (int, error) {
	if len(p) > casReadChunkPages*casPageSize {
		return 0, fmt.Errorf("oversized read: %d bytes", len(p))
	}
	return r.Reader.ReadAt(p, off)
}

func TestScanCASPagesChunkBoundaries(t *testing.T) {
	const n = 10*casReadChunkPages + 1
	data := make([]byte, n*casPageSize)
	for i := 1; i < n; i += 2 {
		binary.LittleEndian.PutUint32(data[i*casPageSize:], uint32(i))
	}
	scanned := make([]scannedPage, n)
	if err := scanCASPages(boundedPagesReader{bytes.NewReader(data)}, scanned); err != nil {
		t.Fatal(err)
	}
	for i, page := range scanned {
		if page.isZero != (i%2 == 0) || (!page.isZero && page.hash != sha256.Sum256(data[i*casPageSize:(i+1)*casPageSize])) {
			t.Fatalf("wrong descriptor at page %d", i)
		}
	}
	if err := scanCASPages(bytes.NewReader(data[:len(data)-1]), scanned); !errors.Is(err, io.EOF) {
		t.Fatalf("truncated capture: got %v, want EOF", err)
	}
}

func TestCASLeaseRetainsConcurrentPublications(t *testing.T) {
	root := t.TempDir()
	var group errgroup.Group
	const publishers = 16
	for i := range publishers {
		group.Go(func() error { return updateTenantLease(root, "session", strconv.Itoa(i)) })
	}
	require.NoError(t, group.Wait())
	var lease CASLease
	require.NoError(t, readCASJSON(filepath.Join(root, "leases", "session.json"), &lease))
	require.Len(t, lease.PackIDs, publishers)
	for i := range publishers {
		require.Contains(t, lease.PackIDs, strconv.Itoa(i))
	}
}

func TestLZ4HashOffsetLimit(t *testing.T) {
	src := make([]byte, 1<<16)
	dst := make([]byte, len(src))
	if n, ok := compressLZ4Block(dst, src); ok || n != 0 {
		t.Fatalf("accepted oversized block: n=%d, ok=%t", n, ok)
	}
	src = src[:len(src)-1]
	n, ok := compressLZ4Block(dst, src)
	if !ok {
		t.Fatal("maximum supported block rejected")
	}
	if got, err := decompressLZ4Block(make([]byte, len(src)), dst[:n]); err != nil || got != len(src) {
		t.Fatalf("decompressed size %d, err %v", got, err)
	}
}
