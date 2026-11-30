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
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func reconstructFilestoreCAS(t *testing.T, idxFile *os.File, packFiles []*os.File) []byte {
	t.Helper()
	raw, err := os.ReadFile(idxFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	numPages := int(binary.LittleEndian.Uint64(raw[16:24]))
	out := make([]byte, numPages*casPageSize)
	for i := 0; i < numPages; i++ {
		base := pagesIndexHeaderSize + i*pagesIndexEntrySize
		pIdx := binary.LittleEndian.Uint16(raw[base : base+2])
		flags := binary.LittleEndian.Uint16(raw[base+2 : base+4])
		storedLen := binary.LittleEndian.Uint32(raw[base+4 : base+8])
		packOff := binary.LittleEndian.Uint64(raw[base+8 : base+16])
		if flags&pageFlagZero != 0 {
			continue
		}
		dst := out[i*casPageSize : (i+1)*casPageSize]
		if flags&pageFlagLZ4 != 0 {
			comp := make([]byte, storedLen)
			if _, err := packFiles[pIdx].ReadAt(comp, int64(packOff)); err != nil {
				t.Fatal(err)
			}
			n, err := decompressLZ4Block(dst, comp)
			if err != nil || n != casPageSize {
				t.Fatalf("decompress page %d: n=%d err=%v", i, n, err)
			}
		} else {
			if _, err := packFiles[pIdx].ReadAt(dst, int64(packOff)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return out
}

func TestRWFSCASImmutableZeroAmplificationAndTenantIsolation(t *testing.T) {
	tmp := t.TempDir()
	poolDir := filepath.Join(tmp, "cas-pool")
	stateDir := filepath.Join(tmp, "gen-state")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	cacheA := newTenantCASCache(0)

	// 256-page (1 MiB) sparse RWFS: 64 static compressible pages, 192 hole pages initially,
	// mutating 4 pages per generation over 10 steps (simulating the 1117 oro-graph RWFS pattern).
	const totalPages = 256
	const totalBytes = totalPages * casPageSize
	logical := make([]byte, totalBytes)
	for p := 0; p < 64; p++ {
		pat := []byte{byte(p), 'R', 'W', 'F', 'S', 'S', 'T', 'A'}
		copy(logical[p*casPageSize:(p+1)*casPageSize], bytes.Repeat(pat, casPageSize/8))
	}

	type packSnap struct {
		ino  uint64
		size int64
		sha  [32]byte
	}
	seenPacks := make(map[string]packSnap)
	genDirs := make([]string, 10)
	genWant := make([][]byte, 10)

	for gen := 0; gen < 10; gen++ {
		frozenDir := filepath.Join(tmp, "frozen-"+string(rune('0'+gen)))
		outDir := filepath.Join(tmp, "out-"+string(rune('0'+gen)))
		if err := os.MkdirAll(frozenDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outDir, 0700); err != nil {
			t.Fatal(err)
		}
		var delta *filestoreDeltaInfo
		if gen > 0 {
			// Mutate 4 active pages per step.
			startPage := 80 + gen*2
			for k := 0; k < 4; k++ {
				pg := startPage + k
				pat := []byte{byte(gen), byte(k), 'D', 'I', 'R', 'T', 'Y', '!'}
				copy(logical[pg*casPageSize:(pg+1)*casPageSize], bytes.Repeat(pat, casPageSize/8))
			}
			delta = &filestoreDeltaInfo{
				Frozen: &filestoreFrozenLayer{
					SnapshotID: "snap",
					BaseSize:   totalBytes,
					LocalRanges: []filestoreExtentRec{
						{Offset: int64(startPage) * casPageSize, Length: 4 * casPageSize},
					},
				},
			}
		}
		if err := os.WriteFile(filepath.Join(frozenDir, "filestore-0"), logical, 0600); err != nil {
			t.Fatal(err)
		}
		fpH := sha256.New()
		fpH.Write(logical[:casPageSize])
		fpH.Write(logical[totalBytes-casPageSize:])
		manifest, _ := json.Marshal(filestoreSidecarDoc{
			Filestores: []filestoreSidecarEntry{{
				File:              "filestore-0",
				ResourceContainer: "c0",
				ResourcePath:      "/",
				SizeBytes:         totalBytes,
				ChunkCount:        1,
				Fingerprint:       hex.EncodeToString(fpH.Sum(nil)),
				Delta:             delta,
			}},
		})
		if err := os.WriteFile(filepath.Join(frozenDir, filestoreManifestName), manifest, 0600); err != nil {
			t.Fatal(err)
		}

		refs, err := PublishFilestoreCAS(cacheA, poolDir, "tenant-rwfs-a", "sess-1", stateDir, frozenDir, outDir, "lz4", 4)
		if err != nil {
			t.Fatalf("gen %d publish failed: %v", gen, err)
		}
		if err := commitCASGeneration(stateDir, frozenDir, outDir); err != nil {
			t.Fatal(err)
		}
		if len(refs.Packs) > 4 {
			t.Fatalf("gen %d pack count %d exceeded maxPacks=4", gen, len(refs.Packs))
		}
		// Verify IMMUTABILITY: every previously created .pack file has identical inode, size, and SHA-256!
		th, err := TenantHash("tenant-rwfs-a")
		if err != nil {
			t.Fatal(err)
		}
		for _, pref := range refs.Packs {
			full := filepath.Join(tenantCASRoot(poolDir, th), filepath.FromSlash(pref.RelPath))
			fi, err := os.Stat(full)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(full)
			if err != nil {
				t.Fatal(err)
			}
			cur := packSnap{
				ino:  fi.Sys().(*syscall.Stat_t).Ino,
				size: fi.Size(),
				sha:  sha256.Sum256(data),
			}
			if prev, ok := seenPacks[pref.ID]; ok {
				if cur != prev {
					t.Fatalf("pack %s was mutated between generations: prev=%+v cur=%+v", pref.ID, prev, cur)
				}
			} else {
				seenPacks[pref.ID] = cur
			}
		}
		genDirs[gen] = outDir
		genWant[gen] = append([]byte(nil), logical...)
	}

	// Out-of-order cross-node restore (fresh cacheB) for g9, g0, g5 + verify exact bytes!
	cacheB := newTenantCASCache(0)
	for _, g := range []int{9, 0, 5} {
		isCAS, idxF, packFs, err := OpenFilestoreCASRestoreFiles(cacheB, poolDir, "tenant-rwfs-a", genDirs[g])
		if err != nil || !isCAS {
			t.Fatalf("open gen %d RWFS CAS failed: isCAS=%v err=%v", g, isCAS, err)
		}
		got := reconstructFilestoreCAS(t, idxF, packFs)
		_ = idxF.Close()
		for _, pf := range packFs {
			_ = pf.Close()
		}
		if !bytes.Equal(got, genWant[g]) {
			t.Fatalf("reconstructed RWFS mismatch for gen %d", g)
		}
	}

	// Cross-tenant isolation MUST reject tenant-rwfs-b.
	if _, _, _, err := OpenFilestoreCASRestoreFiles(cacheB, poolDir, "tenant-rwfs-b", genDirs[9]); err == nil {
		t.Fatal("expected cross-tenant RWFS CAS restore to be rejected")
	}
}

func TestLegacyFilestoreToCAS(t *testing.T) {
	root := t.TempDir()
	origin := filepath.Join(root, "g0", "filestores")
	frozen := filepath.Join(root, "frozen-b")
	state := filepath.Join(root, "state")
	out := filepath.Join(root, "g1")
	pool := filepath.Join(root, "pool")
	for _, d := range []string{origin, frozen, state, out} {
		require.NoError(t, os.MkdirAll(d, 0700))
	}
	const page = 4096
	data := bytes.Repeat([]byte{0x41}, 3*page)
	// The old baseline is nonzero on all three pages.
	fingerprint := func(b []byte) string {
		h := sha256.New()
		h.Write(b[:page])
		h.Write(b[len(b)-page:])
		return fmt.Sprintf("%x", h.Sum(nil))
	}
	baseFP := fingerprint(data)
	baseline := filepath.Join(origin, "filestore-0")
	require.NoError(t, os.WriteFile(baseline, data, 0600))
	info, err := os.Stat(baseline)
	require.NoError(t, err)
	baseDoc, err := json.Marshal(filestoreSidecarDoc{Filestores: []filestoreSidecarEntry{{File: "filestore-0", SizeBytes: 3 * page, ChunkCount: 1, Fingerprint: baseFP, ResourceContainer: "c0", ResourcePath: "/"}}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(origin, filestoreManifestName), baseDoc, 0600))
	copy(data[:page], bytes.Repeat([]byte{0x42}, page))
	clear(data[2*page:])
	require.NoError(t, os.WriteFile(filepath.Join(state, "origin"), []byte(origin), 0600))
	f, err := os.Create(filepath.Join(frozen, "filestore-0"))
	require.NoError(t, err)
	require.NoError(t, f.Truncate(3*page))
	_, err = f.WriteAt(bytes.Repeat([]byte{0x42}, page), 0)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	doc := filestoreSidecarDoc{Filestores: []filestoreSidecarEntry{{File: "filestore-0", SizeBytes: 3 * page, Fingerprint: fingerprint(data), ChunkCount: 1, ResourceContainer: "c0", ResourcePath: "/", Delta: &filestoreDeltaInfo{Frozen: &filestoreFrozenLayer{SnapshotID: "b1", BaseInode: info.Sys().(*syscall.Stat_t).Ino, BaseFingerprint: baseFP, BaseSize: 3 * page, LocalRanges: []filestoreExtentRec{{Length: page}, {Offset: 2 * page, Length: page}}}}}}}
	b, err := json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(frozen, filestoreManifestName), b, 0600))
	_, err = PublishFilestoreCAS(newTenantCASCache(0), pool, "test", "s", state, frozen, out, "lz4", 4)
	require.NoError(t, err)
	require.NoFileExists(t, filepath.Join(state, "latest.json"))
	ok, idx, packs, err := OpenFilestoreCASRestoreFiles(newTenantCASCache(0), pool, "test", out)
	require.NoError(t, err)
	require.True(t, ok)
	defer idx.Close()
	for _, p := range packs {
		defer p.Close()
	}
	got := reconstructFilestoreCAS(t, idx, packs)
	require.Equal(t, data, got)
	// An RWFS-only manifest must leave original split or monolithic image handling intact.
	client := NewClientWithOptions("runsc", root, Options{CASPoolDir: pool})
	img := filepath.Join(out, checkpointImageName)
	require.NoError(t, os.WriteFile(img, []byte("kernel"), 0600))
	for _, name := range []string{checkpointPagesMetadataName, checkpointPagesName} {
		require.NoError(t, os.WriteFile(filepath.Join(out, name), []byte(name), 0600))
	}
	files, split, indexed, _, err := client.openRestoreFilesForTenant(img, "test")
	require.NoError(t, err)
	require.True(t, split)
	require.False(t, indexed)
	closeFiles(files)
	for _, name := range []string{checkpointPagesMetadataName, checkpointPagesName} {
		require.NoError(t, os.Remove(filepath.Join(out, name)))
	}
	files, split, indexed, _, err = client.openRestoreFilesForTenant(img, "test")
	require.NoError(t, err)
	require.False(t, split)
	require.False(t, indexed)
	closeFiles(files)
	_, _, _, _, err = client.openRestoreFilesForTenant(img, "wrong")
	require.Error(t, err)
	require.NoError(t, os.Remove(baseline))
	_, err = PublishFilestoreCAS(newTenantCASCache(0), pool, "test", "s", state, frozen, t.TempDir(), "lz4", 4)
	require.Error(t, err)
	require.NoFileExists(t, filepath.Join(state, "latest.json"))

}
