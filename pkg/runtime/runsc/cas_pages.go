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
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/inclusionAI/sandboxd/internal/keyedlock"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
)

const (
	casPageSize          = 4096
	casReadChunkPages    = 64
	pagesIndexFileName   = "pages_index.bin"
	casRefsFileName      = "cas_refs.json"
	pagesIndexMagic      = "AKPGIDX1"
	pagesIndexVersion    = uint32(1)
	pagesIndexHeaderSize = 32
	pagesIndexEntrySize  = 24

	packFileMagic      = "AKPACK01"
	packFileVersion    = uint32(1)
	packFileHeaderSize = 32

	packIndexMagic      = "AKPIDX01"
	packIndexVersion    = uint32(1)
	packIndexHeaderSize = 16
	packIndexEntrySize  = 48 // 32B sha256 + 8B offset + 4B storedLen + 2B flags + 2B pad

	pageIndexPackNone = uint16(0xffff)
	pageFlagZero      = uint16(1 << 0)
	pageFlagLZ4       = uint16(1 << 1)

	defaultMaxPacksPerSnapshot = 16
	defaultMinPackLiveRatio    = 0.30
	defaultCASIndexMaxEntries  = 1 << 20 // ~1M unique 4KiB pages = 4 GiB working set per tenant
)

var zeroCASPage [casPageSize]byte

// CASRefs is persisted in <checkpoint_dir>/cas_refs.json.
type CASRefs struct {
	Version    int            `json:"version"`
	TenantHash string         `json:"tenant_hash"`
	Memory     *CASMemoryRefs `json:"memory,omitempty"`
	RWFS       *CASMemoryRefs `json:"rwfs,omitempty"`
}

// CASMemoryRefs summarizes memory page CAS deduplication and pack references.
type CASMemoryRefs struct {
	Generation     string       `json:"generation,omitempty"`
	InheritedBytes uint64       `json:"inherited_bytes,omitempty"`
	CapturedBytes  uint64       `json:"captured_bytes,omitempty"`
	LogicalBytes   uint64       `json:"logical_bytes"`
	ZeroBytes      uint64       `json:"zero_bytes"`
	ReusedBytes    uint64       `json:"reused_bytes"`
	NewUniqueBytes uint64       `json:"new_unique_bytes"`
	StoredNewBytes uint64       `json:"stored_new_bytes"`
	Packs          []CASPackRef `json:"packs"`
}

// CASPackRef identifies one immutable pack file under <cas_root>/tenants/<tenant_hash>/.
type CASPackRef struct {
	ID         string `json:"id"`
	RelPath    string `json:"rel_path"`
	SHA256     string `json:"sha256"`
	SizeBytes  uint64 `json:"size_bytes"`
	EntryCount uint64 `json:"entry_count"`
}

// CASLease records in-flight/recently published packs for M2 GC coordination.
type CASLease struct {
	Version   int      `json:"version"`
	SessionID string   `json:"session_id"`
	UpdatedAt int64    `json:"updated_at_unix"`
	PackIDs   []string `json:"pack_ids"`
}

// casPageLoc locates one unique 4 KiB page inside an immutable tenant pack.
type casPageLoc struct {
	packID     string
	packOffset uint64
	storedLen  uint32
	flags      uint16
}

// casPackMeta caches immutable metadata for a known pack in the tenant pool.
type casPackMeta struct {
	ref CASPackRef
}

// TenantCASCache is an in-memory per-tenant page-hash cache bounded by maxEntries.
type TenantCASCache struct {
	mu         sync.RWMutex
	maxEntries int
	tenants    map[string]*tenantIndexState
}

type tenantIndexState struct {
	mu     sync.RWMutex
	pages  map[[32]byte]casPageLoc
	packs  map[string]casPackMeta
	loaded map[string]bool // pack IDs whose .idx has been loaded
	order  [][32]byte
}

func newTenantCASCache(maxEntries int) *TenantCASCache {
	if maxEntries <= 0 {
		maxEntries = defaultCASIndexMaxEntries
	}
	return &TenantCASCache{
		maxEntries: maxEntries,
		tenants:    make(map[string]*tenantIndexState),
	}
}

func (c *TenantCASCache) tenant(tenantHash string) *tenantIndexState {
	c.mu.RLock()
	st, ok := c.tenants[tenantHash]
	c.mu.RUnlock()
	if ok {
		return st
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if st, ok := c.tenants[tenantHash]; ok {
		return st
	}
	st = &tenantIndexState{
		pages:  make(map[[32]byte]casPageLoc),
		packs:  make(map[string]casPackMeta),
		loaded: make(map[string]bool),
	}
	c.tenants[tenantHash] = st
	return st
}

func (st *tenantIndexState) putLocked(hash [32]byte, loc casPageLoc, maxEntries int) {
	if _, exists := st.pages[hash]; !exists {
		if len(st.order) >= maxEntries && maxEntries > 0 {
			evict := st.order[0]
			st.order = st.order[1:]
			delete(st.pages, evict)
		}
		st.order = append(st.order, hash)
	}
	st.pages[hash] = loc
}

// TenantHash returns the canonical 64-hex SHA-256 hash of a tenant ID.
func TenantHash(tenantID string) (string, error) {
	trimmed := strings.TrimSpace(tenantID)
	if trimmed == "" {
		return "", fmt.Errorf("tenant_id is required for tenant CAS isolation")
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:]), nil
}

func tenantCASRoot(casPoolDir, tenantHash string) string {
	return filepath.Join(casPoolDir, "tenants", tenantHash)
}

func packRelPath(packID string) string {
	return filepath.ToSlash(filepath.Join("packs", packID[:2], packID+".pack"))
}

func packIdxRelPath(packID string) string {
	return filepath.ToSlash(filepath.Join("packs", packID[:2], packID+".idx"))
}

func validateMemoryPackRef(ref CASPackRef) error {
	rel := ref.RelPath
	if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, "..") {
		return fmt.Errorf("invalid pack relative path %q", rel)
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) != 3 || parts[0] != "packs" || len(parts[1]) != 2 || !strings.HasSuffix(parts[2], ".pack") {
		return fmt.Errorf("unexpected pack path layout %q", rel)
	}
	if _, err := hex.DecodeString(parts[1]); err != nil {
		return fmt.Errorf("invalid pack shard %q", parts[1])
	}
	id := strings.TrimSuffix(parts[2], ".pack")
	if _, err := uuid.Parse(id); err != nil {
		return fmt.Errorf("invalid pack id %q", id)
	}
	if id != ref.ID || !strings.HasPrefix(id, parts[1]) {
		return fmt.Errorf("pack identity mismatch for %q", rel)
	}
	return nil
}

// WarmFromRefs loads pack .idx sidecars referenced by refs into the local tenant cache
// so subsequent checkpoints on this node deduplicate cross-node/cross-branch pages.
func (c *TenantCASCache) WarmFromRefs(casPoolDir string, refs *CASRefs) error {
	if c == nil || refs == nil || refs.Memory == nil || casPoolDir == "" {
		return nil
	}
	st := c.tenant(refs.TenantHash)
	tRoot := tenantCASRoot(casPoolDir, refs.TenantHash)
	for _, pref := range refs.Memory.Packs {
		if err := validateMemoryPackRef(pref); err != nil {
			return err
		}
		if err := c.warmPackIndex(st, tRoot, pref); err != nil {
			return err
		}
	}
	return nil
}

func (c *TenantCASCache) warmPackIndex(st *tenantIndexState, root string, ref CASPackRef) error {
	st.mu.RLock()
	loaded := st.loaded[ref.ID]
	st.mu.RUnlock()
	if loaded {
		return nil
	}
	path := filepath.Join(root, filepath.FromSlash(strings.TrimSuffix(ref.RelPath, ".pack")+".idx"))
	f, err := openNoFollowReadOnly(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	var hdr [packIndexHeaderSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return err
	}
	count := int64(binary.LittleEndian.Uint32(hdr[12:]))
	if string(hdr[:8]) != packIndexMagic || binary.LittleEndian.Uint32(hdr[8:]) != packIndexVersion ||
		fi.Size() != packIndexHeaderSize+count*packIndexEntrySize {
		return fmt.Errorf("invalid CAS pack index %s", path)
	}
	const entriesPerChunk = 1024
	buf := make([]byte, min(count, entriesPerChunk)*packIndexEntrySize)
	for count > 0 {
		n := min(count, entriesPerChunk)
		chunk := buf[:n*packIndexEntrySize]
		if _, err := io.ReadFull(f, chunk); err != nil {
			return fmt.Errorf("read CAS pack index %s: %w", path, err)
		}
		st.mu.Lock()
		st.packs[ref.ID] = casPackMeta{ref: ref}
		for off := 0; off < len(chunk); off += packIndexEntrySize {
			entry := chunk[off:]
			loc := casPageLoc{
				packID: ref.ID, packOffset: binary.LittleEndian.Uint64(entry[32:]),
				storedLen: binary.LittleEndian.Uint32(entry[40:]), flags: binary.LittleEndian.Uint16(entry[44:]),
			}
			st.putLocked([32]byte(entry[:32]), loc, c.maxEntries)
		}
		st.mu.Unlock()
		count -= n
	}
	st.mu.Lock()
	st.loaded[ref.ID] = true
	st.mu.Unlock()
	return nil
}

type scannedPage struct {
	isZero bool
	hash   [32]byte
}

// Read the immutable capture in bounded windows. Only hashes and descriptors
// survive the scan so pack selection still considers the whole snapshot.
func scanCASPages(src io.ReaderAt, scanned []scannedPage) error {
	workers := min(runtime.GOMAXPROCS(0), 8, (len(scanned)+casReadChunkPages-1)/casReadChunkPages)
	var group errgroup.Group
	for worker := range workers {
		start := len(scanned) * worker / workers
		end := len(scanned) * (worker + 1) / workers
		group.Go(func() error {
			buf := make([]byte, min(end-start, casReadChunkPages)*casPageSize)
			for i := start; i < end; {
				chunk := buf[:min(end-i, casReadChunkPages)*casPageSize]
				if _, err := src.ReadAt(chunk, int64(i)*casPageSize); err != nil {
					return err
				}
				for len(chunk) != 0 {
					page := chunk[:casPageSize]
					if bytes.Equal(page, zeroCASPage[:]) {
						scanned[i].isZero = true
					} else {
						scanned[i].hash = sha256.Sum256(page)
					}
					chunk = chunk[casPageSize:]
					i++
				}
			}
			return nil
		})
	}
	return group.Wait()
}

// PublishMemoryPagesCAS deduplicates srcPagesPath into the tenant CAS pool and
// writes pages_index.bin + cas_refs.json into outputDir.
func PublishMemoryPagesCAS(
	cache *TenantCASCache,
	casPoolDir, tenantID, sessionID, srcPagesPath, outputDir, compression string,
	maxPacks int,
) (*CASRefs, error) {
	if !filepath.IsAbs(casPoolDir) {
		return nil, fmt.Errorf("cas_pool_dir must be absolute: %q", casPoolDir)
	}
	if maxPacks <= 0 {
		maxPacks = defaultMaxPacksPerSnapshot
	}
	useLZ4 := compression == "" || compression == "lz4"
	if !useLZ4 && compression != "none" {
		return nil, fmt.Errorf("unsupported memory CAS compression %q", compression)
	}
	tenantHash, err := TenantHash(tenantID)
	if err != nil {
		return nil, err
	}

	pages, err := openNoFollowReadOnly(srcPagesPath)
	if err != nil {
		return nil, fmt.Errorf("open local pages.img: %w", err)
	}
	defer pages.Close()
	info, err := pages.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size()%casPageSize != 0 {
		return nil, fmt.Errorf("pages.img must be a page-aligned regular file (size %d)", info.Size())
	}
	if info.Size()/casPageSize > (math.MaxInt-pagesIndexHeaderSize)/pagesIndexEntrySize {
		return nil, fmt.Errorf("pages.img too large to index")
	}
	numPages := int(info.Size() / casPageSize)
	scanned := make([]scannedPage, numPages)
	if err := scanCASPages(pages, scanned); err != nil {
		return nil, fmt.Errorf("scan local pages.img: %w", err)
	}

	tRoot := tenantCASRoot(casPoolDir, tenantHash)
	st := cache.tenant(tenantHash)

	// Step 2: probe local tenant cache and verify referenced pack files exist.
	type reuseCandidate struct {
		hit bool
		loc casPageLoc
	}
	candidates := make([]reuseCandidate, numPages)
	packUseCounts := make(map[string]uint64)
	packMetaSnap := make(map[string]CASPackRef)
	packExists := make(map[string]bool)

	st.mu.RLock()
	for i := 0; i < numPages; i++ {
		if scanned[i].isZero {
			continue
		}
		loc, ok := st.pages[scanned[i].hash]
		if !ok {
			continue
		}
		meta, hasMeta := st.packs[loc.packID]
		if !hasMeta {
			continue
		}
		exists, checked := packExists[loc.packID]
		if !checked {
			p := filepath.Join(tRoot, filepath.FromSlash(meta.ref.RelPath))
			fi, err := os.Stat(p)
			exists = err == nil && fi.Mode().IsRegular() && uint64(fi.Size()) == meta.ref.SizeBytes
			packExists[loc.packID] = exists
		}
		if !exists {
			continue
		}
		candidates[i] = reuseCandidate{hit: true, loc: loc}
		packUseCounts[loc.packID]++
		packMetaSnap[loc.packID] = meta.ref
	}
	st.mu.RUnlock()

	// Step 3: enforce Pack Fan-out Bound (<= maxPacks) & low-utilization compaction.
	// Keep up to maxPacks-1 highest-utility existing packs if we also need a new pack.
	type packScore struct {
		id        string
		usedPages uint64
		liveRatio float64
	}
	scores := make([]packScore, 0, len(packUseCounts))
	for pid, used := range packUseCounts {
		ref := packMetaSnap[pid]
		denom := ref.EntryCount
		if denom == 0 {
			denom = used
		}
		scores = append(scores, packScore{
			id:        pid,
			usedPages: used,
			liveRatio: float64(used) / float64(denom),
		})
	}
	sort.Slice(scores, func(i, j int) bool {
		if scores[i].usedPages != scores[j].usedPages {
			return scores[i].usedPages > scores[j].usedPages
		}
		return scores[i].id < scores[j].id
	})

	// Check if there are any uncached non-zero pages requiring a new pack.
	needNewPack := false
	for i := 0; i < numPages; i++ {
		if !scanned[i].isZero && !candidates[i].hit {
			needNewPack = true
			break
		}
	}

	allowedExisting := maxPacks
	if needNewPack || len(scores) > maxPacks {
		allowedExisting = maxPacks - 1
	}
	keptPacks := make(map[string]bool, len(scores))
	for _, sc := range scores {
		if len(keptPacks) >= allowedExisting {
			break
		}
		// Compact low-utilization packs when multiple packs would accumulate.
		if len(scores) > 1 && sc.liveRatio < defaultMinPackLiveRatio {
			continue
		}
		keptPacks[sc.id] = true
	}

	// Demote candidates from dropped packs so their pages are cleanly compacted into the new pack.
	for i := 0; i < numPages; i++ {
		if candidates[i].hit && !keptPacks[candidates[i].loc.packID] {
			candidates[i].hit = false
			needNewPack = true
		}
	}

	// Build final pack table for kept existing packs in deterministic order.
	packTable := make([]CASPackRef, 0, len(keptPacks)+1)
	packIDToIdx := make(map[string]uint16, len(keptPacks)+1)
	for _, sc := range scores {
		if !keptPacks[sc.id] {
			continue
		}
		packIDToIdx[sc.id] = uint16(len(packTable))
		packTable = append(packTable, packMetaSnap[sc.id])
	}

	// Step 4: collect unique new/compacted pages and write one immutable pack + .idx.
	type newPageEntry struct {
		hash       [32]byte
		packOffset uint64
		storedLen  uint32
		flags      uint16
	}
	newPageMap := make(map[[32]byte]casPageLoc)
	var newPackEntries []newPageEntry
	var newPackRef *CASPackRef
	var storedNewBytes uint64

	if needNewPack {
		packID := uuid.NewString()
		rel := packRelPath(packID)
		idxRel := packIdxRelPath(packID)
		packPath := filepath.Join(tRoot, filepath.FromSlash(rel))
		idxPath := filepath.Join(tRoot, filepath.FromSlash(idxRel))
		if err := os.MkdirAll(filepath.Dir(packPath), 0700); err != nil {
			return nil, fmt.Errorf("mkdir pack dir: %w", err)
		}

		// Record unique page indices to write once.
		var uniqueIndices []int
		seenNew := make(map[[32]byte]struct{})
		for i := 0; i < numPages; i++ {
			if scanned[i].isZero || candidates[i].hit {
				continue
			}
			if _, dup := seenNew[scanned[i].hash]; dup {
				continue
			}
			seenNew[scanned[i].hash] = struct{}{}
			uniqueIndices = append(uniqueIndices, i)
		}

		if len(uniqueIndices) > 0 {
			tmpPack := packPath + ".tmp-" + uuid.NewString()
			f, err := os.OpenFile(tmpPack, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return nil, fmt.Errorf("create temp pack: %w", err)
			}
			bw := bufio.NewWriterSize(f, 1<<20)
			packHasher := sha256.New()
			mw := io.MultiWriter(bw, packHasher)

			var hdr [packFileHeaderSize]byte
			copy(hdr[0:8], packFileMagic)
			binary.LittleEndian.PutUint32(hdr[8:12], packFileVersion)
			binary.LittleEndian.PutUint32(hdr[12:16], casPageSize)
			binary.LittleEndian.PutUint64(hdr[16:24], uint64(len(uniqueIndices)))
			if _, err := mw.Write(hdr[:]); err != nil {
				f.Close()
				_ = os.Remove(tmpPack)
				return nil, fmt.Errorf("write pack header: %w", err)
			}

			cursor := uint64(packFileHeaderSize)
			compScratch := make([]byte, casPageSize)
			newPackEntries = make([]newPageEntry, 0, len(uniqueIndices))

			buf := make([]byte, min(len(uniqueIndices), casReadChunkPages)*casPageSize)
			var chunk []byte
			for pos, idx := range uniqueIndices {
				if len(chunk) == 0 {
					// Read consecutive selected pages together, skipping gaps of reused pages.
					n := 1
					for n < casReadChunkPages && pos+n < len(uniqueIndices) && uniqueIndices[pos+n] == idx+n {
						n++
					}
					chunk = buf[:n*casPageSize]
					if _, err := pages.ReadAt(chunk, int64(idx)*casPageSize); err != nil {
						f.Close()
						_ = os.Remove(tmpPack)
						return nil, fmt.Errorf("read pages for CAS pack: %w", err)
					}
				}
				pg := chunk[:casPageSize]
				chunk = chunk[casPageSize:]
				if sha256.Sum256(pg) != scanned[idx].hash {
					f.Close()
					_ = os.Remove(tmpPack)
					return nil, fmt.Errorf("pages.img changed during publication at page %d", idx)
				}
				var payload []byte
				var flags uint16
				if useLZ4 {
					if cn, ok := compressLZ4Block(compScratch, pg); ok && cn > 0 && cn < casPageSize {
						payload = compScratch[:cn]
						flags = pageFlagLZ4
					}
				}
				if payload == nil {
					payload = pg
				}
				if _, err := mw.Write(payload); err != nil {
					f.Close()
					_ = os.Remove(tmpPack)
					return nil, fmt.Errorf("write pack page: %w", err)
				}
				loc := casPageLoc{
					packID:     packID,
					packOffset: cursor,
					storedLen:  uint32(len(payload)),
					flags:      flags,
				}
				h := scanned[idx].hash
				newPageMap[h] = loc
				newPackEntries = append(newPackEntries, newPageEntry{
					hash:       h,
					packOffset: loc.packOffset,
					storedLen:  loc.storedLen,
					flags:      loc.flags,
				})
				cursor += uint64(len(payload))
				storedNewBytes += uint64(len(payload))
			}

			if err := bw.Flush(); err != nil {
				f.Close()
				_ = os.Remove(tmpPack)
				return nil, fmt.Errorf("flush pack: %w", err)
			}
			if err := f.Sync(); err != nil {
				f.Close()
				_ = os.Remove(tmpPack)
				return nil, fmt.Errorf("fsync pack: %w", err)
			}
			if err := f.Close(); err != nil {
				_ = os.Remove(tmpPack)
				return nil, fmt.Errorf("close pack: %w", err)
			}
			if err := os.Rename(tmpPack, packPath); err != nil {
				_ = os.Remove(tmpPack)
				return nil, fmt.Errorf("commit pack: %w", err)
			}

			// Write companion .idx sidecar atomically for fast cross-node cache warming.
			idxBuf := make([]byte, packIndexHeaderSize+len(newPackEntries)*packIndexEntrySize)
			copy(idxBuf[0:8], packIndexMagic)
			binary.LittleEndian.PutUint32(idxBuf[8:12], packIndexVersion)
			binary.LittleEndian.PutUint32(idxBuf[12:16], uint32(len(newPackEntries)))
			for i, ne := range newPackEntries {
				base := packIndexHeaderSize + i*packIndexEntrySize
				copy(idxBuf[base:base+32], ne.hash[:])
				binary.LittleEndian.PutUint64(idxBuf[base+32:base+40], ne.packOffset)
				binary.LittleEndian.PutUint32(idxBuf[base+40:base+44], ne.storedLen)
				binary.LittleEndian.PutUint16(idxBuf[base+44:base+46], ne.flags)
			}
			if err := writeAtomicFile(idxPath, idxBuf, 0600); err != nil {
				return nil, fmt.Errorf("write pack index: %w", err)
			}
			if err := fsyncDir(filepath.Dir(packPath)); err != nil {
				return nil, fmt.Errorf("fsync pack dir: %w", err)
			}

			ref := CASPackRef{
				ID:         packID,
				RelPath:    rel,
				SHA256:     hex.EncodeToString(packHasher.Sum(nil)),
				SizeBytes:  cursor,
				EntryCount: uint64(len(newPackEntries)),
			}
			newPackRef = &ref
			packIDToIdx[packID] = uint16(len(packTable))
			packTable = append(packTable, ref)

			// Update in-flight lease file for M2 GC safety.
			if err := updateTenantLease(tRoot, sessionID, packID); err != nil {
				return nil, fmt.Errorf("update CAS lease: %w", err)
			}
		}
	}

	// Step 5: assemble pages_index.bin and cas_refs.json.
	idxBytes := make([]byte, pagesIndexHeaderSize+numPages*pagesIndexEntrySize)
	copy(idxBytes[0:8], pagesIndexMagic)
	binary.LittleEndian.PutUint32(idxBytes[8:12], pagesIndexVersion)
	binary.LittleEndian.PutUint32(idxBytes[12:16], casPageSize)
	binary.LittleEndian.PutUint64(idxBytes[16:24], uint64(numPages))

	var hasLZ4 uint32
	var zeroBytes, reusedBytes, newBytes uint64
	for i := 0; i < numPages; i++ {
		base := pagesIndexHeaderSize + i*pagesIndexEntrySize
		if scanned[i].isZero {
			binary.LittleEndian.PutUint16(idxBytes[base:base+2], pageIndexPackNone)
			binary.LittleEndian.PutUint16(idxBytes[base+2:base+4], pageFlagZero)
			zeroBytes += casPageSize
			continue
		}
		var loc casPageLoc
		if candidates[i].hit {
			loc = candidates[i].loc
			reusedBytes += casPageSize
		} else {
			loc = newPageMap[scanned[i].hash]
			newBytes += casPageSize
		}
		if loc.flags&pageFlagLZ4 != 0 {
			hasLZ4 = 1
		}
		pIdx := packIDToIdx[loc.packID]
		binary.LittleEndian.PutUint16(idxBytes[base:base+2], pIdx)
		binary.LittleEndian.PutUint16(idxBytes[base+2:base+4], loc.flags)
		binary.LittleEndian.PutUint32(idxBytes[base+4:base+8], loc.storedLen)
		binary.LittleEndian.PutUint64(idxBytes[base+8:base+16], loc.packOffset)
		copy(idxBytes[base+16:base+24], scanned[i].hash[:8])
	}
	binary.LittleEndian.PutUint32(idxBytes[24:28], hasLZ4)

	if err := writeAtomicFile(filepath.Join(outputDir, pagesIndexFileName), idxBytes, 0600); err != nil {
		return nil, fmt.Errorf("write %s: %w", pagesIndexFileName, err)
	}
	memRefs := &CASMemoryRefs{
		LogicalBytes:   uint64(numPages) * casPageSize,
		ZeroBytes:      zeroBytes,
		ReusedBytes:    reusedBytes,
		NewUniqueBytes: newBytes,
		StoredNewBytes: storedNewBytes,
		Packs:          packTable,
	}
	refs, err := mergeAndWriteCASRefs(outputDir, tenantHash, memRefs, nil)
	if err != nil {
		return nil, err
	}
	if err := fsyncDir(outputDir); err != nil {
		return nil, fmt.Errorf("fsync output dir: %w", err)
	}

	// Step 6: commit new pack pages into local tenant cache after durability barrier.
	if newPackRef != nil {
		st.mu.Lock()
		st.packs[newPackRef.ID] = casPackMeta{ref: *newPackRef}
		for _, ne := range newPackEntries {
			st.putLocked(ne.hash, casPageLoc{
				packID:     newPackRef.ID,
				packOffset: ne.packOffset,
				storedLen:  ne.storedLen,
				flags:      ne.flags,
			}, cache.maxEntries)
		}
		st.loaded[newPackRef.ID] = true
		st.mu.Unlock()
	}

	return refs, nil
}

// OpenIndexedRestoreFiles inspects checkpointDir for pages_index.bin + cas_refs.json,
// enforces tenant isolation, opens all referenced pack FDs read-only (O_NOFOLLOW),
// and warms the local tenant cache.
func OpenIndexedRestoreFiles(
	cache *TenantCASCache,
	checkpointDir, casPoolDir, tenantID string,
) (indexFile *os.File, packFiles []*os.File, refs *CASRefs, ok bool, retErr error) {
	indexPath := filepath.Join(checkpointDir, pagesIndexFileName)
	refsPath := filepath.Join(checkpointDir, casRefsFileName)

	idxExists, err := fileExists(indexPath)
	if err != nil {
		return nil, nil, nil, false, err
	}
	refsExists, err := fileExists(refsPath)
	if err != nil {
		return nil, nil, nil, false, err
	}
	if !idxExists && !refsExists {
		return nil, nil, nil, false, nil
	}
	if !refsExists {
		return nil, nil, nil, false, fmt.Errorf("incomplete indexed checkpoint: %s exists=%t, %s exists=%t",
			pagesIndexFileName, idxExists, casRefsFileName, refsExists)
	}
	if !filepath.IsAbs(casPoolDir) {
		return nil, nil, nil, false, fmt.Errorf("indexed checkpoint requires configured absolute cas_pool_dir")
	}

	var parsed CASRefs
	if err := readCASJSON(refsPath, &parsed); err != nil {
		return nil, nil, nil, false, fmt.Errorf("read %s: %w", refsPath, err)
	}
	if parsed.Version != 1 {
		return nil, nil, nil, false, fmt.Errorf("unsupported %s version %d", casRefsFileName, parsed.Version)
	}

	wantTenantHash, err := TenantHash(tenantID)
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("verify tenant for indexed restore: %w", err)
	}
	if parsed.TenantHash != wantTenantHash {
		return nil, nil, nil, false, fmt.Errorf("tenant mismatch on indexed restore: snapshot belongs to another tenant")
	}

	if !idxExists && parsed.Memory == nil && parsed.RWFS != nil {
		hasRWFS, err := isFilestoreCASCheckpoint(checkpointDir)
		if err != nil {
			return nil, nil, nil, false, err
		}
		if !hasRWFS {
			return nil, nil, nil, false, fmt.Errorf("missing RWFS index for %s", refsPath)
		}
		return nil, nil, nil, false, nil
	}
	if !idxExists || parsed.Memory == nil {
		return nil, nil, nil, false, fmt.Errorf("incomplete indexed checkpoint: memory index and refs must both exist")
	}
	idx, err := openNoFollowReadOnly(indexPath)
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("open %s: %w", indexPath, err)
	}
	tRoot := tenantCASRoot(casPoolDir, wantTenantHash)
	packs := make([]*os.File, 0, len(parsed.Memory.Packs))
	defer func() {
		if retErr != nil {
			_ = idx.Close()
			closeFiles(packs)
		}
	}()
	for _, pref := range parsed.Memory.Packs {
		if err := validateMemoryPackRef(pref); err != nil {
			return nil, nil, nil, false, err
		}
		packPath := filepath.Join(tRoot, filepath.FromSlash(pref.RelPath))
		pf, err := openNoFollowReadOnly(packPath)
		if err != nil {
			return nil, nil, nil, false, fmt.Errorf("open CAS pack %s: %w", pref.ID, err)
		}
		fi, err := pf.Stat()
		if err != nil {
			_ = pf.Close()
			return nil, nil, nil, false, fmt.Errorf("stat CAS pack %s: %w", pref.ID, err)
		}
		if !fi.Mode().IsRegular() || uint64(fi.Size()) != pref.SizeBytes {
			_ = pf.Close()
			return nil, nil, nil, false, fmt.Errorf("CAS pack %s size %d != manifest %d", pref.ID, fi.Size(), pref.SizeBytes)
		}
		packs = append(packs, pf)
	}

	if cache != nil {
		_ = cache.WarmFromRefs(casPoolDir, &parsed)
	}
	return idx, packs, &parsed, true, nil
}

func openNoFollowReadOnly(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func readCASJSON(path string, dest any) error {
	f, err := openNoFollowReadOnly(path)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(f)
	if err := d.Decode(dest); err != nil {
		return err
	}
	if err := d.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("unexpected trailing data in %s", path)
	}
	return nil
}

func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	return writeAtomicStream(path, bytes.NewReader(data), perm)
}

func copyCheckpointFile(src, dst string) error {
	f, err := openNoFollowReadOnly(src)
	if err != nil {
		return err
	}
	defer f.Close()
	return writeAtomicStream(dst, f, 0600)
}

func writeAtomicStream(path string, src io.Reader, perm os.FileMode) error {
	tmp := path + ".tmp-" + uuid.NewString()
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, src); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func fsyncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = f.Sync()
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// Both memory and filestore publishers add packs to the same daemon session lease.
var tenantLeaseLocks keyedlock.Locks

func updateTenantLease(tenantRoot, sessionID, newPackID string) error {
	if sessionID == "" {
		sessionID = "default"
	}
	leasesDir := filepath.Join(tenantRoot, "leases")
	if err := os.MkdirAll(leasesDir, 0700); err != nil {
		return err
	}
	leasePath := filepath.Join(leasesDir, sessionID+".json")
	release, err := tenantLeaseLocks.Acquire(context.Background(), leasePath)
	if err != nil {
		return err
	}
	defer release()
	var lease CASLease
	if err := readCASJSON(leasePath, &lease); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	lease.Version = 1
	lease.SessionID = sessionID
	lease.UpdatedAt = time.Now().Unix()
	lease.PackIDs = append(lease.PackIDs, newPackID)
	// Keep lease bounded to recent packs (older packs are already covered by Coordinator snapshots).
	if len(lease.PackIDs) > 256 {
		lease.PackIDs = lease.PackIDs[len(lease.PackIDs)-256:]
	}
	b, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	if err := writeAtomicFile(leasePath, b, 0600); err != nil {
		return err
	}
	return fsyncDir(leasesDir)
}

// mergeAndWriteCASRefs merges memory and/or rwfs sections into <outputDir>/cas_refs.json atomically.
func mergeAndWriteCASRefs(outputDir, tenantHash string, memRefs, rwfsRefs *CASMemoryRefs) (*CASRefs, error) {
	refsPath := filepath.Join(outputDir, casRefsFileName)
	refs := &CASRefs{
		Version:    1,
		TenantHash: tenantHash,
	}
	var existing CASRefs
	if err := readCASJSON(refsPath, &existing); err == nil {
		if existing.Version != 1 || existing.TenantHash != tenantHash {
			return nil, fmt.Errorf("incompatible CAS refs while merging %s", refsPath)
		}
		refs.Memory = existing.Memory
		refs.RWFS = existing.RWFS
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if memRefs != nil {
		refs.Memory = memRefs
	}
	if rwfsRefs != nil {
		refs.RWFS = rwfsRefs
	}
	refsJSON, err := json.MarshalIndent(refs, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal %s: %w", casRefsFileName, err)
	}
	if err := writeAtomicFile(refsPath, refsJSON, 0600); err != nil {
		return nil, fmt.Errorf("write %s: %w", casRefsFileName, err)
	}
	return refs, nil
}
