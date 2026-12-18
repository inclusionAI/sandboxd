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
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

const (
	filestoreIndexFileName = "filestore_index.bin"
	rwfsPackSubdir         = "rwfs_packs"
)

type filestoreSidecarDoc struct {
	Filestores []filestoreSidecarEntry `json:"filestores"`
}

type filestoreSidecarEntry struct {
	File              string              `json:"file"`
	Format            string              `json:"format,omitempty"`
	ResourceContainer string              `json:"resource_container"`
	ResourcePath      string              `json:"resource_path"`
	SizeBytes         uint64              `json:"size_bytes"`
	ChunkCount        uint64              `json:"chunk_count"`
	Fingerprint       string              `json:"fingerprint"`
	Delta             *filestoreDeltaInfo `json:"delta,omitempty"`
}

type filestoreDeltaInfo struct {
	Frozen *filestoreFrozenLayer `json:"frozen,omitempty"`
}

type filestoreFrozenLayer struct {
	SnapshotID      string               `json:"snapshot_id"`
	BaseInode       uint64               `json:"base_inode"`
	BaseFingerprint string               `json:"base_fingerprint"`
	BaseSize        int64                `json:"base_size"`
	LocalRanges     []filestoreExtentRec `json:"local_ranges"`
}

type filestoreExtentRec struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
	Zero   bool  `json:"zero,omitempty"`
}

func rwfsPackRelPath(packID string) string {
	return filepath.ToSlash(filepath.Join(rwfsPackSubdir, packID[:2], packID+".pack"))
}

func rwfsPackIdxRelPath(packID string) string {
	return filepath.ToSlash(filepath.Join(rwfsPackSubdir, packID[:2], packID+".idx"))
}

func validateRWFSPackRelPath(rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, "..") || strings.Contains(rel, "\\") {
		return "", fmt.Errorf("invalid RWFS CAS pack rel_path %q", rel)
	}
	parts := strings.Split(rel, "/")
	if len(parts) != 3 || parts[0] != rwfsPackSubdir || len(parts[1]) != 2 || !strings.HasSuffix(parts[2], ".pack") {
		return "", fmt.Errorf("invalid RWFS CAS pack layout %q", rel)
	}
	id := strings.TrimSuffix(parts[2], ".pack")
	// The publisher writes UUIDs as 32 lowercase hex digits without dashes.
	if len(id) != 32 || !strings.HasPrefix(id, parts[1]) || strings.ToLower(id) != id {
		return "", fmt.Errorf("invalid RWFS CAS pack id in rel_path %q", rel)
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", fmt.Errorf("invalid RWFS CAS pack id %q", id)
	}
	return id, nil
}

func validateRWFSPackRef(ref CASPackRef) error {
	id, err := validateRWFSPackRelPath(ref.RelPath)
	if err != nil {
		return err
	}
	if id != ref.ID || ref.SizeBytes < packFileHeaderSize {
		return fmt.Errorf("invalid RWFS CAS pack reference %q (id %q, size %d)", ref.RelPath, ref.ID, ref.SizeBytes)
	}
	return nil
}

func validRWFSPage(size, offset uint64, length uint32, flags uint16) bool {
	return flags & ^pageFlagLZ4 == 0 && length > 0 && length <= casPageSize &&
		(flags&pageFlagLZ4 != 0 || length == casPageSize) &&
		offset >= packFileHeaderSize && offset <= size && uint64(length) <= size-offset
}

// Resolve all components beneath the tenant directory without following
// symlinks. A FIFO must not block the caller before the regular-file check.
func openRWFSPack(tenantRoot string, ref CASPackRef) (*os.File, error) {
	if err := validateRWFSPackRef(ref); err != nil {
		return nil, err
	}
	root, err := unix.Open(tenantRoot, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	fd, err := unix.Openat2(root, ref.RelPath, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(tenantRoot, ref.RelPath))
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() || uint64(fi.Size()) != ref.SizeBytes {
		f.Close()
		return nil, fmt.Errorf("RWFS CAS pack %s is not a regular file of size %d", ref.ID, ref.SizeBytes)
	}
	return f, nil
}

// WarmRWFSFromRefs loads RWFS pack .idx sidecars into cache for cross-node branch dedup.
func (c *TenantCASCache) WarmRWFSFromRefs(casPoolDir string, refs *CASRefs) {
	if c == nil || refs == nil || refs.RWFS == nil || refs.TenantHash == "" {
		return
	}
	st := c.tenant(refs.TenantHash)
	tenantRoot := tenantCASRoot(casPoolDir, refs.TenantHash)
	for _, pref := range refs.RWFS.Packs {
		if validateRWFSPackRef(pref) == nil {
			_ = c.warmPackIndex(st, tenantRoot, pref)
		}
	}
}

type rwfsPageRec struct {
	isZero     bool
	inherited  bool
	packID     string
	packOffset uint64
	storedLen  uint32
	flags      uint16
	hashLo     uint64
	hash       [sha256.Size]byte
	data       []byte // populated only for dirty non-zero pages needing CAS lookup/write
}

// loadParentFilestoreIndex parses a parent `filestore_index.bin` + `cas_refs.json`
// so unchanged inherited pages can be carried forward in O(1) without reading
// any remote pack data.
func loadParentFilestoreIndex(parentFilestoreDir, expectedTenantHash string) ([]rwfsPageRec, map[string]CASPackRef, error) {
	idxPath := filepath.Join(parentFilestoreDir, filestoreIndexFileName)
	file, err := openNoFollowReadOnly(idxPath)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(file)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) < pagesIndexHeaderSize || string(raw[0:8]) != pagesIndexMagic || binary.LittleEndian.Uint32(raw[8:12]) != pagesIndexVersion || binary.LittleEndian.Uint32(raw[12:]) != casPageSize {
		return nil, nil, fmt.Errorf("invalid parent %s", idxPath)
	}
	numPages := binary.LittleEndian.Uint64(raw[16:24])
	if numPages > uint64((len(raw)-pagesIndexHeaderSize)/pagesIndexEntrySize) ||
		pagesIndexHeaderSize+int(numPages)*pagesIndexEntrySize != len(raw) {
		return nil, nil, fmt.Errorf("truncated parent %s", idxPath)
	}
	refsPath := filepath.Join(filepath.Dir(parentFilestoreDir), casRefsFileName)
	var refs CASRefs
	if err := readCASJSON(refsPath, &refs); err != nil {
		return nil, nil, err
	}
	if refs.Version != 1 || refs.TenantHash != expectedTenantHash || refs.RWFS == nil {
		return nil, nil, fmt.Errorf("incompatible parent cas_refs.json in %s", refsPath)
	}
	packByID := make(map[string]CASPackRef, len(refs.RWFS.Packs))
	for _, p := range refs.RWFS.Packs {
		if err := validateRWFSPackRef(p); err != nil {
			return nil, nil, err
		}
		if _, exists := packByID[p.ID]; exists {
			return nil, nil, fmt.Errorf("duplicate RWFS CAS pack %q", p.ID)
		}
		packByID[p.ID] = p
	}
	out := make([]rwfsPageRec, numPages)
	for i := uint64(0); i < numPages; i++ {
		base := pagesIndexHeaderSize + int(i)*pagesIndexEntrySize
		pIdx := binary.LittleEndian.Uint16(raw[base : base+2])
		flags := binary.LittleEndian.Uint16(raw[base+2 : base+4])
		storedLen := binary.LittleEndian.Uint32(raw[base+4 : base+8])
		packOff := binary.LittleEndian.Uint64(raw[base+8 : base+16])
		hashLo := binary.LittleEndian.Uint64(raw[base+16 : base+24])
		if flags&pageFlagZero != 0 {
			if flags != pageFlagZero || pIdx != pageIndexPackNone || storedLen != 0 || packOff != 0 {
				return nil, nil, fmt.Errorf("invalid zero page %d in parent index", i)
			}
			out[i] = rwfsPageRec{isZero: true, inherited: true, flags: pageFlagZero}
			continue
		}
		if int(pIdx) >= len(refs.RWFS.Packs) {
			return nil, nil, fmt.Errorf("parent index page %d pack index %d out of range", i, pIdx)
		}
		if !validRWFSPage(refs.RWFS.Packs[pIdx].SizeBytes, packOff, storedLen, flags) {
			return nil, nil, fmt.Errorf("invalid page %d in parent index", i)
		}
		out[i] = rwfsPageRec{
			inherited:  true,
			packID:     refs.RWFS.Packs[pIdx].ID,
			packOffset: packOff,
			storedLen:  storedLen,
			flags:      flags,
			hashLo:     hashLo,
		}
	}
	return out, packByID, nil
}

// Prefer the committed CAS parent. If it has been removed, reconstruct from
// the immutable restore origin and the cumulative local ownership ranges.
func resolveFrozenParent(state, tenant string, layer *filestoreFrozenLayer) ([]rwfsPageRec, map[string]CASPackRef, *os.File, error) {
	var head struct{ Remote string }
	data, err := os.ReadFile(filepath.Join(state, "latest.json"))
	if err == nil {
		if err := json.Unmarshal(data, &head); err != nil {
			return nil, nil, nil, err
		}
		idx := filepath.Join(head.Remote, filestoreDirectoryName)
		if exists, err := fileExists(filepath.Join(idx, filestoreIndexFileName)); err != nil {
			return nil, nil, nil, err
		} else if exists {
			recs, packs, err := loadParentFilestoreIndex(idx, tenant)
			return recs, packs, nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil, err
	}
	origin, err := os.ReadFile(filepath.Join(state, "origin"))
	if err != nil {
		return nil, nil, nil, err
	}
	dir := string(origin)
	if !filepath.IsAbs(dir) {
		return nil, nil, nil, fmt.Errorf("invalid filestore origin %q", dir)
	}
	if exists, err := fileExists(filepath.Join(dir, filestoreIndexFileName)); err != nil {
		return nil, nil, nil, err
	} else if exists {
		recs, packs, err := loadParentFilestoreIndex(dir, tenant)
		return recs, packs, nil, err
	}
	base, err := os.Open(filepath.Join(dir, "filestore-0"))
	if err != nil {
		return nil, nil, nil, err
	}
	if err := validateLegacyBaseline(base, layer); err != nil {
		base.Close()
		return nil, nil, nil, err
	}
	return nil, nil, base, nil
}

func validateLegacyBaseline(f *os.File, layer *filestoreFrozenLayer) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if st.Ino != layer.BaseInode || st.Size != layer.BaseSize || st.Size%casPageSize != 0 {
		return fmt.Errorf("legacy filestore identity differs from frozen baseline")
	}
	h := sha256.New()
	var buf [casPageSize]byte
	for _, off := range []int64{0, st.Size - casPageSize} {
		if st.Size == 0 {
			break
		}
		if _, err := f.ReadAt(buf[:], off); err != nil {
			return err
		}
		h.Write(buf[:])
		if st.Size == casPageSize {
			break
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != layer.BaseFingerprint {
		return fmt.Errorf("legacy filestore fingerprint differs from frozen baseline")
	}
	return nil
}

// collectSparseDataPages enumerates non-hole 4 KiB page indices in f using SEEK_DATA/SEEK_HOLE.
func collectSparseDataPages(f *os.File, fileSize int64) ([]uint64, error) {
	if fileSize <= 0 {
		return nil, nil
	}
	fd := int(f.Fd())
	var pages []uint64
	off := int64(0)
	for off < fileSize {
		dataOff, err := unix.Seek(fd, off, unix.SEEK_DATA)
		if err != nil {
			if errors.Is(err, unix.ENXIO) {
				break // rest of file is a hole
			}
			// Filesystem does not support SEEK_DATA: scan all pages conservatively.
			total := uint64(fileSize) / casPageSize
			all := make([]uint64, total)
			for i := uint64(0); i < total; i++ {
				all[i] = i
			}
			return all, nil
		}
		holeOff, err := unix.Seek(fd, dataOff, unix.SEEK_HOLE)
		if err != nil || holeOff > fileSize {
			holeOff = fileSize
		}
		startPage := uint64(dataOff) / casPageSize
		endPage := (uint64(holeOff) + casPageSize - 1) / casPageSize
		maxPage := uint64(fileSize) / casPageSize
		if endPage > maxPage {
			endPage = maxPage
		}
		for p := startPage; p < endPage; p++ {
			pages = append(pages, p)
		}
		off = holeOff
	}
	return pages, nil
}

// PublishFilestoreCAS publishes a frozen RWFS filestore snapshot into immutable
// tenant-scoped CAS packs (`tenants/<tenant_hash>/rwfs_packs/<ab>/<id>.{pack,idx}`),
// writes `<outputDir>/filestores/filestore_index.bin` + `filestores.json`, and
// merges the `rwfs` reference section into `<outputDir>/cas_refs.json`.
//
// Crucially, it NEVER mutates any existing file or executes `copy_file_range` on
// shared storage — completely eliminating JuiceFS 64 MiB chunk compaction write amplification.
func PublishFilestoreCAS(
	cache *TenantCASCache,
	casPoolDir, tenantID, sessionID, stateDir, frozenDir, outputDir, compression string,
	maxPacks int,
) (*CASMemoryRefs, error) {
	if casPoolDir == "" || !filepath.IsAbs(casPoolDir) {
		return nil, fmt.Errorf("cas_pool_dir must be an absolute path, got %q", casPoolDir)
	}
	if maxPacks <= 0 {
		maxPacks = defaultMaxPacksPerSnapshot
	}
	useLZ4 := compression != "none"

	sidecarRaw, err := os.ReadFile(filepath.Join(frozenDir, filestoreManifestName))
	if err != nil {
		return nil, fmt.Errorf("read frozen filestores.json: %w", err)
	}
	var sidecar filestoreSidecarDoc
	if err := json.Unmarshal(sidecarRaw, &sidecar); err != nil {
		return nil, fmt.Errorf("parse frozen filestores.json: %w", err)
	}
	if len(sidecar.Filestores) != 1 || sidecar.Filestores[0].File != "filestore-0" {
		return nil, fmt.Errorf("cas-indexed RWFS requires a single root filestore-0, got %d entries", len(sidecar.Filestores))
	}
	entry := sidecar.Filestores[0]
	if entry.SizeBytes%casPageSize != 0 {
		return nil, fmt.Errorf("frozen filestore size %d is not %d-byte aligned", entry.SizeBytes, casPageSize)
	}
	numPages := int(entry.SizeBytes / casPageSize)
	tenantHash, err := TenantHash(tenantID)
	if err != nil {
		return nil, err
	}
	tenantRoot := tenantCASRoot(casPoolDir, tenantHash)
	st := cache.tenant(tenantHash)

	// A frozen lazy inode contains only locally owned pages. A missing CAS index
	// does not turn the remaining holes into logical zeroes.
	var parentRecs []rwfsPageRec
	var parentPacks map[string]CASPackRef
	var legacy *os.File
	if entry.Delta != nil && entry.Delta.Frozen != nil {
		parentRecs, parentPacks, legacy, err = resolveFrozenParent(stateDir, tenantHash, entry.Delta.Frozen)
		if err != nil {
			return nil, fmt.Errorf("resolve frozen parent: %w", err)
		}
		if legacy != nil {
			defer legacy.Close()
		}
	}
	records := make([]rwfsPageRec, numPages)
	for i := range records {
		records[i] = rwfsPageRec{isZero: true, flags: pageFlagZero}
	}

	frozenFile, err := os.Open(filepath.Join(frozenDir, "filestore-0"))
	if err != nil {
		return nil, fmt.Errorf("open frozen filestore-0: %w", err)
	}
	defer frozenFile.Close()

	readPages := func(src *os.File, pages []uint64) error {
		var buf [casPageSize]byte
		for _, p := range pages {
			if _, err := src.ReadAt(buf[:], int64(p)*casPageSize); err != nil {
				return fmt.Errorf("read filestore page %d: %w", p, err)
			}
			if bytes.Equal(buf[:], zeroCASPage[:]) {
				records[p] = rwfsPageRec{isZero: true, flags: pageFlagZero}
				continue
			}
			h := sha256.Sum256(buf[:])
			records[p] = rwfsPageRec{hash: h, hashLo: binary.LittleEndian.Uint64(h[:8]), data: bytes.Clone(buf[:])}
		}
		return nil
	}
	if parentRecs != nil {
		copy(records, parentRecs)
	}
	var localPages []uint64
	if entry.Delta != nil && entry.Delta.Frozen != nil {
		layer := entry.Delta.Frozen
		if legacy != nil {
			inherited, err := collectSparseDataPages(legacy, min(layer.BaseSize, int64(entry.SizeBytes)))
			if err != nil {
				return nil, err
			}
			if err := readPages(legacy, inherited); err != nil {
				return nil, err
			}
		}
		for _, r := range layer.LocalRanges {
			if r.Offset < 0 || r.Length <= 0 || r.Offset%casPageSize != 0 || r.Length%casPageSize != 0 || r.Offset > int64(entry.SizeBytes)-r.Length {
				return nil, fmt.Errorf("invalid frozen local range %+v", r)
			}
			for off := r.Offset; off < r.Offset+r.Length; off += casPageSize {
				localPages = append(localPages, uint64(off/casPageSize))
			}
		}
	} else {
		localPages, err = collectSparseDataPages(frozenFile, int64(entry.SizeBytes))
		if err != nil {
			return nil, err
		}
	}
	if err := readPages(frozenFile, localPages); err != nil {
		return nil, err
	}

	// Resolve dirty non-zero pages against tenant RWFS CAS cache and count pack usage.
	packUseCounts := make(map[string]uint64)
	packMetaSnap := make(map[string]CASPackRef)
	packExists := make(map[string]bool)
	for id, ref := range parentPacks {
		packMetaSnap[id] = ref
	}

	st.mu.RLock()
	for i := range records {
		rec := &records[i]
		if rec.isZero {
			continue
		}
		if rec.inherited {
			packUseCounts[rec.packID]++
			if _, ok := packMetaSnap[rec.packID]; !ok {
				if meta, hasMeta := st.packs[rec.packID]; hasMeta {
					packMetaSnap[rec.packID] = meta.ref
				}
			}
			continue
		}
		loc, ok := st.pages[rec.hash]
		if !ok {
			continue
		}
		meta, hasMeta := st.packs[loc.packID]
		if !hasMeta || !validRWFSPage(meta.ref.SizeBytes, loc.packOffset, loc.storedLen, loc.flags) {
			continue
		}
		exists, checked := packExists[loc.packID]
		if !checked {
			pack, err := openRWFSPack(tenantRoot, meta.ref)
			exists = err == nil
			if exists {
				pack.Close()
			}
			packExists[loc.packID] = exists
		}
		if !exists {
			continue
		}
		rec.inherited = true // mark as resolved to an existing pack
		rec.packID = loc.packID
		rec.packOffset = loc.packOffset
		rec.storedLen = loc.storedLen
		rec.flags = loc.flags
		rec.data = nil
		packUseCounts[loc.packID]++
		packMetaSnap[loc.packID] = meta.ref
	}
	st.mu.RUnlock()

	// Enforce Pack Fan-out Bound (<= maxPacks) & low-utilization (<30%) compaction.
	type packRank struct {
		id         string
		used       uint64
		entryCount uint64
		ratio      float64
	}
	ranks := make([]packRank, 0, len(packUseCounts))
	for id, used := range packUseCounts {
		ec := packMetaSnap[id].EntryCount
		if ec == 0 {
			ec = used
		}
		ranks = append(ranks, packRank{
			id:         id,
			used:       used,
			entryCount: ec,
			ratio:      float64(used) / float64(ec),
		})
	}
	sort.Slice(ranks, func(i, j int) bool {
		if ranks[i].used != ranks[j].used {
			return ranks[i].used > ranks[j].used
		}
		return ranks[i].id < ranks[j].id
	})

	hasNewPages := false
	for i := range records {
		if !records[i].isZero && !records[i].inherited {
			hasNewPages = true
			break
		}
	}
	budget := maxPacks
	if hasNewPages || len(ranks) > maxPacks {
		budget = maxPacks - 1
	}
	keptPacks := make(map[string]bool, len(ranks))
	for idx, rk := range ranks {
		if idx < budget && (rk.ratio >= defaultMinPackLiveRatio || len(ranks) <= 2) {
			keptPacks[rk.id] = true
		}
	}

	// If any existing pack is evicted for compaction, materialize its pages from its immutable pack file!
	evictedPackFiles := make(map[string]*os.File)
	defer func() {
		for _, f := range evictedPackFiles {
			_ = f.Close()
		}
	}()
	for i := range records {
		rec := &records[i]
		if rec.isZero || !rec.inherited || keptPacks[rec.packID] {
			continue
		}
		pf, ok := evictedPackFiles[rec.packID]
		if !ok {
			meta := packMetaSnap[rec.packID]
			opened, openErr := openRWFSPack(tenantRoot, meta)
			if openErr != nil {
				return nil, fmt.Errorf("open evicted RWFS CAS pack %s: %w", rec.packID, openErr)
			}
			evictedPackFiles[rec.packID] = opened
			pf = opened
		}
		rawPage := make([]byte, casPageSize)
		if rec.flags&pageFlagLZ4 != 0 {
			comp := make([]byte, rec.storedLen)
			if _, err := pf.ReadAt(comp, int64(rec.packOffset)); err != nil {
				return nil, fmt.Errorf("compact read lz4 rwfs pack %s: %w", rec.packID, err)
			}
			n, err := decompressLZ4Block(rawPage, comp)
			if err != nil || n != casPageSize {
				return nil, fmt.Errorf("compact lz4 decompress rwfs pack %s: n=%d err=%w", rec.packID, n, err)
			}
		} else {
			if _, err := pf.ReadAt(rawPage, int64(rec.packOffset)); err != nil {
				return nil, fmt.Errorf("compact read raw rwfs pack %s: %w", rec.packID, err)
			}
		}
		h := sha256.Sum256(rawPage)
		if binary.LittleEndian.Uint64(h[:8]) != rec.hashLo {
			return nil, fmt.Errorf("compacted RWFS page %d hash mismatch in pack %s", i, rec.packID)
		}
		rec.inherited = false
		rec.packID = ""
		rec.hash = h
		rec.hashLo = binary.LittleEndian.Uint64(h[:8])
		rec.data = rawPage
	}

	// Deduplicate and write all new/compacted unique pages into ONE immutable pack + .idx.
	type newEntry struct {
		hash       [sha256.Size]byte
		payload    []byte
		flags      uint16
		packOffset uint64
		storedLen  uint32
	}
	newByHash := make(map[[sha256.Size]byte]int)
	var newEntries []newEntry
	var zeroBytes, reusedBytes, newBytes, storedNewBytes uint64

	lz4Scratch := make([]byte, casPageSize)
	for i := range records {
		rec := &records[i]
		if rec.isZero {
			zeroBytes += casPageSize
			continue
		}
		if rec.inherited {
			reusedBytes += casPageSize
			continue
		}
		newBytes += casPageSize
		if _, dup := newByHash[rec.hash]; dup {
			continue
		}
		var flags uint16
		payload := rec.data
		if useLZ4 {
			if n, ok := compressLZ4Block(lz4Scratch, rec.data); ok && n < casPageSize {
				payload = make([]byte, n)
				copy(payload, lz4Scratch[:n])
				flags = pageFlagLZ4
			}
		}
		newByHash[rec.hash] = len(newEntries)
		newEntries = append(newEntries, newEntry{
			hash:      rec.hash,
			payload:   payload,
			flags:     flags,
			storedLen: uint32(len(payload)),
		})
	}

	var newPackRef *CASPackRef
	if len(newEntries) > 0 {
		packID := strings.ReplaceAll(uuid.NewString(), "-", "")
		relPath := rwfsPackRelPath(packID)
		packPath := filepath.Join(tenantRoot, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(packPath), 0700); err != nil {
			return nil, fmt.Errorf("mkdir rwfs CAS pack dir: %w", err)
		}
		totalPayload := uint64(0)
		for i := range newEntries {
			newEntries[i].packOffset = uint64(packFileHeaderSize) + totalPayload
			totalPayload += uint64(newEntries[i].storedLen)
		}
		packBytes := make([]byte, packFileHeaderSize+int(totalPayload))
		copy(packBytes[0:8], packFileMagic)
		binary.LittleEndian.PutUint32(packBytes[8:12], packFileVersion)
		binary.LittleEndian.PutUint32(packBytes[12:16], casPageSize)
		binary.LittleEndian.PutUint64(packBytes[16:24], uint64(len(newEntries)))
		for i := range newEntries {
			copy(packBytes[newEntries[i].packOffset:], newEntries[i].payload)
		}
		packSum := sha256.Sum256(packBytes)
		if err := writeAtomicFile(packPath, packBytes, 0400); err != nil {
			return nil, fmt.Errorf("write rwfs CAS pack %s: %w", packPath, err)
		}
		if err := fsyncDir(filepath.Dir(packPath)); err != nil {
			return nil, fmt.Errorf("fsync rwfs CAS pack dir: %w", err)
		}
		idxSidecar := make([]byte, packIndexHeaderSize+len(newEntries)*packIndexEntrySize)
		copy(idxSidecar[0:8], packIndexMagic)
		binary.LittleEndian.PutUint32(idxSidecar[8:12], packIndexVersion)
		binary.LittleEndian.PutUint32(idxSidecar[12:16], uint32(len(newEntries)))
		for i, ne := range newEntries {
			base := packIndexHeaderSize + i*packIndexEntrySize
			copy(idxSidecar[base:base+32], ne.hash[:])
			binary.LittleEndian.PutUint64(idxSidecar[base+32:base+40], ne.packOffset)
			binary.LittleEndian.PutUint32(idxSidecar[base+40:base+44], ne.storedLen)
			binary.LittleEndian.PutUint16(idxSidecar[base+44:base+46], ne.flags)
		}
		idxSidecarPath := filepath.Join(tenantRoot, filepath.FromSlash(rwfsPackIdxRelPath(packID)))
		if err := writeAtomicFile(idxSidecarPath, idxSidecar, 0400); err != nil {
			return nil, fmt.Errorf("write rwfs CAS pack idx: %w", err)
		}
		if err := updateTenantLease(tenantRoot, sessionID, packID); err != nil {
			return nil, fmt.Errorf("update tenant CAS lease for rwfs: %w", err)
		}
		storedNewBytes = uint64(len(packBytes))
		newPackRef = &CASPackRef{
			ID:         packID,
			RelPath:    relPath,
			SHA256:     hex.EncodeToString(packSum[:]),
			SizeBytes:  uint64(len(packBytes)),
			EntryCount: uint64(len(newEntries)),
		}
		for i := range records {
			rec := &records[i]
			if rec.isZero || rec.inherited {
				continue
			}
			ne := newEntries[newByHash[rec.hash]]
			rec.packID = packID
			rec.packOffset = ne.packOffset
			rec.storedLen = ne.storedLen
			rec.flags = ne.flags
			rec.data = nil
		}
	}

	// Build compact pack table + filestore_index.bin (`AKPGIDX1`).
	packIDToIdx := make(map[string]uint16)
	var packTable []CASPackRef
	for _, rank := range ranks {
		id := rank.id
		if !keptPacks[id] {
			continue
		}
		packIDToIdx[id] = uint16(len(packTable))
		packTable = append(packTable, packMetaSnap[id])
	}
	if newPackRef != nil {
		packIDToIdx[newPackRef.ID] = uint16(len(packTable))
		packTable = append(packTable, *newPackRef)
	}

	idxBytes := make([]byte, pagesIndexHeaderSize+numPages*pagesIndexEntrySize)
	copy(idxBytes[0:8], pagesIndexMagic)
	binary.LittleEndian.PutUint32(idxBytes[8:12], pagesIndexVersion)
	binary.LittleEndian.PutUint32(idxBytes[12:16], casPageSize)
	binary.LittleEndian.PutUint64(idxBytes[16:24], uint64(numPages))
	var hasLZ4 uint32
	for i := range records {
		base := pagesIndexHeaderSize + i*pagesIndexEntrySize
		rec := &records[i]
		if rec.isZero {
			binary.LittleEndian.PutUint16(idxBytes[base:base+2], pageIndexPackNone)
			binary.LittleEndian.PutUint16(idxBytes[base+2:base+4], pageFlagZero)
			continue
		}
		if rec.flags&pageFlagLZ4 != 0 {
			hasLZ4 = 1
		}
		pIdx := packIDToIdx[rec.packID]
		binary.LittleEndian.PutUint16(idxBytes[base:base+2], pIdx)
		binary.LittleEndian.PutUint16(idxBytes[base+2:base+4], rec.flags)
		binary.LittleEndian.PutUint32(idxBytes[base+4:base+8], rec.storedLen)
		binary.LittleEndian.PutUint64(idxBytes[base+8:base+16], rec.packOffset)
		binary.LittleEndian.PutUint64(idxBytes[base+16:base+24], rec.hashLo)
	}
	binary.LittleEndian.PutUint32(idxBytes[24:28], hasLZ4)

	outFSDir := filepath.Join(outputDir, filestoreDirectoryName)
	if err := os.MkdirAll(outFSDir, 0700); err != nil {
		return nil, fmt.Errorf("mkdir output filestores dir: %w", err)
	}
	if err := writeAtomicFile(filepath.Join(outFSDir, filestoreIndexFileName), idxBytes, 0600); err != nil {
		return nil, fmt.Errorf("write %s: %w", filestoreIndexFileName, err)
	}
	outManifest := filestoreSidecarDoc{
		Filestores: []filestoreSidecarEntry{{
			File:              filestoreIndexFileName,
			Format:            "cas-indexed",
			ResourceContainer: entry.ResourceContainer,
			ResourcePath:      entry.ResourcePath,
			SizeBytes:         entry.SizeBytes,
			ChunkCount:        entry.ChunkCount,
			Fingerprint:       entry.Fingerprint,
		}},
	}
	manifestBytes, err := json.Marshal(outManifest)
	if err != nil {
		return nil, err
	}
	if err := writeAtomicFile(filepath.Join(outFSDir, filestoreManifestName), append(manifestBytes, '\n'), 0600); err != nil {
		return nil, fmt.Errorf("write output filestores.json: %w", err)
	}
	if err := fsyncDir(outFSDir); err != nil {
		return nil, fmt.Errorf("fsync output filestores dir: %w", err)
	}

	rwfsRefs := &CASMemoryRefs{
		LogicalBytes:   entry.SizeBytes,
		ZeroBytes:      zeroBytes,
		ReusedBytes:    reusedBytes,
		NewUniqueBytes: newBytes,
		StoredNewBytes: storedNewBytes,
		Packs:          packTable,
	}
	if _, err := mergeAndWriteCASRefs(outputDir, tenantHash, nil, rwfsRefs); err != nil {
		return nil, err
	}
	if err := fsyncDir(outputDir); err != nil {
		return nil, fmt.Errorf("fsync output dir: %w", err)
	}

	// Commit new pack entries into local tenant RWFS cache after durability barrier.
	if newPackRef != nil {
		st.mu.Lock()
		st.packs[newPackRef.ID] = casPackMeta{ref: *newPackRef}
		for _, ne := range newEntries {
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

	return rwfsRefs, nil
}

// isFilestoreCASCheckpoint reports whether checkpointDir contains a `cas-indexed`
// RWFS artifact (`filestores/filestore_index.bin`).
func isFilestoreCASCheckpoint(checkpointDir string) (bool, error) {
	idxPath := filepath.Join(checkpointDir, filestoreDirectoryName, filestoreIndexFileName)
	fi, err := os.Lstat(idxPath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%s must be a regular file", idxPath)
	}
	return true, nil
}

// OpenFilestoreCASRestoreFiles opens `filestores/filestore_index.bin` and its
// immutable tenant RWFS CAS pack FDs read-only, enforcing strict tenant isolation
// and warming the local RWFS CAS cache from `.idx` sidecars.
func OpenFilestoreCASRestoreFiles(
	cache *TenantCASCache,
	casPoolDir, tenantID, checkpointDir string,
) (bool, *os.File, []*os.File, error) {
	isCAS, err := isFilestoreCASCheckpoint(checkpointDir)
	if err != nil || !isCAS {
		return false, nil, nil, err
	}
	if casPoolDir == "" || !filepath.IsAbs(casPoolDir) {
		return false, nil, nil, fmt.Errorf("cas-indexed RWFS restore requires an absolute cas_pool_dir")
	}
	refsPath := filepath.Join(checkpointDir, casRefsFileName)
	var refs CASRefs
	if err := readCASJSON(refsPath, &refs); err != nil {
		return false, nil, nil, fmt.Errorf("parse %s: %w", refsPath, err)
	}
	if refs.Version != 1 || refs.RWFS == nil {
		return false, nil, nil, fmt.Errorf("invalid or missing rwfs section in %s", refsPath)
	}
	wantTenant, err := TenantHash(tenantID)
	if err != nil {
		return false, nil, nil, err
	}
	if refs.TenantHash != wantTenant {
		return false, nil, nil, fmt.Errorf("tenant mismatch on RWFS CAS restore: snapshot belongs to another tenant")
	}

	idxPath := filepath.Join(checkpointDir, filestoreDirectoryName, filestoreIndexFileName)
	idxFile, err := openNoFollowReadOnly(idxPath)
	if err != nil {
		return false, nil, nil, fmt.Errorf("open %s: %w", idxPath, err)
	}
	tenantRoot := tenantCASRoot(casPoolDir, wantTenant)
	packFiles := make([]*os.File, 0, len(refs.RWFS.Packs))
	closeAll := func() {
		_ = idxFile.Close()
		for _, pf := range packFiles {
			_ = pf.Close()
		}
	}
	for _, pref := range refs.RWFS.Packs {
		pf, err := openRWFSPack(tenantRoot, pref)
		if err != nil {
			closeAll()
			return false, nil, nil, fmt.Errorf("open RWFS CAS pack %s: %w", pref.ID, err)
		}
		packFiles = append(packFiles, pf)
	}
	cache.WarmRWFSFromRefs(casPoolDir, &refs)
	return true, idxFile, packFiles, nil
}
