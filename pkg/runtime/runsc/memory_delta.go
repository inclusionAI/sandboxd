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
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
)

const memoryDeltaName = "memory-delta.json"

type memoryParent struct {
	dir  string
	refs *CASMemoryRefs
}

type inheritedPages struct {
	Output uint64 `json:"out_logical_off"`
	Parent uint64 `json:"parent_pages_off"`
	Length uint64 `json:"length"`
}

type memoryDelta struct {
	Generation   string           `json:"generation"`
	Parent       string           `json:"parent"`
	LogicalBytes uint64           `json:"main_logical_bytes"`
	Inherited    []inheritedPages `json:"inherited"`
}

func readMemoryRefs(dir, tenant string) (*CASMemoryRefs, error) {
	b, err := os.ReadFile(filepath.Join(dir, casRefsFileName))
	if err != nil {
		return nil, err
	}
	var refs CASRefs
	if err = json.Unmarshal(b, &refs); err != nil {
		return nil, err
	}
	h, err := TenantHash(tenant)
	if err != nil {
		return nil, err
	}
	if refs.Version != 1 || refs.TenantHash != h {
		return nil, fmt.Errorf("invalid memory parent version or tenant")
	}
	return refs.Memory, nil
}

func memoryParentDir(state string) (string, error) {
	var dir string
	b, err := os.ReadFile(filepath.Join(state, "latest.json"))
	if err == nil {
		var head struct{ Remote string }
		if err = json.Unmarshal(b, &head); err != nil {
			return "", err
		}
		dir = head.Remote
	} else if errors.Is(err, os.ErrNotExist) {
		b, err = os.ReadFile(filepath.Join(state, "origin"))
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		dir = filepath.Dir(string(b))
	} else {
		return "", err
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("invalid memory origin")
	}
	return dir, nil
}

// The optional memory receipt distinguishes a composed pages.img from legacy
// (also complete) images for which runsc has no reusable tracking epoch.
type completeMemoryReceipt struct {
	Generation string `json:"generation"`
	Memory     *struct {
		MainBytes      int64 `json:"mainBytes"`
		CapturedBytes  int64 `json:"capturedBytes"`
		InheritedBytes int64 `json:"inheritedBytes"`
	} `json:"memory"`
}

func readCompleteMemoryReceipt(root *os.Root) (completeMemoryReceipt, error) {
	var r completeMemoryReceipt
	b, err := root.ReadFile("incremental.json")
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	err = json.Unmarshal(b, &r)
	return r, err
}

func (r completeMemoryReceipt) validatePages(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	m := r.Memory
	if !st.Mode().IsRegular() || r.Generation == "" ||
		m.MainBytes < 0 || m.MainBytes > st.Size() ||
		m.InheritedBytes < 0 || m.InheritedBytes > m.MainBytes ||
		m.CapturedBytes != st.Size()-m.InheritedBytes {
		return fmt.Errorf("invalid complete memory receipt for %s", f.Name())
	}
	return nil
}

func openCompleteMemoryParent(dir string) (completeMemoryReceipt, *os.File, error) {
	var r completeMemoryReceipt
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil, nil
	}
	if err != nil {
		return r, nil, err
	}
	defer root.Close()
	r, err = readCompleteMemoryReceipt(root)
	if err != nil || r.Memory == nil {
		return r, nil, err
	}
	f, err := root.Open(checkpointPagesName)
	if errors.Is(err, os.ErrNotExist) {
		// Deletion raced parent selection. Ask runsc for a full capture.
		return completeMemoryReceipt{}, nil, nil
	}
	if err != nil {
		return r, nil, err
	}
	if err := r.validatePages(f); err != nil {
		f.Close()
		return r, nil, err
	}
	return r, f, nil
}

func (c *Client) resolveMemoryParent(dir, tenant string) (memoryParent, error) {
	refs, err := readMemoryRefs(dir, tenant)
	if errors.Is(err, os.ErrNotExist) {
		return memoryParent{}, nil
	}
	if err != nil {
		return memoryParent{}, err
	}
	maxPacks := c.Options.MaxPacksPerSnapshot
	if maxPacks <= 0 {
		maxPacks = defaultMaxPacksPerSnapshot
	}
	// Reserve one pack for the captured stream. At the configured limit,
	// capture a full generation and let the existing publisher compact.
	if refs == nil || refs.Generation == "" || len(refs.Packs) >= maxPacks {
		return memoryParent{}, nil
	}
	return memoryParent{dir, refs}, nil
}

func readMemoryIndex(file io.Reader, refs *CASMemoryRefs) ([]byte, error) {
	idx, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	if len(idx) < pagesIndexHeaderSize || string(idx[:8]) != pagesIndexMagic || binary.LittleEndian.Uint32(idx[8:]) != pagesIndexVersion || binary.LittleEndian.Uint32(idx[12:]) != casPageSize {
		return nil, fmt.Errorf("invalid memory page index")
	}
	n := binary.LittleEndian.Uint64(idx[16:])
	if n > uint64((len(idx)-pagesIndexHeaderSize)/pagesIndexEntrySize) || pagesIndexHeaderSize+int(n)*pagesIndexEntrySize != len(idx) || refs.LogicalBytes != n*casPageSize {
		return nil, fmt.Errorf("memory parent index length mismatch")
	}
	return idx, nil
}

// composeMemoryIndex interleaves frozen new pages with immutable parent
// descriptors. A destination can be restored without replaying its ancestors.
func composeMemoryIndex(d memoryDelta, parent, hot []byte, prev *CASMemoryRefs, cur *CASMemoryRefs) ([]byte, error) {
	var inherited, end uint64
	for _, r := range d.Inherited {
		if prev == nil || r.Length == 0 || r.Length%casPageSize != 0 || r.Output%casPageSize != 0 || r.Parent%casPageSize != 0 || r.Output < end || r.Output > d.LogicalBytes || r.Length > d.LogicalBytes-r.Output || r.Parent > prev.LogicalBytes || r.Length > prev.LogicalBytes-r.Parent {
			return nil, fmt.Errorf("invalid inherited memory range %+v", r)
		}
		end = r.Output + r.Length
		inherited += r.Length
	}
	if d.LogicalBytes%casPageSize != 0 || cur.LogicalBytes > math.MaxUint64-inherited || d.LogicalBytes > cur.LogicalBytes+inherited {
		return nil, fmt.Errorf("invalid captured memory length")
	}
	n := (cur.LogicalBytes + inherited) / casPageSize
	if n > uint64((math.MaxInt-pagesIndexHeaderSize)/pagesIndexEntrySize) {
		return nil, fmt.Errorf("memory page index too large")
	}
	out := make([]byte, pagesIndexHeaderSize+int(n)*pagesIndexEntrySize)
	copy(out, hot[:pagesIndexHeaderSize])
	binary.LittleEndian.PutUint64(out[16:], n)
	if len(parent) > 0 {
		binary.LittleEndian.PutUint32(out[24:], binary.LittleEndian.Uint32(out[24:])|binary.LittleEndian.Uint32(parent[24:]))
	}
	packs := append([]CASPackRef(nil), cur.Packs...)
	remap := make(map[uint16]uint16)
	var hotPage uint64
	for i := uint64(0); i < n; i++ {
		off := i * casPageSize
		for len(d.Inherited) > 0 && off >= d.Inherited[0].Output+d.Inherited[0].Length {
			d.Inherited = d.Inherited[1:]
		}
		dst := out[pagesIndexHeaderSize+i*pagesIndexEntrySize:][:pagesIndexEntrySize]
		if len(d.Inherited) == 0 || off < d.Inherited[0].Output {
			copy(dst, hot[pagesIndexHeaderSize+hotPage*pagesIndexEntrySize:])
			hotPage++
			continue
		}
		r := d.Inherited[0]
		page := (r.Parent + off - r.Output) / casPageSize
		copy(dst, parent[pagesIndexHeaderSize+page*pagesIndexEntrySize:])
		if binary.LittleEndian.Uint16(dst[2:])&pageFlagZero != 0 {
			cur.ZeroBytes += casPageSize
			continue
		}
		old := binary.LittleEndian.Uint16(dst)
		if int(old) >= len(prev.Packs) {
			return nil, fmt.Errorf("invalid inherited pack number")
		}
		newID, ok := remap[old]
		if !ok {
			if len(packs) >= int(pageIndexPackNone) {
				return nil, fmt.Errorf("too many memory packs")
			}
			newID = uint16(len(packs))
			packs = append(packs, prev.Packs[old])
			remap[old] = newID
		}
		binary.LittleEndian.PutUint16(dst, newID)
		cur.ReusedBytes += casPageSize
	}
	cur.Packs = packs
	cur.InheritedBytes = inherited
	cur.CapturedBytes = cur.LogicalBytes
	cur.LogicalBytes += inherited
	return out, nil
}

func (c *Client) publishTrackedMemory(image, out, tenant, id string, parent memoryParent) (*CASRefs, error) {
	raw, err := os.ReadFile(filepath.Join(image, memoryDeltaName))
	if err != nil {
		return nil, err
	}
	var d memoryDelta
	if err = json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	if id == "" || d.Generation != id || (d.Parent != "" && (parent.refs == nil || parent.refs.Generation != d.Parent)) || (len(d.Inherited) > 0 && d.Parent == "") {
		return nil, fmt.Errorf("memory delta generation mismatch")
	}
	cache := c.casCache
	var idx []byte
	if len(d.Inherited) > 0 {
		// Validate the parent descriptors and backing pack sizes before commit.
		pf, packs, manifest, ok, err := OpenIndexedRestoreFiles(nil, parent.dir, c.Options.CASPoolDir, tenant)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("inherited memory requires an indexed parent")
		}
		defer pf.Close()
		closeFiles(packs)
		if manifest.Memory.Generation != d.Parent {
			return nil, fmt.Errorf("parent memory generation changed")
		}
		parent.refs = manifest.Memory
		idx, err = readMemoryIndex(pf, parent.refs)
		if err != nil {
			return nil, err
		}
		cache = newTenantCASCache(0)
	}
	refs, err := PublishMemoryPagesCAS(cache, c.Options.CASPoolDir, tenant, c.casSessionID, filepath.Join(image, checkpointPagesName), out, c.Options.MemoryCASCompression, c.Options.MaxPacksPerSnapshot)
	if err != nil {
		return nil, err
	}
	if len(d.Inherited) == 0 {
		if d.LogicalBytes%casPageSize != 0 || d.LogicalBytes > refs.Memory.LogicalBytes {
			return nil, fmt.Errorf("memory capture length mismatch")
		}
		refs.Memory.CapturedBytes = refs.Memory.LogicalBytes
	} else {
		f, err := openNoFollowReadOnly(filepath.Join(out, pagesIndexFileName))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		hot, err := readMemoryIndex(f, refs.Memory)
		if err != nil {
			return nil, err
		}
		full, err := composeMemoryIndex(d, idx, hot, parent.refs, refs.Memory)
		if err != nil {
			return nil, err
		}
		if err := writeAtomicFile(filepath.Join(out, pagesIndexFileName), full, 0600); err != nil {
			return nil, err
		}
	}
	refs.Memory.Generation = id
	return mergeAndWriteCASRefs(out, refs.TenantHash, refs.Memory, nil)
}
