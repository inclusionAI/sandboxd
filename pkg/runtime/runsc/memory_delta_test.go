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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMemoryDeltaIndexRanges(t *testing.T) {
	const page = casPageSize
	prev := &CASMemoryRefs{LogicalBytes: 3 * page, Packs: []CASPackRef{{ID: "old"}}}
	// Pack slots are local to an index; inherited entries must be rewritten
	// even when both the parent and the capture use slot zero.
	parent := make([]byte, pagesIndexHeaderSize+3*pagesIndexEntrySize)
	old := parent[pagesIndexHeaderSize:]
	binary.LittleEndian.PutUint64(old[pagesIndexEntrySize+8:], 19)
	binary.LittleEndian.PutUint16(old[2*pagesIndexEntrySize+2:], pageFlagZero)
	hot := make([]byte, pagesIndexHeaderSize+2*pagesIndexEntrySize)
	binary.LittleEndian.PutUint64(hot[pagesIndexHeaderSize+8:], 57)
	binary.LittleEndian.PutUint64(hot[pagesIndexHeaderSize+pagesIndexEntrySize+8:], 89)
	d := memoryDelta{LogicalBytes: 3 * page, Inherited: []inheritedPages{{0, page, page}, {2 * page, 2 * page, page}}}
	current := &CASMemoryRefs{LogicalBytes: 2 * page, Packs: []CASPackRef{{ID: "new"}}}
	data, err := composeMemoryIndex(d, parent, hot, prev, current)
	require.NoError(t, err)
	entries := data[pagesIndexHeaderSize:]
	require.EqualValues(t, 1, binary.LittleEndian.Uint16(entries))
	require.EqualValues(t, 19, binary.LittleEndian.Uint64(entries[8:]))
	require.EqualValues(t, 57, binary.LittleEndian.Uint64(entries[pagesIndexEntrySize+8:]))
	require.EqualValues(t, pageFlagZero, binary.LittleEndian.Uint16(entries[2*pagesIndexEntrySize+2:]))
	require.EqualValues(t, 89, binary.LittleEndian.Uint64(entries[3*pagesIndexEntrySize+8:])) // private MF trailer
	require.EqualValues(t, 4*page, current.LogicalBytes)
	require.EqualValues(t, 2*page, current.InheritedBytes)
	for _, ranges := range [][]inheritedPages{{{0, 0, 0}}, {{0, 3 * page, page}}, {{1, 0, page}}, {{0, 0, 2 * page}, {page, 0, page}}} {
		_, err := composeMemoryIndex(memoryDelta{LogicalBytes: 3 * page, Inherited: ranges}, parent, hot, prev, &CASMemoryRefs{LogicalBytes: 2 * page})
		require.Error(t, err)
	}
}

func TestMemoryDeltaRejectUnpublishedRestore(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{memoryDeltaName, checkpointImageName, checkpointPagesName, checkpointPagesMetadataName} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0600))
	}
	c := NewClient("runsc", dir)
	_, _, _, err := c.openRestoreFilesForTenant(filepath.Join(dir, checkpointImageName), "test")
	require.ErrorContains(t, err, "unpublished memory delta")
}
