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
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	_, err := c.openMemoryRestore(filepath.Join(dir, checkpointImageName), "test")
	require.ErrorContains(t, err, "unpublished memory delta")
}

func TestTrackedRestoreGenerationWireContract(t *testing.T) {
	root, out, pool := t.TempDir(), t.TempDir(), t.TempDir()
	image := filepath.Join(out, checkpointImageName)
	for _, file := range []string{image, filepath.Join(out, checkpointPagesMetadataName)} {
		require.NoError(t, os.WriteFile(file, nil, 0600))
	}
	pages := filepath.Join(root, "captured")
	data := make([]byte, casPageSize)
	data[0] = 1
	require.NoError(t, os.WriteFile(pages, data, 0600))
	c := NewClientWithOptions("runsc", root, Options{CASPoolDir: pool, LazyDemandOnly: true})
	refs, err := PublishMemoryPagesCAS(c.casCache, pool, "t", "s", pages, out, "none", 16)
	require.NoError(t, err)
	for _, generation := range []string{"", "generation-42"} {
		refs.Memory.Generation = generation
		_, err := mergeAndWriteCASRefs(out, refs.TenantHash, refs.Memory, nil)
		require.NoError(t, err)
		for _, tracked := range []bool{false, true} {
			c.Options.MemoryDirtyTracking = tracked
			opts, err := c.openMemoryRestore(image, "t")
			require.NoError(t, err)
			require.True(t, opts.Background)
			require.True(t, opts.IndexedPages)
			require.Equal(t, 1, opts.PagesPackCount)
			files := opts.filePayload()
			require.Len(t, files, 4)
			require.Equal(t, filepath.Join(out, pagesIndexFileName), files[2].Name())
			closeFiles(files)
			wire, err := json.Marshal(opts)
			require.NoError(t, err)
			var fields map[string]any
			require.NoError(t, json.Unmarshal(wire, &fields))
			if tracked && generation != "" {
				require.Equal(t, generation, fields["memory_generation"])
			} else {
				require.NotContains(t, fields, "memory_generation")
			}
		}
	}
}

func TestRestoreMapUnitValidation(t *testing.T) {
	for _, unit := range []uint64{0, 4096, 65536, 1 << 30} {
		require.NoError(t, validateCreateFlags(nil, unit))
	}
	for _, unit := range []uint64{2048, 12288, 1 << 31} {
		require.ErrorContains(t, validateCreateFlags(nil, unit), "restore_map_unit")
	}
	legacy := []string{"--restore-map-unit=8192"}
	require.NoError(t, validateCreateFlags(legacy, 0))
	require.ErrorContains(t, validateCreateFlags(legacy, 65536), "conflicts")
}

func TestTrackedCheckpointCLIContract(t *testing.T) {
	root := t.TempDir()
	binary, argv := filepath.Join(root, "runsc"), filepath.Join(root, "args")
	t.Setenv("RUNSC_ARGS", argv)
	const script = `#!/bin/sh
printf '%s\n' "$@" > "$RUNSC_ARGS"
case " $* " in *" checkpoint "*) exit 1 ;; esac
`
	require.NoError(t, os.WriteFile(binary, []byte(script), 0700))
	c := NewClientWithOptions(binary, root, Options{
		FilestoreDir: root, CASPoolDir: filepath.Join(root, "pool"), FilestoreFormat: "cas-indexed",
		MemoryCASMode: "tenant_cas", MemoryDirtyTracking: true, LazyDemandOnly: true, RestoreMapUnit: 65536, IncrementalFilestores: true,
	})
	ctx := withCheckpointTenant(t.Context(), "t")
	require.NoError(t, c.Create(ctx, StartArgs{ID: "src", BundleDir: root}))
	data, err := os.ReadFile(argv)
	require.NoError(t, err)
	create := strings.Fields(string(data))
	require.Contains(t, create[:slices.Index(create, "create")], "--restore-page-prefetch=none")
	require.Contains(t, create[:slices.Index(create, "create")], "--restore-map-unit=65536")

	state, parent := c.generationState("src"), t.TempDir()
	frozen := filepath.Join(state, "frozen-parent")
	require.NoError(t, os.Mkdir(frozen, 0700))
	tenant, err := TenantHash("t")
	require.NoError(t, err)
	_, err = mergeAndWriteCASRefs(parent, tenant, &CASMemoryRefs{Generation: "published-parent"}, nil)
	require.NoError(t, err)
	require.NoError(t, commitCASGeneration(state, frozen, parent))
	require.ErrorContains(t, c.Checkpoint(ctx, "src", t.TempDir(), false, true), "freeze incremental capture")
	data, err = os.ReadFile(argv)
	require.NoError(t, err)
	args := strings.Fields(string(data))
	command := slices.Index(args, "checkpoint")
	require.NotEqual(t, -1, command)
	require.Contains(t, args[:command], "--memory-dirty-tracking=write-protect")
	require.Contains(t, args[command+1:], "--memory-parent=published-parent")
	require.Contains(t, args[command+1:], "--compression=none")
	require.Regexp(t, `--memory-generation=[0-9a-f-]{36}(\s|$)`, string(data))
}
