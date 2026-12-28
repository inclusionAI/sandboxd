// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAutomaticCheckpointFiles(t *testing.T) {
	base, pins := t.TempDir(), t.TempDir()
	dir := filepath.Join(base, "runsc")
	require.NoError(t, os.Mkdir(dir, 0700))
	img := filepath.Join(base, checkpointImageName)
	names := []string{"manifest.json", checkpointImageName, checkpointPagesMetadataName, checkpointPagesName, "filestore-0", "filestore-1"}
	for _, name := range names {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(name), 0600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"version":2,"generation":"G0","pages_bytes":9,"filestores":[{"file":"filestore-0","size_bytes":11},{"file":"filestore-1","size_bytes":11}]}`), 0600))
	in, err := prepareAutomaticImage(img)
	require.NoError(t, err)
	defer in.close()
	require.NoError(t, in.retain(pins))
	files := in.files
	require.Len(t, files, len(names))
	for i, file := range files {
		require.Equal(t, names[i], file.Name())
	}
	for _, name := range names[3:] {
		require.NoError(t, os.Remove(filepath.Join(dir, name)))
		got, err := os.ReadFile(filepath.Join(pins, "origin", name))
		require.NoError(t, err)
		require.Equal(t, name, string(got))
	}
	require.NoError(t, os.Symlink(filepath.Join(dir, checkpointImageName), filepath.Join(dir, checkpointPagesName)))
	_, err = prepareAutomaticImage(img)
	require.Error(t, err)
	require.Error(t, validateExtraArgs([]string{"--checkpoint-mode=incremental"}))
}

func TestAutomaticStopPending(t *testing.T) {
	dir := t.TempDir()
	c := NewClientWithOptions("runsc", dir, Options{AutomaticCheckpoints: true})
	h := &Handler{runsc: c}
	require.NoError(t, os.WriteFile(c.stateFilePath("x"), []byte(`{"sandbox":{"controlSocketPath":"socket","checkpointRecovery":"`+dir+`"}}`), 0600))
	pending, err := h.CheckpointPending("x")
	require.NoError(t, err)
	require.False(t, pending)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "intent"), nil, 0600))
	pending, err = h.CheckpointPending("x")
	require.NoError(t, err)
	require.True(t, pending)
}

func TestLegacyGenerationsMustBeDrained(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, rejectLegacyGenerations(root))
	dir := filepath.Join(root, ".generations", "owner")
	require.NoError(t, os.MkdirAll(dir, 0700))
	path := filepath.Join(dir, "pending.json")
	require.NoError(t, os.WriteFile(path, []byte("pending"), 0600))
	require.ErrorContains(t, rejectLegacyGenerations(root), "drain")
	require.FileExists(t, path)
}

func TestAutomaticManifestMembers(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "runsc")
	require.NoError(t, os.Mkdir(dir, 0700))
	for _, name := range []string{checkpointImageName, checkpointPagesMetadataName, checkpointPagesName, "filestore-0"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0600))
	}
	write := func(stores []map[string]any) {
		t.Helper()
		require.NoError(t, writeRecord(filepath.Join(dir, "manifest.json"), map[string]any{"version": 2, "generation": "a", "pages_bytes": 0, "filestores": stores}))
	}
	img := filepath.Join(base, checkpointImageName)
	// A malicious or corrupt table cannot escape the pinned directory, omit
	// a declared member or substitute a symlink, including in O_PATH mode.
	first := map[string]any{"file": "filestore-0", "size_bytes": 0}
	second := map[string]any{"file": "filestore-1", "size_bytes": 0}
	for _, stores := range [][]map[string]any{
		{first, first}, {first, second}, {first, {"file": "../escape"}}, {{"file": "filestore-0", "size_bytes": 1}},
	} {
		write(stores)
		_, err := prepareAutomaticImage(img)
		require.Error(t, err)
	}
	write([]map[string]any{first, second})
	require.NoError(t, os.Symlink("filestore-0", filepath.Join(dir, "filestore-1")))
	for _, warm := range []bool{false, true} {
		_, err := openAutomaticImage(img, warm)
		require.Error(t, err)
	}
	var stores []map[string]any
	for i := 0; i < maxFileBackedTmpfsMounts+2; i++ {
		stores = append(stores, map[string]any{"file": fmt.Sprintf("filestore-%d", i)})
	}
	write(stores)
	_, err := prepareAutomaticImage(img)
	require.ErrorContains(t, err, "filestores-v2")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"version":1,"generation":"old","root":{"file":"filestore-0"}}`), 0600))
	_, err = prepareAutomaticImage(img)
	require.ErrorContains(t, err, "filestores-v2")
	write(nil)
	a, err := prepareAutomaticImage(img)
	require.NoError(t, err)
	defer a.close()
	require.Len(t, a.files, 4)
}
