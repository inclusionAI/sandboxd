// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRetainedSharedSourceDirectory(t *testing.T) {
	c := testCatalog(t)
	path := filepath.Join(c.roots.rw, "base")
	publishFixture(t, c, "src", path, "G0")
	in, err := prepareAutomaticImage(filepath.Join(path, checkpointImageName))
	require.NoError(t, err)
	defer in.close()
	require.NoError(t, c.acquire("child", in))
	var o owner
	require.NoError(t, readRecord(c.ownerPath("child"), &o))
	var p copyProvider
	defer p.close()
	require.NoError(t, c.candidates(o, &p))
	require.Len(t, p.files, 1)
	require.Len(t, p.Candidates, 2)
	require.Equal(t, p.Candidates[0].DirFD, p.Candidates[1].DirFD)
	require.NotEqual(t, p.Candidates[0].Role, p.Candidates[1].Role)
	o.Origin.Digest = "invalid"
	var bad copyProvider
	defer bad.close()
	require.Error(t, c.candidates(o, &bad))
}

func TestRetainedCandidatesAfterHeadAdvance(t *testing.T) {
	c := testCatalog(t)
	path := filepath.Join(c.roots.rw, "base")
	base := publishFixture(t, c, "src", path, "G0")
	in, err := prepareAutomaticImage(filepath.Join(path, checkpointImageName))
	require.NoError(t, err)
	defer in.close()
	require.NoError(t, c.acquire("child", in))
	require.NoError(t, os.RemoveAll(path))
	require.NoError(t, c.release("src"))
	head := publishFixture(t, c, "child", path, "G1")
	require.NoError(t, os.RemoveAll(path))
	var o owner
	require.NoError(t, readRecord(c.ownerPath("child"), &o))
	var p copyProvider
	defer p.close()
	require.NoError(t, c.candidates(o, &p))
	require.Len(t, p.files, 2)
	require.Equal(t, copyCandidate{checkpointPagesName, "G1", head.Digest, head.Pages, head.Pages, 3}, p.Candidates[0])
	require.Equal(t, copyCandidate{"filestore-0", "G0", base.Digest, *base.Root, *base.Root, 4}, p.Candidates[1])
	// Replacing an immutable member with a file of the same size must fail.
	file := filepath.Join(c.hidden(base.Slot), "runsc", "filestore-0")
	require.NoError(t, os.Remove(file))
	require.NoError(t, os.WriteFile(file, []byte("xx"), 0600))
	var bad copyProvider
	defer bad.close()
	require.Error(t, c.candidates(o, &bad))
}

func TestRetainedRecoveryFencesDelete(t *testing.T) {
	c := testCatalog(t)
	root, err := os.MkdirTemp("/dev/shm", "runtime-")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(root) })
	require.NoError(t, c.attach(root, root))
	client := Client{RootDir: root}
	dest := filepath.Join(c.roots.rw, "src")
	_ = publishFixture(t, c, "id", dest, "G0")
	require.NoError(t, os.RemoveAll(dest))
	require.NoError(t, os.WriteFile(client.stateFilePath("id"), []byte("{}"), 0600))
	require.NoError(t, c.beginDelete("id"))
	_, _, err = c.reserve("id", false)
	require.Error(t, err)
	restart := *c
	restart.node = ""
	require.NoError(t, restart.attach(root, root))
	require.FileExists(t, c.ownerPath("id"))
	require.NoError(t, os.Remove(client.stateFilePath("id")))
	require.NoError(t, restart.attach(root, root))
	require.NoFileExists(t, c.ownerPath("id"))
	n, err := c.collect()
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

func TestRetainedPaths(t *testing.T) {
	store := testCatalog(t)
	h := Handler{runsc: &Client{Options: Options{catalog: store}}}
	for _, path := range []string{store.roots.rw, store.control, store.store(), filepath.Join(store.store(), "reserved"), t.TempDir()} {
		require.Error(t, h.ValidateCheckpointOutput(path))
		_, err := h.RestoreSource(path)
		require.Error(t, err)
	}
	require.NoError(t, h.ValidateCheckpointOutput(filepath.Join(store.roots.rw, "output")))
	_, err := retainedMounts(store.roots.rw, store.roots.ro, store.control, []string{"--checkpoint-pin-dir=/tmp/pin"})
	require.Error(t, err)
	require.Error(t, validateExtraArgs([]string{"--copy-sources={}"}))
}

// A stopping CLI can finish the private rename and drop its intent before
// sandboxd receives success. GC and retries must not require a live Sentry.
func TestRetainedStoppedReplyLost(t *testing.T) {
	c := testCatalog(t)
	_, slot, err := c.reserve("stopped", true)
	require.NoError(t, err)
	writeCompletedFixture(t, c, slot, "G2")
	restarted := *c
	root := t.TempDir()
	// No executable is installed. Re-entering capture would fail this test.
	client := NewClientWithOptions(filepath.Join(root, "missing-runsc"), root, Options{AutomaticCheckpoints: true, catalog: &restarted})
	require.NoError(t, writeRecord(client.stateFilePath("stopped"), map[string]any{"sandbox": map[string]string{"controlSocketPath": "unused", "checkpointRecovery": filepath.Join(root, "finished")}}))
	require.ErrorContains(t, client.Delete(t.Context(), "stopped", true), "CHECKPOINT_PUBLISH_PENDING")
	n, err := c.collect()
	require.NoError(t, err)
	require.Zero(t, n)
	dest := filepath.Join(c.roots.rw, "retry")
	require.NoError(t, os.Mkdir(dest, 0700))
	require.NoError(t, client.Checkpoint(t.Context(), "stopped", dest, false, false))
	var ref imageRef
	require.NoError(t, readRecord(filepath.Join(dest, "runsc", refFile), &ref))
	require.Equal(t, slot, ref.Slot)
	require.Equal(t, "G2", ref.Generation)
	pending, err := restarted.stopping("stopped")
	require.NoError(t, err)
	require.False(t, pending)
	require.NoError(t, restarted.release("stopped"))
	require.NoError(t, os.RemoveAll(dest))
	n, err = c.collect()
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

func TestRetainedFailedMarkerDoesNotExposeLinks(t *testing.T) {
	c := testCatalog(t)
	_, slot, err := c.reserve("writer", true)
	require.NoError(t, err)
	writeCompletedFixture(t, c, slot, "G1")
	path := filepath.Join(c.roots.rw, "public")
	require.NoError(t, os.Mkdir(path, 0700))
	marker := filepath.Join(c.hidden(slot), "runsc", refFile)
	require.NoError(t, writeRecord(marker, imageRef{Slot: slot, Generation: "wrong"}))
	_, err = c.expose(slot, path)
	require.ErrorContains(t, err, "publication record changed")
	entries, err := os.ReadDir(path)
	require.NoError(t, err)
	require.Empty(t, entries)
	n, err := c.collect()
	require.NoError(t, err)
	require.Zero(t, n)
	require.NoError(t, os.Remove(marker))
	ref, err := c.expose(slot, path)
	require.NoError(t, err)
	require.NoError(t, c.promote("writer", ref))
}
