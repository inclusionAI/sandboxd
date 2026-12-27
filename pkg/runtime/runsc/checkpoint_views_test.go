// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	runtimeapi "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/metadata"
)

func TestRetainedSharedSourceDirectory(t *testing.T) {
	c := testViews(t)
	path := artifactPath(c.roots.rw, uuid.NewString())
	publishFixture(t, c, "src", path, "G0")
	in, err := prepareAutomaticImage(filepath.Join(path, checkpointImageName))
	require.NoError(t, err)
	defer in.close()
	require.NoError(t, c.acquire("child", path, in))
	var o inputs
	require.NoError(t, readRecord(c.path("child"), &o))
	var p copyProvider
	defer p.close()
	require.NoError(t, c.candidates(o, &p))
	require.Len(t, p.files, 1)
	require.Len(t, p.Candidates, 3)
	require.Equal(t, p.Candidates[0].DirFD, p.Candidates[1].DirFD)
	require.NotEqual(t, p.Candidates[0].Role, p.Candidates[1].Role)
	o.Origin.Digest = "invalid"
	var bad copyProvider
	defer bad.close()
	require.Error(t, c.candidates(o, &bad))
}

func TestRetainedCandidatesAfterHeadAdvance(t *testing.T) {
	c := testViews(t)
	path := artifactPath(c.roots.rw, uuid.NewString())
	base := publishFixture(t, c, "src", path, "G0")
	in, err := prepareAutomaticImage(filepath.Join(path, checkpointImageName))
	require.NoError(t, err)
	defer in.close()
	require.NoError(t, c.acquire("child", path, in))

	require.NoError(t, c.release("src"))
	head := publishFixture(t, c, "child", artifactPath(c.roots.rw, uuid.NewString()), "G1")

	var o inputs
	require.NoError(t, readRecord(c.path("child"), &o))
	var p copyProvider
	defer p.close()
	require.NoError(t, c.candidates(o, &p))
	require.Len(t, p.files, 2)
	require.Equal(t, copyCandidate{checkpointPagesName, "G1", head.Digest, head.Pages, head.Pages, 3}, p.Candidates[0])
	require.Len(t, p.Candidates, 3)
	for i, file := range []string{"filestore-0", "filestore-1"} {
		require.Equal(t, copyCandidate{file, "G0", base.Digest, base.Filestores[i], base.Filestores[i], 4}, p.Candidates[i+1])
	}
	// Replacing an immutable member with a file of the same size must fail.
	file := filepath.Join(artifactPath(c.roots.rw, base.Slot), "runsc", "filestore-1")
	require.NoError(t, os.Remove(file))
	require.NoError(t, os.WriteFile(file, []byte("xx"), 0600))
	var bad copyProvider
	defer bad.close()
	require.Error(t, c.candidates(o, &bad))
}

func testViews(t *testing.T) *checkpointViews {
	t.Helper()
	rw := t.TempDir()
	r := checkpointRoots{rw: rw, ro: rw}
	fd, err := openCheckpointDir(rw, &r.rwDev)
	require.NoError(t, err)
	unix.Close(fd)
	r.roDev = r.rwDev
	c := &checkpointViews{roots: r, local: t.TempDir(), namespace: uuid.NewString()}
	require.NoError(t, os.WriteFile(filepath.Join(rw, "store-scope"), []byte(c.namespace), 0600))
	return c
}

func publishFixture(t *testing.T, c *checkpointViews, id, path, gen string) imageRef {
	t.Helper()
	in, err := c.load(id)
	require.NoError(t, err)
	writeCompletedFixture(t, c, filepath.Base(path), gen)
	require.NoError(t, c.finish(in, path))
	in, err = c.load(id)
	require.NoError(t, err)
	return *in.Head
}

func TestExecutionOwnerRequired(t *testing.T) {
	c := testViews(t)
	h := Handler{runsc: &Client{Options: Options{views: c}}}
	require.Equal(t, runtimeapi.CheckpointInputPolicy_CHECKPOINT_INPUT_POLICY_DECLARED_V1, h.CheckpointRestoreCapabilities().InputPolicy)
	require.Equal(t, runtimeapi.CheckpointInputPolicy_CHECKPOINT_INPUT_POLICY_INDEPENDENT, (&Handler{runsc: &Client{}}).CheckpointRestoreCapabilities().InputPolicy)
	dest := artifactPath(c.roots.rw, uuid.NewString())
	require.NoError(t, os.MkdirAll(dest, 0700))
	_, err := h.ValidateCaptureOwner(t.Context(), "source", dest, false)
	require.ErrorContains(t, err, "execution input retention")
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("x-checkpoint-retention", "execution-v2"))
	legacy := metadata.NewIncomingContext(t.Context(), metadata.Pairs("x-checkpoint-retention", "execution-v1"))
	_, err = h.ValidateCaptureOwner(legacy, "source", dest, false)
	require.ErrorContains(t, err, "execution input retention")
	managed, err := h.ValidateCaptureOwner(ctx, "source", dest, false)
	require.NoError(t, err)
	require.True(t, managed)
	_, err = h.ValidateCaptureOwner(ctx, "source", dest, true)
	require.ErrorContains(t, err, "original reserved checkpoint")
	for _, invalid := range []string{c.local, c.roots.rw, filepath.Join(c.roots.rw, "artifacts", "alias"), t.TempDir()} {
		require.Error(t, h.ValidateCheckpointOutput(invalid))
		_, err = h.RestoreSource(invalid)
		require.Error(t, err)
	}
	require.Error(t, validateExtraArgs([]string{"--copy-sources={}"}))
	require.NoError(t, os.WriteFile(filepath.Join(c.roots.rw, "store-scope"), []byte(uuid.NewString()), 0600))
	require.Error(t, h.ValidateCheckpointOutput(dest))
}

func TestStoppedReplyLost(t *testing.T) {
	c := testViews(t)
	slot := uuid.NewString()
	dir := artifactPath(c.roots.rw, slot)
	writeCompletedFixture(t, c, slot, "G2")
	require.NoError(t, writeRecord(c.path("stopped"), inputs{ID: "stopped", Stop: slot}))
	root := t.TempDir()
	client := NewClientWithOptions(filepath.Join(root, "missing-runsc"), root, Options{AutomaticCheckpoints: true, views: c})
	require.NoError(t, writeRecord(client.stateFilePath("stopped"), map[string]any{"sandbox": map[string]string{"controlSocketPath": "unused", "checkpointRecovery": filepath.Join(root, "finished")}}))
	require.ErrorContains(t, client.Delete(t.Context(), "stopped", true), "CHECKPOINT_PUBLISH_PENDING")
	require.Error(t, client.Checkpoint(t.Context(), "stopped", artifactPath(c.roots.rw, uuid.NewString()), false, false))
	require.NoError(t, client.Checkpoint(t.Context(), "stopped", dir, false, false))
	in, err := c.load("stopped")
	require.NoError(t, err)
	require.Equal(t, slot, in.Stop)
	h := Handler{runsc: client}
	require.Error(t, h.CompleteStoppedCheckpoint("stopped", artifactPath(c.roots.rw, uuid.NewString())))
	require.ErrorContains(t, client.Delete(t.Context(), "stopped", true), "CHECKPOINT_PUBLISH_PENDING")
	require.NoError(t, client.Checkpoint(t.Context(), "stopped", dir, false, false))
	require.NoError(t, h.CompleteStoppedCheckpoint("stopped", dir))
	require.NoFileExists(t, c.path("stopped"))
	var decl binding
	require.NoError(t, readRecord(filepath.Join(dir, refFile), &decl))
	require.NotNil(t, decl.Retained)
	require.Empty(t, decl.Retained)
	require.Empty(t, decl.Released)
}

func writeCompletedFixture(t *testing.T, c *checkpointViews, slot, gen string) {
	t.Helper()
	dir := filepath.Join(artifactPath(c.roots.rw, slot), "runsc")
	require.NoError(t, os.MkdirAll(dir, 0700))
	for _, file := range []string{checkpointImageName, checkpointPagesMetadataName, checkpointPagesName, "filestore-0", "filestore-1"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(gen), 0600))
	}
	require.NoError(t, writeRecord(filepath.Join(dir, "manifest.json"), map[string]any{
		"version": 2, "generation": gen, "pages_bytes": len(gen),
		"filestores": []map[string]any{
			{"file": "filestore-0", "size_bytes": len(gen)},
			{"file": "filestore-1", "size_bytes": len(gen)},
		},
	}))
}

func TestArtifactDeclaration(t *testing.T) {
	c := testViews(t)
	next := func() string { return artifactPath(c.roots.rw, uuid.NewString()) }
	g0, g1, g2 := next(), next(), next()
	publishFixture(t, c, "src", g0, "G0")
	a, err := prepareAutomaticImage(filepath.Join(g0, checkpointImageName))
	require.NoError(t, err)
	defer a.close()
	require.NoError(t, c.acquire("reader", g0, a))
	for i, path := range []string{g1, g2} {
		publishFixture(t, c, "reader", path, []string{"G1", "G2"}[i])
		var decl struct {
			Version                  int
			Execution, Scope, Output string
			Retained, Released       []string
			DeferredReclamation      bool `json:"deferred_reclamation"`
		}
		require.NoError(t, readRecord(filepath.Join(path, "checkpoint-dependencies.json"), &decl))
		require.Equal(t, 1, decl.Version)
		require.Equal(t, "reader", decl.Execution)
		require.Equal(t, "fs:"+c.namespace, decl.Scope)
		require.Equal(t, filepath.Base(path), decl.Output)
		require.True(t, decl.DeferredReclamation)
		require.ElementsMatch(t, []string{filepath.Base(g0), filepath.Base(path)}, decl.Retained)
		require.NotNil(t, decl.Released)
		if i == 0 {
			require.Empty(t, decl.Released)
		} else {
			require.Equal(t, []string{filepath.Base(g1)}, decl.Released)
		}
		require.NoFileExists(t, filepath.Join(path, "runsc", "reference.json"))
	}
}

func TestRetainedCheckpointInheritedOutputPipe(t *testing.T) {
	c := testViews(t)
	root := t.TempDir()
	bin := filepath.Join(root, "runsc")
	client := NewClientWithOptions(bin, root, Options{AutomaticCheckpoints: true, views: c})
	g0 := publishFixture(t, c, "running", artifactPath(c.roots.rw, uuid.NewString()), "G0")
	for _, tc := range []struct {
		gen  string
		old  string
		exit string
	}{
		{"fail", "G0", "27"},
		{"G1", "G0", "0"},
		{"G2", "G1", "0"},
	} {
		dir := artifactPath(c.roots.rw, uuid.NewString())
		writeCompletedFixture(t, c, filepath.Base(dir), tc.gen)
		// The next invocation must use the last successful generation.
		script := `#!/bin/sh
case "$*" in
  *'"Generation":"` + tc.old + `"'*) ;;
  *) exit 42 ;;
esac
sleep 2 &
exit ` + tc.exit + "\n"
		require.NoError(t, os.WriteFile(bin, []byte(script), 0700))
		err := client.Checkpoint(t.Context(), "running", dir, false, true)
		if tc.exit != "0" {
			require.ErrorContains(t, err, "exit status 27")
			require.NoFileExists(t, filepath.Join(dir, refFile))
			in, err := c.load("running")
			require.NoError(t, err)
			require.Equal(t, &g0, in.Head)
			continue
		}
		require.NoError(t, err)
		var receipt binding
		require.NoError(t, readRecord(filepath.Join(dir, refFile), &receipt))
		require.Equal(t, tc.gen, receipt.Image.Generation)
		require.Equal(t, []string{filepath.Base(dir)}, receipt.Retained)
	}
}
