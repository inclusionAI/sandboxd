// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/inclusionAI/sandboxd/config"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	runtimecommon "github.com/inclusionAI/sandboxd/pkg/runtime/internal/common"
)

func newDeletionTestHandler(root string) *Handler {
	return &Handler{
		sandboxRoot: filepath.Join(root, "containers"), storageRoot: filepath.Join(root, "storage"),
		runtimeRoot: filepath.Join(root, "runtime"), runtimeName: config.RuntimeNameFirecracker,
		instances: make(map[string]*firecrackerInstance),
	}
}

func createStoppedFirecracker(t *testing.T, h *Handler) firecrackerPersistedState {
	t.Helper()
	const id = "sbox-delete-retry"
	bundle := filepath.Join(h.sandboxRoot, id)
	state := firecrackerPersistedState{
		ID: id, BundlePath: bundle, Exited: true, ExitCode: 23, ExitSource: runtimecore.ExitFromProcess,
		APIPath:     filepath.Join(h.runtimeDirectory(id), firecrackerAPISocket),
		VsockPath:   filepath.Join(h.runtimeDirectory(id), firecrackerVsock),
		OverlayPath: filepath.Join(h.storageRoot, id, "overlay.ext4"),
	}
	for _, path := range []string{state.APIPath, state.OverlayPath} {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
		require.NoError(t, os.WriteFile(path, nil, 0600))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(bundle, firecrackerArtifactsDir), 0700))
	require.NoError(t, writeFirecrackerState(state))
	require.NoError(t, runtimecommon.WriteSandboxRuntimeMarker(bundle, h.runtimeName))
	return state
}

func TestFirecrackerDeleteRetriesExternalCleanup(t *testing.T) {
	for _, fault := range []string{"socket", "overlay"} {
		for _, retry := range []string{"same daemon", "restart"} {
			t.Run(fault+"/"+retry, func(t *testing.T) {
				root := t.TempDir()
				h := newDeletionTestHandler(root)
				state := createStoppedFirecracker(t, h)
				old, err := h.lookupInstance(t.Context(), state.ID)
				require.NoError(t, err)
				blocked := h.runtimeRoot
				if fault == "overlay" {
					blocked = h.storageRoot
				}
				// An inaccessible parent makes RemoveAll fail even as root.
				// The privileged E2E uses a real read-only socket directory.
				require.NoError(t, os.Rename(blocked, blocked+".saved"))
				require.NoError(t, os.Symlink(blocked, blocked))
				require.ErrorIs(t, h.Delete(t.Context(), state.ID), syscall.ELOOP)
				require.Same(t, old, h.instances[state.ID])
				statePath := filepath.Join(state.BundlePath, firecrackerArtifactsDir, firecrackerStateFilename)
				saved, err := readFirecrackerState(statePath)
				require.NoError(t, err)
				require.Equal(t, state, saved)
				if retry == "restart" {
					h = newDeletionTestHandler(root)
				}
				require.NoError(t, os.Remove(blocked))
				require.NoError(t, os.Rename(blocked+".saved", blocked))
				require.NoError(t, h.Delete(t.Context(), state.ID))
				require.NoError(t, h.Delete(t.Context(), state.ID))
				require.Empty(t, h.instances)
				require.NoDirExists(t, filepath.Dir(state.APIPath))
				require.NoDirExists(t, filepath.Dir(state.OverlayPath))
				require.NoDirExists(t, filepath.Join(state.BundlePath, firecrackerArtifactsDir))
				require.NoFileExists(t, filepath.Join(state.BundlePath, firecrackerDeletingState))

				// A delayed observer from the old instance must not overwrite a reused ID.
				replacement := createStoppedFirecracker(t, h)
				replacement.ExitCode = 41
				require.NoError(t, writeFirecrackerState(replacement))
				require.NoError(t, h.persistInstance(old))
				saved, err = readFirecrackerState(statePath)
				require.NoError(t, err)
				require.Equal(t, replacement, saved)
			})
		}
	}
}

func TestFirecrackerDeleteResumesPartialArtifactRemoval(t *testing.T) {
	root := t.TempDir()
	h := newDeletionTestHandler(root)
	state := createStoppedFirecracker(t, h)
	dir := filepath.Join(state.BundlePath, firecrackerArtifactsDir)
	checkpoint := filepath.Join(dir, "vmstate")
	require.NoError(t, os.WriteFile(checkpoint, nil, 0600))
	require.NoError(t, os.RemoveAll(filepath.Dir(state.APIPath)))
	require.NoError(t, os.RemoveAll(filepath.Dir(state.OverlayPath)))
	pending := filepath.Join(state.BundlePath, firecrackerDeletingState)
	require.NoError(t, os.Rename(filepath.Join(dir, firecrackerStateFilename), pending))

	foreign := newDeletionTestHandler(root)
	foreign.runtimeName = config.RuntimeNameFirecrackerPVM
	require.NoError(t, foreign.Delete(t.Context(), state.ID))
	require.FileExists(t, pending)
	require.FileExists(t, checkpoint)
	h = newDeletionTestHandler(root)
	require.NoError(t, h.Delete(t.Context(), state.ID))
	require.NoFileExists(t, pending)
	require.NoDirExists(t, dir)
}

func TestFirecrackerDeletePreservesSocketWithoutState(t *testing.T) {
	h := newDeletionTestHandler(t.TempDir())
	state := createStoppedFirecracker(t, h)
	pending := filepath.Join(state.BundlePath, firecrackerDeletingState)
	require.NoError(t, os.Rename(filepath.Join(state.BundlePath, firecrackerArtifactsDir, firecrackerStateFilename), pending))
	require.ErrorContains(t, h.Delete(t.Context(), state.ID), "API socket exists but the state file is missing")
	require.NoError(t, os.Remove(pending))
	require.ErrorContains(t, h.Delete(t.Context(), state.ID), "API socket exists but the state file is missing")
	require.FileExists(t, state.APIPath)
	require.FileExists(t, state.OverlayPath)
}
