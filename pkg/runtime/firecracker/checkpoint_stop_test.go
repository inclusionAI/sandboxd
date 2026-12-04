// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/agiledragon/gomonkey/v2"
	"github.com/stretchr/testify/require"

	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
)

func TestCheckpointStopLeavesVirtioFSCleanupToDelete(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		source runtimecore.ExitSource
	}{
		{"VMM stopped", 0, runtimecore.ExitFromRuntimeStop},
		{"guest exit already observed", 23, runtimecore.ExitFromProcess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			h := newDeletionTestHandler(root)
			state := createStoppedFirecracker(t, h)
			// The VMM is gone, but its durable record still predates the exit.
			state.Configured = true
			state.Exited = false
			state.ExitCode = 0
			state.ExitSource = ""
			socket := filepath.Join(h.runtimeDirectory(state.ID), firecrackerVirtioFSSocket)
			state.VirtioFS = &firecrackerVirtioFSState{
				PID: 1 << 30, SocketPath: socket,
				SharedDir: filepath.Join(h.storageRoot, state.ID, firecrackerVirtioFSSharedDir),
			}
			require.NoError(t, writeFirecrackerState(state))
			// An unlink failure that also works without mount privileges.
			require.NoError(t, os.Mkdir(socket, 0700))
			require.NoError(t, os.WriteFile(filepath.Join(socket, "busy"), nil, 0600))
			instance := &firecrackerInstance{state: state, done: make(chan struct{})}
			if tc.source == runtimecore.ExitFromProcess {
				instance.finish(runtimecore.Exit{ExitedAt: time.Now(), ExitCode: tc.code, Source: tc.source})
			}
			require.NoError(t, h.finishCheckpointedSandbox(instance))

			restarted := newDeletionTestHandler(root)
			exit, err := restarted.Wait(t.Context(), state.ID)
			require.NoError(t, err)
			require.Equal(t, tc.code, exit.ExitCode)
			require.Equal(t, tc.source, exit.Source)
			require.ErrorIs(t, restarted.Delete(t.Context(), state.ID), syscall.ENOTEMPTY)
			require.FileExists(t, filepath.Join(state.BundlePath, firecrackerArtifactsDir, firecrackerStateFilename))
		})
	}
}

func TestCheckpointStopRequiresConfirmedVMMExit(t *testing.T) {
	patch := gomonkey.ApplyFunc(waitFirecrackerProcess, func(firecrackerPersistedState, string, time.Duration) bool {
		return false
	})
	t.Cleanup(patch.Reset)
	instance := &firecrackerInstance{state: firecrackerPersistedState{ID: "sbox-unconfirmed"}, done: make(chan struct{})}
	err := (&Handler{}).finishCheckpointedSandbox(instance)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, instance.state.ID)
	require.False(t, instance.snapshot().Exited)
}
