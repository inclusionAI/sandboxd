// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"sync/atomic"

	"github.com/inclusionAI/sandboxd/pkg/errord"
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
			require.NoError(t, h.finishCheckpointedSandbox(t.Context(), instance))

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
	patch := gomonkey.ApplyFunc(processIdentity.waitForExit, func(processIdentity, context.Context, syscall.Signal, time.Duration) error {
		return context.DeadlineExceeded
	})
	t.Cleanup(patch.Reset)
	instance := &firecrackerInstance{state: firecrackerPersistedState{ID: "sbox-unconfirmed"}, done: make(chan struct{})}
	err := (&Handler{}).finishCheckpointedSandbox(t.Context(), instance)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, instance.state.ID)
	require.False(t, instance.snapshot().Exited)
}

func TestCheckpointStopRetriesUnreadableProcessIdentity(t *testing.T) {
	for _, fault := range []string{"transient", "persistent"} {
		t.Run(fault, func(t *testing.T) {
			h := newDeletionTestHandler(t.TempDir())
			state := createStoppedFirecracker(t, h)
			binary, err := filepath.EvalSymlinks("/bin/sh")
			require.NoError(t, err)
			h.binary = binary
			cmd := exec.Command(binary, "-c", "read hold", "sh", "--api-sock", state.APIPath, "--id", state.ID)
			stdin, err := cmd.StdinPipe()
			require.NoError(t, err)
			require.NoError(t, cmd.Start())
			t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
			state.PID = cmd.Process.Pid
			state.Configured = true
			state.Exited = false
			state.ExitCode = 0
			state.ExitSource = ""
			require.NoError(t, writeFirecrackerState(state))
			instance := &firecrackerInstance{state: state, done: make(chan struct{})}
			h.instances[state.ID] = instance
			vmm := state.vmm(binary)
			running, err := vmm.running()
			require.NoError(t, err)
			require.True(t, running)
			var reads atomic.Int32
			var deny atomic.Bool
			deny.Store(true)
			stat := fmt.Sprintf("/proc/%d/stat", state.PID)
			patch := gomonkey.ApplyFunc(os.ReadFile, func(path string) ([]byte, error) {
				if path == stat && deny.Load() && (reads.Add(1) <= 2 || fault == "persistent") {
					return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EIO}
				}
				f, err := os.Open(path)
				if err != nil {
					return nil, err
				}
				defer f.Close()
				return io.ReadAll(f)
			})
			t.Cleanup(patch.Reset)
			err = h.finishCheckpointedSandbox(t.Context(), instance)
			require.GreaterOrEqual(t, reads.Load(), int32(2))
			if fault == "persistent" {
				require.ErrorIs(t, err, runtimecore.ErrCheckpointSourceStopPending)
				require.ErrorIs(t, err, errord.ErrUnavailable)
				require.ErrorContains(t, err, stat)
				require.False(t, instance.snapshot().Exited)
				onDisk, err := readFirecrackerState(filepath.Join(state.BundlePath, firecrackerArtifactsDir, firecrackerStateFilename))
				require.NoError(t, err)
				require.Equal(t, state, onDisk)
				rows, err := h.List(t.Context())
				require.NoError(t, err)
				require.Len(t, rows, 1)
				require.Equal(t, runtimecore.SandboxStatusUnknown, rows[0].Status)
				require.ErrorIs(t, rows[0].ObservationError, errord.ErrUnavailable)
				restarted := newDeletionTestHandler(filepath.Dir(h.sandboxRoot))
				restarted.binary = binary
				require.ErrorIs(t, restarted.Delete(t.Context(), state.ID), errord.ErrUnavailable)
				deny.Store(false)
				running, err = vmm.running()
				require.NoError(t, err)
				require.True(t, running, "the original process survived the failed observation")
				require.NoError(t, h.finishCheckpointedSandbox(t.Context(), instance))
			} else {
				require.NoError(t, err)
			}
			require.True(t, instance.snapshot().Exited)
			running, err = vmm.running()
			require.NoError(t, err)
			require.False(t, running)
		})
	}
}
