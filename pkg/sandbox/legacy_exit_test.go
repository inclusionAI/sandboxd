// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	api "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/require"
)

// Write only the fields emitted by the old manager.
func legacyExitFixture(t *testing.T, root, id, owner string, handlers cmap.ConcurrentMap[string, svc.Handler]) string {
	t.Helper()
	m, err := NewManager(root, handlers, make(chan bool, 1), nil, 10)
	require.NoError(t, err)
	require.NoError(t, m.StoreMetadata(id, &api.SandboxMetadata{ID: id, RuntimeHandler: owner}))
	m.Stop()
	path := filepath.Join(root, "containers", id, config.SandboxStatusFile)
	require.NoError(t, os.WriteFile(path, []byte(`{"Version":"v1","Pid":-1,"StartedAt":"2026-01-01T00:00:00Z","FinishedAt":"2026-01-01T00:01:00Z","ExitCode":128}`), 0600))
	return path
}

func TestLegacyExitRequiresOwningInventory(t *testing.T) {
	for _, finalState := range []svc.SandboxStatus{"absent", svc.SandboxStatusExited, svc.SandboxStatusRunning} {
		t.Run(string(finalState), func(t *testing.T) {
			const id = "sbox-legacy-owner"
			h := &upgradeWaitHandler{listErr: errors.New("owner transport offline")}
			release := make(chan struct{})
			h.wait = func(ctx context.Context) (svc.Exit, error) {
				select {
				case <-release:
					return svc.Exit{ExitCode: 41}, nil
				case <-ctx.Done():
					return svc.Exit{}, ctx.Err()
				}
			}
			handlers := cmap.New[svc.Handler]()
			handlers.Set("kata", h)
			handlers.Set("runsc", &upgradeWaitHandler{states: []*svc.State{{ID: id, Status: svc.SandboxStatusRunning}}})
			root := t.TempDir()
			legacyExitFixture(t, root, id, "kata", handlers)
			m, err := NewManager(root, handlers, make(chan bool, 10), nil, 10)
			require.NoError(t, err)
			t.Cleanup(m.Stop)
			checkPending := func() error {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				_, err := m.WaitForExit(ctx, id)
				require.ErrorIs(t, err, errord.ErrUnavailable)
				status := m.List()[0].Status.Get()
				require.Equal(t, api.SandboxState_SANDBOX_STATE_UNKNOWN, status.State())
				require.EqualValues(t, -1, status.ExitCode)
				require.Empty(t, status.FinishedAt)
				require.False(t, m.monitorStopChan.Has(id))
				return err
			}
			require.ErrorContains(t, checkPending(), "owner transport offline")
			h.listErr = nil
			for _, inconclusive := range []svc.SandboxStatus{svc.SandboxStatusUnknown, svc.SandboxStatusCreated} {
				h.states = []*svc.State{{ID: id, Status: inconclusive}}
				m.housekeeping()
				require.ErrorContains(t, checkPending(), string(inconclusive))
			}
			h.states = nil
			if finalState != "absent" {
				h.states = []*svc.State{{ID: id, Status: finalState}}
			}
			m.housekeeping()
			if finalState == svc.SandboxStatusRunning {
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
				_, err = m.WaitForExit(ctx, id)
				cancel()
				require.ErrorIs(t, err, context.DeadlineExceeded)
				close(release)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			got, err := m.WaitForExit(ctx, id)
			require.NoError(t, err)
			if finalState == svc.SandboxStatusRunning {
				require.EqualValues(t, 41, got.ExitCode)
				require.Equal(t, svc.ExitFromProcess, got.ExitSource)
			} else {
				require.EqualValues(t, 128, got.ExitCode)
				require.Equal(t, "2026-01-01T00:01:00Z", got.FinishedAt)
				require.Empty(t, got.ExitSource)
			}
		})
	}
}

func TestLegacyExitRetainsRunningAcrossCheckpointFailure(t *testing.T) {
	const id = "sbox-legacy-checkpoint"
	for _, exitWhileBlocked := range []bool{false, true} {
		name := "exit after repair with inventory offline"
		if exitWhileBlocked {
			name = "exit while checkpoint unavailable"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			attached, release := make(chan struct{}), make(chan struct{})
			stamp := time.Date(2026, 5, 8, 6, 1, 2, 3, time.UTC)
			h := &upgradeWaitHandler{states: []*svc.State{{ID: id, Status: svc.SandboxStatusRunning, InitProcessPid: 412}}}
			h.wait = func(ctx context.Context) (svc.Exit, error) {
				close(attached)
				select {
				case <-release:
					return svc.Exit{ExitCode: 41, ExitedAt: stamp}, nil
				case <-ctx.Done():
					return svc.Exit{}, ctx.Err()
				}
			}
			handlers := cmap.New[svc.Handler]()
			handlers.Set("kata", h)
			path := legacyExitFixture(t, root, id, "kata", handlers)
			// Load the original record, then fail atomic replacement even as root.
			h.beforeList = func() error {
				if err := os.Rename(path, path+".old"); err != nil {
					return err
				}
				return os.Mkdir(path, 0700)
			}
			m, err := NewManager(root, handlers, make(chan bool, 10), nil, 10)
			require.NoError(t, err)
			t.Cleanup(m.Stop)
			h.beforeList = nil
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			_, err = m.WaitForExit(ctx, id)
			require.ErrorIs(t, err, errord.ErrUnavailable)
			require.ErrorContains(t, err, "checkpoint")
			require.Equal(t, api.SandboxState_SANDBOX_STATE_RUNNING, m.List()[0].Status.Get().State())
			select {
			case <-attached:
			case <-ctx.Done():
				t.Fatal("exit monitor did not attach before the disk recovered")
			}
			if exitWhileBlocked {
				close(release)
				notifier, ok := m.exitNotifiers.Get(id)
				require.True(t, ok)
				observation := notifier.observation()
				select {
				case <-observation.done:
					require.ErrorContains(t, observation.err, "persist exit")
				case <-ctx.Done():
					t.Fatal("exit was not observed while the checkpoint was unavailable")
				}
				h.states = []*svc.State{{ID: id, Status: svc.SandboxStatusExited}}
				m.housekeeping()
				_, err = m.WaitForExit(ctx, id)
				require.ErrorIs(t, err, errord.ErrUnavailable)
			}
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Rename(path+".old", path))
			h.listErr = errors.New("owner offline after running was observed")
			m.housekeeping()
			if !exitWhileBlocked {
				probe, stop := context.WithTimeout(ctx, 20*time.Millisecond)
				_, err = m.WaitForExit(probe, id)
				stop()
				require.ErrorIs(t, err, context.DeadlineExceeded)
				close(release)
			}
			require.Eventually(t, func() bool {
				got, err := m.WaitForExit(ctx, id)
				return err == nil && got.ExitCode == 41 && got.ExitSource == svc.ExitFromProcess && got.FinishedAt == stamp.Format(time.RFC3339Nano)
			}, 4*time.Second, 10*time.Millisecond)
			m.Stop()
			m, err = NewManager(root, handlers, make(chan bool, 1), nil, 10)
			require.NoError(t, err)
			defer m.Stop()
			got, err := m.WaitForExit(ctx, id)
			require.NoError(t, err)
			require.EqualValues(t, 41, got.ExitCode)
			require.Equal(t, stamp.Format(time.RFC3339Nano), got.FinishedAt)
		})
	}
}

func TestLegacyExitArmsMonitorBeforeWritingRunningCheckpoint(t *testing.T) {
	const id = "sbox-legacy-slow-write"
	root := t.TempDir()
	h := &upgradeWaitHandler{listErr: errors.New("owner offline")}
	h.wait = func(ctx context.Context) (svc.Exit, error) {
		<-ctx.Done()
		return svc.Exit{}, ctx.Err()
	}
	handlers := cmap.New[svc.Handler]()
	handlers.Set("kata", h)
	path := legacyExitFixture(t, root, id, "kata", handlers)
	m, err := NewManager(root, handlers, make(chan bool, 1), nil, 10)
	require.NoError(t, err)
	t.Cleanup(m.Stop)
	sb, err := m.Get(id)
	require.NoError(t, err)
	h.listErr = nil
	h.states = []*svc.State{{ID: id, Status: svc.SandboxStatusRunning}}
	finished := make(chan struct{})
	func() {
		// Pause monitor registration. A slow checkpoint must only be allowed
		// to start after registration, so an exit during disk I/O is observable.
		m.lifecycleMu.Lock()
		defer m.lifecycleMu.Unlock()
		go func() {
			defer close(finished)
			m.housekeeping()
		}()
		require.Eventually(t, func() bool {
			return sb.Status.Get().State() == api.SandboxState_SANDBOX_STATE_RUNNING
		}, 3*time.Second, 5*time.Millisecond)
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var disk Status
		require.NoError(t, disk.decode(raw))
		require.True(t, disk.ambiguousLegacyExit(), "checkpoint started before monitor registration")
	}()
	<-finished
	require.True(t, m.monitorStopChan.Has(id))
	require.NoError(t, sb.Status.Get().legacyWaitErr)
}
