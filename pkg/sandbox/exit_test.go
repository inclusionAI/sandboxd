// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/runtime/runsc"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/require"
)

type diagnosticWaitHandler struct {
	svc.FakeRuntimeHandler
	wait func(context.Context) (svc.Exit, error)
}

func (h *diagnosticWaitHandler) Wait(ctx context.Context, _ string) (svc.Exit, error) {
	return h.wait(ctx)
}

func TestMonitorRetriesOnlyFailedOperation(t *testing.T) {
	for _, fault := range []string{"runtime", "checkpoint", "oom-checkpoint", "runtime-stop-checkpoint"} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			const id = "sbox-retry"
			root := t.TempDir()
			var calls atomic.Int32
			stamp := time.Date(2026, 5, 8, 6, 1, 2, 3, time.UTC)
			runtimeErr := errors.New("shim unavailable")
			handler := &diagnosticWaitHandler{wait: func(ctx context.Context) (svc.Exit, error) {
				if calls.Add(1) == 1 && fault == "runtime" {
					return svc.Exit{}, runtimeErr
				}
				if fault == "oom-checkpoint" {
					<-ctx.Done()
					return svc.Exit{}, ctx.Err()
				}
				exit := svc.Exit{ExitCode: 137, ExitedAt: stamp}
				if fault == "runtime-stop-checkpoint" {
					exit.Source = svc.ExitFromRuntimeStop
				}
				return exit, nil
			}}
			handlers := cmap.New[svc.Handler]()
			handlers.Set("runsc", handler)
			m, err := NewManager(root, handlers, make(chan bool, 1), nil, 10)
			require.NoError(t, err)
			t.Cleanup(m.Stop)
			meta := &api.SandboxMetadata{ID: id, RuntimeHandler: "runsc"}
			require.NoError(t, m.StoreMetadata(id, meta))
			statusPath := filepath.Join(root, "containers", id, config.SandboxStatusFile)
			if fault != "runtime" {
				// An existing directory makes the atomic rename fail even as root.
				require.NoError(t, os.Mkdir(statusPath, 0700))
			}
			if fault == "oom-checkpoint" {
				sb, err := m.Get(id)
				require.NoError(t, err)
				event := make(chan struct{})
				sb.oomEvent = event
				close(event)
			}
			m.ReceiveEvent(Event{Type: EventTypeCreate, SandboxID: id, MetaData: meta})
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			got, err := m.WaitForExit(ctx, id)
			require.ErrorIs(t, err, errord.ErrUnavailable)
			require.Empty(t, got.FinishedAt)
			if fault == "runtime" {
				require.ErrorIs(t, err, runtimeErr)
			} else {
				require.ErrorContains(t, err, "persist exit")
				staging, err := filepath.Glob(filepath.Join(filepath.Dir(statusPath), ".tmp-*"))
				require.NoError(t, err)
				require.Empty(t, staging, "failed retries must release their temporary files")
				require.NoError(t, os.Remove(statusPath))
			}
			require.Eventually(t, func() bool {
				got, err = m.WaitForExit(ctx, id)
				return err == nil
			}, 10*time.Second, 20*time.Millisecond)
			require.EqualValues(t, 137, got.ExitCode)
			if fault == "oom-checkpoint" {
				require.Equal(t, api.SandboxExitReason_SANDBOX_EXIT_REASON_OOM_KILLED, got.ExitReason())
			} else if fault == "runtime-stop-checkpoint" {
				require.Equal(t, api.SandboxExitReason_SANDBOX_EXIT_REASON_RUNTIME_STOPPED, got.ExitReason())
			} else {
				require.Equal(t, api.SandboxExitReason_SANDBOX_EXIT_REASON_EXITED, got.ExitReason())
				require.Equal(t, stamp.Format(time.RFC3339Nano), got.FinishedAt)
			}
			expectedCalls := int32(1)
			if fault == "runtime" {
				expectedCalls++
			}
			require.Equal(t, expectedCalls, calls.Load())
			reloaded, err := LoadStatus(filepath.Dir(statusPath))
			require.NoError(t, err)
			require.Equal(t, got, reloaded.Get())
		})
	}
}

func TestNewWaitBlocksAfterRuntimeReconnects(t *testing.T) {
	const id = "sbox-wait-reconnect"
	attached := make(chan struct{})
	exit := make(chan struct{})
	var calls atomic.Int32
	handlers := cmap.New[svc.Handler]()
	handlers.Set("runsc", &diagnosticWaitHandler{wait: func(ctx context.Context) (svc.Exit, error) {
		if calls.Add(1) == 1 {
			return svc.Exit{}, errors.New("lost first connection")
		}
		close(attached)
		select {
		case <-exit:
			return svc.Exit{ExitCode: 42}, nil
		case <-ctx.Done():
			return svc.Exit{}, ctx.Err()
		}
	}})
	m, err := NewManager(t.TempDir(), handlers, make(chan bool, 1), nil, 10)
	require.NoError(t, err)
	t.Cleanup(m.Stop)
	meta := &api.SandboxMetadata{ID: id, RuntimeHandler: "runsc"}
	require.NoError(t, m.StoreMetadata(id, meta))
	m.ReceiveEvent(Event{Type: EventTypeCreate, SandboxID: id, MetaData: meta})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, err = m.WaitForExit(ctx, id)
	require.ErrorContains(t, err, "lost first connection")
	select {
	case <-attached:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	probe, stop := context.WithTimeout(ctx, 30*time.Millisecond)
	defer stop()
	_, err = m.WaitForExit(probe, id)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	close(exit)
	got, err := m.WaitForExit(ctx, id)
	require.NoError(t, err)
	require.EqualValues(t, 42, got.ExitCode)
}

func TestWaitPersistsRunscStopAfterControlLoss(t *testing.T) {
	const id = "sbox-sentry-gone"
	cfg := config.Config{RootDir: filepath.Join(t.TempDir(), "sandboxd", "root")}
	cfg.RuntimeConfig.FilestoreDir = t.TempDir()
	h, err := runsc.NewHandler(cfg, "/bin/false", nil)
	require.NoError(t, err)
	handlers := cmap.New[svc.Handler]()
	handlers.Set(config.RuntimeNameRunsc, h)
	m, err := NewManager(cfg.RootDir, handlers, make(chan bool, 1), nil, 10)
	require.NoError(t, err)
	t.Cleanup(m.Stop)
	meta := &api.SandboxMetadata{ID: id, RuntimeHandler: config.RuntimeNameRunsc}
	require.NoError(t, m.StoreMetadata(id, meta))

	// No control socket or observer remains, but runsc still identifies the
	// original root sentry. Use a PID beyond the Linux PID allocation range.
	path := filepath.Join(cfg.RootDir, config.RuntimeNameRunsc, id+"_sandbox:"+id+".state")
	state := fmt.Sprintf(`{"id":%q,"status":"running","sandbox":{"id":%q,"pid":%d,"controlSocketPath":%q}}`, id, id, 1<<30, filepath.Join(t.TempDir(), "gone.sock"))
	require.NoError(t, os.WriteFile(path, []byte(state), 0600))
	m.ReceiveEvent(Event{Type: EventTypeCreate, SandboxID: id, MetaData: meta})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	got, err := m.WaitForExit(ctx, id)
	require.NoError(t, err)
	require.Equal(t, api.SandboxState_SANDBOX_STATE_EXITED, got.State())
	require.Equal(t, api.SandboxExitReason_SANDBOX_EXIT_REASON_RUNTIME_STOPPED, got.ExitReason())
	require.EqualValues(t, 255, got.ExitCode)
	rows := m.List(ListFilterById(id))
	require.Len(t, rows, 1)
	require.Equal(t, got, rows[0].Status.Get())
	reloaded, err := LoadStatus(filepath.Join(cfg.RootDir, "containers", id))
	require.NoError(t, err)
	require.Equal(t, got, reloaded.Get())
}

func TestWaitUsesExitEvidenceAcrossInventoryAndRecovery(t *testing.T) {
	m, id := newWaitForExitManager(t, "sbox-inventory")
	sb, _ := m.Get(id)
	record := func(state svc.SandboxStatus) {
		t.Helper()
		require.NoError(t, m.reconcileStatus(id, sb, &svc.State{Status: state}, true))
	}
	record(svc.SandboxStatusExited)
	require.Equal(t, api.SandboxState_SANDBOX_STATE_EXITED, sb.Status.Get().State())
	require.Equal(t, int32(-1), sb.Status.Get().ExitCode)
	require.Equal(t, api.SandboxExitReason_SANDBOX_EXIT_REASON_UNSPECIFIED, sb.Status.Get().ExitReason())
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	_, err := m.WaitForExit(ctx, id)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	require.NoError(t, m.SetExit(id, 137, "2026-05-08T00:00:42Z", true))
	want := sb.Status.Get()
	record(svc.SandboxStatusRunning)
	require.NoError(t, m.SetExit(id, 0, "2026-05-08T00:00:43Z", false))
	require.Equal(t, want, sb.Status.Get())
	require.Equal(t, api.SandboxExitReason_SANDBOX_EXIT_REASON_OOM_KILLED, want.ExitReason())

	// Rebuild a manager using the actual persisted metadata and status.
	root := t.TempDir()
	handlers := cmap.New[svc.Handler]()
	handlers.Set("runsc", svc.NewFakeRuntimeHandler())
	m1, err := NewManager(root, handlers, make(chan bool, 1), nil, 10)
	require.NoError(t, err)
	require.NoError(t, m1.StoreMetadata(id, sb.Metadata))
	require.NoError(t, m1.SetExit(id, want.ExitCode, want.FinishedAt, true))
	m1.Stop()
	recovered, err := NewManager(root, handlers, make(chan bool, 1), nil, 10)
	require.NoError(t, err)
	t.Cleanup(recovered.Stop)
	require.False(t, recovered.monitorStopChan.Has(id), "must not re-wait a durable exit")
	actual, err := recovered.WaitForExit(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, want.FinishedAt, actual.FinishedAt)
	require.Equal(t, want.ExitReason(), actual.ExitReason())
	require.Equal(t, want.ExitCode, actual.ExitCode)
}

func TestLateExitCannotAffectReusedID(t *testing.T) {
	m, id := newWaitForExitManager(t, "sbox-reused")
	old, _ := m.exitNotifiers.Get(id)
	m.Delete(id)
	meta := &api.SandboxMetadata{ID: id, RuntimeHandler: "runsc"}
	require.NoError(t, m.StoreMetadata(id, meta))
	next := newExitNotifier()
	m.exitNotifiers.Set(id, next)
	err := m.setExit(t.Context(), id, old, svc.Exit{ExitCode: 137}, "2026-05-08T00:00:42Z", true)
	require.ErrorIs(t, err, errord.ErrNotFound)
	// Even an in-flight runtime error cannot replace the deletion result.
	old.publish(Status{}, errord.ErrUnavailable)
	require.ErrorIs(t, old.observation().err, errord.ErrNotFound)
	sb, _ := m.Get(id)
	require.Empty(t, sb.Status.Get().FinishedAt)
	select {
	case <-next.observation().done:
		t.Fatal("a previous attempt woke the new waiter")
	default:
	}
	require.NoError(t, m.SetExit(id, 0, "2026-05-09T00:00:42Z", false))
	got, err := m.WaitForExit(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, api.SandboxExitReason_SANDBOX_EXIT_REASON_EXITED, got.ExitReason())
}

type upgradeWaitHandler struct {
	diagnosticWaitHandler
	states     []*svc.State
	listErr    error
	beforeList func() error
}

func (h *upgradeWaitHandler) List(context.Context) ([]*svc.State, error) {
	if h.beforeList != nil {
		if err := h.beforeList(); err != nil {
			return nil, err
		}
	}
	return h.states, h.listErr
}

func TestUpgradeReconcilesAmbiguousLegacyExit(t *testing.T) {
	const id = "sbox-legacy-wait"
	root := t.TempDir()
	handlers := cmap.New[svc.Handler]()
	attached, release := make(chan struct{}), make(chan struct{})
	h := &upgradeWaitHandler{diagnosticWaitHandler: diagnosticWaitHandler{wait: func(ctx context.Context) (svc.Exit, error) {
		close(attached)
		select {
		case <-release:
			return svc.Exit{ExitCode: 41}, nil
		case <-ctx.Done():
			return svc.Exit{}, ctx.Err()
		}
	}}}
	handlers.Set("kata", h)
	// Another backend may still have a stale record under the same ID.
	handlers.Set("runc", &upgradeWaitHandler{states: []*svc.State{{ID: id, Status: svc.SandboxStatusRunning}}})
	legacyExitFixture(t, root, id, "kata", handlers)
	m, err := NewManager(root, handlers, make(chan bool, 10), nil, 10)
	require.NoError(t, err)
	t.Cleanup(m.Stop)
	// Absent or stopped inventory still allows callers to read a real historical exit.
	h.states = []*svc.State{{ID: id, Status: svc.SandboxStatusExited}}
	m.housekeeping()
	got, err := m.WaitForExit(t.Context(), id)
	require.NoError(t, err)
	require.EqualValues(t, 128, got.ExitCode)
	// An entry can reappear before its native status becomes readable.
	h.states = []*svc.State{{ID: id, Status: svc.SandboxStatusUnknown}}
	m.housekeeping()
	_, err = m.WaitForExit(t.Context(), id)
	require.ErrorIs(t, err, errord.ErrUnavailable)
	require.ErrorContains(t, err, "unknown")
	h.states = []*svc.State{{ID: id, Status: svc.SandboxStatusRunning, InitProcessPid: 412}}
	m.housekeeping()
	list := m.List()
	require.Len(t, list, 1)
	require.Equal(t, api.SandboxState_SANDBOX_STATE_RUNNING, list[0].Status.Get().State())
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	select {
	case <-attached:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	probe, stop := context.WithTimeout(ctx, 20*time.Millisecond)
	defer stop()
	_, err = m.WaitForExit(probe, id)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	close(release)
	got, err = m.WaitForExit(ctx, id)
	require.NoError(t, err)
	require.EqualValues(t, 41, got.ExitCode)
	require.Equal(t, api.SandboxExitReason_SANDBOX_EXIT_REASON_EXITED, got.ExitReason())
	// Subsequent stale running inventory must preserve the confirmed exit.
	m.housekeeping()
	require.Equal(t, got, list[0].Status.Get())
}

func TestRunningInventoryPreservesOtherHistoricalExits(t *testing.T) {
	for _, s := range []Status{
		{FinishedAt: "2026-01-01", ExitCode: 128, OOMKilled: true},
		{FinishedAt: "2026-01-01", ExitCode: 128, ExitSource: svc.ExitFromProcess},
		{FinishedAt: "2026-01-01", ExitCode: 128, ExitSource: svc.ExitFromRuntimeStop},
		{FinishedAt: "2026-01-01", ExitCode: 41},
	} {
		require.Equal(t, s, UpdateStatusByState(&svc.State{Status: svc.SandboxStatusRunning, InitProcessPid: 412}, s))
	}
}

func TestUpgradeReconcilesBeforeServingFirstWait(t *testing.T) {
	const id = "sbox-startup-legacy"
	for _, name := range []string{"runsc", "kata"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			h := &upgradeWaitHandler{diagnosticWaitHandler: diagnosticWaitHandler{wait: func(ctx context.Context) (svc.Exit, error) {
				<-ctx.Done()
				return svc.Exit{}, ctx.Err()
			}}}
			handlers := cmap.New[svc.Handler]()
			handlers.Set(name, h)
			legacyExitFixture(t, root, id, name, handlers)
			h.states = []*svc.State{{ID: id, Status: svc.SandboxStatusRunning, InitProcessPid: 412}}
			m, err := NewManager(root, handlers, make(chan bool, 1), nil, 10)
			require.NoError(t, err)
			t.Cleanup(m.Stop)
			require.Equal(t, api.SandboxState_SANDBOX_STATE_RUNNING, m.List()[0].Status.Get().State())
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			_, err = m.WaitForExit(ctx, id)
			require.ErrorIs(t, err, context.DeadlineExceeded)
		})
	}
}
