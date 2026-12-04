// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	taskv2 "github.com/containerd/containerd/api/runtime/task/v2"
	tasktypes "github.com/containerd/containerd/api/types/task"
	"github.com/containerd/ttrpc"
	api "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/runtime/kata"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/require"
)

type recoveredKataTask struct {
	taskv2.TaskService
	release chan struct{}
}

func (task *recoveredKataTask) State(context.Context, *taskv2.StateRequest) (*taskv2.StateResponse, error) {
	return &taskv2.StateResponse{Pid: uint32(os.Getpid()), Status: tasktypes.Status_RUNNING}, nil
}

func (task *recoveredKataTask) Wait(ctx context.Context, _ *taskv2.WaitRequest) (*taskv2.WaitResponse, error) {
	select {
	case <-task.release:
		return &taskv2.WaitResponse{ExitStatus: 41}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestLegacyKataExitRetriesUnreadableAddress(t *testing.T) {
	const id = "sbox-kata-recover"
	root := t.TempDir()
	handlers := cmap.New[svc.Handler]()
	const absentID = "sbox-kata-absent"
	legacyExitFixture(t, root, absentID, config.RuntimeNameKata, handlers)
	bundle := filepath.Dir(legacyExitFixture(t, root, id, config.RuntimeNameKata, handlers))
	// Keep the real ttrpc endpoint and its PID live for the entire recovery.
	socket := filepath.Join(t.TempDir(), "shim.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server, err := ttrpc.NewServer()
	require.NoError(t, err)
	task := &recoveredKataTask{release: make(chan struct{})}
	taskv2.RegisterTaskService(server, task)
	go server.Serve(t.Context(), listener)
	t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })
	require.NoError(t, os.WriteFile(filepath.Join(bundle, "shim.pid"), []byte(strconv.Itoa(os.Getpid())), 0600))
	address := filepath.Join(bundle, "address")
	require.NoError(t, os.Mkdir(address, 0700)) // ReadFile returns EISDIR, including as root.
	cfgPath := filepath.Join(root, "kata.toml")
	require.NoError(t, os.WriteFile(cfgPath, []byte("[runtime]\n"), 0600))
	cfg := config.Config{RootDir: root}
	cfg.RuntimeConfig.Kata = config.KataConfig{ConfigPath: cfgPath, KVMDevice: os.DevNull, LoggerBinary: "/bin/true"}
	h, err := kata.NewHandler(cfg, "/bin/true", nil)
	require.NoError(t, err)
	handlers.Set(config.RuntimeNameKata, h)
	m, err := NewManager(root, handlers, make(chan bool, 10), nil, 10)
	require.NoError(t, err)
	t.Cleanup(m.Stop)
	states, err := h.List(t.Context())
	require.NoError(t, err)
	require.Len(t, states, 1)
	require.Equal(t, svc.SandboxStatusUnknown, states[0].Status)
	_, err = m.WaitForExit(t.Context(), id)
	require.ErrorIs(t, err, errord.ErrUnavailable)
	require.ErrorContains(t, err, "address")
	record, err := m.Get(id)
	require.NoError(t, err)
	pending := record.Status.Get()
	require.Equal(t, api.SandboxState_SANDBOX_STATE_UNKNOWN, pending.State())
	require.EqualValues(t, -1, pending.ExitCode)
	require.Empty(t, pending.FinishedAt)
	historical, err := m.WaitForExit(t.Context(), absentID)
	require.NoError(t, err)
	require.EqualValues(t, 128, historical.ExitCode)
	require.Equal(t, "2026-01-01T00:01:00Z", historical.FinishedAt)

	require.NoError(t, os.Remove(address))
	require.NoError(t, os.WriteFile(address, []byte(socket), 0600))
	m.housekeeping()
	live := record.Status.Get()
	require.Equal(t, api.SandboxState_SANDBOX_STATE_RUNNING, live.State())
	require.Equal(t, os.Getpid(), live.Pid)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	_, err = m.WaitForExit(ctx, id)
	cancel()
	require.ErrorIs(t, err, context.DeadlineExceeded)
	close(task.release)
	ctx, cancel = context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	result, err := m.WaitForExit(ctx, id)
	require.NoError(t, err)
	require.EqualValues(t, 41, result.ExitCode)
	require.Equal(t, svc.ExitFromProcess, result.ExitSource)
}
