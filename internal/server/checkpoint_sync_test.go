// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCheckpointSyncOutputRejectsUnsupportedEntry(t *testing.T) {
	handler := newCheckpointTestHandler()
	handler.checkpointFn = func(_ context.Context, cfg svc.CheckpointConfig) error {
		return os.Symlink("missing", filepath.Join(cfg.Directory, "checkpoint.img"))
	}
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	service.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput = true
	storeRunningSandbox(t, service, "sbox-sync-failure", "runsc")
	directory := filepath.Join(t.TempDir(), "capture")
	response, err := service.Checkpoint(context.Background(), &runtime.CheckpointRequest{
		ID: "sbox-sync-failure", CheckpointDir: directory, TimeoutSeconds: 5, LeaveRunning: true,
	})
	require.Error(t, err)
	assert.Nil(t, response)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.ErrorContains(t, err, "output persistence barrier failed")
	assert.NoDirExists(t, directory)
	assert.Zero(t, handler.deleteCalls)
}

func TestCheckpointSyncOutputAcceptsNestedOutput(t *testing.T) {
	handler := newCheckpointTestHandler()
	handler.checkpointFn = func(_ context.Context, cfg svc.CheckpointConfig) error {
		if err := os.Mkdir(filepath.Join(cfg.Directory, "memory"), 0700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(cfg.Directory, "memory", "pages.img"), []byte("pages"), 0600)
	}
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	service.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput = true
	storeRunningSandbox(t, service, "sbox-sync-ok", "runsc")
	directory := filepath.Join(t.TempDir(), "capture")
	response, err := service.Checkpoint(context.Background(), &runtime.CheckpointRequest{
		ID: "sbox-sync-ok", CheckpointDir: directory, TimeoutSeconds: 5,
	})
	require.NoError(t, err)
	require.NotNil(t, response)
	assert.FileExists(t, filepath.Join(directory, "memory", "pages.img"))
}

func TestCheckpointSyncOutputPreservesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler := newCheckpointTestHandler()
	handler.checkpointFn = func(_ context.Context, cfg svc.CheckpointConfig) error {
		err := os.WriteFile(filepath.Join(cfg.Directory, "checkpoint.img"), []byte("image"), 0600)
		cancel()
		return err
	}
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	service.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput = true
	storeRunningSandbox(t, service, "sbox-sync-cancel", "runsc")
	directory := filepath.Join(t.TempDir(), "capture")
	response, err := service.Checkpoint(ctx, &runtime.CheckpointRequest{
		ID: "sbox-sync-cancel", CheckpointDir: directory, TimeoutSeconds: 5,
	})
	require.Error(t, err)
	assert.Nil(t, response)
	assert.Equal(t, codes.Canceled, status.Code(err))
	assert.ErrorContains(t, err, "CHECKPOINT_OUTPUT_SYNC_INCOMPLETE")
	assert.FileExists(t, filepath.Join(directory, "checkpoint.img"))
	assert.Zero(t, handler.deleteCalls)
}

func TestCheckpointWithoutSyncKeepsExistingContract(t *testing.T) {
	handler := newCheckpointTestHandler()
	handler.checkpointFn = func(_ context.Context, cfg svc.CheckpointConfig) error {
		return os.Symlink("missing", filepath.Join(cfg.Directory, "opaque-runtime-entry"))
	}
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	require.False(t, service.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput)
	storeRunningSandbox(t, service, "sbox-no-sync", "runsc")
	directory := filepath.Join(t.TempDir(), "capture")
	response, err := service.Checkpoint(context.Background(), &runtime.CheckpointRequest{
		ID: "sbox-no-sync", CheckpointDir: directory, TimeoutSeconds: 5,
	})
	require.NoError(t, err)
	require.NotNil(t, response)
	assert.DirExists(t, directory)
}

func TestCheckpointRejectsReplacementWhileWaitingForDelete(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const id = "sbox-reused"
		handler := newCheckpointTestHandler()
		h := newTestService(t, map[string]svc.Handler{"runsc": handler})
		storeRunningSandbox(t, h, id, "runsc")
		unlock, err := h.captureDeleteLocks.Acquire(t.Context(), id)
		require.NoError(t, err)
		dir := filepath.Join(t.TempDir(), "old")
		done := make(chan error, 1)
		go func() {
			_, err := h.Checkpoint(t.Context(), &runtime.CheckpointRequest{ID: id, CheckpointDir: dir, TimeoutSeconds: 5})
			done <- err
		}()
		synctest.Wait()
		require.Contains(t, h.checkpointing, id)
		h.sandboxManager.Delete(id)
		storeRunningSandbox(t, h, id, "runsc")
		unlock()
		require.Equal(t, codes.FailedPrecondition, status.Code(<-done))
		require.Empty(t, handler.checkpoints)
		require.NoDirExists(t, dir)
	})
}

func TestStoppedCheckpointRetainsOnlyImage(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			handler := newCheckpointTestHandler()
			handler.checkpointFn = func(ctx context.Context, cfg svc.CheckpointConfig) error {
				if err := os.WriteFile(filepath.Join(cfg.Directory, "checkpoint.img"), []byte("sealed"), 0600); err != nil {
					return err
				}
				if timeout {
					<-ctx.Done()
					return nil
				}
				return os.Symlink("missing", filepath.Join(cfg.Directory, "bad"))
			}
			service := newTestService(t, map[string]svc.Handler{"runsc": handler})
			service.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput = true
			const id = "sbox-retain"
			storeRunningSandbox(t, service, id, "runsc")
			dir := filepath.Join(t.TempDir(), "capture")
			_, err := service.Checkpoint(t.Context(), &runtime.CheckpointRequest{ID: id, CheckpointDir: dir, TimeoutSeconds: 1})
			require.ErrorContains(t, err, "CHECKPOINT_OUTPUT_SYNC_INCOMPLETE")
			if timeout {
				require.Equal(t, codes.DeadlineExceeded, status.Code(err))
			} else {
				require.Equal(t, codes.Unavailable, status.Code(err))
			}
			data, err := os.ReadFile(filepath.Join(dir, "checkpoint.img"))
			require.NoError(t, err)
			require.Equal(t, "sealed", string(data))
		})
	}
}

type retainedStopTestHandler struct {
	*checkpointTestHandler
	pending bool
}

func (h *retainedStopTestHandler) CheckpointPending(string) (bool, error) {
	return h.pending, nil
}

func (*retainedStopTestHandler) ValidateCaptureOwner(context.Context, string, string, bool) (bool, error) {
	return true, nil
}

func (h *retainedStopTestHandler) CompleteStoppedCheckpoint(string, string) error {
	h.pending = false
	return nil
}

func TestRetainedStopWaitsForOutputSync(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		h := &retainedStopTestHandler{checkpointTestHandler: newCheckpointTestHandler()}
		s := newTestService(t, map[string]svc.Handler{"runsc": h})
		s.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput = true
		const id = "sbox-reserved"
		storeRunningSandbox(t, s, id, "runsc")
		req := &runtime.CheckpointRequest{ID: id, CheckpointDir: t.TempDir(), TimeoutSeconds: 5}
		image := filepath.Join(req.CheckpointDir, "checkpoint.img")
		bad := filepath.Join(req.CheckpointDir, "bad")
		h.checkpointFn = func(context.Context, svc.CheckpointConfig) error {
			if h.pending {
				return nil // Reuse the stopped capture.
			}
			h.pending = true
			if err := os.WriteFile(image, []byte("saved"), 0600); err != nil {
				return err
			}
			if canceled {
				cancel()
				return nil
			}
			return os.Symlink("missing", bad)
		}
		_, err := s.Checkpoint(ctx, req)
		cancel()
		if canceled {
			require.Equal(t, codes.Canceled, status.Code(err))
		} else {
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.ErrorContains(t, err, "CHECKPOINT_RETRY_RESERVED")
			require.NoError(t, os.Remove(bad))
		}
		require.True(t, h.pending)
		require.FileExists(t, image)
		_, err = s.Checkpoint(t.Context(), req)
		require.NoError(t, err)
		require.False(t, h.pending)
	}
}

type pendingOrphanTestHandler struct {
	*checkpointTestHandler
	orphanID string
	states   []*svc.State
	pending  atomic.Bool
	deleted  []string
}

func (h *pendingOrphanTestHandler) List(context.Context) ([]*svc.State, error) {
	return h.states, nil
}

func (h *pendingOrphanTestHandler) Delete(_ context.Context, id string) error {
	h.deleted = append(h.deleted, id)
	return nil
}

func (h *pendingOrphanTestHandler) CheckpointPending(id string) (bool, error) {
	if id != h.orphanID {
		return false, nil
	}
	return h.pending.Load(), nil
}

func TestPendingOrphanBlocksDeleteUntilDiscardAndRestart(t *testing.T) {
	const orphanID = "sbox-pending-orphan"
	handler := &pendingOrphanTestHandler{
		checkpointTestHandler: newCheckpointTestHandler(),
		orphanID:              orphanID,
		states:                []*svc.State{{ID: orphanID, Status: svc.SandboxStatusExited, InitProcessPid: -1}},
	}
	handler.pending.Store(true)

	service := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunsc: handler})
	// Ordinary unknown ID remains idempotent.
	_, err := service.Delete(t.Context(), &runtime.DeleteRequest{ID: "sbox-ordinary-unknown"})
	require.NoError(t, err)

	// No published metadata, but the pending capture still owns this ID.
	_, err = service.Delete(t.Context(), &runtime.DeleteRequest{ID: orphanID})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.ErrorContains(t, err, "CHECKPOINT_PUBLISH_PENDING")
	require.Empty(t, handler.deleted)
	_, err = service.sandboxManager.ReserveID(orphanID)
	require.Error(t, err, "ID must stay reserved while pending orphan exists")

	// After discard the next startup retires the orphan through normal recovery.
	service.sandboxManager.Stop()
	handler.pending.Store(false)
	mgr, err := sandbox.NewManager(service.config.RootDir, service.serviceHandler, make(chan bool, 1), nil, 10)
	require.NoError(t, err)
	defer mgr.Stop()
	require.Equal(t, []string{orphanID}, handler.deleted)
	reserved, err := mgr.ReserveID(orphanID)
	require.NoError(t, err)
	require.Equal(t, orphanID, reserved)
}

func TestRunscPendingWithoutRuntimeStateBlocksReuse(t *testing.T) {
	const id = "sbox-pending-only"
	handler := &pendingOrphanTestHandler{checkpointTestHandler: newCheckpointTestHandler(), orphanID: id}
	handler.pending.Store(true)
	service := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunsc: handler})
	defer service.sandboxManager.Stop()
	_, err := service.Start(t.Context(), &runtime.StartRequest{
		SandboxID: id, Runtime: config.RuntimeNameRunsc, Network: "none",
		Rootfs: &runtime.RootfsConfig{Type: runtime.RootfsSrcType_LOCAL, Source: &runtime.RootfsConfig_Path{Path: t.TempDir()}},
	})
	require.ErrorContains(t, err, "CHECKPOINT_PUBLISH_PENDING")
	require.Empty(t, handler.deleted)
}
