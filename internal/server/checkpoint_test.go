// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type checkpointTestHandler struct {
	*svc.FakeRuntimeHandler

	mu           sync.Mutex
	filesystem   bool
	checkpointFn func(context.Context, svc.CheckpointConfig) error
	restoreFn    func(context.Context, svc.StartConfig) error
	checkpoints  []svc.CheckpointConfig
	restores     []svc.StartConfig
	restoreDirs  []string
	starts       []svc.StartConfig
	deleteCalls  int
}

func newCheckpointTestHandler() *checkpointTestHandler {
	return &checkpointTestHandler{FakeRuntimeHandler: svc.NewFakeRuntimeHandler()}
}

func (h *checkpointTestHandler) CheckpointRestoreCapabilities() svc.CheckpointRestoreCapabilities {
	return svc.CheckpointRestoreCapabilities{FilesystemCheckpoint: h.filesystem}
}

func (h *checkpointTestHandler) Start(ctx context.Context, config svc.StartConfig) error {
	h.mu.Lock()
	h.starts = append(h.starts, config)
	h.mu.Unlock()
	return nil
}

func (h *checkpointTestHandler) Delete(_ context.Context, _ string) error {
	h.mu.Lock()
	h.deleteCalls++
	h.mu.Unlock()
	return nil
}

func (h *checkpointTestHandler) Checkpoint(
	ctx context.Context,
	config svc.CheckpointConfig,
) error {
	h.mu.Lock()
	h.checkpoints = append(h.checkpoints, config)
	fn := h.checkpointFn
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, config)
	}
	return os.WriteFile(filepath.Join(config.Directory, "checkpoint.img"), []byte("image"), 0600)
}

func (h *checkpointTestHandler) Restore(
	ctx context.Context,
	config svc.StartConfig,
) error {
	h.mu.Lock()
	h.restores = append(h.restores, config)
	h.restoreDirs = append(h.restoreDirs, config.CheckpointDir)
	fn := h.restoreFn
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, config)
	}
	return nil
}

func storeRunningSandbox(t *testing.T, service *sandboxService, id, runtimeName string) {
	t.Helper()
	require.NoError(t, service.sandboxManager.StoreMetadata(id, &runtime.SandboxMetadata{
		ID:             id,
		RuntimeHandler: runtimeName,
	}))
	sb, err := service.sandboxManager.Get(id)
	require.NoError(t, err)
	sb.Spec.Process = &specs.Process{}
}

func TestCheckpointForwardsRequest(t *testing.T) {
	handler := newCheckpointTestHandler()
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	storeRunningSandbox(t, service, "sbox-checkpoint", "runsc")
	directory := filepath.Join(t.TempDir(), "checkpoint")

	response, err := service.Checkpoint(context.Background(), &runtime.CheckpointRequest{
		ID:             "sbox-checkpoint",
		CheckpointDir:  directory,
		TimeoutSeconds: 5,
		Compress:       true,
		LeaveRunning:   true,
	})
	require.NoError(t, err)
	require.NotNil(t, response)
	require.Len(t, handler.checkpoints, 1)
	assert.Equal(t, svc.CheckpointConfig{
		ID:           "sbox-checkpoint",
		Directory:    directory,
		CgroupPath:   "",
		Compress:     true,
		LeaveRunning: true,
	}, handler.checkpoints[0])
	assert.FileExists(t, filepath.Join(directory, "checkpoint.img"))
	assert.Zero(t, handler.deleteCalls)
}

func TestCheckpointFailureCleansResidualsWithoutDeletingSource(t *testing.T) {
	handler := newCheckpointTestHandler()
	handler.checkpointFn = func(_ context.Context, config svc.CheckpointConfig) error {
		require.NoError(t, os.WriteFile(
			filepath.Join(config.Directory, "partial"),
			[]byte("partial"),
			0600,
		))
		return errors.New("runtime checkpoint failed")
	}
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	storeRunningSandbox(t, service, "sbox-failure", "runsc")
	directory := filepath.Join(t.TempDir(), "checkpoint")
	require.NoError(t, os.Mkdir(directory, 0700))

	_, err := service.Checkpoint(context.Background(), &runtime.CheckpointRequest{
		ID:             "sbox-failure",
		CheckpointDir:  directory,
		TimeoutSeconds: 5,
		LeaveRunning:   true,
	})
	require.Error(t, err)
	assert.ErrorContains(t, err, "source sandbox state is not guaranteed")
	entries, readErr := os.ReadDir(directory)
	require.NoError(t, readErr)
	assert.Empty(t, entries)
	assert.Zero(t, handler.deleteCalls)
}

func TestCheckpointRetainsSealedOutputWhenSourceStopPending(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		sync, badSync, cancel, filesystem bool
		code                              codes.Code
	}{
		{name: "retained", code: codes.Unavailable},
		{name: "synced", sync: true, code: codes.Unavailable},
		{name: "sync failure", sync: true, badSync: true, code: codes.Unavailable},
		{name: "canceled after seal", sync: true, cancel: true, code: codes.Canceled},
		{name: "filesystem sealed before stop", filesystem: true, code: codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			handler := newCheckpointTestHandler()
			handler.filesystem = tc.filesystem
			handler.checkpointFn = func(ctx context.Context, cfg svc.CheckpointConfig) error {
				require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, "manifest.json"), []byte("sealed"), 0600))
				if cfg.Filesystem {
					require.NoError(t, cfg.PersistFilesystem(ctx))
				}
				if tc.badSync {
					require.NoError(t, os.Symlink("missing", filepath.Join(cfg.Directory, "bad")))
				}
				if tc.cancel {
					cancel()
				}
				return errors.Join(svc.ErrCheckpointSourceStopPending, errors.New("unreadable process identity"))
			}
			h := newTestService(t, map[string]svc.Handler{"runsc": handler})
			h.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput = tc.sync
			const id = "sbox-sealed"
			storeRunningSandbox(t, h, id, "runsc")
			directory := filepath.Join(t.TempDir(), "checkpoint")
			request := &runtime.CheckpointRequest{ID: id, TimeoutSeconds: 5}
			if tc.filesystem {
				request.FilesystemDir = directory
			} else {
				request.CheckpointDir = directory
			}
			_, err := h.Checkpoint(ctx, request)
			require.Equal(t, tc.code, status.Code(err))
			require.ErrorContains(t, err, "sealed checkpoint retained at "+directory)
			require.ErrorContains(t, err, "retry Delete for source "+id)
			require.ErrorContains(t, err, "unreadable process identity")
			details := status.Convert(err).Details()
			require.Len(t, details, 1)
			info, ok := details[0].(*errdetails.ErrorInfo)
			require.True(t, ok)
			require.Equal(t, "CHECKPOINT_SOURCE_STOP_UNCONFIRMED", info.Reason)
			require.Equal(t, runtime.SandboxService_ServiceDesc.ServiceName, info.Domain)
			syncState := "disabled"
			if tc.sync || tc.filesystem {
				syncState = "complete"
			}
			if tc.badSync || tc.cancel {
				require.ErrorContains(t, err, "output synchronization incomplete")
				syncState = "incomplete"
			}
			require.Equal(t, map[string]string{"sandbox_id": id, "checkpoint_dir": directory, "output_sync": syncState}, info.Metadata)
			data, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
			require.NoError(t, err)
			require.Equal(t, "sealed", string(data))
			require.Zero(t, handler.deleteCalls)
		})
	}
}

func TestCheckpointTimeoutCleansCreatedDirectory(t *testing.T) {
	handler := newCheckpointTestHandler()
	handler.checkpointFn = func(ctx context.Context, config svc.CheckpointConfig) error {
		require.NoError(t, os.WriteFile(
			filepath.Join(config.Directory, "partial"),
			[]byte("partial"),
			0600,
		))
		<-ctx.Done()
		return ctx.Err()
	}
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	storeRunningSandbox(t, service, "sbox-timeout", "runsc")
	directory := filepath.Join(t.TempDir(), "checkpoint")

	_, err := service.Checkpoint(context.Background(), &runtime.CheckpointRequest{
		ID:             "sbox-timeout",
		CheckpointDir:  directory,
		TimeoutSeconds: 1,
	})
	require.Error(t, err)
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
	assert.NoDirExists(t, directory)
	assert.Zero(t, handler.deleteCalls)
}

func TestCheckpointRejectsConcurrentOperation(t *testing.T) {
	handler := newCheckpointTestHandler()
	started := make(chan struct{})
	release := make(chan struct{})
	handler.checkpointFn = func(_ context.Context, config svc.CheckpointConfig) error {
		close(started)
		<-release
		return os.WriteFile(filepath.Join(config.Directory, "checkpoint.img"), []byte("image"), 0600)
	}
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	storeRunningSandbox(t, service, "sbox-concurrent", "runsc")
	root := t.TempDir()
	firstResult := make(chan error, 1)
	go func() {
		_, err := service.Checkpoint(context.Background(), &runtime.CheckpointRequest{
			ID:             "sbox-concurrent",
			CheckpointDir:  filepath.Join(root, "first"),
			TimeoutSeconds: 5,
		})
		firstResult <- err
	}()
	<-started

	_, err := service.Checkpoint(context.Background(), &runtime.CheckpointRequest{
		ID:             "sbox-concurrent",
		CheckpointDir:  filepath.Join(root, "second"),
		TimeoutSeconds: 5,
	})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	close(release)
	assert.NoError(t, <-firstResult)
}

func TestFilesystemCheckpointProtectsSourceAndOutputUntilCaptureReturns(t *testing.T) {
	handler := newCheckpointTestHandler()
	handler.filesystem = true
	started, release := make(chan struct{}), make(chan struct{})
	handler.checkpointFn = func(ctx context.Context, cfg svc.CheckpointConfig) error {
		if !cfg.Filesystem {
			return errors.New("full capture entered the filesystem capture's directory")
		}
		close(started)
		select {
		case <-release:
			if err := os.WriteFile(filepath.Join(cfg.Directory, "filesystem.img"), []byte("filesystem"), 0600); err != nil {
				return err
			}
			return cfg.PersistFilesystem(ctx)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	service := newTestService(t, map[string]svc.Handler{"runsc": handler, "firecracker": handler})
	const source, full = "sbox-filesystem", "sbox-full"
	storeSandboxForDelete(t, service, source)
	storeRunningSandbox(t, service, source, "runsc")
	storeRunningSandbox(t, service, full, "firecracker")
	output := t.TempDir()
	captured := make(chan error, 1)
	go func() {
		_, err := service.Checkpoint(t.Context(), &runtime.CheckpointRequest{
			ID: source, FilesystemDir: output, TimeoutSeconds: 5, LeaveRunning: true,
		})
		captured <- err
	}()
	select {
	case <-started:
	case err := <-captured:
		t.Fatalf("filesystem capture ended before reaching runtime: %v", err)
	case <-time.After(time.Second):
		t.Fatal("filesystem capture did not start")
	}

	_, err := service.Checkpoint(t.Context(), &runtime.CheckpointRequest{
		ID: full, CheckpointDir: output, TimeoutSeconds: 5,
	})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.ErrorContains(t, err, "overlaps directory")

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err = service.Delete(ctx, &runtime.DeleteRequest{ID: source})
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	_, err = service.sandboxManager.Get(source)
	assert.NoError(t, err, "Delete must retain the source identity while capture is running")

	close(release)
	require.NoError(t, <-captured)
	require.FileExists(t, filepath.Join(output, "filesystem.img"))
	_, err = service.Delete(t.Context(), &runtime.DeleteRequest{ID: source})
	require.NoError(t, err)
	require.Equal(t, 1, handler.deleteCalls)
}

func TestCheckpointValidatesRequestAndRuntime(t *testing.T) {
	service := newTestService(t, map[string]svc.Handler{
		"runsc": svc.NewFakeRuntimeHandler(),
	})
	storeRunningSandbox(t, service, "sbox-unsupported", "runsc")

	_, err := service.Checkpoint(context.Background(), &runtime.CheckpointRequest{
		ID:            "sbox-unsupported",
		CheckpointDir: filepath.Join(t.TempDir(), "checkpoint"),
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = service.Checkpoint(context.Background(), &runtime.CheckpointRequest{
		ID:             "sbox-unsupported",
		CheckpointDir:  filepath.Join(t.TempDir(), "checkpoint"),
		TimeoutSeconds: 1,
	})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}

func TestCheckpointDirectoryValidation(t *testing.T) {
	root := t.TempDir()
	t.Run("missing leaf is created and removed on cleanup", func(t *testing.T) {
		path := filepath.Join(root, "created")
		directory, err := prepareCheckpointOutputDirectory(path)
		require.NoError(t, err)
		assert.True(t, directory.created)
		require.NoError(t, directory.cleanup())
		assert.NoDirExists(t, path)
	})

	t.Run("existing empty directory is preserved on cleanup", func(t *testing.T) {
		path := filepath.Join(root, "existing")
		require.NoError(t, os.Mkdir(path, 0700))
		directory, err := prepareCheckpointOutputDirectory(path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(path, "partial"), []byte("x"), 0600))
		require.NoError(t, directory.cleanup())
		assert.DirExists(t, path)
		entries, readErr := os.ReadDir(path)
		require.NoError(t, readErr)
		assert.Empty(t, entries)
	})

	t.Run("nonempty output is rejected", func(t *testing.T) {
		path := filepath.Join(root, "nonempty")
		require.NoError(t, os.Mkdir(path, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(path, "owned"), []byte("x"), 0600))
		_, err := prepareCheckpointOutputDirectory(path)
		assert.ErrorIs(t, err, errord.ErrFailedPrecondition)
	})

	t.Run("relative path is rejected", func(t *testing.T) {
		_, err := prepareCheckpointOutputDirectory("relative/checkpoint")
		assert.ErrorIs(t, err, errord.ErrInvalidArgument)
	})

	t.Run("symbolic link component is rejected", func(t *testing.T) {
		target := filepath.Join(root, "target")
		link := filepath.Join(root, "link")
		require.NoError(t, os.Mkdir(target, 0700))
		require.NoError(t, os.Symlink(target, link))
		_, err := prepareCheckpointOutputDirectory(filepath.Join(link, "checkpoint"))
		assert.ErrorIs(t, err, errord.ErrInvalidArgument)
	})
}

func TestFirecrackerFullCheckpointReportsInvalidOutputDidNotStart(t *testing.T) {
	handler := newCheckpointTestHandler()
	service := newTestService(t, map[string]svc.Handler{config.RuntimeNameFirecracker: handler})
	const id = "sbox-full-invalid-output"
	storeRunningSandbox(t, service, id, config.RuntimeNameFirecracker)
	output := filepath.Join(t.TempDir(), "symlink")
	require.NoError(t, os.Symlink(t.TempDir(), output))

	stream := &startFailureStream{}
	ctx := grpc.NewContextWithServerTransportStream(t.Context(), stream)
	_, err := service.Checkpoint(ctx, &runtime.CheckpointRequest{
		ID: id, TimeoutSeconds: 5, CheckpointDir: output, LeaveRunning: true,
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Equal(t, []string{"not-started-v1"}, stream.trailers.Get("x-checkpoint-outcome"))
	assert.Empty(t, handler.checkpoints)
}

func TestCheckpointInputDirectoryValidation(t *testing.T) {
	directory := t.TempDir()
	_, err := validateCheckpointInputDirectory(directory)
	assert.ErrorIs(t, err, errord.ErrFailedPrecondition)

	require.NoError(t, os.WriteFile(filepath.Join(directory, "checkpoint.img"), []byte("image"), 0600))
	got, err := validateCheckpointInputDirectory(directory)
	require.NoError(t, err)
	assert.Equal(t, directory, got)
}

func TestCheckpointGuestMemoryResources(t *testing.T) {
	limit := int64(256 << 20)
	swap := int64(512 << 20)
	got := checkpointGuestMemoryResources(&specs.Spec{
		Linux: &specs.Linux{
			Resources: &specs.LinuxResources{
				Memory: &specs.LinuxMemory{
					Limit: &limit,
					Swap:  &swap,
				},
			},
		},
	})
	require.NotNil(t, got)
	assert.Equal(t, limit, got.MemoryLimitInBytes)
	assert.Equal(t, swap, got.MemorySwapLimitInBytes)

	assert.Nil(t, checkpointGuestMemoryResources(nil))
	assert.Nil(t, checkpointGuestMemoryResources(&specs.Spec{
		Linux: &specs.Linux{
			Resources: &specs.LinuxResources{
				Memory: &specs.LinuxMemory{},
			},
		},
	}))
}

func TestStartSandboxRuntimeDispatchesRestore(t *testing.T) {
	handler := newCheckpointTestHandler()
	service := buildServiceWithOptions(AddHandler("runsc", handler))
	config := svc.StartConfig{
		ID:            "sbox-restored",
		CheckpointDir: "/checkpoints/one",
	}

	require.NoError(t, service.startSandboxRuntime(context.Background(), "runsc", config))
	require.Len(t, handler.restores, 1)
	assert.Equal(t, config, handler.restores[0])
	assert.Equal(t, "/checkpoints/one", handler.restoreDirs[0])
	assert.Empty(t, handler.starts)
}

func TestStartSandboxRuntimeUsesStartWithoutCheckpoint(t *testing.T) {
	handler := newCheckpointTestHandler()
	service := buildServiceWithOptions(AddHandler("runsc", handler))
	config := svc.StartConfig{ID: "sbox-started"}

	require.NoError(t, service.startSandboxRuntime(context.Background(), "runsc", config))
	require.Len(t, handler.starts, 1)
	assert.Equal(t, config, handler.starts[0])
	assert.Empty(t, handler.restores)
}

func TestStartSandboxRuntimeRejectsUnsupportedRestore(t *testing.T) {
	service := buildServiceWithOptions(AddHandler("runc", svc.NewFakeRuntimeHandler()))
	err := service.startSandboxRuntime(context.Background(), "runc", svc.StartConfig{
		ID:            "sbox-restored",
		CheckpointDir: "/checkpoints/one",
	})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}

func TestCheckpointTimeoutIncludesDinDOwnerPin(t *testing.T) {
	handler := newCheckpointTestHandler()
	h := newTestService(t, map[string]svc.Handler{"runsc": handler})
	id := "sbox-locked-checkpoint"
	storeRunningSandbox(t, h, id, "runsc")
	sb, err := h.sandboxManager.Get(id)
	require.NoError(t, err)
	record := testDinDRecord(strings.Repeat("b", 32), id)
	root := h.config.DinDStateRoot()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "records"), 0700))
	require.NoError(t, writePrivateJSON(filepath.Join(root, "records", record.CollectionID+".json"), record, 0600))
	require.NoError(t, h.dindLeases().Create(record.CollectionID))
	release, err := h.claimDinDSandbox(t.Context(), &record)
	require.NoError(t, err)
	defer release()
	sb.Metadata.DindCollectionID = record.CollectionID
	h.imageMod, err = imagemanager.NewModule(imagemanager.Config{Root: t.TempDir(), DisableCgroup: true, ManagedPulls: true, OSSTemplate: "../../configs/oss.json", NydusTemplate: "../../configs/registry.json", OSSAuthsPath: "../../configs/oss_auths.json", RegistryAuthsPath: "../../configs/registry_auths.json"})
	require.NoError(t, err)
	defer h.imageMod.Stop()
	reader, err := h.dindLeases().ReadLock(t.Context(), record.CollectionID)
	require.NoError(t, err)
	releaseReader := make(chan struct{})
	unlocked := make(chan struct{})
	go func() {
		select {
		case <-time.After(1800 * time.Millisecond):
		case <-releaseReader:
		}
		_ = reader.Close()
		close(unlocked)
	}()
	defer func() { close(releaseReader); <-unlocked }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "snapshot")
	started := time.Now()
	_, err = h.Checkpoint(ctx, &runtime.CheckpointRequest{ID: id, CheckpointDir: dir, TimeoutSeconds: 1})
	t.Logf("checkpoint returned %s after %s, runtime calls %d", status.Code(err), time.Since(started), len(handler.checkpoints))
	require.Equal(t, codes.DeadlineExceeded, status.Code(err))
	require.Empty(t, handler.checkpoints)
	require.NoDirExists(t, dir)
}

func TestFilesystemCheckpointRejectsUnsupportedSources(t *testing.T) {
	for _, tc := range []struct {
		name, collection string
		capable          bool
	}{
		{name: "runtime lacks capability"},
		{name: "native DinD", collection: strings.Repeat("a", 32), capable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := newCheckpointTestHandler()
			handler.filesystem = tc.capable
			service := newTestService(t, map[string]svc.Handler{"runsc": handler})
			const id = "sbox-fs-unsupported"
			storeRunningSandbox(t, service, id, "runsc")
			sandbox, err := service.sandboxManager.Get(id)
			require.NoError(t, err)
			sandbox.Metadata.DindCollectionID = tc.collection
			directory := filepath.Join(t.TempDir(), "filesystem")

			request := &runtime.CheckpointRequest{ID: id, TimeoutSeconds: 5, FilesystemDir: directory}
			_, err = service.Checkpoint(t.Context(), request)
			require.Equal(t, codes.Unimplemented, status.Code(err))
			assert.Empty(t, handler.checkpoints)
			assert.NoDirExists(t, directory)
		})
	}
}

type pendingFilesystemCheckpointHandler struct {
	*checkpointTestHandler
}

func (*pendingFilesystemCheckpointHandler) CheckpointPending(string) (bool, error) {
	return true, nil
}

func TestFilesystemCheckpointCannotReplacePendingFullCheckpoint(t *testing.T) {
	handler := &pendingFilesystemCheckpointHandler{checkpointTestHandler: newCheckpointTestHandler()}
	handler.filesystem = true
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	const id = "sbox-full-pending"
	storeRunningSandbox(t, service, id, "runsc")
	directory := filepath.Join(t.TempDir(), "filesystem")

	stream := &startFailureStream{}
	ctx := grpc.NewContextWithServerTransportStream(t.Context(), stream)
	_, err := service.Checkpoint(ctx, &runtime.CheckpointRequest{ID: id, TimeoutSeconds: 5, FilesystemDir: directory})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.ErrorContains(t, err, "CHECKPOINT_PUBLISH_PENDING")
	assert.Empty(t, stream.trailers.Get("sandboxd-source-running"))
	assert.Empty(t, handler.checkpoints)
	assert.NoDirExists(t, directory)
}

func TestFilesystemCheckpointPreflightReportsOnlySettledRejection(t *testing.T) {
	handler := newCheckpointTestHandler()
	handler.filesystem = true
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	const id = "sbox-fs-preflight"
	storeRunningSandbox(t, service, id, "runsc")
	directory := t.TempDir()
	marker := filepath.Join(directory, "existing")
	require.NoError(t, os.WriteFile(marker, []byte("keep"), 0600))
	request := &runtime.CheckpointRequest{ID: id, TimeoutSeconds: 5, FilesystemDir: directory}

	stream := &startFailureStream{}
	ctx := grpc.NewContextWithServerTransportStream(t.Context(), stream)
	_, err := service.Checkpoint(ctx, request)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Equal(t, []string{"true"}, stream.trailers.Get("sandboxd-source-running"))
	assert.FileExists(t, marker)
	assert.Empty(t, handler.checkpoints)

	service.checkpointing = map[string]string{id: filepath.Join(t.TempDir(), "active")}
	stream = &startFailureStream{}
	ctx = grpc.NewContextWithServerTransportStream(t.Context(), stream)
	_, err = service.Checkpoint(ctx, request)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Empty(t, stream.trailers.Get("sandboxd-source-running"))
}

func TestFilesystemCheckpointPreservesUncertainOutput(t *testing.T) {
	handler := newCheckpointTestHandler()
	handler.filesystem = true
	service := newTestService(t, map[string]svc.Handler{"runsc": handler})
	storeRunningSandbox(t, service, "sbox-fs-uncertain", "runsc")
	directory := filepath.Join(t.TempDir(), "filesystem")
	request := &runtime.CheckpointRequest{
		ID: "sbox-fs-uncertain", TimeoutSeconds: 5, FilesystemDir: directory,
	}
	request.CheckpointDir = directory
	_, err := service.Checkpoint(t.Context(), request)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Empty(t, handler.checkpoints)
	request.CheckpointDir = ""

	handler.checkpointFn = func(ctx context.Context, config svc.CheckpointConfig) error {
		require.NoError(t, os.WriteFile(filepath.Join(config.Directory, "partial"), []byte("state unknown"), 0600))
		return context.DeadlineExceeded
	}
	_, err = service.Checkpoint(t.Context(), request)
	require.Equal(t, codes.DeadlineExceeded, status.Code(err))
	assert.FileExists(t, filepath.Join(directory, "partial"))
	assert.Zero(t, handler.deleteCalls)
}
