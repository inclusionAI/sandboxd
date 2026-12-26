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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/sirupsen/logrus"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type checkpointDirectory struct {
	path     string
	created  bool
	external bool
}

func (h *sandboxService) Checkpoint(
	ctx context.Context,
	request *runtime.CheckpointRequest,
) (*runtime.CheckpointResponse, error) {
	if h.rebootGate != nil {
		if !h.rebootGate.enter() {
			return nil, errord.ToGRPCf(errord.ErrUnavailable, "sandbox checkpoint is closed for node maintenance")
		}
		defer h.rebootGate.leave()
	}
	started := time.Now()
	if request == nil {
		return nil, errord.ToGRPCf(errord.ErrInvalidArgument, "checkpoint request is nil")
	}
	if strings.TrimSpace(request.ID) == "" {
		return nil, errord.ToGRPCf(errord.ErrInvalidArgument, "sandbox ID is required")
	}
	if request.TimeoutSeconds == 0 {
		return nil, errord.ToGRPCf(
			errord.ErrInvalidArgument,
			"checkpoint timeout_seconds must be greater than zero",
		)
	}

	checkpointCtx, cancel := context.WithTimeout(
		ctx,
		time.Duration(request.TimeoutSeconds)*time.Second,
	)
	defer cancel()

	filesystem := request.FilesystemDir != ""
	output, err := checkpointDirectorySelection(request.CheckpointDir, request.FilesystemDir)
	if err != nil {
		return nil, errord.ToGRPC(err)
	}
	if filesystem && (request.Compress || request.SnapshotType != "") {
		return nil, errord.ToGRPCf(errord.ErrInvalidArgument, "filesystem checkpoint requires default compression and snapshot type")
	}

	sandbox, err := h.sandboxManager.Get(request.ID)
	if err != nil {
		return nil, errord.ToGRPC(err)
	}
	if sandbox.Metadata == nil || sandbox.Metadata.RuntimeHandler == "" {
		return nil, errord.ToGRPCf(
			errord.ErrFailedPrecondition,
			"sandbox %s has no runtime metadata",
			request.ID,
		)
	}
	handler, ok := h.serviceHandler.Get(sandbox.Metadata.RuntimeHandler)
	if !ok {
		return nil, errord.ToGRPC(errord.ErrNotImplemented)
	}
	checkpointHandler, ok := handler.(svc.CheckpointHandler)
	if !ok {
		return nil, errord.ToGRPCf(
			errord.ErrNotImplemented,
			"runtime %q does not support checkpoint",
			sandbox.Metadata.RuntimeHandler,
		)
	}
	reserved, outputErr := h.beginCheckpoint(request.ID, output)
	if !reserved {
		return nil, errord.ToGRPC(outputErr)
	}
	defer h.finishCheckpoint(request.ID)
	if outputErr != nil && !filesystem && sandbox.Metadata.RuntimeHandler == config.RuntimeNameRunsc {
		return nil, errord.ToGRPC(outputErr)
	}

	unlock, err := h.captureDeleteLocks.Acquire(checkpointCtx, request.ID)
	if err != nil {
		return nil, errord.ToGRPC(err)
	}
	defer unlock()
	current, err := h.sandboxManager.Get(request.ID)
	if err != nil || current.Generation() != sandbox.Generation() || current.Metadata == nil || current.Metadata.RuntimeHandler != sandbox.Metadata.RuntimeHandler ||
		current.Status == nil {
		return nil, errord.ToGRPCf(errord.ErrFailedPrecondition, "checkpoint source %s changed or stopped", request.ID)
	}
	sandbox = current
	if !filesystem {
		if _, err := h.dindOwnerPin(checkpointCtx, request.ID, sandbox.Metadata); err != nil {
			return nil, errord.ToGRPC(err)
		}
	}
	publisher, _ := handler.(svc.CheckpointRecovery)
	var retry bool
	if publisher != nil {
		retry, err = publisher.CheckpointPending(request.ID)
		if err != nil {
			return nil, errord.ToGRPC(err)
		}
	}
	if retry && filesystem {
		return nil, errord.ToGRPCf(errord.ErrFailedPrecondition, "CHECKPOINT_PUBLISH_PENDING: retry the original full checkpoint")
	}
	if retry && request.LeaveRunning {
		return nil, errord.ToGRPCf(errord.ErrFailedPrecondition, "CHECKPOINT_PUBLISH_PENDING: retry a stopping checkpoint")
	}
	if !retry && current.Status.Get().State() != runtime.SandboxState_SANDBOX_STATE_RUNNING {
		return nil, errord.ToGRPCf(errord.ErrFailedPrecondition, "sandbox %s is not running", request.ID)
	}
	if filesystem {
		if outputErr != nil {
			markCheckpointSourceRunning(ctx)
			return nil, errord.ToGRPC(outputErr)
		}
		if !supportsFilesystemCheckpoint(handler) || sandbox.Metadata.GetDindCollectionID() != "" {
			markCheckpointSourceRunning(ctx)
			return nil, errord.ToGRPCf(errord.ErrNotImplemented, "filesystem checkpoint is unavailable for sandbox %s", request.ID)
		}
		directory, err := prepareCheckpointOutputDirectory(output)
		if err != nil {
			markCheckpointSourceRunning(ctx)
			return nil, errord.ToGRPC(err)
		}
		return captureFilesystem(ctx, checkpointCtx, checkpointHandler, request, directory)
	}
	// Only a definitive preflight rejection of this live request allows the
	// caller to roll back guest preparation. A pending stop, conflicting
	// capture or lost reply must keep its reservation.
	reject := func(err error) error {
		if request.LeaveRunning && checkpointCtx.Err() == nil && status.Code(err) != codes.Canceled && status.Code(err) != codes.DeadlineExceeded {
			_ = grpc.SetTrailer(ctx, metadata.Pairs("x-checkpoint-outcome", "not-started-v1"))
		}
		return err
	}
	if outputErr != nil {
		return nil, reject(errord.ToGRPC(outputErr))
	}

	// An external execution owner reserves a unique directory before capture.
	// It alone may reclaim it after an uncertain outcome or failed outer sync.
	var managed bool
	guard, _ := handler.(svc.RetainedCheckpointHandler)
	if guard != nil {
		managed, err = guard.ValidateCaptureOwner(ctx, request.ID, request.CheckpointDir, retry)
		if err != nil {
			return nil, reject(errord.ToGRPCf(errord.ErrInvalidArgument, "checkpoint output: %v", err))
		}
	}
	directory := &checkpointDirectory{path: request.CheckpointDir}
	if !managed || !retry {
		directory, err = prepareCheckpointOutputDirectory(request.CheckpointDir)
		if err != nil {
			return nil, reject(errord.ToGRPC(err))
		}
	}
	directory.external = managed
	cgroupPath := ""
	var resources *runtime.LinuxSandboxResources
	if config.IsFirecrackerFamily(sandbox.Metadata.RuntimeHandler) {
		resource, resourceErr := h.sandboxManager.CollectResourceByID(request.ID)
		if resourceErr != nil {
			_ = directory.cleanup()
			return nil, reject(errord.ToGRPC(resourceErr))
		}
		cgroupPath = resource.Resources[config.ResourceNameCgroup]
		resources = checkpointGuestMemoryResources(sandbox.Spec)
		if resources == nil {
			resources = sandbox.Status.Get().Resources
		}
	}
	// A reserved replay already has the daemon-owned metadata that was
	// captured before the source stopped. Do not recapture it from live state.
	release := func() {}
	if !managed || !retry {
		release, err = h.checkpointExtraImages(checkpointCtx, sandbox.Metadata.GetDindCollectionID(), directory.path)
		if err != nil {
			cleanupErr := directory.cleanup()
			return nil, reject(errord.ToGRPC(errors.Join(fmt.Errorf("prepare DinD checkpoint: %w", err), cleanupErr)))
		}
	}
	captureStarted := time.Now()
	captureErr := h.withTransientFirecrackerCheckpointMemory(
		checkpointCtx,
		sandbox.Metadata.RuntimeHandler,
		request.ID,
		cgroupPath,
		resources,
		handler,
		true,
		func() error {
			cfg := svc.CheckpointConfig{
				ID:           request.ID,
				Directory:    directory.path,
				CgroupPath:   cgroupPath,
				Compress:     request.Compress,
				LeaveRunning: request.LeaveRunning,
				SnapshotType: request.SnapshotType,
			}
			return checkpointHandler.Checkpoint(checkpointCtx, cfg)
		},
	)
	release()
	stopPending := errors.Is(captureErr, svc.ErrCheckpointSourceStopPending)
	if captureErr != nil && !stopPending {
		if publisher != nil && !request.LeaveRunning {
			pending, stateErr := publisher.CheckpointPending(request.ID)
			if managed && pending && stateErr == nil {
				return nil, status.Errorf(codes.FailedPrecondition, "CHECKPOINT_RETRY_RESERVED: %s: %v", request.ID, captureErr)
			}
			if pending || stateErr != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "CHECKPOINT_PUBLISH_PENDING: %s: %v", request.ID, captureErr)
			}
		}
		if errors.Is(captureErr, svc.ErrCheckpointOutputUncertain) {
			code := codes.Unavailable
			if checkpointCtx.Err() != nil {
				code = status.FromContextError(checkpointCtx.Err()).Code()
			}
			return nil, status.Errorf(code, "CHECKPOINT_OUTPUT_UNCERTAIN: retained at %s: %v", directory.path, captureErr)
		}
		if checkpointCtx.Err() != nil {
			captureErr = checkpointCtx.Err()
		}
		operationErr := fmt.Errorf(
			"checkpoint sandbox %s failed; source sandbox state is not guaranteed: %w",
			request.ID,
			captureErr,
		)
		if cleanupErr := directory.cleanup(); cleanupErr != nil {
			operationErr = errors.Join(operationErr, fmt.Errorf(
				"clean checkpoint residuals in %s: %w",
				directory.path,
				cleanupErr,
			))
		}
		return nil, errord.ToGRPC(operationErr)
	}
	captureDuration := time.Since(captureStarted)
	var syncDuration time.Duration
	syncState := "disabled"
	if h.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput {
		syncStarted := time.Now()
		err := syncCheckpointOutput(checkpointCtx, directory.path)
		syncDuration = time.Since(syncStarted)
		if err != nil {
			if stopPending {
				captureErr = errors.Join(captureErr, fmt.Errorf("output synchronization incomplete: %w", err))
				return nil, retainedCheckpointError(checkpointCtx, directory.path, request.ID, "incomplete", captureErr)
			}
			if !request.LeaveRunning {
				code := codes.Unavailable
				if checkpointCtx.Err() != nil {
					code = status.FromContextError(checkpointCtx.Err()).Code()
				} else if managed {
					return nil, status.Errorf(codes.FailedPrecondition, "CHECKPOINT_RETRY_RESERVED: %s: output synchronization incomplete: %v", request.ID, err)
				}
				return nil, status.Errorf(code, "CHECKPOINT_OUTPUT_SYNC_INCOMPLETE: stopped checkpoint retained at %s: %v", directory.path, err)
			}
			operationErr := fmt.Errorf(
				"checkpoint sandbox %s output persistence barrier failed; source sandbox state is not guaranteed: %w",
				request.ID, err,
			)
			if cleanupErr := directory.cleanup(); cleanupErr != nil {
				operationErr = errors.Join(operationErr, fmt.Errorf("clean checkpoint residuals in %s: %w", directory.path, cleanupErr))
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, errord.ToGRPC(operationErr)
			}
			return nil, errord.ToGRPCf(errord.ErrUnavailable, "%v", operationErr)
		}
		syncState = "complete"
	}
	if stopPending {
		return nil, retainedCheckpointError(checkpointCtx, directory.path, request.ID, syncState, captureErr)
	}
	if managed && !request.LeaveRunning {
		if err := guard.CompleteStoppedCheckpoint(request.ID, directory.path); err != nil {
			return nil, errord.ToGRPC(fmt.Errorf("complete stopped checkpoint %s: %w", request.ID, err))
		}
	}
	logrus.WithFields(logrus.Fields{
		"sandbox_id":     request.ID,
		"runtime_ms":     float64(captureDuration.Microseconds()) / 1000,
		"sync_output":    h.config.PluginConfig.RuntimeConfig.CheckpointSync.SyncOutput,
		"sync_output_ms": float64(syncDuration.Microseconds()) / 1000,
		"total_ms":       float64(time.Since(started).Microseconds()) / 1000,
	}).Info("checkpoint stages completed")
	return &runtime.CheckpointResponse{}, nil
}

// The runtime has already committed the checkpoint artifact.
// Retrying Delete can finish the source stop without recapturing the guest.
func retainedCheckpointError(ctx context.Context, path, id, syncState string, cause error) error {
	code := codes.Unavailable
	if err := ctx.Err(); err != nil {
		code = status.FromContextError(err).Code()
	}
	st := status.Newf(code, "sealed checkpoint retained at %s, retry Delete for source %s: %v", path, id, cause)
	withInfo, err := st.WithDetails(&errdetails.ErrorInfo{
		Reason:   "CHECKPOINT_SOURCE_STOP_UNCONFIRMED",
		Domain:   runtime.SandboxService_ServiceDesc.ServiceName,
		Metadata: map[string]string{"checkpoint_dir": path, "sandbox_id": id, "output_sync": syncState},
	})
	if err != nil {
		return st.Err()
	}
	return withInfo.Err()
}

func checkpointDirectorySelection(checkpoint, filesystem string) (string, error) {
	if (checkpoint == "") == (filesystem == "") {
		return "", fmt.Errorf("exactly one of checkpoint_dir or filesystem_dir is required: %w", errord.ErrInvalidArgument)
	}
	if filesystem != "" {
		return filesystem, nil
	}
	return checkpoint, nil
}

func supportsFilesystemCheckpoint(handler svc.Handler) bool {
	provider, ok := handler.(svc.CheckpointRestoreCapabilitiesProvider)
	return ok && provider.CheckpointRestoreCapabilities().FilesystemCheckpoint
}

func markCheckpointSourceRunning(ctx context.Context) {
	_ = grpc.SetTrailer(ctx, metadata.Pairs("sandboxd-source-running", "true"))
}

func captureFilesystem(
	rpcCtx, captureCtx context.Context,
	handler svc.CheckpointHandler,
	request *runtime.CheckpointRequest,
	directory *checkpointDirectory,
) (*runtime.CheckpointResponse, error) {
	err := handler.Checkpoint(captureCtx, svc.CheckpointConfig{
		ID: request.ID, Directory: directory.path, LeaveRunning: request.LeaveRunning, Filesystem: true,
		PersistFilesystem: func(ctx context.Context) error {
			return syncCheckpointOutput(ctx, directory.path)
		},
	})
	if err == nil {
		return &runtime.CheckpointResponse{}, nil
	}
	if errors.Is(err, svc.ErrCheckpointSourceStopPending) {
		return nil, retainedCheckpointError(captureCtx, directory.path, request.ID, "complete", err)
	}
	if errors.Is(err, svc.ErrCheckpointSourceRunning) {
		markCheckpointSourceRunning(rpcCtx)
		err = errors.Join(err, directory.cleanup())
	}
	// An uncertain capture may still own its output, or may have committed
	// the only copy before an ambiguous stop. Preserve it for reconciliation.
	rpcErr := errord.ToGRPC(fmt.Errorf("filesystem checkpoint of sandbox %s: %w", request.ID, err))
	if status.Code(rpcErr) == codes.Unknown {
		rpcErr = errord.ToGRPCf(errord.ErrUnavailable, "%v", rpcErr)
	}
	return nil, rpcErr
}

// syncCheckpointOutput applies the backing filesystem's synchronization
// guarantee after the runtime finishes capture. Only regular files and
// directories are accepted.
func syncCheckpointOutput(ctx context.Context, root string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("checkpoint output %s is not a directory", root)
	}
	if err := syncCheckpointDirectory(ctx, root); err != nil {
		return err
	}
	// The parent contains the entry for a newly created capture directory.
	if err := syncCheckpointFile(filepath.Dir(root)); err != nil {
		return err
	}
	return ctx.Err()
}

func syncCheckpointDirectory(ctx context.Context, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			if err := syncCheckpointDirectory(ctx, path); err != nil {
				return err
			}
		case info.Mode().IsRegular():
			if err := syncCheckpointFile(path); err != nil {
				return err
			}
		default:
			return fmt.Errorf("checkpoint output %s is not a regular file or directory", path)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := syncCheckpointFile(dir); err != nil {
		return err
	}
	return ctx.Err()
}

func syncCheckpointFile(path string) error {
	started := time.Now()
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	opened := time.Now()
	kind, size := "unknown", int64(-1)
	if info, statErr := file.Stat(); statErr == nil {
		size = info.Size()
		if info.IsDir() {
			kind = "directory"
		} else if info.Mode().IsRegular() {
			kind = "file"
		}
	}
	syncStarted := time.Now()
	syncErr := file.Sync()
	synced := time.Now()
	closeErr := file.Close()
	closed := time.Now()
	err = errors.Join(syncErr, closeErr)
	fields := logrus.Fields{
		"path":          path,
		"kind":          kind,
		"logical_bytes": size,
		"open_us":       opened.Sub(started).Microseconds(),
		"sync_us":       synced.Sub(syncStarted).Microseconds(),
		"close_us":      closed.Sub(synced).Microseconds(),
		"total_us":      closed.Sub(started).Microseconds(),
	}
	entry := logrus.WithFields(fields)
	if err != nil {
		entry = entry.WithError(err)
	}
	entry.Debug("checkpoint output file sync completed")
	return err
}

// checkpointGuestMemoryResources returns the guest-visible limit persisted in
// config.json. Unlike the live cgroup limit, this value cannot be confused
// with transient host checkpoint headroom left behind by a daemon restart.
func checkpointGuestMemoryResources(
	sandboxSpec *specs.Spec,
) *runtime.LinuxSandboxResources {
	if sandboxSpec == nil || sandboxSpec.Linux == nil ||
		sandboxSpec.Linux.Resources == nil ||
		sandboxSpec.Linux.Resources.Memory == nil ||
		sandboxSpec.Linux.Resources.Memory.Limit == nil ||
		*sandboxSpec.Linux.Resources.Memory.Limit <= 0 {
		return nil
	}
	resources := &runtime.LinuxSandboxResources{
		MemoryLimitInBytes: *sandboxSpec.Linux.Resources.Memory.Limit,
	}
	if swap := sandboxSpec.Linux.Resources.Memory.Swap; swap != nil {
		resources.MemorySwapLimitInBytes = *swap
	}
	return resources
}

// Reserve the sandbox and its output path before preparing the directory.
// Keep the reservation through failure cleanup, which owns everything written
// into that directory. Disjoint checkpoints do not hold this mutex while running.
// On an invalid path, still reserve the sandbox to check the source state.
func (h *sandboxService) beginCheckpoint(id, directory string) (reserved bool, err error) {
	clean := ""
	var pathErr error
	if directory != "" {
		clean, pathErr = validateCheckpointPath(directory, false)
	}
	h.checkpointMu.Lock()
	defer h.checkpointMu.Unlock()
	if _, ok := h.checkpointing[id]; ok {
		return false, fmt.Errorf("checkpoint is already in progress for sandbox %s: %w", id, errord.ErrFailedPrecondition)
	}
	separator := string(filepath.Separator)
	for _, active := range h.checkpointing {
		if clean == "" || active == "" {
			continue
		}
		if clean == active || strings.HasPrefix(clean, active+separator) || strings.HasPrefix(active, clean+separator) {
			return false, fmt.Errorf("checkpoint directory %s overlaps directory %s already in use: %w", clean, active, errord.ErrFailedPrecondition)
		}
	}
	if h.checkpointing == nil {
		h.checkpointing = make(map[string]string)
	}
	h.checkpointing[id] = clean
	return true, pathErr
}

func (h *sandboxService) finishCheckpoint(id string) {
	h.checkpointMu.Lock()
	delete(h.checkpointing, id)
	h.checkpointMu.Unlock()
}

func prepareCheckpointOutputDirectory(path string) (*checkpointDirectory, error) {
	clean, err := validateCheckpointPath(path, false)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(clean)
	switch {
	case err == nil:
		if !info.IsDir() {
			return nil, fmt.Errorf(
				"checkpoint directory %s is not a directory: %w",
				clean,
				errord.ErrInvalidArgument,
			)
		}
		entries, readErr := os.ReadDir(clean)
		if readErr != nil {
			return nil, fmt.Errorf("read checkpoint directory %s: %w", clean, readErr)
		}
		if len(entries) != 0 {
			return nil, fmt.Errorf(
				"checkpoint directory %s is not empty: %w",
				clean,
				errord.ErrFailedPrecondition,
			)
		}
		return &checkpointDirectory{path: clean}, nil
	case errors.Is(err, os.ErrNotExist):
		parent := filepath.Dir(clean)
		if _, parentErr := validateCheckpointPath(parent, true); parentErr != nil {
			return nil, fmt.Errorf("invalid checkpoint parent directory: %w", parentErr)
		}
		if mkdirErr := os.Mkdir(clean, 0700); mkdirErr != nil {
			return nil, fmt.Errorf("create checkpoint directory %s: %w", clean, mkdirErr)
		}
		return &checkpointDirectory{path: clean, created: true}, nil
	default:
		return nil, fmt.Errorf("inspect checkpoint directory %s: %w", clean, err)
	}
}

func validateCheckpointInputDirectory(path string) (string, error) {
	clean, err := validateCheckpointPath(path, true)
	if err != nil {
		return "", err
	}
	entries, err := os.ReadDir(clean)
	if err != nil {
		return "", fmt.Errorf("read checkpoint directory %s: %w", clean, err)
	}
	if len(entries) == 0 {
		return "", fmt.Errorf(
			"checkpoint directory %s is empty: %w",
			clean,
			errord.ErrFailedPrecondition,
		)
	}
	return clean, nil
}

func validateCheckpointPath(path string, mustExist bool) (string, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) {
		return "", fmt.Errorf(
			"checkpoint directory must be an absolute path: %w",
			errord.ErrInvalidArgument,
		)
	}
	clean := filepath.Clean(path)
	if clean == string(filepath.Separator) {
		return "", fmt.Errorf("checkpoint directory cannot be root: %w", errord.ErrInvalidArgument)
	}
	current := string(filepath.Separator)
	parts := strings.Split(strings.TrimPrefix(clean, string(filepath.Separator)), string(filepath.Separator))
	for index, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) && !mustExist && index == len(parts)-1 {
			return clean, nil
		}
		if err != nil {
			return "", fmt.Errorf("inspect checkpoint path %s: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("checkpoint path %s is a symbolic link: %w", current, errord.ErrInvalidArgument)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("checkpoint path %s is not a directory: %w", current, errord.ErrInvalidArgument)
		}
	}
	return clean, nil
}

func (directory *checkpointDirectory) cleanup() error {
	if directory.external {
		return nil
	}
	if directory.created {
		return os.RemoveAll(directory.path)
	}
	info, err := os.Lstat(directory.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("checkpoint path changed during cleanup")
	}
	entries, err := os.ReadDir(directory.path)
	if err != nil {
		return err
	}
	var cleanupErr error
	for _, entry := range entries {
		cleanupErr = errors.Join(cleanupErr, os.RemoveAll(filepath.Join(directory.path, entry.Name())))
	}
	return cleanupErr
}
