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

package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/firecrackerproto"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const filesystemManifestName = "filesystem.json"

type filesystemManifest struct {
	Version int                         `json:"version"`
	Compat  firecrackerCheckpointCompat `json:"compat"`
	Size    int64                       `json:"size"`
	SHA256  string                      `json:"sha256"`
}

func (handler *Handler) supportsFilesystemCheckpoint() bool {
	return runtime.GOARCH == "amd64" && handler.runtimeName == config.RuntimeNameFirecracker &&
		handler.kvmBackend == "kvm" && handler.initrdPath != ""
}

func (handler *Handler) filesystemEligible(plan *firecrackerStoragePlan, spec *runtimecore.Spec, bundle string) bool {
	if !handler.supportsFilesystemCheckpoint() || plan.configure.RootFSType != "erofs" ||
		plan.configure.RootReadonly || len(plan.configure.NativeWritableMounts) != 0 {
		return false
	}
	for _, file := range plan.configure.Files {
		target := filepath.Clean(file.Target)
		if target != "/etc/hosts" && target != "/etc/hostname" && target != "/etc/resolv.conf" {
			return false
		}
		generated := filepath.Join(bundle, "sandbox-files", filepath.Base(target))
		for _, mount := range spec.Mounts {
			if filepath.Clean(mount.Destination) != target {
				continue
			}
			if filepath.Clean(mount.Source) == generated {
				continue
			}
			platformResolver := false
			if target == "/etc/resolv.conf" {
				for _, resolver := range handler.resolverPaths {
					if resolver != "" && filepath.Clean(resolver) == filepath.Clean(mount.Source) {
						platformResolver = true
						break
					}
				}
			}
			if !platformResolver {
				return false
			}
		}
	}
	return true
}

func (handler *Handler) writableLayerSize(config runtimecore.StartConfig) uint64 {
	if config.WritableLayerLimitBytes != 0 {
		return config.WritableLayerLimitBytes
	}
	return handler.defaultDisk
}

func (handler *Handler) filesystemEligibleAfterFullRestore(plan *firecrackerStoragePlan, spec *runtimecore.Spec, bundle, overlay string, config runtimecore.StartConfig) bool {
	if !handler.filesystemEligible(plan, spec, bundle) {
		return false
	}
	// Full restore reuses the original overlay even when requested disk differs.
	// A filesystem checkpoint has to cold-start with this execution's disk size.
	info, err := os.Lstat(overlay)
	return err == nil && info.Mode().IsRegular() && info.Size() >= firecrackerMinimumOverlay &&
		uint64(info.Size()) == handler.writableLayerSize(config)
}

func (handler *Handler) checkpointFilesystem(
	ctx context.Context,
	config runtimecore.CheckpointConfig,
	instance *firecrackerInstance,
	source firecrackerPersistedState,
) (retErr error) {
	if !handler.supportsFilesystemCheckpoint() || !source.FilesystemCheckpointEligible {
		return errors.Join(errord.ErrNotImplemented, runtimecore.ErrCheckpointSourceRunning)
	}
	for _, dir := range []string{source.BundlePath, filepath.Dir(source.OverlayPath), filepath.Dir(source.APIPath)} {
		if err := util.ValidateRestoreDirectorySeparation(config.Directory, dir); err != nil {
			return errors.Join(err, runtimecore.ErrCheckpointSourceRunning)
		}
	}
	compat, err := handler.filesystemCompatibility(source.VirtioFS != nil)
	if err != nil {
		return errors.Join(err, runtimecore.ErrCheckpointSourceRunning)
	}
	if err := requestFirecrackerAgent(ctx, source.VsockPath, firecrackerproto.MessageFilesystemProbe, nil); err != nil {
		return errors.Join(fmt.Errorf("probe guest filesystem checkpoint support: %v: %w", err, errord.ErrNotImplemented), runtimecore.ErrCheckpointSourceRunning)
	}
	api := newFirecrackerAPI(source.APIPath)
	var freezeSettled, pauseAttempted, pauseAcknowledged, vmResumed, sourceResumed, stopAttempted bool
	resume := func(ctx context.Context) error {
		if pauseAttempted && !vmResumed {
			if err := api.resume(ctx); err != nil {
				return fmt.Errorf("resume Firecracker after filesystem capture: %w", err)
			}
			vmResumed = true
		}
		if err := requestFirecrackerAgentWaiting(ctx, source.VsockPath, firecrackerproto.MessageFilesystemThaw, nil, firecrackerAgentTimeout); err != nil {
			return fmt.Errorf("thaw Firecracker writable layer: %w", err)
		}
		sourceResumed = true
		return nil
	}
	defer func() {
		if retErr == nil || stopAttempted {
			return
		}
		if !sourceResumed {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), firecrackerAgentTimeout)
			defer cancel()
			retErr = errors.Join(retErr, resume(cleanupCtx))
		}
		// A delayed freeze or pause may still take effect after cleanup.
		// Keep such requests uncertain even when cleanup answered.
		if sourceResumed && freezeSettled && (!pauseAttempted || pauseAcknowledged) {
			retErr = errors.Join(retErr, runtimecore.ErrCheckpointSourceRunning)
		}
	}()
	if err := requestFirecrackerAgentWaiting(ctx, source.VsockPath, firecrackerproto.MessageFilesystemFreeze, nil, firecrackerAgentTimeout); err != nil {
		var rejected *firecrackerproto.RejectedRequest
		freezeSettled = errors.As(err, &rejected)
		return fmt.Errorf("freeze Firecracker writable layer: %w", err)
	}
	freezeSettled = true
	pauseAttempted = true
	if err := api.pause(ctx); err != nil {
		return fmt.Errorf("pause Firecracker for filesystem capture: %w", err)
	}
	pauseAcknowledged = true

	overlay := filepath.Join(config.Directory, firecrackerCheckpointOverlayName)
	if _, err := cloneFileOpts(ctx, source.OverlayPath, overlay, false); err != nil {
		return err
	}
	if config.LeaveRunning {
		if err := resume(ctx); err != nil {
			return err
		}
	}
	digest, err := digestFirecrackerCheckpointComponent(ctx, firecrackerCheckpointOverlayName, overlay)
	if err != nil {
		return err
	}
	info, err := os.Stat(overlay)
	if err != nil {
		return err
	}
	manifest := filesystemManifest{Version: 1, Compat: compat, Size: info.Size(), SHA256: digest}
	if err := writeCheckpointManifest(filepath.Join(config.Directory, filesystemManifestName), manifest); err != nil {
		return err
	}
	if err := config.PersistFilesystem(ctx); err != nil {
		return err
	}
	if !config.LeaveRunning {
		if err := ctx.Err(); err != nil {
			return err
		}
		stopAttempted = true
		return handler.finishCheckpointedSandbox(ctx, instance)
	}
	return nil
}

func (handler *Handler) filesystemCompatibility(virtioFS bool) (firecrackerCheckpointCompat, error) {
	compat, err := handler.buildCheckpointCompat(0, virtioFS)
	if err != nil {
		return firecrackerCheckpointCompat{}, err
	}
	compat.TSCFrequencyKHz = 0
	return *compat, nil
}

func (handler *Handler) restoreFilesystemOverlay(
	ctx context.Context, input, target string, size uint64, virtioFS bool,
) (string, error) {
	if err := util.ValidateRestoreDirectorySeparation(input, target); err != nil {
		return "", err
	}
	manifestPath := filepath.Join(input, filesystemManifestName)
	manifestInfo, err := os.Lstat(manifestPath)
	if err != nil || !manifestInfo.Mode().IsRegular() || manifestInfo.Size() > 16<<10 {
		return "", status.Errorf(codes.DataLoss, "invalid Firecracker filesystem manifest file: %v", err)
	}
	file, err := os.Open(manifestPath)
	if err != nil {
		return "", status.Errorf(codes.DataLoss, "open Firecracker filesystem manifest: %v", err)
	}
	defer file.Close()
	encoded, err := io.ReadAll(io.LimitReader(file, 16<<10))
	if err != nil {
		return "", status.Errorf(codes.DataLoss, "read Firecracker filesystem manifest: %v", err)
	}
	var manifest filesystemManifest
	if err := json.Unmarshal(encoded, &manifest); err != nil || manifest.Version != 1 ||
		manifest.Size < int64(firecrackerMinimumOverlay) || !isFirecrackerCompatDigest(manifest.SHA256) {
		return "", status.Error(codes.DataLoss, "invalid Firecracker filesystem manifest")
	}
	compat, err := handler.filesystemCompatibility(virtioFS)
	if err != nil {
		return "", err
	}
	if manifest.Compat != compat || uint64(manifest.Size) != size {
		return "", fmt.Errorf("Firecracker filesystem checkpoint requires matching guest stack and writable layer size: %w", errord.ErrFailedPrecondition)
	}

	source := filepath.Join(input, firecrackerCheckpointOverlayName)
	info, err := os.Lstat(source)
	if err != nil {
		return "", status.Errorf(codes.DataLoss, "inspect Firecracker writable layer: %v", err)
	}
	if !info.Mode().IsRegular() || info.Size() != manifest.Size {
		return "", status.Error(codes.DataLoss, "Firecracker writable layer size or file type differs from the manifest")
	}
	destination := filepath.Join(target, firecrackerCheckpointOverlayName)
	if _, err := cloneFileOpts(ctx, source, destination, false); err != nil {
		return "", err
	}
	digest, err := digestFirecrackerCheckpointComponent(ctx, firecrackerCheckpointOverlayName, destination)
	if err != nil {
		return "", err
	}
	if digest != manifest.SHA256 {
		return "", status.Error(codes.DataLoss, "Firecracker writable layer digest differs from the manifest")
	}
	return destination, nil
}
