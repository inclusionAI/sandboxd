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

package runsc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (r *Handler) supportsFilesystemCheckpoint() bool {
	return r.filesystemCheckpoint
}

func (c *Client) supportsFilesystemCheckpoint() bool {
	if runtime.GOARCH != "amd64" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, command := range []struct{ name, flag string }{
		{"fscheckpoint", "-leave-running"},
		{"create", "-fs-restore-image-path"},
	} {
		args := append(c.globalArgs(), command.name, "--help")
		cmd := exec.CommandContext(ctx, c.Binary, args...)
		cmd.WaitDelay = time.Second
		output, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if ctx.Err() != nil || (err != nil && !errors.As(err, &exit)) ||
			!bytes.Contains(output, []byte(command.flag)) {
			return false
		}
	}
	return true
}

func (c *Client) filesystemCommand(ctx context.Context, command string, args ...string) error {
	commandArgs := append(c.globalArgs(), command)
	cmd := exec.CommandContext(ctx, c.Binary, append(commandArgs, args...)...)
	cmd.WaitDelay = time.Second
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("runsc %s: %w: %s", command, err, bytes.TrimSpace(output))
	}
	return nil
}

func (r *Handler) checkpointFilesystem(ctx context.Context, config runtimecore.CheckpointConfig) error {
	client, ok := r.runsc.(interface {
		filesystemCommand(context.Context, string, ...string) error
	})
	if !r.supportsFilesystemCheckpoint() || !ok {
		return errors.Join(errord.ErrNotImplemented, runtimecore.ErrCheckpointSourceRunning)
	}
	hosts, err := r.filesystemCaptureHosts(config.ID, config.Directory)
	if err != nil {
		return errors.Join(err, runtimecore.ErrCheckpointSourceRunning)
	}
	if !config.LeaveRunning {
		if err := client.filesystemCommand(ctx, "pause", config.ID); err != nil {
			return err
		}
	}
	// The default runsc mode can kill the source even when saving fails.
	// An interrupted RPC leaves writer ownership uncertain.
	if err := client.filesystemCommand(ctx, "fscheckpoint", "--image-path", config.Directory, "--path=/", "--leave-running", config.ID); err != nil {
		return err
	}
	if err := persistFilesystemCapture(ctx, config, hosts); err != nil {
		if !config.LeaveRunning {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), runscRestoreCleanupTimeout)
			defer cancel()
			if resumeErr := client.filesystemCommand(cleanupCtx, "resume", config.ID); resumeErr != nil {
				return errors.Join(err, resumeErr)
			}
		}
		return errors.Join(err, runtimecore.ErrCheckpointSourceRunning)
	}
	if !config.LeaveRunning {
		if err := r.runsc.Delete(ctx, config.ID, true); err != nil {
			return fmt.Errorf("%w: stop runsc sandbox %s: %w", runtimecore.ErrCheckpointSourceStopPending, config.ID, err)
		}
	}
	return nil
}

func (r *Handler) filesystemCaptureHosts(id, directory string) (*runtimecore.ManagedHostsState, error) {
	bundle, err := util.JoinWithinRoot(r.sandboxRoot, id)
	if err != nil {
		return nil, err
	}
	if err := util.ValidateRestoreDirectorySeparation(directory, bundle); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(bundle, "config.json"))
	if err != nil {
		return nil, err
	}
	var spec runtimecore.Spec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, err
	}
	if err := validateFilesystemRoot(&spec); err != nil {
		return nil, err
	}
	hosts, _, err := managedHostsCheckpointMaterial(bundle)
	if err != nil {
		return nil, err
	}
	if hosts == nil {
		return nil, fmt.Errorf("filesystem capture requires managed hosts metadata: %w", errord.ErrFailedPrecondition)
	}
	if privateManagedHosts(hosts) {
		hosts.Layout = runtimecore.HostsLayoutMaterializedRootfs
		hosts.Seed = nil
	}
	return hosts, nil
}

func persistFilesystemCapture(ctx context.Context, config runtimecore.CheckpointConfig, hosts *runtimecore.ManagedHostsState) error {
	if err := validateFilesystemPayload(config.Directory); err != nil {
		return err
	}
	if err := runtimecore.WriteManagedHostsState(config.Directory, hosts); err != nil {
		return err
	}
	return config.PersistFilesystem(ctx)
}

func (r *Handler) validateFilesystemStart(config runtimecore.StartConfig) error {
	if !r.supportsFilesystemCheckpoint() {
		return errord.ErrNotImplemented
	}
	target, err := util.JoinWithinRoot(r.sandboxRoot, config.ID)
	if err != nil {
		return err
	}
	if err := util.ValidateRestoreDirectorySeparation(config.FilesystemDir, target); err != nil {
		return err
	}
	if err := validateFilesystemPayload(config.FilesystemDir); err != nil {
		return err
	}
	hosts, err := runtimecore.ReadManagedHostsState(config.FilesystemDir)
	if err != nil || hosts == nil || privateManagedHosts(hosts) {
		return errors.Join(err, status.Error(codes.DataLoss, "filesystem restore requires materialized or external hosts metadata"))
	}
	if config.ManagedHosts == nil || *config.ManagedHosts != *hosts || len(config.InitialFiles) != 0 {
		return fmt.Errorf("filesystem restore hosts metadata differs from the requested layout: %w", errord.ErrFailedPrecondition)
	}
	return nil
}

func validateFilesystemPayload(directory string) error {
	for _, name := range []string{"fscheckpoint.pb", "multitar.img", "pages_meta.img", "pages.img"} {
		info, err := os.Lstat(filepath.Join(directory, name))
		if err != nil {
			return status.Errorf(codes.DataLoss, "inspect runsc filesystem checkpoint file %s: %v", name, err)
		}
		if !info.Mode().IsRegular() || (name == "fscheckpoint.pb" && info.Size() == 0) {
			return status.Errorf(codes.DataLoss, "invalid runsc filesystem checkpoint file %s", name)
		}
	}
	return nil
}

func validateFilesystemRoot(spec *runtimecore.Spec) error {
	prefix := runtimecore.GVisorRootfsAnnotationPrefix
	if _, ok := runscNVProxyEROFSImageSource(spec); !ok || spec.Root == nil || spec.Root.Readonly ||
		!strings.HasPrefix(spec.Annotations[prefix+"overlay"], "dir=/") ||
		spec.Annotations["io.kubernetes.cri.container-type"] != "" ||
		spec.Annotations["io.kubernetes.cri-o.ContainerType"] != "" {
		return fmt.Errorf("filesystem checkpoint requires a standalone writable EROFS root with a disk-backed upper: %w", errord.ErrFailedPrecondition)
	}
	return nil
}
