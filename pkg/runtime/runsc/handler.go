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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	runtimeapi "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/internal/trace"
	"github.com/inclusionAI/sandboxd/internal/util"

	"github.com/inclusionAI/sandboxd/config"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	runtimecommon "github.com/inclusionAI/sandboxd/pkg/runtime/internal/common"
	"github.com/sirupsen/logrus"
)

var _ runtimecore.Handler = &Handler{}
var _ runtimecore.CheckpointHandler = &Handler{}
var _ runtimecore.RetainedCheckpointHandler = &Handler{}
var _ runtimecore.CheckpointRestoreCapabilitiesProvider = &Handler{}
var _ runtimecore.SandboxDefaultsProvider = &Handler{}

const (
	ImageName                    = "rootfs.img"
	SplitSeparator               = "__.__"
	checkpointImageName          = "checkpoint.img"
	runtimeManifestFileName      = "runtime-manifest.json"
	runtimeManifestSchemaVersion = 1
	runscRestoreCleanupTimeout   = 20 * time.Second
	checkpointHandoffPath        = "/proc/gvisor/checkpoint"
	restoreEnvPath               = "/proc/gvisor/spec_environ"
)

type runtimeManifest struct {
	SchemaVersion   int             `json:"schema_version"`
	Runtime         string          `json:"runtime"`
	VersionID       string          `json:"version_id,omitempty"`
	RunscVersion    string          `json:"runsc_version"`
	RunscSHA256     string          `json:"runsc_sha256,omitempty"`
	ArchiveSHA512   string          `json:"archive_sha512,omitempty"`
	ProtocolProfile ProtocolProfile `json:"protocol_profile"`
	Arch            string          `json:"arch"`
	CreatedAt       string          `json:"created_at"`
}

// Handler manages the runsc sandbox lifecycle.
type Handler struct {
	runsc     runscClient
	ociLoader runtimecore.OciLoader

	rootfsOverlayTmpfsSize string
	filestoreDir           string
	sandboxRoot            string
	mountEROFS             runtimecommon.EROFSImageMounter
}

type runscClient interface {
	Create(context.Context, StartArgs) error
	Start(context.Context, StartArgs) error
	Checkpoint(context.Context, string, string, bool, bool) error
	Restore(context.Context, StartArgs, string) error
	Wait(context.Context, string) (int, error)
	Delete(context.Context, string, bool) error
	ListJSON(context.Context) ([]byte, error)
}

func NewHandler(cfg config.Config, bin string, loader runtimecore.OciLoader) (*Handler, error) {
	if cfg.RuntimeConfig.FilestoreDir == "" {
		return nil, fmt.Errorf("runsc requires plugin.runtime.filestore_dir")
	}
	filestoreDir, err := filepath.Abs(cfg.RuntimeConfig.FilestoreDir)
	if err != nil {
		return nil, fmt.Errorf("resolve plugin.runtime.filestore_dir: %w", err)
	}
	platform, err := config.NormalizeRunscPlatform(cfg.RuntimeConfig.Runsc.Platform)
	if err != nil {
		return nil, fmt.Errorf("configure runsc: %w", err)
	}
	checkpointMode, err := config.NormalizeRunscCheckpointMode(cfg.RuntimeConfig.Runsc.CheckpointMode)
	if err != nil {
		return nil, fmt.Errorf("configure runsc: %w", err)
	}
	root := cfg.RootDir
	rc := cfg.RuntimeConfig.Runsc
	automatic := checkpointMode == config.CheckpointModeIncremental
	if automatic && platform != config.RunscPlatformSystrap {
		return nil, errors.New("incremental checkpoints require systrap")
	}
	var store *checkpointViews
	hasRoots := rc.CheckpointRWRoot != "" || rc.CheckpointRORoot != ""
	if automatic && hasRoots {
		store, err = retainedMounts(rc.CheckpointRWRoot, rc.CheckpointRORoot, rc.ExtraArgs)
	} else if hasRoots {
		return nil, errors.New("checkpoint roots require retained automatic checkpoints")
	}
	if err != nil {
		return nil, err
	}
	if err := validateCreateFlags(rc.ExtraArgs, rc.RestoreMapUnit); err != nil {
		return nil, fmt.Errorf("configure runsc: %w", err)
	}
	if _, _, err := resolveProtocolOverride(ProtocolAuto); err != nil {
		return nil, fmt.Errorf("configure runsc: %w", err)
	}
	if err := rejectLegacyGenerations(filestoreDir); err != nil {
		return nil, err
	}
	if err := probeRunscFlags(context.Background(), bin, rc.LazyDemandOnly, rc.RestoreMapUnit > 0, automatic, store != nil); err != nil {
		return nil, err
	}
	runscRoot := filepath.Join(root, config.RuntimeNameRunsc)
	if err := os.MkdirAll(runscRoot, 0711); err != nil {
		return nil, err
	}
	if store != nil {
		if err := store.attach(runscRoot, filestoreDir); err != nil {
			return nil, err
		}
	}
	runscLogDir := filepath.Join(filepath.Dir(filepath.Dir(root)), "logs", config.RuntimeNameRunsc)
	if err := os.MkdirAll(runscLogDir, 0755); err != nil {
		return nil, err
	}
	runscLogPath := filepath.Join(runscLogDir, "runsc.log")
	mountEROFS, err := runtimecommon.NewEROFSImageMounter(cfg.RuntimeConfig.LoopDeviceDir)
	if err != nil {
		return nil, fmt.Errorf("initialize EROFS loop manager: %w", err)
	}

	client := NewClientWithOptions(bin, runscRoot, Options{
		ExtraArgs:            cfg.RuntimeConfig.Runsc.ExtraArgs,
		Platform:             platform,
		FilestoreDir:         filestoreDir,
		OverlayTmpfsSize:     cfg.RuntimeConfig.OverlayTmpfsSize,
		DebugLogPath:         runscLogPath,
		IgnoreCgroups:        cfg.DisableCgroup,
		CheckpointDirectIO:   cfg.RuntimeConfig.Runsc.CheckpointDirectIO,
		BackgroundRestore:    cfg.RuntimeConfig.Runsc.BackgroundRestore,
		AutomaticCheckpoints: automatic,
		views:                store,
		LazyDemandOnly:       rc.LazyDemandOnly,
		RestoreMapUnit:       rc.RestoreMapUnit,
	})
	client.LogProtocolInfo(context.Background())

	return &Handler{
		runsc:                  client,
		ociLoader:              loader,
		rootfsOverlayTmpfsSize: cfg.RuntimeConfig.OverlayTmpfsSize,
		filestoreDir:           filestoreDir,
		sandboxRoot:            filepath.Join(root, "containers"),
		mountEROFS:             mountEROFS,
	}, nil
}

func (r *Handler) SandboxDefaults() runtimecore.SandboxDefaults {
	return runtimecore.LoaderSandboxDefaults(r.ociLoader)
}

func (r *Handler) CheckpointRestoreCapabilities() runtimecore.CheckpointRestoreCapabilities {
	policy := runtimeapi.CheckpointInputPolicy_CHECKPOINT_INPUT_POLICY_INDEPENDENT
	if client, ok := r.runsc.(*Client); ok && client.Options.views != nil {
		policy = runtimeapi.CheckpointInputPolicy_CHECKPOINT_INPUT_POLICY_DECLARED_V1
	}
	return runtimecore.CheckpointRestoreCapabilities{
		InputPolicy:           policy,
		CheckpointHandoffPath: checkpointHandoffPath,
		RestoreEnvPath:        restoreEnvPath,
	}
}

func (r *Handler) Start(ctx context.Context, config runtimecore.StartConfig) (retErr error) {
	traceID, _ := trace.GetContextID(ctx)
	if config.Network == nil {
		return fmt.Errorf("network is required")
	}
	config, managedFilestores, err := r.prepareFileBackedTmpfs(config)
	if err != nil {
		return err
	}

	rootOverlay, rootOverlaySize, err := r.resolveRootOverlay(config.WritableLayerLimitBytes)
	if err != nil {
		return err
	}
	bundlePath, ociSpec, err := r.ociLoader.GenerateOci(runtimecore.OciLoadOptions{
		SandboxID:                       config.ID,
		Config:                          config,
		CgroupPath:                      config.CgroupPath,
		UseGVisorRootfsImageAnnotations: true,
		RootfsOverlayDir:                r.filestoreDir,
		RootfsOverlaySize:               rootOverlaySize,
	})
	if err != nil {
		return fmt.Errorf("generate OCI bundle: %w", err)
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, removeManagedHostsFiles(bundlePath), cleanupHostsMetadataMount(bundlePath))
		}
	}()
	managedHosts, err := r.prepareFreshManagedHosts(bundlePath, ociSpec, config)
	if err != nil {
		return fmt.Errorf("prepare managed hosts: %w", err)
	}
	mountTargetsReady, err := runtimecore.RootfsMountTargetsReady(bundlePath, ociSpec)
	if err != nil {
		return fmt.Errorf("inspect rootfs mount targets: %w", err)
	}
	requiresHostWritableRootfs := config.SpecUpdates != nil &&
		config.SpecUpdates.RequiresHostWritableRootfs
	var cleanupNVProxyRootfs func() error
	if requiresHostWritableRootfs || !mountTargetsReady {
		cleanupNVProxyRootfs, err = prepareRunscPrivateRootfsWithMounter(
			bundlePath,
			ociSpec,
			requiresHostWritableRootfs,
			r.mountEROFS,
		)
		if err != nil {
			return fmt.Errorf("prepare private runsc rootfs: %w", err)
		}
	}
	if err := finalizeManagedHosts(bundlePath, ociSpec, managedHosts); err != nil {
		if cleanupNVProxyRootfs != nil {
			err = errors.Join(err, cleanupNVProxyRootfs())
		}
		return fmt.Errorf("persist managed hosts: %w", err)
	}

	startArgs := StartArgs{
		ManagedFilestores: managedFilestores,
		ReadonlyRootfs:    ociSpec != nil && ociSpec.Root != nil && ociSpec.Root.Readonly,
		ID:                config.ID,
		BundleDir:         bundlePath,
		UserStdout:        config.Stdout,
		UserStderr:        config.Stderr,
		RootOverlay:       rootOverlay,
		SeededRootfs:      privateManagedHosts(managedHosts),
		Network: NetworkConfig{
			Interface:   config.Network.Interface,
			LinkAddress: config.Network.GuestHardwareAddr(),
			IP:          config.Network.Ip,
			Mask:        config.Network.Mask,
			Gateway:     config.Network.Gateway,
		},
	}
	start := time.Now()
	if err := r.runsc.Create(ctx, startArgs); err != nil {
		if cleanupNVProxyRootfs != nil {
			return errors.Join(err, cleanupNVProxyRootfs())
		}
		return err
	}
	if err := r.runsc.Start(ctx, startArgs); err != nil {
		r.cleanupOnFailure(ctx, traceID.String(), config.ID, "runsc start failed")
		if cleanupNVProxyRootfs != nil {
			return errors.Join(err, cleanupNVProxyRootfs())
		}
		return err
	}
	logrus.WithField(trace.ContextKeyTraceId, traceID).Debugf("call runsc create/start, args: %+v, cost: %v", startArgs, time.Since(start))
	return nil
}

func (r *Handler) Checkpoint(ctx context.Context, config runtimecore.CheckpointConfig) error {
	bundle, err := util.JoinWithinRoot(r.sandboxRoot, config.ID)
	if err != nil {
		return err
	}
	if err := util.ValidateRestoreDirectorySeparation(config.Directory, bundle); err != nil {
		return err
	}
	if c, ok := r.runsc.(*Client); ok && c.Options.AutomaticCheckpoints {
		// Complete the daemon-owned inputs before a stopping capture.
		if err := r.ValidateCheckpointOutput(config.Directory); err != nil {
			return err
		}
		var pending bool
		if c.Options.views != nil {
			pending, err = c.Options.views.stopping(config.ID)
			if err != nil {
				return err
			}
		}
		if !pending {
			if err := writeCheckpointHosts(bundle, config.Directory); err != nil {
				return err
			}
		}
		if err := c.Checkpoint(ctx, config.ID, config.Directory, config.Compress, config.LeaveRunning); err != nil {
			return err
		}
		if err := r.writeRuntimeManifest(ctx, c, config.Directory); err != nil {
			logrus.WithError(err).WithField("checkpoint_dir", config.Directory).Warn("write checkpoint runtime manifest")
		}
		return nil
	}
	state, seed, err := managedHostsCheckpointMaterial(bundle)
	if err != nil {
		return fmt.Errorf("prepare hosts checkpoint materials: %w", err)
	}
	if err := r.runsc.Checkpoint(
		ctx,
		config.ID,
		config.Directory,
		config.Compress,
		config.LeaveRunning,
	); err != nil {
		return err
	}
	if err := os.MkdirAll(config.Directory, 0700); err != nil {
		return err
	}
	if state != nil {
		if privateManagedHosts(state) {
			if err := writeHostsSeed(config.Directory, seed); err != nil {
				return errors.Join(err, removeManagedHostsFiles(config.Directory))
			}
		}
		if err := runtimecore.WriteManagedHostsState(config.Directory, state); err != nil {
			return errors.Join(err, removeManagedHostsFiles(config.Directory))
		}
	}
	client, _ := r.runsc.(*Client)
	if err := r.writeRuntimeManifest(ctx, client, config.Directory); err != nil {
		logrus.WithError(err).WithField("checkpoint_dir", config.Directory).Warn("write checkpoint runtime manifest")
	}
	return nil
}

func (r *Handler) writeRuntimeManifest(ctx context.Context, client *Client, directory string) error {
	manifest := runtimeManifest{
		SchemaVersion: runtimeManifestSchemaVersion,
		Runtime:       config.RuntimeNameRunsc,
		Arch:          runtime.GOARCH,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if client != nil {
		info, err := client.RuntimeProtocolInfo(ctx)
		if err != nil {
			logrus.WithError(err).Warn("detect runsc version for checkpoint runtime manifest")
		} else {
			manifest.VersionID = info.VersionID
			manifest.RunscVersion = info.Version
			manifest.RunscSHA256 = info.RunscSHA256
			manifest.ArchiveSHA512 = info.ArchiveSHA512
			manifest.ProtocolProfile = info.Profile
		}
	}

	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode runtime manifest: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(directory, "."+runtimeManifestFileName+".tmp-*")
	if err != nil {
		return fmt.Errorf("write runtime manifest: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write runtime manifest: %w", err)
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write runtime manifest: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write runtime manifest: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write runtime manifest: %w", err)
	}
	if err := os.Rename(tmpPath, filepath.Join(directory, runtimeManifestFileName)); err != nil {
		return fmt.Errorf("write runtime manifest: %w", err)
	}
	cleanup = false
	if err := syncDirectory(directory); err != nil {
		return fmt.Errorf("sync runtime manifest directory: %w", err)
	}
	return nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	return errors.Join(syncErr, closeErr)
}

func (r *Handler) Restore(
	ctx context.Context,
	config runtimecore.StartConfig,
) (retErr error) {
	traceID, _ := trace.GetContextID(ctx)
	if config.Network == nil {
		return fmt.Errorf("network is required")
	}
	if r.sandboxRoot != "" {
		target, err := util.JoinWithinRoot(r.sandboxRoot, config.ID)
		if err != nil {
			return err
		}
		if err := util.ValidateRestoreDirectorySeparation(config.CheckpointDir, target); err != nil {
			return err
		}
	}
	config, managedFilestores, err := r.prepareFileBackedTmpfs(config)
	if err != nil {
		return err
	}
	client, ok := r.runsc.(*Client)
	automatic := ok && client.Options.AutomaticCheckpoints
	if ok && client.Options.views != nil {
		config.CheckpointDir, err = r.RestoreSource(config.CheckpointDir)
		if err != nil {
			return err
		}
	}
	adoptDir, err := filestoreRestoreDirectory(config.CheckpointDir)
	if err != nil {
		return fmt.Errorf("validate runsc checkpoint filestores: %w", err)
	}
	if !automatic && managedFilestores && adoptDir == "" {
		return fmt.Errorf("managed file-backed tmpfs restore requires filestore artifacts")
	}
	rootOverlay, rootOverlaySize, err := r.resolveRootOverlay(
		config.WritableLayerLimitBytes,
	)
	if err != nil {
		return err
	}
	bundlePath, ociSpec, err := r.ociLoader.GenerateOci(runtimecore.OciLoadOptions{
		SandboxID:                       config.ID,
		Config:                          config,
		CgroupPath:                      config.CgroupPath,
		UseGVisorRootfsImageAnnotations: true,
		RootfsOverlayDir:                r.filestoreDir,
		RootfsOverlaySize:               rootOverlaySize,
	})
	if err != nil {
		return fmt.Errorf("generate OCI bundle: %w", err)
	}
	// Check an overridden/custom loader's actual destination before installing
	// failure cleanup; an input checkpoint must never become cleanup-owned.
	if err := util.ValidateRestoreDirectorySeparation(config.CheckpointDir, bundlePath); err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, removeManagedHostsFiles(bundlePath))
		}
	}()
	managedHosts, err := prepareRestoredManagedHosts(bundlePath, ociSpec, config)
	if err != nil {
		return fmt.Errorf("prepare restored hosts: %w", err)
	}
	mountTargetsReady, err := runtimecore.RootfsMountTargetsReady(bundlePath, ociSpec)
	if err != nil {
		return fmt.Errorf("inspect rootfs mount targets: %w", err)
	}
	requiresHostWritableRootfs := config.SpecUpdates != nil &&
		config.SpecUpdates.RequiresHostWritableRootfs
	var cleanupNVProxyRootfs func() error
	if requiresHostWritableRootfs || !mountTargetsReady {
		cleanupNVProxyRootfs, err = prepareRunscPrivateRootfsWithMounter(
			bundlePath,
			ociSpec,
			requiresHostWritableRootfs,
			r.mountEROFS,
		)
		if err != nil {
			return fmt.Errorf("prepare private runsc rootfs: %w", err)
		}
	}
	cleanupFailure := func() error {
		cleanupCtx, cancel := context.WithTimeout(
			context.Background(),
			runscRestoreCleanupTimeout,
		)
		defer cancel()
		cleanupErr := r.runsc.Delete(cleanupCtx, config.ID, true)
		if cleanupNVProxyRootfs != nil {
			cleanupErr = errors.Join(cleanupErr, cleanupNVProxyRootfs())
		}
		return cleanupErr
	}
	if err := finalizeManagedHosts(bundlePath, ociSpec, managedHosts); err != nil {
		if cleanupNVProxyRootfs != nil {
			err = errors.Join(err, cleanupNVProxyRootfs())
		}
		return fmt.Errorf("persist restored hosts: %w", err)
	}

	startArgs := StartArgs{
		ObserveRestoreExit: true,
		ManagedFilestores:  managedFilestores,
		ReadonlyRootfs:     ociSpec != nil && ociSpec.Root != nil && ociSpec.Root.Readonly,
		ID:                 config.ID,
		BundleDir:          bundlePath,
		UserStdout:         config.Stdout,
		UserStderr:         config.Stderr,
		RootOverlay:        rootOverlay,
		SeededRootfs:       privateManagedHosts(managedHosts),
		FilestoreAdoptDir:  adoptDir,
		Network: NetworkConfig{
			Interface:   config.Network.Interface,
			LinkAddress: config.Network.GuestHardwareAddr(),
			IP:          config.Network.Ip,
			Mask:        config.Network.Mask,
			Gateway:     config.Network.Gateway,
		},
	}
	start := time.Now()
	imagePath := filepath.Join(config.CheckpointDir, checkpointImageName)
	// Overlap opening the image with creation of the target Sentry. Join
	// the one worker on every path, including create failure or cancellation.
	var ready chan struct{}
	var prepared *automaticImage
	var prepErr error
	if automatic {
		ready = make(chan struct{})
		go func() {
			defer close(ready)
			prepared, prepErr = prepareAutomaticImage(imagePath)
		}()
	}
	createErr := r.runsc.Create(ctx, startArgs)
	if ready != nil {
		<-ready
		if prepared != nil {
			defer prepared.close()
			startArgs.prepared = prepared
		}
	}
	if err := errors.Join(createErr, prepErr); err != nil {
		return errors.Join(err, cleanupFailure())
	}
	if err := r.runsc.Restore(ctx, startArgs, imagePath); err != nil {
		return errors.Join(err, cleanupFailure())
	}
	logrus.WithField(trace.ContextKeyTraceId, traceID).Debugf(
		"call runsc create/restore, args: %+v, cost: %v",
		startArgs,
		time.Since(start),
	)
	return nil
}

func (r *Handler) resolveRootOverlay(limitBytes uint64) (string, string, error) {
	if r.filestoreDir == "" {
		return "", "", errors.New("writable layers require a configured filestore directory")
	}
	size := r.rootfsOverlayTmpfsSize
	if limitBytes > 0 {
		size = strconv.FormatUint(limitBytes, 10)
	}
	return RootFileOverlay(r.filestoreDir, size), size, nil
}

func (r *Handler) Delete(ctx context.Context, sandboxID string) error {
	traceID, _ := trace.GetContextID(ctx)
	start := time.Now()
	if err := r.runsc.Delete(ctx, sandboxID, true); err != nil {
		return err
	}
	bundlePath, err := util.JoinWithinRoot(r.sandboxRoot, sandboxID)
	if err != nil {
		return fmt.Errorf("resolve runsc sandbox bundle: %w", err)
	}
	if err := cleanupRunscNVProxyRootfs(bundlePath); err != nil {
		return err
	}
	if err := cleanupHostsMetadataMount(bundlePath); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(bundlePath, restoreExitFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	logrus.WithField(trace.ContextKeyTraceId, traceID).Debugf("call runsc delete, cost: %v", time.Since(start))
	return nil
}

func (r *Handler) List(ctx context.Context) ([]*runtimecore.State, error) {
	containers := make([]*runtimecore.State, 0)
	output, err := r.runsc.ListJSON(ctx)
	if err != nil {
		return containers, err
	}
	err = json.Unmarshal(output, &containers)
	return containers, err
}

func (r *Handler) Wait(ctx context.Context, sandboxID string) (runtimecore.Exit, error) {
	status, err := r.runsc.Wait(ctx, sandboxID)
	if err != nil && ctx.Err() == nil {
		bundle, pathErr := util.JoinWithinRoot(r.sandboxRoot, sandboxID)
		if pathErr != nil {
			return runtimecore.Exit{}, pathErr
		}
		if exit, readErr := restoredSentryExit(bundle); readErr == nil {
			return exit, nil
		} else if errors.Is(readErr, os.ErrNotExist) {
			// A restore observer owns the exact host status, even while its
			// record is empty. Only fall back if the record is absent.
			if errors.Is(err, errSentryStopped) {
				return runtimecore.Exit{Source: runtimecore.ExitFromRuntimeStop, ExitCode: 255, ExitedAt: time.Now()}, nil
			}
		} else if !errors.Is(readErr, io.EOF) {
			return runtimecore.Exit{}, errors.Join(err, fmt.Errorf("read restored sentry exit: %w", readErr))
		}
	}
	return runtimecore.Exit{
		ExitedAt: time.Now(),
		ExitCode: status,
	}, err
}

func (r *Handler) cleanupOnFailure(ctx context.Context, traceID, sandboxID, msg string) {
	logrus.WithField(trace.ContextKeyTraceId, traceID).Debugf("%s", msg)
	if err := r.runsc.Delete(ctx, sandboxID, true); err != nil {
		logrus.WithField(trace.ContextKeyTraceId, traceID).Warnf(
			"cleanup runsc sandbox %s after failure: %v", sandboxID, err,
		)
	}
}
