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

package kata

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	tasktypes "github.com/containerd/containerd/api/types/task"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/util"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	runtimecommon "github.com/inclusionAI/sandboxd/pkg/runtime/internal/common"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/sirupsen/logrus"
)

var _ runtimecore.Handler = &Handler{}
var _ runtimecore.SandboxDefaultsProvider = &Handler{}
var _ runtimecore.HostResourcesProvider = &Handler{}

const defaultKataSharedSandboxRoot = "/run/kata-containers/shared/sandboxes"

// Handler manages the Kata shim and VM lifecycle.
type Handler struct {
	binary       string
	sandboxRoot  string
	sharedRoot   string
	configPath   string
	danConfigDir string
	loggerBinary string
	ociLoader    runtimecore.OciLoader
	mountEROFS   runtimecommon.EROFSImageMounter
	shims        cmap.ConcurrentMap[string, *kataShimInstance]
	// Pending recovered stops retain their first observation time across
	// storage failures. Serialize their retry with deletion and ID reuse.
	pendingStops sync.Map // sandbox ID -> time.Time
	recovery     runtimecommon.BundleRecovery
}

func NewHandler(cfg config.Config, binary string, loader runtimecore.OciLoader) (*Handler, error) {
	kataConfig := cfg.RuntimeConfig.Kata
	if kataConfig.ConfigPath == "" {
		kataConfig.ConfigPath = config.DefaultKataConfig
	}
	if kataConfig.KVMDevice == "" {
		kataConfig.KVMDevice = config.DefaultKVMDevice
	}
	if kataConfig.DANConfigDir == "" {
		kataConfig.DANConfigDir = config.DefaultKataDANConfigDir
	}
	if kataConfig.LoggerBinary == "" {
		kataConfig.LoggerBinary = config.DefaultSandboxLogger
	}
	if err := validateKataHost(binary, kataConfig); err != nil {
		return nil, err
	}
	mountEROFS, err := runtimecommon.NewEROFSImageMounter(cfg.RuntimeConfig.LoopDeviceDir)
	if err != nil {
		return nil, fmt.Errorf("initialize EROFS loop manager: %w", err)
	}
	sandboxRoot := filepath.Join(cfg.RootDir, "containers")
	if err := os.MkdirAll(sandboxRoot, 0755); err != nil {
		return nil, fmt.Errorf("create kata sandbox root: %w", err)
	}
	handler := &Handler{
		binary:       binary,
		sandboxRoot:  sandboxRoot,
		sharedRoot:   defaultKataSharedSandboxRoot,
		configPath:   kataConfig.ConfigPath,
		danConfigDir: kataConfig.DANConfigDir,
		loggerBinary: kataConfig.LoggerBinary,
		ociLoader:    loader,
		mountEROFS:   mountEROFS,
		shims:        cmap.New[*kataShimInstance](),
	}
	if _, err := handler.recoverShims(context.Background()); err != nil {
		logrus.WithError(err).Warn("kata: initial inventory unavailable")
	}
	return handler, nil
}

func validateKataHost(binary string, kataConfig config.KataConfig) error {
	if info, err := os.Stat(binary); err != nil {
		return fmt.Errorf("kata shim binary: %w", err)
	} else if info.IsDir() || info.Mode()&0111 == 0 {
		return fmt.Errorf("kata shim binary %s is not executable", binary)
	}
	if kataConfig.ConfigPath == "" {
		return fmt.Errorf("kata config path is empty")
	}
	if info, err := os.Stat(kataConfig.ConfigPath); err != nil {
		return fmt.Errorf("kata config: %w", err)
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("kata config %s is not a regular file", kataConfig.ConfigPath)
	}
	if info, err := os.Stat(kataConfig.LoggerBinary); err != nil {
		return fmt.Errorf("sandbox logger binary: %w", err)
	} else if info.IsDir() || info.Mode()&0111 == 0 {
		return fmt.Errorf("sandbox logger binary %s is not executable", kataConfig.LoggerBinary)
	}
	info, err := os.Stat(kataConfig.KVMDevice)
	if err != nil {
		return fmt.Errorf("kata requires KVM device %s: %w", kataConfig.KVMDevice, err)
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return fmt.Errorf("kata KVM path %s is not a character device", kataConfig.KVMDevice)
	}
	kvm, err := os.OpenFile(kataConfig.KVMDevice, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open Kata KVM device %s: %w", kataConfig.KVMDevice, err)
	}
	return kvm.Close()
}

func (k *Handler) Start(ctx context.Context, startConfig runtimecore.StartConfig) error {
	if startConfig.Rootfs == "" {
		return fmt.Errorf("kata rootfs is required")
	}
	bundlePath, err := k.bundlePath(startConfig.ID)
	if err != nil {
		return err
	}
	unlock, err := k.recovery.Acquire(ctx, startConfig.ID)
	if err != nil {
		return err
	}
	defer unlock()
	err = k.clearStoppedShim(startConfig.ID, bundlePath)
	if err != nil {
		return fmt.Errorf("clear previous Kata shim exit: %w", err)
	}
	rootfsKind, err := classifyKataRootfs(startConfig.Rootfs)
	if err != nil {
		return err
	}
	kataConfig := cloneKataStartConfig(startConfig)
	cleanupMounts, err := prepareKataMountsWithMounter(
		bundlePath,
		&kataConfig,
		k.mountEROFS,
	)
	if err != nil {
		return fmt.Errorf("prepare Kata mounts: %w", err)
	}
	bundlePath, ociSpec, err := k.ociLoader.GenerateOci(runtimecore.OciLoadOptions{
		SandboxID:  startConfig.ID,
		Config:     kataConfig,
		CgroupPath: startConfig.CgroupPath,
	})
	if err != nil {
		return errors.Join(
			fmt.Errorf("generate OCI bundle: %w", err),
			cleanupMounts(),
		)
	}

	rootfsPlan, err := prepareKataRootfsWithMounter(
		bundlePath,
		kataConfig.Rootfs,
		rootfsKind,
		ociSpec.Mounts,
		ociSpec.Root.Readonly,
		k.mountEROFS,
	)
	if err != nil {
		return errors.Join(
			fmt.Errorf("prepare kata rootfs: %w", err),
			cleanupMounts(),
		)
	}
	cleanupNetwork, err := prepareKataNetwork(
		startConfig.ID,
		bundlePath,
		startConfig.Network,
		k.danConfigDir,
	)
	if err != nil {
		return errors.Join(
			fmt.Errorf("prepare kata network: %w", err),
			rootfsPlan.cleanup(),
			cleanupMounts(),
		)
	}
	cleanupPrepared := func() error {
		cleanupNetwork()
		return errors.Join(rootfsPlan.cleanup(), cleanupMounts())
	}
	restoreSpec, err := prepareKataResourceSpec(bundlePath, startConfig.Resources)
	if err != nil {
		return errors.Join(
			fmt.Errorf("prepare Kata VM resources: %w", err),
			cleanupPrepared(),
		)
	}
	runtimeOptions, err := kataRuntimeOptions(k.configPath)
	if err != nil {
		return errors.Join(
			fmt.Errorf("encode kata runtime options: %w", err),
			restoreSpec(),
			cleanupPrepared(),
		)
	}
	client, err := k.startShim(ctx, startConfig.ID, bundlePath)
	if err != nil {
		return errors.Join(err, restoreSpec(), cleanupPrepared())
	}
	defer client.Close()
	cleanupRuntime := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return errors.Join(
			k.forceStopShim(cleanupCtx, startConfig.ID, bundlePath),
			cleanupPrepared(),
		)
	}

	loggerURI, err := sandboxLoggerURI(k.loggerBinary, startConfig.Stdout, startConfig.Stderr)
	if err != nil {
		return errors.Join(
			fmt.Errorf("prepare task logger: %w", err),
			restoreSpec(),
			cleanupRuntime(),
		)
	}
	createRequest := &shimCreateTaskRequest{
		ID:       startConfig.ID,
		Bundle:   bundlePath,
		Terminal: false,
		Rootfs:   rootfsPlan.mounts,
		Options:  runtimeOptions,
		Stdout:   loggerURI,
		Stderr:   loggerURI,
	}
	if _, err := k.createTask(ctx, client, createRequest); err != nil {
		return errors.Join(
			fmt.Errorf("kata task create: %w", err),
			restoreSpec(),
			cleanupRuntime(),
		)
	}
	if err := restoreSpec(); err != nil {
		return errors.Join(
			fmt.Errorf("restore Kata OCI resource metadata: %w", err),
			cleanupRuntime(),
		)
	}
	if _, err := k.startTask(ctx, client, &shimStartRequest{ID: startConfig.ID}); err != nil {
		return errors.Join(
			fmt.Errorf("kata task start: %w", err),
			cleanupRuntime(),
		)
	}
	if err := runtimecommon.WriteSandboxRuntimeMarker(bundlePath, config.RuntimeNameKata); err != nil {
		return errors.Join(
			fmt.Errorf("persist sandbox runtime: %w", err),
			cleanupRuntime(),
		)
	}
	logrus.Infof("kata: started sandbox %s", startConfig.ID)
	return nil
}

func sandboxLoggerURI(binary, stdout, stderr string) (string, error) {
	if !filepath.IsAbs(binary) {
		return "", fmt.Errorf("logger binary path %q is not absolute", binary)
	}
	uri := &url.URL{Scheme: "binary", Path: filepath.Clean(binary)}
	query := uri.Query()
	query.Set("stdout", stdout)
	query.Set("stderr", stderr)
	uri.RawQuery = query.Encode()
	return uri.String(), nil
}

func (k *Handler) Delete(ctx context.Context, sandboxID string) error {
	bundlePath, err := k.bundlePath(sandboxID)
	if err != nil {
		return err
	}
	unlock, err := k.recovery.Acquire(ctx, sandboxID)
	if err != nil {
		return err
	}
	defer unlock()
	if _, pending := k.pendingStops.Load(sandboxID); pending {
		// A now-recycled PID can never be a force-stop target.
		if err := removeDeadShimPID(bundlePath); err != nil {
			return err
		}
	}
	var deleteErrors []error
	stopErr := k.stopShim(ctx, sandboxID)
	if stopErr != nil {
		deleteErrors = append(deleteErrors, stopErr)
	}
	if err := cleanupKataRootfs(bundlePath); err != nil {
		deleteErrors = append(deleteErrors, err)
	}
	if err := cleanupKataMounts(bundlePath); err != nil {
		deleteErrors = append(deleteErrors, err)
	}
	cleanupKataNetwork(bundlePath)
	if stopErr == nil {
		if err := k.cleanupSharedPath(sandboxID); err != nil {
			deleteErrors = append(deleteErrors, err)
		}
	}
	if len(deleteErrors) > 0 {
		return errors.Join(deleteErrors...)
	}
	if err := k.clearStoppedShim(sandboxID, bundlePath); err != nil {
		return err
	}
	k.recovery.Forget(sandboxID)
	return nil
}

func (k *Handler) Wait(ctx context.Context, sandboxID string) (runtimecore.Exit, error) {
	instance, ok := k.shims.Get(sandboxID)
	if !ok {
		bundle, err := k.bundlePath(sandboxID)
		if err != nil {
			return runtimecore.Exit{}, err
		}
		observed, err := k.recoveredStop(ctx, sandboxID, bundle)
		if err != nil {
			return runtimecore.Exit{}, err
		}
		return stoppedShimExit(observed), nil
	}
	client, err := connectKataShim(instance.address)
	var response *shimWaitResponse
	if err == nil {
		defer client.Close()
		response, err = k.waitTask(ctx, client, sandboxID)
	}
	if err != nil {
		if ctx.Err() != nil {
			return runtimecore.Exit{}, ctx.Err()
		}
		if instance.pid > 0 && !kataProcessAlive(instance.pid) {
			return stoppedShimExit(time.Now()), nil
		}
		return runtimecore.Exit{}, err
	}
	exitedAt := time.Now()
	if response.ExitedAt != nil {
		exitedAt = response.ExitedAt.AsTime()
	}
	return runtimecore.Exit{ExitedAt: exitedAt, ExitCode: int(response.ExitStatus)}, nil
}

func stoppedShimExit(observed time.Time) runtimecore.Exit {
	return runtimecore.Exit{ExitedAt: observed, ExitCode: 255, Source: runtimecore.ExitFromRuntimeStop}
}

func (k *Handler) List(ctx context.Context) ([]*runtimecore.State, error) {
	result, err := k.recoverShims(ctx)
	if err != nil {
		return nil, err
	}
	shims := k.shims.Items()
	// A concurrent poll may already have recovered an inconclusive entry.
	result = slices.DeleteFunc(result, func(state *runtimecore.State) bool { return shims[state.ID] != nil })
	for sandboxID, instance := range shims {
		status := runtimecore.SandboxStatusUnknown
		pid := instance.pid
		client, err := connectKataShim(instance.address)
		if err == nil {
			var state *shimStateResponse
			state, err = k.stateTask(ctx, client, sandboxID)
			_ = client.Close()
			if err == nil {
				status = kataSandboxStatus(state.Status)
				if state.Pid != 0 {
					pid = int(state.Pid)
				}
			}
		}
		result = append(result, &runtimecore.State{
			ID:               sandboxID,
			InitProcessPid:   pid,
			Status:           status,
			Created:          instance.createdAt.Format(time.RFC3339Nano),
			ObservationError: err,
		})
	}
	return result, nil
}

func (k *Handler) bundlePath(sandboxID string) (string, error) {
	bundlePath, err := util.JoinWithinRoot(k.sandboxRoot, sandboxID)
	if err != nil {
		return "", fmt.Errorf("resolve kata sandbox bundle: %w", err)
	}
	return bundlePath, nil
}

func (k *Handler) cleanupSharedPath(sandboxID string) error {
	if k.sharedRoot == "" {
		return nil
	}
	path, err := util.JoinWithinRoot(k.sharedRoot, sandboxID)
	if err != nil {
		return fmt.Errorf("resolve Kata shared path: %w", err)
	}
	if err := os.RemoveAll(path); err != nil {
		return fmt.Errorf("remove Kata shared path %s: %w", path, err)
	}
	return nil
}

func kataSandboxStatus(status tasktypes.Status) runtimecore.SandboxStatus {
	switch status {
	case tasktypes.Status_CREATED:
		return runtimecore.SandboxStatusCreated
	case tasktypes.Status_RUNNING:
		return runtimecore.SandboxStatusRunning
	case tasktypes.Status_STOPPED:
		return runtimecore.SandboxStatusExited
	default:
		return runtimecore.SandboxStatusUnknown
	}
}
