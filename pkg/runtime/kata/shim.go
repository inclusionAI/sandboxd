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
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/containerd/ttrpc"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/util"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	runtimecommon "github.com/inclusionAI/sandboxd/pkg/runtime/internal/common"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/emptypb"
)

const kataTaskService = "containerd.task.v2.Task"
const shimStoppedFile = "kata-shim-stopped"

type kataShimInstance struct {
	pid        int
	address    string
	createdAt  time.Time
	bundlePath string
}

func (k *Handler) startShim(
	ctx context.Context,
	sandboxID string,
	bundlePath string,
) (_ *ttrpc.Client, retErr error) {
	logPath := filepath.Join(bundlePath, "log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, fmt.Errorf("prepare shim log: %w", err)
	}
	_ = logFile.Close()

	cmd := exec.CommandContext(ctx, k.binary,
		"-id", sandboxID,
		"-namespace", "sandboxd",
		"-address", "unix:///run/sandboxd",
		"-bundle", bundlePath,
		"-publish-binary", "/bin/true",
		"start",
	)
	cmd.Dir = bundlePath
	defer func() {
		if retErr == nil || !kataShimStateExists(bundlePath) {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := k.forceStopShim(cleanupCtx, sandboxID, bundlePath); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("clean up Kata shim after failed start: %w", err))
		}
	}()
	output, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			return nil, fmt.Errorf("shim start: %w: %s", err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, fmt.Errorf("shim start: %w", err)
	}

	address := strings.TrimSpace(string(output))
	if address == "" {
		addressBytes, readErr := os.ReadFile(filepath.Join(bundlePath, "address"))
		if readErr != nil {
			return nil, fmt.Errorf("shim returned an empty address: %w", readErr)
		}
		address = strings.TrimSpace(string(addressBytes))
	}
	if err := os.WriteFile(filepath.Join(bundlePath, "address"), []byte(address+"\n"), 0644); err != nil {
		return nil, fmt.Errorf("persist shim address: %w", err)
	}

	pid, err := readShimPID(bundlePath)
	if err != nil {
		return nil, err
	}

	client, err := connectKataShim(address)
	if err != nil {
		return nil, fmt.Errorf("connect shim: %w", err)
	}
	instance := &kataShimInstance{
		pid:        pid,
		address:    address,
		createdAt:  time.Now(),
		bundlePath: bundlePath,
	}
	k.shims.Set(sandboxID, instance)
	return client, nil
}

func connectKataShim(address string) (*ttrpc.Client, error) {
	socketPath := strings.TrimPrefix(strings.TrimSpace(address), "unix://")
	if socketPath == "" {
		return nil, fmt.Errorf("empty shim socket address")
	}
	connection, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		var abstractErr error
		for _, name := range []string{"\x00" + socketPath, "\x00" + socketPath + "\x00"} {
			connection, abstractErr = net.DialTimeout("unix", name, 5*time.Second)
			if abstractErr == nil {
				return ttrpc.NewClient(connection), nil
			}
		}
		return nil, fmt.Errorf("dial %s: %w (abstract socket: %v)", socketPath, err, abstractErr)
	}
	return ttrpc.NewClient(connection), nil
}

func (k *Handler) createTask(ctx context.Context, client *ttrpc.Client, request *shimCreateTaskRequest) (*shimCreateTaskResponse, error) {
	response := &shimCreateTaskResponse{}
	if err := client.Call(ctx, kataTaskService, "Create", request, response); err != nil {
		return nil, err
	}
	return response, nil
}

func (k *Handler) startTask(ctx context.Context, client *ttrpc.Client, request *shimStartRequest) (*shimStartResponse, error) {
	response := &shimStartResponse{}
	if err := client.Call(ctx, kataTaskService, "Start", request, response); err != nil {
		return nil, err
	}
	return response, nil
}

func (k *Handler) waitTask(ctx context.Context, client *ttrpc.Client, sandboxID string) (*shimWaitResponse, error) {
	response := &shimWaitResponse{}
	if err := client.Call(ctx, kataTaskService, "Wait", &shimWaitRequest{ID: sandboxID}, response); err != nil {
		return nil, err
	}
	return response, nil
}

func (k *Handler) stateTask(ctx context.Context, client *ttrpc.Client, sandboxID string) (*shimStateResponse, error) {
	response := &shimStateResponse{}
	if err := client.Call(ctx, kataTaskService, "State", &shimStateRequest{ID: sandboxID}, response); err != nil {
		return nil, err
	}
	return response, nil
}

func (k *Handler) stopShim(ctx context.Context, sandboxID string) error {
	instance, ok := k.shims.Get(sandboxID)
	if !ok {
		bundlePath, err := k.bundlePath(sandboxID)
		if err != nil {
			return err
		}
		return k.forceStopShim(ctx, sandboxID, bundlePath)
	}
	client, err := connectKataShim(instance.address)
	if err != nil {
		return k.forceStopShim(ctx, sandboxID, instance.bundlePath)
	}
	defer client.Close()
	killCtx, cancelKill := context.WithTimeout(ctx, 5*time.Second)
	if err := client.Call(killCtx, kataTaskService, "Kill", &shimKillRequest{
		ID:     sandboxID,
		Signal: uint32(syscall.SIGKILL),
		All:    true,
	}, &emptypb.Empty{}); err != nil {
		logrus.Debugf("kata: task kill %s: %v", sandboxID, err)
	}
	cancelKill()

	waitCtx, cancelWait := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := k.waitTask(waitCtx, client, sandboxID); err != nil {
		logrus.Debugf("kata: task wait after kill %s: %v", sandboxID, err)
	}
	cancelWait()

	var stopErr error
	deleteCtx, cancelDelete := context.WithTimeout(ctx, 10*time.Second)
	deleteResponse := &shimDeleteResponse{}
	if err := client.Call(deleteCtx, kataTaskService, "Delete", &shimDeleteRequest{ID: sandboxID}, deleteResponse); err != nil {
		stopErr = fmt.Errorf("task delete: %w", err)
	}
	cancelDelete()

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	if err := client.Call(shutdownCtx, kataTaskService, "Shutdown", &shimShutdownRequest{ID: sandboxID}, &emptypb.Empty{}); err != nil {
		logrus.Debugf("kata: task shutdown %s: %v", sandboxID, err)
	}
	cancelShutdown()
	k.shims.Remove(sandboxID)

	processAlive := false
	if waitForKataProcess(instance.pid, 5*time.Second) {
		_ = syscall.Kill(instance.pid, syscall.SIGKILL)
		processAlive = waitForKataProcess(instance.pid, 3*time.Second)
	}
	if stopErr != nil || processAlive {
		if forceErr := k.forceStopShim(ctx, sandboxID, instance.bundlePath); forceErr != nil {
			return errors.Join(stopErr, fmt.Errorf("force stop: %w", forceErr))
		}
		if kataProcessAlive(instance.pid) {
			return errors.Join(stopErr, fmt.Errorf("kata shim process %d did not stop", instance.pid))
		}
	}
	return nil
}

func (k *Handler) forceStopShim(ctx context.Context, sandboxID, bundlePath string) error {
	cmd := exec.CommandContext(ctx, k.binary,
		"-id", sandboxID,
		"-namespace", "sandboxd",
		"-address", "unix:///run/sandboxd",
		"-bundle", bundlePath,
		"-publish-binary", "/bin/true",
		"delete",
	)
	cmd.Dir = bundlePath
	commandErr := cmd.Run()
	if pid, err := readShimPID(bundlePath); err == nil && kataProcessAlive(pid) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	k.shims.Remove(sandboxID)
	_ = os.Remove(filepath.Join(bundlePath, "shim.pid"))
	_ = os.Remove(filepath.Join(bundlePath, "address"))
	if commandErr != nil {
		return commandErr
	}
	return nil
}

func readShimPID(bundle string) (int, error) {
	data, err := os.ReadFile(filepath.Join(bundle, "shim.pid"))
	if err != nil {
		return 0, err
	}
	pid, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 32)
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("invalid Kata shim PID %q", strings.TrimSpace(string(data)))
	}
	return int(pid), nil
}

func kataShimStateExists(bundlePath string) bool {
	for _, name := range []string{"shim.pid", "address"} {
		if _, err := os.Stat(filepath.Join(bundlePath, name)); err == nil {
			return true
		}
	}
	return false
}

func kataProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	if err != nil && err != syscall.EPERM {
		return false
	}
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return true
	}
	return kataProcessStatAlive(stat)
}

func kataProcessStatAlive(stat []byte) bool {
	stateOffset := bytes.LastIndex(stat, []byte(") "))
	return stateOffset < 0 ||
		stateOffset+2 >= len(stat) ||
		stat[stateOffset+2] != 'Z'
}

// waitForKataProcess returns true when the process is still alive at timeout.
func waitForKataProcess(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !kataProcessAlive(pid) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
	return kataProcessAlive(pid)
}

// Keep the observation time across daemon restarts and PID reuse. The
// cleanup command may remove both the shim address and its PID file.
func (k *Handler) persistStoppedShim(id, bundle string, observed time.Time) error {
	if err := util.AtomicWriteFile(filepath.Join(bundle, shimStoppedFile), []byte(observed.Format(time.RFC3339Nano)), 0600); err != nil {
		return fmt.Errorf("persist Kata shim stop for %s: %w", id, err)
	}
	if err := removeDeadShimPID(bundle); err != nil {
		return err
	}
	k.cleanupOrphanedShim(id, bundle)
	k.pendingStops.Delete(id)
	return nil
}

func removeDeadShimPID(bundle string) error {
	if err := os.Remove(filepath.Join(bundle, "shim.pid")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (k *Handler) recoveredStop(ctx context.Context, id, bundle string) (time.Time, error) {
	unlock, err := k.recovery.Acquire(ctx, id)
	if err != nil {
		return time.Time{}, err
	}
	defer unlock()
	if pending, ok := k.pendingStops.Load(id); ok {
		observed := pending.(time.Time)
		return observed, k.persistStoppedShim(id, bundle, observed)
	}
	observed, err := readStoppedShim(bundle)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, fmt.Errorf("kata shim for %s is not available", id)
	}
	return observed, err
}

func (k *Handler) clearStoppedShim(id, bundle string) error {
	if err := os.Remove(filepath.Join(bundle, shimStoppedFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	k.pendingStops.Delete(id)
	return nil
}

func readStoppedShim(bundle string) (time.Time, error) {
	data, err := os.ReadFile(filepath.Join(bundle, shimStoppedFile))
	if err != nil {
		return time.Time{}, err
	}
	t, err := time.Parse(time.RFC3339Nano, string(data))
	if err != nil || t.IsZero() {
		return time.Time{}, fmt.Errorf("invalid Kata shim stop time %q", data)
	}
	return t, nil
}

func (k *Handler) recoverShims(ctx context.Context) ([]*runtimecore.State, error) {
	return k.recovery.Retry(ctx, k.sandboxRoot, k.recoverShim)
}

func (k *Handler) recoverShim(id string) error {
	if k.shims.Has(id) {
		return nil
	}
	bundle := filepath.Join(k.sandboxRoot, id)
	owner, err := runtimecommon.ReadSandboxRuntimeMarker(bundle)
	if err != nil {
		return fmt.Errorf("read Kata runtime marker: %w", err)
	}
	if owner != "" && owner != config.RuntimeNameKata {
		return nil
	}
	if _, err := readStoppedShim(bundle); err == nil {
		// A recorded PID may have since been reused by another process.
		if err := removeDeadShimPID(bundle); err != nil {
			return err
		}
		k.cleanupOrphanedShim(id, bundle)
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pid, err := readShimPID(bundle)
	if errors.Is(err, os.ErrNotExist) {
		// An address is still evidence of an attempt when the PID is missing.
		if _, addrErr := os.Stat(filepath.Join(bundle, "address")); !errors.Is(addrErr, os.ErrNotExist) {
			if addrErr != nil {
				return addrErr
			}
			return fmt.Errorf("Kata shim address exists but its PID is unavailable: %w", err)
		}
		if owner == config.RuntimeNameKata {
			k.cleanupOrphanedShim(id, bundle)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if !kataProcessAlive(pid) {
		observed := time.Now().UTC()
		k.pendingStops.Store(id, observed)
		if err := k.persistStoppedShim(id, bundle, observed); err != nil {
			logrus.WithError(err).Warnf("kata: will retry recording stopped shim %s", id)
		}
		return nil
	}
	data, err := os.ReadFile(filepath.Join(bundle, "address"))
	if err != nil {
		return err
	}
	address := strings.TrimSpace(string(data))
	client, err := connectKataShim(address)
	if err != nil {
		return fmt.Errorf("connect to recovered Kata shim %d: %w", pid, err)
	}
	_ = client.Close()
	createdAt := time.Now()
	if info, err := os.Stat(bundle); err == nil {
		createdAt = info.ModTime()
	}
	k.shims.Set(id, &kataShimInstance{pid: pid, address: address, createdAt: createdAt, bundlePath: bundle})
	logrus.Infof("kata: recovered sandbox %s with shim pid %d", id, pid)
	return nil
}

func (k *Handler) cleanupOrphanedShim(sandboxID, bundlePath string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stopErr := k.forceStopShim(ctx, sandboxID, bundlePath)
	rootfsErr := cleanupKataRootfs(bundlePath)
	mountErr := cleanupKataMounts(bundlePath)
	cleanupKataNetwork(bundlePath)
	var sharedErr error
	if stopErr == nil {
		sharedErr = k.cleanupSharedPath(sandboxID)
	}
	if err := errors.Join(stopErr, rootfsErr, mountErr, sharedErr); err != nil {
		logrus.Warnf("kata: clean orphaned sandbox %s: %v", sandboxID, err)
		return
	}
	logrus.Infof("kata: cleaned orphaned sandbox %s", sandboxID)
}
