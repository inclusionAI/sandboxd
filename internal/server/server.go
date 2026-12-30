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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/contextlock"
	"github.com/inclusionAI/sandboxd/internal/keyedlock"
	"github.com/inclusionAI/sandboxd/internal/metrics"
	"github.com/inclusionAI/sandboxd/internal/trace"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/imagemanager"
	imageapi "github.com/inclusionAI/sandboxd/pkg/imagemanager/api"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager/networkacl"
	// The side-effect imports register the available NAT backends before
	// InterfaceManager initialization while avoiding an import cycle.
	_ "github.com/inclusionAI/sandboxd/pkg/networkmanager/bpfnat"
	_ "github.com/inclusionAI/sandboxd/pkg/networkmanager/bridge"
	"github.com/inclusionAI/sandboxd/pkg/resourcemanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/runtime/firecracker"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/inclusionAI/sandboxd/pkg/volumemanager"
	"github.com/inclusionAI/sandboxd/pkg/xpumanager"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/pelletier/go-toml"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/util/validation"
)

type SandboxService interface {
	runtime.SandboxServiceServer
	Run() error
	Shutdown()
	Ready() bool
	RegisterServer(*grpc.Server)
	RebootHandler() http.Handler
}

// A persisted XPU attempt with this label still needs teardown. Only Start
// owns the label, and clears it durably before reporting success.
const xpuStartPendingLabel = "sandbox.akernel.dev/xpu-start-pending"

var _ SandboxService = &sandboxService{}

// sandboxService implements SandboxService.
type sandboxService struct {
	// config is the sandbox service config
	config         config.Config
	serviceHandler cmap.ConcurrentMap[string, svc.Handler]

	sandboxManager *sandbox.Manager

	// Resource and infrastructure managers owned by the server. SandboxManager
	// receives only the cgroup manager reference it needs for OOM monitoring;
	// allocation, release, and shutdown stay in server-owned managers.
	cgroupMgr    *cgroupmanager.CgroupManager
	interfaceMgr *networkmanager.InterfaceManager
	networkMgr   *networkManager
	aclMgr       *networkacl.Manager
	resourceMod  *resourcemanager.Module
	imageMod     *imagemanager.Module
	imageSvc     imageapi.Service
	volumeMgr    *volumemanager.Module
	xpuMgr       *xpumanager.Manager

	store store.DbStore

	runtime.UnimplementedSandboxServiceServer

	fsMgr *fsManager

	ready                             atomic.Bool
	recoveryReady                     atomic.Bool
	rebootGate                        *rebootGate
	deleteGroup                       singleflight.Group
	dindPendingReturns                sync.Map // collection ID -> remaining pool leases, serialized by deleteGroup
	runtimeDeleteTimeout              time.Duration
	aclRecoveryMu                     contextlock.RWMutex
	aclStartingOwners                 sync.Map // string -> struct{}; mutations share aclRecoveryMu
	captureDeleteLocks                keyedlock.Locks
	aclSandboxLocks                   keyedlock.Locks
	runscACLRecoveryPending           atomic.Bool
	checkpointMu                      sync.Mutex
	checkpointing                     map[string]string
	stopGuestPull                     func()
	cleanupCancel                     chan struct{}
	cleanupWait                       sync.WaitGroup
	restoreAdmissionMu                sync.Mutex
	restoreAdmissionSlots             chan struct{}
	firecrackerCheckpointMemorySlotMu sync.Mutex
	firecrackerCheckpointMemorySlot   chan struct{}
}

// loadRuntimeHandlers loads runtime handlers with exponential backoff.
// It blocks until all configured runtimes are loaded or timeout is reached.
func (h *sandboxService) loadRuntimeHandlers() {
	logrus.Debugf("loading runtime handlers: %v", h.config.PluginConfig.RuntimeConfig.RuntimeBinary)

	// Disk path "containers" is retained for state-recovery compatibility.
	sandboxesRoot := filepath.Join(h.config.RootDir, "containers")
	if err := os.MkdirAll(sandboxesRoot, 0755); err != nil {
		logrus.Errorf("create sandboxes dir failed: %v", err)
	}

	const maxWait = 30 * time.Second
	backoff := 100 * time.Millisecond
	deadline := time.Now().Add(maxWait)

	for {
		allLoaded := true
		for runtimeName, runtimeBin := range h.config.PluginConfig.RuntimeConfig.RuntimeBinary {
			if h.config.DisableCgroup && runtimeName != config.RuntimeNameRunsc {
				logrus.Warnf(
					"runtime %v is not registered: experimental cgroup-disabled "+
						"mode currently supports only runsc",
					runtimeName,
				)
				continue
			}
			if h.serviceHandler.Has(runtimeName) {
				continue
			}
			handler, err := newRuntimeHandler(h.config, runtimeBin, runtimeName)
			if err != nil {
				if runtimeName == config.RuntimeNameRunsc {
					logrus.Warnf("load required runtime %v handler failed: %v", runtimeName, err)
					allLoaded = false
				} else {
					// Optional runtimes are node capabilities. A node that does
					// not meet their host requirements remains ready and omits
					// them from ListAvailableRuntimes.
					logrus.Warnf("optional runtime %v is unavailable: %v", runtimeName, err)
				}
				continue
			}
			logrus.Infof("loaded runtime handler for %v", runtimeName)
			h.serviceHandler.Set(runtimeName, handler)
		}

		if allLoaded || time.Now().After(deadline) {
			if !allLoaded {
				logrus.Errorf("timeout waiting for runtime handlers after %v", maxWait)
			}
			return
		}

		time.Sleep(backoff)
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}

func (h *sandboxService) Ready() bool {
	return h.Healthy()
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (h *sandboxService) startSandboxRuntime(
	ctx context.Context,
	runtimeName string,
	startConfig svc.StartConfig,
) (err error) {
	restoreDir := startConfig.CheckpointDir
	if startConfig.FilesystemDir != "" {
		restoreDir = startConfig.FilesystemDir
	}
	if err := h.validateRestoreTarget(runtimeName, startConfig.ID, restoreDir, startConfig.FilesystemDir != ""); err != nil {
		return errord.ToGRPC(fmt.Errorf("%v: %w", err, errord.ErrInvalidArgument))
	}
	traceID, spanID := trace.GetContextID(ctx)
	start := time.Now()
	defer func() {
		if err != nil {
			logrus.WithField(trace.ContextKeyTraceId, traceID).Errorf("StartSandbox failed, traceID: %v, spanId: %v, err: %v", traceID, spanID, err)
		}
	}()

	if err = h.checkStartRuntimeAdmission(ctx, runtimeName, restoreDir); err != nil {
		logrus.WithField(trace.ContextKeyTraceId, traceID).Errorf("check runtime failed: %v", err)
		return fmt.Errorf("runtime %q is not available: %w", runtimeName, err)
	}

	handler, ok := h.serviceHandler.Get(runtimeName)
	if !ok {
		return errord.ToGRPC(errord.ErrNotImplemented)
	}

	if startConfig.CgroupPath != "" {
		if h.cgroupMgr == nil {
			return errors.New("cgroup manager is not configured")
		}
		hostResources := startConfig.Resources
		if provider, ok := handler.(svc.HostResourcesProvider); ok {
			hostResources = provider.HostResources(startConfig.Resources)
		}
		if err = h.cgroupMgr.Prepare(startConfig.CgroupPath, hostResources); err != nil {
			return fmt.Errorf("prepare cgroup %s: %w", startConfig.CgroupPath, err)
		}
	}

	if startConfig.CheckpointDir != "" {
		checkpointHandler, ok := handler.(svc.CheckpointHandler)
		if !ok {
			return errord.ToGRPCf(
				errord.ErrNotImplemented,
				"runtime %q does not support checkpoint restore",
				runtimeName,
			)
		}
		err = h.withTransientFirecrackerCheckpointMemory(
			ctx,
			runtimeName,
			startConfig.ID,
			startConfig.CgroupPath,
			startConfig.Resources,
			handler,
			false,
			func() error { return checkpointHandler.Restore(ctx, startConfig) },
		)
	} else {
		err = handler.Start(ctx, startConfig)
	}
	if err != nil {
		logrus.WithField(trace.ContextKeyTraceId, traceID).Errorf("runtime handler create sandbox failed: %v", err)
		if startConfig.SpecUpdates == nil {
			h.sandboxManager.CleanSandboxRoot(startConfig.ID)
		}
		return errord.ToGRPC(err)
	}

	logrus.WithField(trace.ContextKeyTraceId, traceID).Infof("StartSandbox %s success, traceID: %v, spanId: %v, cost: %v", startConfig.ID, traceID, spanID, time.Since(start).String())
	return nil
}

// rollbackXPUStart confirms runtime deletion before its caller releases
// the device and other owners. Failed deletion keeps the persisted sandbox
// available to normal deletion and restart recovery.
func (h *sandboxService) rollbackXPUStart(id string, meta *runtime.SandboxMetadata, resource sandbox.OccupiedResource, collection *dindRecord) error {
	handler, ok := h.serviceHandler.Get(meta.RuntimeHandler)
	var err error
	if !ok {
		err = fmt.Errorf("runtime %q unavailable for cleanup", meta.RuntimeHandler)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 2*h.deleteAttemptTimeout())
		defer cancel()
		var killCgroup func(string) error
		if h.cgroupMgr != nil {
			killCgroup = h.cgroupMgr.Kill
		}
		err = h.deleteRuntimeBounded(ctx, id, handler, resource, killCgroup)
	}
	if (err == nil || errors.Is(err, errord.ErrNotFound)) && h.xpuMgr != nil {
		err = h.xpuMgr.Retire(id)
	}
	if err != nil && !errors.Is(err, errord.ErrNotFound) {
		if collection == nil {
			return errors.Join(err, h.sandboxManager.TrackPersistedSandbox(id))
		}
		return errors.Join(err, h.retainDinDStart(meta, collection))
	}
	h.sandboxManager.CleanSandboxRoot(id)
	return nil
}

func (h *sandboxService) deleteSandboxRuntime(ctx context.Context, sandboxID string) (err error) {
	if h.aclMgr != nil {
		release, lockErr := h.aclSandboxLocks.Acquire(ctx, sandboxID)
		if lockErr != nil {
			return errord.ToGRPC(lockErr)
		}
		defer release()
	}
	traceID, spanID := trace.GetContextID(ctx)
	start := time.Now()
	defer func() {
		if err != nil {
			logrus.WithField(trace.ContextKeyTraceId, traceID).Errorf("DeleteSandbox %s failed, traceID: %v, spanId: %v, err: %v", sandboxID, traceID, spanID, err)
		} else {
			logrus.WithField(trace.ContextKeyTraceId, traceID).Infof("DeleteSandbox %s success, traceID: %v, spanId: %v, cost: %v", sandboxID, traceID, spanID, time.Since(start).String())
		}
	}()

	c, err := h.sandboxManager.Get(sandboxID)
	if err != nil {
		if errors.Is(err, errord.ErrNotFound) {
			return nil
		}
		return errord.ToGRPC(err)
	}

	// After the handoff, the spec may describe leases now held by another
	// sandbox. Never replay teardown from it, even on a partial return.
	id := c.Metadata.GetDindCollectionID()
	if collectionIDPattern.MatchString(id) && c.Metadata.ID == sandboxID && c.Metadata.RuntimeHandler == config.RuntimeNameRunsc {
		path := h.dindReleasePath(id)
		_, returning := h.dindPendingReturns.Load(id)
		if _, err := os.Lstat(path); returning || !os.IsNotExist(err) {
			if err := h.dindLeases().VerifyPin(ctx, id, path); err != nil {
				return err
			}
			if h.aclMgr != nil {
				h.aclRecoveryMu.RLock()
				defer h.aclRecoveryMu.RUnlock()
			}
			return h.completeDinDDelete(ctx, sandboxID, id)
		}
	}
	if _, err := h.dindOwnerPin(ctx, sandboxID, c.Metadata); err != nil {
		return fmt.Errorf("verify DinD sandbox ownership: %w", err)
	}
	if h.checkRuntime(c.Metadata.RuntimeHandler) != nil {
		return errord.ToGRPC(errord.ErrNotImplemented)
	}

	handler, ok := h.serviceHandler.Get(c.Metadata.RuntimeHandler)
	if !ok {
		return errord.ToGRPC(errord.ErrNotImplemented)
	}

	resource, err := h.sandboxManager.CollectResourceByID(sandboxID)
	if err != nil {
		if c.Metadata.Labels[xpuStartPendingLabel] != "true" || !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// A crash before the OCI spec was written still owns its preallocated resources.
		resource = sandbox.OccupiedResource{ID: sandboxID, Resources: make(map[string]string)}
		for _, name := range []string{config.ResourceNameCgroup, config.ResourceNameInterface} {
			if value := c.Metadata.Labels[config.ResourceAnnotationKeyPrefix+name]; value != "" {
				resource.Resources[name] = value
			}
		}
	}

	var killCgroup func(string) error
	if h.cgroupMgr != nil {
		killCgroup = h.cgroupMgr.Kill
	}
	err = h.deleteRuntimeBounded(ctx, sandboxID, handler, resource, killCgroup)
	if err != nil && !errors.Is(err, errord.ErrNotFound) {
		metrics.RecordRuntimeCallResult("delete", "failed", c.Metadata.RuntimeHandler)
		logrus.WithField(trace.ContextKeyTraceId, traceID).Errorf("runtime handler force delete sandbox failed: %v", err)
		if errors.Is(err, syscall.EROFS) {
			return errord.ToGRPCf(errord.ErrFailedPrecondition, "delete %s sandbox %s after restoring write access: %v", c.Metadata.RuntimeHandler, sandboxID, err)
		}
		return errord.ToGRPC(err)
	}
	metrics.RecordRuntimeCallResult("delete", "success", c.Metadata.RuntimeHandler)
	if h.resourceMod != nil {
		h.resourceMod.ReleaseTransientMemory(
			firecrackerCheckpointReservationOwner(sandboxID),
		)
	}
	if h.xpuMgr != nil {
		if err := h.xpuMgr.Retire(sandboxID); err != nil {
			return fmt.Errorf("retire XPU lease for %s: %w", sandboxID, err)
		}
	}

	if err := h.deactivateStartNetwork(resource); err != nil {
		return err
	}

	if err := h.fsMgr.Release(sandboxID); err != nil {
		return err
	}
	if h.aclMgr != nil {
		// Runtime deletion and filesystem teardown do not mutate the ACL owner.
		// Protect only ACL retirement, lease release and metadata removal.
		h.aclRecoveryMu.RLock()
		defer h.aclRecoveryMu.RUnlock()
		aclErr := h.aclMgr.Remove(sandboxID)
		if aclErr != nil {
			return fmt.Errorf("remove network ACL for sandbox %s: %w", sandboxID, aclErr)
		}
	}
	if id != "" {
		// A cgroup path can be reused. Withdraw this attempt's snapshot
		// while it still owns the bundle and both pool leases exclusively.
		err := h.dindLeases().PinAfter(ctx, id, h.dindReleasePath(id), func() error {
			name := resource.Resources[config.ResourceNameCgroup]
			if name == "" {
				return nil
			}
			if h.cgroupMgr == nil {
				return errors.New("cgroup manager not configured")
			}
			return h.cgroupMgr.PrepareReturn(name)
		})
		if err != nil {
			return fmt.Errorf("pin DinD deletion: %w", err)
		}
		h.dindPendingReturns.Store(id, resource.Resources)
		return h.completeDinDDelete(ctx, sandboxID, id)
	}
	if err := h.releaseStartResources(resource); err != nil {
		return err
	}
	// Retire a failed start's ACL owner before releasing the ID for reuse.
	// The ACL recovery read lock above already protects this retirement.
	h.aclStartingOwners.Delete(sandboxID)
	h.sandboxManager.Delete(sandboxID)
	return nil
}

func (h *sandboxService) deleteRuntimeBounded(ctx context.Context, id string, handler svc.Handler, resource sandbox.OccupiedResource, killCgroup func(string) error) error {
	attempt := func() error {
		attemptCtx, cancel := context.WithTimeout(ctx, h.deleteAttemptTimeout())
		defer cancel()
		return handler.Delete(attemptCtx, id)
	}
	err := attempt()
	if !errors.Is(err, context.DeadlineExceeded) || killCgroup == nil {
		return err
	}
	// Shared deletion owns the lease until teardown succeeds. Kill only that
	// child's processes, then give the runtime one bounded cleanup retry.
	name := resource.Resources[config.ResourceNameCgroup]
	if name == "" {
		return err
	}
	logrus.Warnf("runtime delete %s timed out; draining cgroup %s before retry", id, name)
	if killErr := killCgroup(name); killErr != nil {
		return errors.Join(err, killErr)
	}
	return attempt()
}

func (h *sandboxService) deleteAttemptTimeout() time.Duration {
	if h.runtimeDeleteTimeout > 0 {
		return h.runtimeDeleteTimeout
	}
	return 30 * time.Second
}

// A stopped runsc sandbox can retain a publication even if its metadata is missing.
func (h *sandboxService) checkPendingCheckpoint(runtimeName, id string) error {
	handler, _ := h.serviceHandler.Get(runtimeName)
	publisher, ok := handler.(svc.CheckpointRecovery)
	if !ok {
		return nil
	}
	pending, err := publisher.CheckpointPending(id)
	if pending {
		return errord.ToGRPCf(errord.ErrFailedPrecondition, "CHECKPOINT_PUBLISH_PENDING: %s", id)
	}
	return err
}

// deleteSandbox coalesces concurrent delete requests for the same sandbox.
// Cleanup runs independently from the initiating caller's cancellation so a
// timed-out RPC cannot leave a partially deleted sandbox for another caller to
// release again.
func (h *sandboxService) deleteSandbox(ctx context.Context, sandboxID string) error {
	return h.deleteSandboxAttempt(ctx, sandboxID, nil)
}

// Coalesce teardown only within the generation observed by the caller.
// ReserveID prevents Start/Restore from reusing the ID until Delete retires it.
func (h *sandboxService) deleteSandboxAttempt(ctx context.Context, sandboxID string, expected *sandbox.Sandbox) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	reaper := expected != nil
	if !reaper {
		var err error
		expected, err = h.sandboxManager.Get(sandboxID)
		if errors.Is(err, errord.ErrNotFound) {
			return h.checkPendingCheckpoint(config.RuntimeNameRunsc, sandboxID)
		}
		if err != nil {
			return err
		}
	}
	budget := 2 * h.deleteAttemptTimeout()
	waitCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for {
		if err := waitCtx.Err(); err != nil {
			return err
		}
		resultCh := h.deleteGroup.DoChan(fmt.Sprintf("%s/%d", sandboxID, expected.Generation()), func() (interface{}, error) {
			cleanupCtx, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), budget)
			defer cancelCleanup()
			release, err := h.captureDeleteLocks.Acquire(cleanupCtx, sandboxID)
			if err != nil {
				return false, err
			}
			defer release()
			current, err := h.sandboxManager.Get(sandboxID)
			if errors.Is(err, errord.ErrNotFound) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			if current.Generation() != expected.Generation() {
				return false, nil
			}
			if reaper && (current != expected || current.Metadata.Labels[xpuStartPendingLabel] != "true") {
				return true, nil
			}
			if err := h.checkPendingCheckpoint(current.Metadata.RuntimeHandler, sandboxID); err != nil {
				return false, err
			}
			if h.networkMgr != nil {
				h.networkMgr.cleanupDnatRules(sandboxID)
			}
			return false, h.deleteSandboxRuntime(cleanupCtx, sandboxID)
		})
		select {
		case result := <-resultCh:
			// An ordinary Delete may have joined a skipped reaper pass.
			if !reaper && result.Val == true && result.Err == nil {
				continue
			}
			return result.Err
		case <-waitCtx.Done():
			if ctx.Err() == nil {
				metrics.RecordRuntimeCallResult("delete", "stuck", "")
			}
			return waitCtx.Err()
		}
	}
}

func (h *sandboxService) List(ctx context.Context, request *runtime.ListSandboxesRequest) (*runtime.ListSandboxesResponse, error) {
	var sandboxes []*sandbox.Sandbox
	response := new(runtime.ListSandboxesResponse)
	if request.ID != "" {
		sandboxes = h.sandboxManager.List(sandbox.ListFilterById(request.ID))
		if len(sandboxes) == 0 {
			return response, errord.ToGRPC(errord.ErrNotFound)
		}
	} else {
		sandboxes = h.sandboxManager.List(sandbox.ListFilterByLabels(request.Selector))
	}

	for idx := range sandboxes {
		c := sandboxes[idx]
		if c == nil || c.Status == nil || c.Metadata == nil {
			continue
		}
		var processUser *runtime.ProcessUser
		if c.Spec != nil && c.Spec.Process != nil {
			processUser = &runtime.ProcessUser{Uid: c.Spec.Process.User.UID, Gid: c.Spec.Process.User.GID}
		}
		s := c.Status.Get()
		response.Sandboxes = append(response.Sandboxes, &runtime.SandboxStatus{
			ID:           c.Metadata.ID,
			Runtime:      c.Metadata.RuntimeHandler,
			State:        s.State(),
			StartedAt:    util.MustInt64(s.StartedAt),
			FinishedAt:   util.MustInt64(s.FinishedAt),
			ExitCode:     s.ExitCode,
			ExitReason:   s.ExitReason(),
			Labels:       copyStringMap(c.Metadata.Labels),
			MetricLabels: copyStringMap(c.Metadata.MetricLabels),
			Stdout:       c.Metadata.Stdout,
			Stderr:       c.Metadata.Stderr,
			ProcessUser:  processUser,
		})
	}
	return response, nil
}

func (h *sandboxService) Stats(ctx context.Context, request *runtime.StatsRequest) (*runtime.StatsResponse, error) {
	if request.ID == "" {
		return nil, errord.ToGRPC(errord.ErrInvalidArgument)
	}
	if h.config.DisableCgroup {
		return nil, errord.ToGRPC(fmt.Errorf(
			"sandbox stats require per-sandbox cgroups: %w",
			errord.ErrFailedPrecondition,
		))
	}

	// Look up the sandbox to verify it exists.
	_, err := h.sandboxManager.Get(request.ID)
	if err != nil {
		return nil, errord.ToGRPC(err)
	}

	// Get the cgroup path from the sandbox's OCI spec.
	resource, err := h.sandboxManager.CollectResourceByID(request.ID)
	if err != nil {
		return nil, errord.ToGRPC(err)
	}
	cgroupPath, ok := resource.Resources[config.ResourceNameCgroup]
	if !ok || cgroupPath == "" {
		return nil, errord.ToGRPC(fmt.Errorf("cgroup path not found for sandbox %s", request.ID))
	}

	if h.cgroupMgr == nil {
		return nil, errord.ToGRPC(errors.New("cgroup manager is not configured"))
	}
	cgroupStats, err := h.cgroupMgr.Stats(cgroupPath)
	if err != nil {
		return nil, errord.ToGRPC(fmt.Errorf("stat cgroup %s failed: %v", cgroupPath, err))
	}

	return &runtime.StatsResponse{
		CpuUsageNs:          cgroupStats.CPUUsageNanos,
		CpuKernelNs:         cgroupStats.CPUKernelNanos,
		CpuUserNs:           cgroupStats.CPUUserNanos,
		MemoryUsageBytes:    cgroupStats.MemoryUsageBytes,
		MemoryLimitBytes:    cgroupStats.MemoryLimitBytes,
		MemoryMaxUsageBytes: cgroupStats.MemoryMaxUsageBytes,
	}, nil
}

// ListAvailableRuntimes returns a stable snapshot of runtime classes whose
// handlers initialized successfully and whose last reconciliation did not fail.
// A failed backend is omitted without hiding healthy runtime classes.
func (h *sandboxService) ListAvailableRuntimes(
	_ context.Context,
	_ *runtime.ListAvailableRuntimesRequest,
) (*runtime.ListAvailableRuntimesResponse, error) {
	if !h.Healthy() {
		return nil, errord.ToGRPCf(errord.ErrUnavailable, "sandbox service is not ready")
	}
	runtimeClasses := make([]string, 0, h.serviceHandler.Count())
	for _, name := range h.serviceHandler.Keys() {
		if h.checkRuntimeAdmission(name) == nil {
			runtimeClasses = append(runtimeClasses, name)
		}
	}
	sort.Strings(runtimeClasses)
	runtimes := make([]*runtime.RuntimeInfo, 0, len(runtimeClasses))
	for _, runtimeClass := range runtimeClasses {
		info := &runtime.RuntimeInfo{RuntimeClass: runtimeClass, SupportsHostPathCreation: true}
		handler, ok := h.serviceHandler.Get(runtimeClass)
		if !ok {
			logrus.Debugf(
				"runtime handler %q disappeared while listing capabilities",
				runtimeClass,
			)
			runtimes = append(runtimes, info)
			continue
		}
		info.SelectiveEgressV1 = h.checkSelectiveEgress(runtimeClass) == nil
		if _, ok := handler.(svc.CheckpointHandler); ok {
			info.SupportsCheckpointRestore = true
		}
		if provider, ok := handler.(svc.CheckpointRestoreCapabilitiesProvider); ok {
			capabilities := provider.CheckpointRestoreCapabilities()
			info.CheckpointHandoffPath = capabilities.CheckpointHandoffPath
			info.RestoreEnvPath = capabilities.RestoreEnvPath
			info.CheckpointInputPolicy = capabilities.InputPolicy
			info.SupportsFilesystemCheckpoint = capabilities.FilesystemCheckpoint
		}
		runtimes = append(runtimes, info)
	}

	return &runtime.ListAvailableRuntimesResponse{
		RuntimeClasses: runtimeClasses,
		Runtimes:       runtimes,
	}, nil
}

func (h *sandboxService) Run() error {
	logrus.Infof("sandbox service run at %s", h.config.RootDir)
	if err := h.recoverDinDCollections(context.Background()); err != nil {
		return fmt.Errorf("recover DinD image leases: %w", err)
	}
	for {
		if err := h.imageMod.ReconcileRecoveredDaemons(); err != nil {
			logrus.WithError(err).Warn("distillfs recovery is incomplete; retrying")
			time.Sleep(time.Second)
			continue
		}
		break
	}
	if err := h.startGuestPull(); err != nil {
		return err
	}
	h.recoveryReady.Store(true)
	// Manager.Start is the blocking event loop. Launch deferred cleanup first.
	h.startDeferredCleanup()
	h.sandboxManager.Start()
	return nil
}

func (h *sandboxService) Shutdown() {
	h.ready.Store(false)
	h.recoveryReady.Store(false)
	if h.stopGuestPull != nil {
		h.stopGuestPull()
	}
	if h.cleanupCancel != nil {
		close(h.cleanupCancel)
		h.cleanupWait.Wait()
	}
	logrus.Info("sandbox service shutting down: cleaning up sandboxes")

	// 1. Force-delete all running sandboxes with per-sandbox timeout.
	sandboxes := h.sandboxManager.List()
	cleanupFailed := false
	for _, c := range sandboxes {
		if c == nil || c.Metadata == nil {
			continue
		}
		id := c.Metadata.ID
		if err := h.deleteSandbox(context.Background(), id); err != nil {
			cleanupFailed = true
			logrus.Warnf("shutdown: failed to delete sandbox %s: %v", id, err)
		}

	}

	if cleanupFailed || len(h.sandboxManager.List()) != 0 {
		// A timed-out worker may still be using these mounts and leases. Leave
		// their persisted state intact for recovery instead of globally releasing
		// resources that have not been confirmed safe to tear down.
		h.sandboxManager.Stop()
		if h.cgroupMgr != nil {
			if err := h.cgroupMgr.SaveState(); err != nil {
				logrus.WithError(err).Error("shutdown: failed to save retained cgroup allocations")
			}
		}
		logrus.Error("sandbox service shutdown incomplete; preserving resources for unfinished cleanup")
		return
	}

	h.fsMgr.Shutdown()

	// 2. Stop sandbox manager (stops event loop + monitors).
	h.sandboxManager.Stop()

	// 3. Stop resource managers owned by the server.
	if h.cgroupMgr != nil {
		if err := h.cgroupMgr.ShutDown(); err != nil {
			logrus.Warnf("shutdown: failed to stop cgroup manager: %v", err)
		}
	}
	if h.aclMgr != nil {
		if err := h.aclMgr.Close(); err != nil {
			logrus.Warnf("shutdown: failed to stop network ACL manager: %v", err)
		}
	}
	if h.interfaceMgr != nil {
		if err := h.interfaceMgr.ShutDown(); err != nil {
			logrus.Warnf("shutdown: failed to stop interface manager: %v", err)
		}
	}

	// Tear infrastructure modules down in reverse dependency order.
	// SandboxManager / runsc handlers are already torn down above;
	// here we drop the underlying infrastructure modules:
	//   ImageManager  -> drains distillfs + persists mount_records.db
	//   ResourceMod   -> closes /var/run/resource.sock + stops the K8s
	//                    watcher; safe to call even when Start was a no-op
	//   VolumeMgr     -> unmounts the bounded filestore
	if h.imageMod != nil {
		h.imageMod.Stop()
	}
	if h.resourceMod != nil {
		h.resourceMod.Stop()
	}
	if h.volumeMgr != nil {
		if err := h.volumeMgr.Stop(); err != nil {
			logrus.Warnf("shutdown: failed to unmount filestore: %v", err)
		}
	}
	if closer, ok := h.store.(interface{ Close() error }); ok {
		if err := closer.Close(); err != nil {
			logrus.Warnf("shutdown: close metadata store: %v", err)
		}
	}
	logrus.Info("sandbox service shutdown complete")
}

// Healthy aggregates each module's Healthy() signal into a single boolean
// for the process-level health endpoint. A module that has not
// been constructed (e.g. legacy code path) is treated as not unhealthy:
// only an explicit false from a live module flips the result.
func (h *sandboxService) Healthy() bool {
	if !h.recoveryReady.Load() || !h.ready.Load() {
		return false
	}
	if h.resourceMod != nil && !h.resourceMod.Healthy() {
		return false
	}
	if h.imageMod != nil && !h.imageMod.Healthy() {
		return false
	}
	if h.volumeMgr != nil && !h.volumeMgr.Healthy() {
		return false
	}
	return true
}

func (h *sandboxService) RegisterServer(server *grpc.Server) {
	runtime.RegisterSandboxServiceServer(server, h)
}

// Only the runsc section opts into strict decoding. Find it even when a
// mixed-case table name would be ignored by the general TOML decoder.
func decodeNodeConfig(data []byte, cfg *config.Config) error {
	tree, err := toml.LoadBytes(data)
	if err != nil {
		return err
	}
	if tree.Has("plugin.managed_runtime") || tree.Has("plugin.image.management_socket") {
		return errors.New("managed_runtime and image.management_socket have been removed; migrate to [plugin.dind]")
	}
	if err := tree.Unmarshal(cfg); err != nil {
		return err
	}
	tables := []*toml.Tree{tree}
	for _, name := range []string{"plugin", "runtime", "runsc"} {
		var next []*toml.Tree
		for _, table := range tables {
			for _, key := range table.Keys() {
				if !strings.EqualFold(key, name) {
					continue
				}
				child, ok := table.GetPath([]string{key}).(*toml.Tree)
				if !ok {
					return fmt.Errorf("%s: expected configuration table", key)
				}
				next = append(next, child)
			}
		}
		tables = next
	}
	if len(tables) == 0 {
		return nil
	}
	if len(tables) > 1 {
		return errors.New("plugin.runtime.runsc: duplicate runsc configuration tables")
	}
	section := tables[0]
	for _, key := range section.Keys() {
		value := section.GetPath([]string{key})
		switch value.(type) {
		case *toml.Tree, []*toml.Tree:
			return fmt.Errorf("plugin.runtime.runsc: unexpected sub-table %q", key)
		}
		if lower := strings.ToLower(key); lower != key {
			if section.HasPath([]string{lower}) {
				return fmt.Errorf("plugin.runtime.runsc: duplicate option %q", key)
			}
			section.SetPath([]string{lower}, value)
			if err := section.DeletePath([]string{key}); err != nil {
				return err
			}
		}
	}
	if err := toml.NewDecoder(strings.NewReader(section.String())).Strict(true).Decode(&cfg.RuntimeConfig.Runsc); err != nil {
		return fmt.Errorf("plugin.runtime.runsc: %w", err)
	}
	return nil
}

// NewSandboxService creates a new sandbox service.
// root is the working root directory; configPath is the path to config.toml.
// resetStateIfPodChanged wipes persisted state when sandboxd starts in a
// different pod than the one that wrote it. The hostname is used as the pod
// identity (k8s sets it to the pod name; same pod across in-sandbox service
// restarts, different pod across pod recreation). The stamp lives next to the
// bbolt store so it shares the state's lifetime.
//
// Without this, a recreated pod that reuses a hostPath volume would inherit
// the previous pod's registrations, sandbox OCI bundles, and bbolt
// buckets, causing register-with-same-name to silently no-op.
func resetStateIfPodChanged(storeDir, rootDir, imageManagerRoot, collectionRoot string) error {
	current, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("get hostname: %w", err)
	}
	stampPath := filepath.Join(storeDir, ".pod_host")
	stored, err := os.ReadFile(stampPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read Pod identity: %w", err)
	}
	if string(stored) == current {
		return nil
	}

	if err := resetImageCollections(collectionRoot, filepath.Join(rootDir, "containers"), len(validation.IsDNS1123Subdomain(string(stored))) == 0); err != nil {
		return err
	}
	logrus.Infof("pod identity changed (hostname=%q): wiping persisted state in %s, %s, %s", current, storeDir, rootDir, imageManagerRoot)
	if err := os.RemoveAll(storeDir); err != nil {
		return fmt.Errorf("remove storeDir %s: %w", storeDir, err)
	}
	// "containers" is the established on-disk directory name used by the
	// sandbox manager and runsc handler for state recovery.
	for _, sub := range []string{"containers"} {
		p := filepath.Join(rootDir, sub)
		if err := os.RemoveAll(p); err != nil {
			return fmt.Errorf("remove %s: %w", p, err)
		}
	}
	// Tie image-manager cleanup to the same pod-identity stamp as the rest of
	// sandboxd state so process restarts preserve mount recovery data.
	if imageManagerRoot != "" {
		if err := os.RemoveAll(imageManagerRoot); err != nil {
			return fmt.Errorf("remove imageManagerRoot %s: %w", imageManagerRoot, err)
		}
	}
	if err := os.MkdirAll(storeDir, 0755); err != nil {
		return fmt.Errorf("recreate storeDir %s: %w", storeDir, err)
	}
	return os.WriteFile(stampPath, []byte(current), 0644)
}

func resetMetadataIfResourceStateIncompatible(storePath string) error {
	if _, err := os.Stat(storePath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat metadata db %s: %w", storePath, err)
	}

	db := store.NewStoreImp(storePath)
	defer db.Close()
	for _, key := range []string{config.CgroupBucket, config.BridgeIpBucket} {
		data, err := db.LoadRaw(key)
		if err != nil {
			if errord.IsNotFound(err) {
				continue
			}
			return fmt.Errorf("load raw metadata bucket %s: %w", key, err)
		}

		var state struct {
			Items []string `json:"items"`
		}
		if err := json.Unmarshal(data, &state); err != nil {
			logrus.Warnf("metadata db %s has incompatible %s bucket (%v); removing stale db", storePath, key, err)
			if err := db.Close(); err != nil {
				return err
			}
			if err := os.Remove(storePath); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove incompatible metadata db %s: %w", storePath, err)
			}
			return nil
		}
	}
	return nil
}

func validateMemoryLimitConfig(cfg config.Config) error {
	if cfg.MemoryLimit.Enabled && (cfg.DisableCgroup || cfg.CgroupCacheSize <= 0) {
		return fmt.Errorf("memory_limit requires enabled cgroup management and a positive cgroup_cache_size")
	}
	return nil
}

func NewSandboxService(root, configPath string) (result SandboxService, retErr error) {
	// if root dir is not exist, create it
	if _, err := os.Stat(root); os.IsNotExist(err) {
		if err := os.MkdirAll(root, 0755); err != nil {
			return nil, err
		}
	}

	// read and unmarshal config.toml
	var cfg config.Config
	cfg.RuntimeConfig.FilestoreOvercommitRatio = config.DefaultFilestoreOvercommitRatio
	if configBytes, err := os.ReadFile(configPath); err != nil {
		return nil, err
	} else if err := decodeNodeConfig(configBytes, &cfg); err != nil {
		return nil, err
	}
	if err := validateHostPathRoots(cfg.HostPathRoots); err != nil {
		return nil, err
	}
	if cfg.DinD != nil && cfg.DinD.PullTimeout <= 0 {
		return nil, errors.New("plugin.dind.pull_timeout must be positive")
	}
	if err := validateDinDStatePath(cfg.DinDStateRoot()); err != nil {
		return nil, err
	}
	if err := validateRuntimeFilestore(cfg.RuntimeConfig); err != nil {
		return nil, err
	}
	if _, err := runscRestoreConcurrency(cfg.RuntimeConfig.Runsc.RestoreConcurrency); err != nil {
		return nil, err
	}
	runscPlatform, err := config.NormalizeRunscPlatform(cfg.RuntimeConfig.Runsc.Platform)
	if err != nil {
		return nil, fmt.Errorf("runtime configuration: %w", err)
	}
	cfg.RuntimeConfig.Runsc.Platform = runscPlatform

	cpuLimitMode, err := config.NormalizeCPULimitMode(cfg.CPULimitMode)
	if err != nil {
		return nil, fmt.Errorf("resource configuration: %w", err)
	}
	cfg.CPULimitMode = cpuLimitMode
	if err := validateMemoryLimitConfig(cfg); err != nil {
		return nil, fmt.Errorf("resource configuration: %w", err)
	}

	var gate *rebootGate
	if path := os.Getenv("AKERNEL_REBOOT_FENCE_PATH"); path != "" {
		// Validate before resetStateIfPodChanged can remove these directories.
		gate, err = loadRebootGate(path, cfg.StoreDir, filepath.Join(cfg.RootDir, "containers"), cfg.DinDStateRoot(), cfg.ImageManagerRoot)
		if err != nil {
			return nil, fmt.Errorf("load local reboot fence: %w", err)
		}
	}

	natBackend, err := resolveNATBackend(cfg.NatBackend)
	if err != nil {
		return nil, fmt.Errorf("network configuration: %w", err)
	}
	cfg.NatBackend = natBackend
	if cfg.BridgeControlPort != 0 && !cfg.EnableNetworkACL {
		return nil, errors.New("bridge_control_port requires enable_network_acl")
	}
	if cfg.SelectiveEgressPort != 0 {
		if !cfg.EnableNetworkACL {
			return nil, errors.New("selective_egress_port requires enable_network_acl")
		}
		if cfg.SelectiveEgressPort == 53 {
			return nil, errors.New("selective egress requires a non-DNS port")
		}
	}
	if cfg.EnableNetworkACL && cfg.InterfaceCacheSize <= 0 {
		return nil, errors.New("network ACL requires interface management")
	}
	if configurable, ok := networkmanager.NetworkManagers[natBackend].(networkmanager.ConfigurableNetworkManager); ok {
		if err := configurable.Configure(networkmanager.BackendConfig{
			Device:          cfg.BpfnatDevice,
			EnableLocalDNAT: cfg.EnableLocalDNAT,
		}); err != nil {
			return nil, fmt.Errorf("configure NAT backend %s: %w", natBackend, err)
		}
	}

	if err := resetStateIfPodChanged(cfg.StoreDir, cfg.RootDir, cfg.ImageManagerRoot, cfg.DinDStateRoot()); err != nil {
		return nil, fmt.Errorf("reset state on pod change: %w", err)
	}
	if err := validateDinDRecords(cfg.DinDStateRoot()); err != nil {
		return nil, err
	}
	if err := reconcileHostBoot(cfg.StoreDir); err != nil {
		return nil, fmt.Errorf("reconcile host boot: %w", err)
	}
	storePath := filepath.Join(cfg.StoreDir, "metadata.db")
	if err := resetMetadataIfResourceStateIncompatible(storePath); err != nil {
		return nil, fmt.Errorf("reset incompatible metadata: %w", err)
	}
	sandboxRoot := filepath.Join(cfg.RootDir, "containers")
	if err := os.MkdirAll(sandboxRoot, 0755); err != nil {
		return nil, fmt.Errorf("create sandbox root: %w", err)
	}
	xpuMgr := xpumanager.New(
		cfg.RuntimeConfig.RunscNVProxyBinary(),
		cfg.RuntimeConfig.RuntimeBinary[config.RuntimeNameRunc] != "",
		sandboxRoot,
		cfg.XPUConfig,
	)

	// Construct the optional node-resource module first, but start reporting
	// only after parent limits and all capacity sources are installed. Gated
	// on [plugin.node_resource]: deployments that don't report node resources
	// omit the section, Kubernetes deployments use the default provider,
	// standalone deployments can select the read-only cgroup provider, and
	// Alibaba Cloud deployments can opt in to online_cgroup. A configured
	// provider's init/bind failure is fatal and lets systemd restart sandboxd.
	// Held in a local because s.resourceMod is back-filled once s exists below.
	var nodeResMod *resourcemanager.Module
	if cfg.SockPath != "" {
		sockPath := cfg.SockPath
		mod, merr := resourcemanager.NewModule(
			sockPath,
			cfg.NodeResourceConfig.Provider,
			resourcemanager.ProviderConfig{
				OnlineConfigPath: cfg.NodeResourceConfig.OnlineCfgPath,
			},
		)
		if merr != nil {
			return nil, fmt.Errorf("node-resource module init: %w", merr)
		}
		mod.SetXPUProvider(xpuMgr)
		nodeResMod = mod
		defer func() {
			if retErr != nil {
				mod.Stop()
			}
		}()
	} else {
		logrus.Infof("node-resource module disabled (no [plugin.node_resource] config)")
	}

	// Construct the in-process image manager before sandboxService so mount and
	// rootfs consumers share one Service. Initialization is fatal because
	// sandboxd cannot manage rootfs or S3/OCI mounts without it.
	// Keep lifecycle management available for surviving owners even if
	// new guest requests are no longer admitted.
	_, recordsErr := os.Stat(filepath.Join(cfg.DinDStateRoot(), "records"))
	if recordsErr != nil && !os.IsNotExist(recordsErr) {
		return nil, recordsErr
	}
	imgMod, err := imagemanager.NewModule(imagemanager.Config{
		RegistrySchemes:   cfg.DinD.RegistrySchemes(),
		ManagedPulls:      cfg.DinD.GuestPullsEnabled() || recordsErr == nil,
		OCIZeroRefTTL:     cfg.OCIZeroRefTTL,
		Root:              cfg.ImageManagerRoot,
		DistillFsBin:      cfg.DistillFsBin,
		OSSTemplate:       cfg.OSSTemplate,
		NydusTemplate:     cfg.NydusTemplate,
		NydusSuffix:       cfg.NydusSuffix,
		Conversion:        cfg.Conversion,
		OSSAuthsPath:      cfg.OSSAuthsPath,
		RegistryAuthsPath: cfg.RegistryAuthsPath,
		CgroupMemoryLimit: cfg.CgroupMemoryLimit,
		ChunkDBSize:       cfg.ChunkDBSize,
		DisableCgroup:     cfg.DisableCgroup,
	})
	if err != nil {
		return nil, fmt.Errorf("imagemanager: %w", err)
	}
	// On any subsequent init failure, roll infrastructure modules back in
	// reverse construction order. defer-LIFO gives the reverse-order
	// Clean up initialized modules if construction fails.
	// Without these, Restart=always would loop with leaked distillfs
	// goroutines / bbolt handles, an XFS mount still attached, and
	// resource-manager's OTel collector still pushing metrics.
	defer func() {
		if retErr != nil {
			imgMod.Stop()
		}
	}()
	imgSvc := imgMod.Service()

	stateStore, err := store.Open(storePath)
	if err != nil {
		return nil, fmt.Errorf("open metadata store: %w", err)
	}
	defer func() {
		if retErr != nil {
			_ = stateStore.Close()
		}
	}()
	if !cfg.EnableNetworkACL {
		if err := networkacl.CleanupDisabled(stateStore, networkmanager.BridgeName); err != nil {
			return nil, fmt.Errorf("clean up disabled selective delivery: %w", err)
		}
	}
	s := &sandboxService{
		config:                            cfg,
		store:                             stateStore,
		UnimplementedSandboxServiceServer: runtime.UnimplementedSandboxServiceServer{},
		serviceHandler:                    cmap.New[svc.Handler](),
		fsMgr:                             newFSManager(imgSvc, stateStore),
		imageMod:                          imgMod,
		imageSvc:                          imgSvc,
		resourceMod:                       nodeResMod,
		xpuMgr:                            xpuMgr,
		rebootGate:                        gate,
	}

	if err := s.recoverPendingDinDStarts(context.Background()); err != nil {
		return nil, err
	}
	s.fsMgr.hostPathRoots = cfg.HostPathRoots
	s.fsMgr.hostPathStageDir = filepath.Join(cfg.RootDir, "hostpath-staging")

	// VolumeManager comes up before runtime handlers. An ordinary directory is
	// the default; a configured bounded filesystem must be established fully.
	s.volumeMgr = volumemanager.NewModule(
		cfg.RuntimeConfig.FilestoreDir,
		cfg.RuntimeConfig.FilestoreDirSize,
		cfg.RuntimeConfig.FilestoreXFSEnabled,
		cfg.RuntimeConfig.FilestoreOvercommitRatio,
		cfg.RuntimeConfig.LoopDeviceDir,
	)
	if vErr := s.volumeMgr.Start(); vErr != nil {
		return nil, fmt.Errorf("volumemanager: %w", vErr)
	}
	defer func() {
		if retErr != nil {
			if vErr := s.volumeMgr.Stop(); vErr != nil {
				logrus.Warnf("init rollback: volumemanager Stop failed: %v", vErr)
			}
		}
	}()
	s.loadRuntimeHandlers()
	s.xpuMgr.SetRuntimeAvailable(func(name string) bool {
		return s.checkRuntimeAdmission(name) == nil
	})
	if nodeResMod != nil && cfg.RuntimeConfig.FilestoreDir != "" {
		nodeResMod.SetEphemeralStorageProvider(s.volumeMgr)
	}

	// Prepare resource modules directly. Each
	// pool runs its own single maintenance goroutine (demand-driven create +
	// periodic shrink), started inside its constructor. The pool ceiling is the
	// converged MaxSandboxLimit shared across cgroup and interface (1 sandbox =
	// 1 cgroup + 1 interface).
	maxSandboxLimit := networkmanager.MaxSandboxLimit(cfg.MaxInstanceNum)
	var cgroupMgr *cgroupmanager.CgroupManager
	if !cfg.DisableCgroup && cfg.CgroupCacheSize > 0 {
		leases, err := sandbox.PublishedCgroupLeases(sandboxRoot)
		if err != nil {
			return nil, fmt.Errorf("load sandbox cgroup leases: %w", err)
		}
		cgroupMgr, err = cgroupmanager.NewCgroupManager(s.store, cfg.ResourceConfig, maxSandboxLimit, leases...)
		if err != nil {
			return nil, err
		}
		s.cgroupMgr = cgroupMgr
		if cfg.MemoryLimit.Enabled && nodeResMod != nil {
			maxBytes := cgroupMgr.MemoryLimit()
			root := cfg.CgroupRootName
			if root == "" {
				root = config.DefaultCgroupRoot
			}
			root = filepath.Clean("/" + strings.TrimPrefix(root, "/"))
			if err := nodeResMod.SetMemoryLimit(root, maxBytes); err != nil {
				_ = cgroupMgr.ShutDown()
				return nil, fmt.Errorf("node-resource memory limit: %w", err)
			}
		}
		metrics.RecordResourceGauge("cgroup", float64(cgroupMgr.CacheSizeLimit()))
		if nodeResMod != nil {
			nodeResMod.SetCgroupStatsReader(cgroupMgr.Stats)
			nodeResMod.SetParentMemoryReader(cgroupMgr.ReadParentMemory)
			// The sandbox_mem_usage observation aggregates the managed sandbox root
			// rollup plus the sibling Firecracker checkpoint subtree, which
			// the sandbox root rollup cannot see. Mem itself keeps the
			// historical capacity contract — see resourceInfo.
			nodeResMod.SetSandboxMemoryUsage(func() (uint64, error) {
				stats, err := cgroupMgr.StatsRoot()
				if err != nil {
					return 0, err
				}
				usage := stats.MemoryUsageBytes
				checkpoint, cerr := cgroupMgr.SiblingMemoryUsage(firecracker.CheckpointCgroupPath())
				if cerr != nil {
					return 0, cerr
				}
				return usage + checkpoint, nil
			})
		}
		defer func() {
			if retErr != nil {
				_ = cgroupMgr.ShutDown()
			}
		}()
	} else if cfg.DisableCgroup {
		logrus.Warn(
			"EXPERIMENTAL: cgroup management is disabled; only runsc is " +
				"available, and per-sandbox CPU, memory, and pids limits " +
				"are not enforced",
		)
	}

	var interfaceMgr *networkmanager.InterfaceManager
	if cfg.InterfaceCacheSize > 0 {
		interfaceMgr, err = networkmanager.NewInterfaceManager(
			s.store,
			cfg.IPRange,
			maxSandboxLimit,
			cfg.InterfaceCacheSize,
			cfg.NatBackend,
			sandboxRoot,
		)
		if err != nil {
			return nil, err
		}
		s.interfaceMgr = interfaceMgr
		metrics.RecordResourceGauge("interface", float64(interfaceMgr.CacheSizeLimit()))
		defer func() {
			if retErr != nil {
				retErr = errors.Join(retErr, interfaceMgr.AbortStartup())
			}
		}()
	}
	s.networkMgr = newNetworkManager(interfaceMgr, cfg.NatBackend, cfg.EnableLocalDNAT)
	if cfg.EnableLocalDNAT {
		logrus.Info("local DNAT forwarding enabled for callers sharing sandboxd's network namespace")
	}
	if cfg.EnableNetworkACL {
		s.aclMgr, err = networkacl.New(networkacl.Config{
			TrustedLocalEndpoints:              s.trustedLocalEndpoints(),
			SelectiveEgressPort:                cfg.SelectiveEgressPort,
			BridgeControlPort:                  cfg.BridgeControlPort,
			BridgeName:                         networkmanager.BridgeName,
			Backend:                            cfg.NatBackend,
			BridgeIP:                           interfaceMgr.BridgeIp,
			ResolverPath:                       cfg.ResolvConfPath,
			Store:                              s.store,
			DNSProxyConcurrencyLimit:           cfg.DNSProxyConcurrencyLimit,
			DNSProxyPerSandboxConcurrencyLimit: cfg.DNSProxyPerSandboxConcurrencyLimit,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize network ACL: %w", err)
		}
		defer func() {
			if retErr != nil {
				_ = s.aclMgr.Close()
			}
		}()
	}
	logrus.Debugf("resource modules init success with config: %v", cfg.PluginConfig.ResourceConfig)

	// create root dir if not exist
	if err = os.MkdirAll(cfg.RootDir, 0755); err != nil {
		return nil, err
	}

	healthChan := make(chan bool)

	if s.sandboxManager, err = sandbox.NewManager(
		cfg.RootDir,
		s.serviceHandler,
		healthChan,
		cgroupMgr,
		maxSandboxLimit,
	); err != nil {
		return nil, err
	}
	defer func() {
		if retErr != nil {
			s.sandboxManager.Stop()
		}
	}()
	if nodeResMod != nil {
		nodeResMod.SetSandboxMetricsSource(s.sandboxManager)
		s.sandboxManager.SetSandboxStoppedCallback(nodeResMod.MarkSandboxStopped)
	}
	if err := s.fsMgr.Restore(func(sandboxID string) bool {
		_, getErr := s.sandboxManager.Get(sandboxID)
		return getErr == nil
	}); err != nil {
		return nil, fmt.Errorf("restore sandbox filesystem state: %w", err)
	}
	if s.aclMgr != nil {
		if err := s.restoreACLState(s.aclMgr.RestoreRetainingContext, s.aclMgr.OwnerIDs()); err != nil {
			return nil, fmt.Errorf("restore network ACL state: %w", err)
		}
	}

	// Reporting starts after the parent ceiling and memory readers are installed.
	if nodeResMod != nil {
		if err := nodeResMod.Start(); err != nil {
			return nil, fmt.Errorf("node-resource module start: %w", err)
		}
		provider := cfg.NodeResourceConfig.Provider
		if provider == "" {
			provider = resourcemanager.ProviderKubernetes
		}
		logrus.Infof("node-resource module ready, provider=%s sock=%s", provider, cfg.SockPath)
	}

	// health check from sandbox manager housekeeping.
	go func() {
		for ready := range healthChan {
			s.ready.Store(ready)
		}
	}()

	return s, nil
}

func validateRuntimeFilestore(runtimeConfig config.RuntimeConfig) error {
	_, runscEnabled := runtimeConfig.RuntimeBinary[config.RuntimeNameRunsc]
	_, runcEnabled := runtimeConfig.RuntimeBinary[config.RuntimeNameRunc]
	_, firecrackerEnabled := runtimeConfig.RuntimeBinary[config.RuntimeNameFirecracker]
	_, firecrackerPVMEnabled := runtimeConfig.RuntimeBinary[config.RuntimeNameFirecrackerPVM]
	if (runscEnabled || runcEnabled || firecrackerEnabled || firecrackerPVMEnabled) &&
		strings.TrimSpace(runtimeConfig.FilestoreDir) == "" {
		return errors.New("runsc, runc, and firecracker(-pvm) require plugin.runtime.filestore_dir")
	}
	if err := config.ValidateFilestoreOvercommitRatio(runtimeConfig.FilestoreOvercommitRatio); err != nil {
		return fmt.Errorf("plugin.runtime: %w", err)
	}
	return nil
}

func (h *sandboxService) Delete(ctx context.Context, request *runtime.DeleteRequest) (response *runtime.DeleteResponse, err error) {
	err = h.deleteSandbox(ctx, request.ID)
	return response, err
}

func (h *sandboxService) checkSelectiveEgress(runtimeName string) error {
	switch runtimeName {
	case config.RuntimeNameRunsc:
		if h.runscACLRecoveryPending.Load() {
			return errord.ToGRPCf(errord.ErrUnavailable, "runsc network ACL recovery is incomplete")
		}
	case config.RuntimeNameRunc:
	default:
		return errord.ToGRPCf(errord.ErrFailedPrecondition, "selective egress unavailable for unsupported runtime %q", runtimeName)
	}
	if !h.aclMgr.SelectiveReady() {
		return errord.ToGRPCf(errord.ErrFailedPrecondition, "selective egress unavailable: check the transparent listener and node delivery rules")
	}
	return nil
}

func (h *sandboxService) SetNetworkPolicy(
	ctx context.Context,
	request *runtime.SetNetworkPolicyRequest,
) (*runtime.SetNetworkPolicyResponse, error) {
	if request == nil || strings.TrimSpace(request.SandboxID) == "" {
		return nil, errord.ToGRPC(fmt.Errorf("sandbox ID is required: %w", errord.ErrInvalidArgument))
	}
	policy, err := networkacl.NormalizePolicy(request.NetworkPolicy)
	if err != nil {
		return nil, errord.ToGRPC(fmt.Errorf("invalid network policy: %v: %w", err, errord.ErrInvalidArgument))
	}
	if h.aclMgr == nil {
		return nil, errord.ToGRPC(fmt.Errorf("network ACL is disabled: %w", errord.ErrFailedPrecondition))
	}

	// Deletion keeps this ID reserved until metadata removal. Share its lock
	// across the status check and policy write so the checked instance survives.
	release, err := h.aclSandboxLocks.Acquire(ctx, request.SandboxID)
	if err != nil {
		return nil, errord.ToGRPC(err)
	}
	defer release()
	h.aclRecoveryMu.RLock()
	defer h.aclRecoveryMu.RUnlock()
	current, err := h.sandboxManager.Get(request.SandboxID)
	if err != nil {
		return nil, errord.ToGRPC(err)
	}
	if current.Metadata != nil && current.Metadata.RuntimeHandler == config.RuntimeNameRunsc && h.runscACLRecoveryPending.Load() {
		return nil, errord.ToGRPCf(errord.ErrUnavailable, "runsc network ACL recovery is incomplete")
	}
	if policy.RequiresProxy() {
		if err := h.checkSelectiveEgress(current.Metadata.GetRuntimeHandler()); err != nil {
			return nil, err
		}
	}
	if current.Status == nil || current.Status.Get().State() != runtime.SandboxState_SANDBOX_STATE_RUNNING {
		return nil, errord.ToGRPC(fmt.Errorf("sandbox %s is not running: %w", request.SandboxID, errord.ErrFailedPrecondition))
	}
	if current.Metadata != nil && current.Metadata.RuntimeHandler == config.RuntimeNameRunc {
		err = h.syncRuncResolver(request.SandboxID, !policy.Empty(), func(restoreDNS func() error) error {
			if restoreDNS != nil {
				return h.aclMgr.ClearPolicy(request.SandboxID, restoreDNS)
			}
			return h.aclMgr.SetPolicy(request.SandboxID, policy)
		})
	} else {
		err = h.aclMgr.SetPolicy(request.SandboxID, policy)
	}
	if err != nil {
		return nil, errord.ToGRPC(err)
	}
	return &runtime.SetNetworkPolicyResponse{}, nil
}

// resourcesToLinux converts a StartRequest.Resources map (CPU millicore, Memory MB)
// to LinuxSandboxResources. Returns defaults if the map is nil or empty.
func resourcesToLinux(
	resources map[string]float64,
	cpuLimitMode string,
) *runtime.LinuxSandboxResources {
	const (
		defaultCPUMillicores    = float64(500)
		minimumCPUQuota         = int64(1000)
		defaultMemoryLimitBytes = int64(4 * 1024 * 1024 * 1024) // 4GB
	)

	res := &runtime.LinuxSandboxResources{
		MemoryLimitInBytes: defaultMemoryLimitBytes,
	}
	cpuMillicores := defaultCPUMillicores

	if cpu, ok := resources["CPU"]; ok && cpu > 0 {
		cpuMillicores = cpu
	}

	if cpuLimitMode == config.CPULimitModeQuota {
		quota := math.Ceil(cpuMillicores * float64(config.DefaultCPUPeriodMicros) / 1000)
		if quota < float64(minimumCPUQuota) {
			quota = float64(minimumCPUQuota)
		}
		if quota >= float64(math.MaxInt64) {
			res.CpuQuota = math.MaxInt64
		} else {
			res.CpuQuota = int64(quota)
		}
		res.CpuPeriod = config.DefaultCPUPeriodMicros
	} else {
		// CPU is in millicore (1000 = 1 core). Convert to cpu.shares (1024 = 1 core).
		res.CpuShares = uint64(cpuMillicores * 1024 / 1000)
		if res.CpuShares < 2 {
			res.CpuShares = 2 // minimum cpu.shares
		}
	}

	if mem, ok := resources["Memory"]; ok && mem > 0 {
		// Memory is in MB.
		res.MemoryLimitInBytes = int64(mem * 1024 * 1024)
	}

	return res
}

// mergeStartEnvs lists image variables first so request values override them,
// except for PATH when the request marks it as a fallback.
func mergeStartEnvs(imageEnvs []string, requestEnvs map[string]string, preferImagePath bool, allocations []*runtime.XpuAllocation) []*runtime.KeyValue {
	envs := make([]*runtime.KeyValue, 0, len(imageEnvs)+len(requestEnvs))
	hasImagePath := false
	for _, entry := range imageEnvs {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || xpumanager.ReservedEnv(key, allocations) {
			continue
		}
		if key == "PATH" {
			hasImagePath = true
		}
		envs = append(envs, &runtime.KeyValue{Key: key, Value: value})
	}
	for key, value := range requestEnvs {
		if key == "PATH" && preferImagePath && hasImagePath {
			continue
		}
		envs = append(envs, &runtime.KeyValue{Key: key, Value: value})
	}
	return envs
}

type ExtraConfig struct {
	// NetworkStack selects the in-sandbox network stack. The open-source runsc
	// adapter supports gVisor netstack only; empty is treated as netstack.
	NetworkStack string `json:"networkStack,omitempty"`

	// EnableKVM exposes the configured character device as /dev/kvm. It is
	// intentionally opt-in and valid only for the host-kernel runc runtime.
	EnableKVM bool `json:"enableKVM,omitempty"`
}

type fsPrepareResult struct {
	fs  *preparedFS
	err error
}

type resourcePrepareResult struct {
	resources *preparedStartResources
	err       error
}

// startFailure identifies an application-reported Start failure. The trailer
// distinguishes this result from a gRPC transport timer expiring without a reply;
// it makes no claim about completion of physical resource reconciliation.
func startFailure(ctx context.Context, stage string, err error) error {
	rpcErr := errord.ToGRPC(errord.WithStage(stage, err))
	if st, ok := status.FromError(err); ok {
		detail := st.Proto()
		detail.Message = stage + ": " + st.Message()
		rpcErr = status.FromProto(detail).Err()
	}
	if status.Code(rpcErr) == codes.DeadlineExceeded {
		_ = grpc.SetTrailer(ctx, metadata.Pairs("sandboxd-start-failure", "true"))
	}
	return rpcErr
}

func (h *sandboxService) Start(ctx context.Context, request *runtime.StartRequest) (*runtime.StartResponse, error) {
	if h.rebootGate != nil {
		if !h.rebootGate.enter() {
			err := errord.ToGRPCf(errord.ErrUnavailable, "sandbox admission is closed for node maintenance")
			return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
		}
		defer h.rebootGate.leave()
	}
	if request == nil {
		err := fmt.Errorf("start request is nil")
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
	}
	if !h.recoveryReady.Load() {
		err := errord.ToGRPCf(errord.ErrUnavailable, "distillfs recovery is incomplete")
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
	}
	startReq := proto.Clone(request).(*runtime.StartRequest)
	if startReq.Runtime == "" {
		startReq.Runtime = config.RuntimeNameRunsc
	}
	var checkpointDir, filesystemDir, restoreDir string
	if info := startReq.CheckpointInfo; info != nil {
		directory, err := checkpointDirectorySelection(info.CheckpointDir, info.FilesystemDir)
		if err != nil {
			return &runtime.StartResponse{Code: -1, Message: err.Error()}, errord.ToGRPC(err)
		}
		if info.FilesystemDir == "" {
			if handler, ok := h.serviceHandler.Get(startReq.Runtime); ok {
				if mapper, ok := handler.(interface{ RestoreSource(string) (string, error) }); ok {
					directory, err = mapper.RestoreSource(directory)
					if err != nil {
						return &runtime.StartResponse{Code: -1, Message: err.Error()}, errord.ToGRPCf(errord.ErrInvalidArgument, "restore input: %v", err)
					}
					info.CheckpointDir = directory
				}
			}
		}
		restoreDir, err = validateCheckpointInputDirectory(directory)
		if err != nil {
			return &runtime.StartResponse{Code: -1, Message: err.Error()}, errord.ToGRPC(err)
		}
		if info.FilesystemDir != "" {
			filesystemDir = restoreDir
		} else {
			checkpointDir = restoreDir
		}
	}
	processUser, err := resolveProcessUser(startReq.ProcessUser)
	if err != nil {
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, errord.ToGRPC(err)
	}
	if filesystemDir != "" {
		handler, ok := h.serviceHandler.Get(startReq.Runtime)
		if !ok || !supportsFilesystemCheckpoint(handler) {
			err := errord.ToGRPCf(errord.ErrNotImplemented, "runtime %q does not support filesystem restore", startReq.Runtime)
			return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
		}
	}
	mountDestinations := make([]string, len(startReq.Mounts))
	for i, mount := range startReq.Mounts {
		if mount != nil {
			if err := validateHostPathIntent(mount); err != nil {
				return &runtime.StartResponse{Code: -1, Message: err.Error()}, errord.ToGRPC(err)
			}
		}
		mountDestinations[i] = mount.GetTarget()
	}
	if err := svc.ValidateMountDestinations(mountDestinations); err != nil {
		return &runtime.StartResponse{Code: -1, Message: err.Error()},
			errord.ToGRPC(fmt.Errorf("%v: %w", err, errord.ErrInvalidArgument))
	}
	collection, err := h.configureDinDRequest(startReq, checkpointDir)
	if err != nil {
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, errord.ToGRPC(err)
	}
	if filesystemDir != "" && collection != nil {
		err := errord.ToGRPCf(errord.ErrInvalidArgument, "filesystem restore does not support DinD")
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
	}
	networkPolicy, err := networkacl.NormalizePolicy(startReq.NetworkPolicy)
	if err != nil {
		wrapped := errord.ToGRPC(fmt.Errorf("invalid network policy: %v: %w", err, errord.ErrInvalidArgument))
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, wrapped
	}
	if networkPolicy.RequiresProxy() {
		if err := h.checkSelectiveEgress(startReq.Runtime); err != nil {
			return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
		}
	}
	if !networkPolicy.Empty() && h.aclMgr == nil {
		err := errors.New("network ACL is disabled")
		return &runtime.StartResponse{Code: -1, Message: err.Error()},
			errord.ToGRPC(fmt.Errorf("%v: %w", err, errord.ErrFailedPrecondition))
	}
	aclEnabled := h.aclMgr != nil
	managedDNS := aclEnabled && (startReq.Runtime != config.RuntimeNameRunc || !networkPolicy.Empty())
	if managedDNS {
		if err := validateManagedResolverMounts(startReq.Mounts); err != nil {
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(fmt.Errorf("%v: %w", err, errord.ErrInvalidArgument))
		}
	}
	if startReq.Rootfs == nil {
		err := fmt.Errorf("rootfs is required")
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
	}
	if filesystemDir != "" && startReq.Rootfs.GetType() != runtime.RootfsSrcType_LOCAL {
		err := errord.ToGRPCf(errord.ErrFailedPrecondition, "filesystem restore requires a local EROFS rootfs")
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
	}
	if startReq.InjectEntrypoint != "" && startReq.Rootfs.GetType() != runtime.RootfsSrcType_IMAGE {
		err := errors.New("inject_entrypoint requires an OCI or Nydus image rootfs")
		return &runtime.StartResponse{Code: -1, Message: err.Error()},
			errord.ToGRPC(fmt.Errorf("%v: %w", err, errord.ErrInvalidArgument))
	}
	if startReq.InjectEntrypoint != "" {
		if err := validateImageProcessTarget(startReq.InjectEntrypoint); err != nil {
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(fmt.Errorf("%v: %w", err, errord.ErrInvalidArgument))
		}
		if err := validateImageProcessMounts(startReq.Mounts, startReq.InjectEntrypoint); err != nil {
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(fmt.Errorf("%v: %w", err, errord.ErrInvalidArgument))
		}
	}
	if rootfsLimit := startReq.Rootfs.WritableLayerSizeBytes; rootfsLimit > 0 {
		if startReq.WritableLayerLimitBytes > 0 && startReq.WritableLayerLimitBytes != rootfsLimit {
			err := fmt.Errorf(
				"conflicting writable layer limits: start request has %d bytes, rootfs has %d bytes",
				startReq.WritableLayerLimitBytes,
				rootfsLimit,
			)
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(errord.ErrInvalidArgument)
		}
		startReq.WritableLayerLimitBytes = rootfsLimit
	}
	if startReq.Cwd == "" {
		startReq.Cwd = "/"
	}
	if startReq.Stdout == "" {
		logrus.Warnf("stdout path is empty for sandbox %q; discarding stdout to %s", startReq.SandboxID, os.DevNull)
		startReq.Stdout = os.DevNull
	}
	if startReq.Stderr == "" {
		logrus.Warnf("stderr path is empty for sandbox %q; discarding stderr to %s", startReq.SandboxID, os.DevNull)
		startReq.Stderr = os.DevNull
	}
	if startReq.Network == "" {
		startReq.Network = "sandbox"
	}
	for key := range startReq.Envs {
		if xpumanager.ReservedEnv(key, startReq.XpuAllocations) {
			err := fmt.Errorf("environment variable %q is managed by sandboxd", key)
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(errord.ErrInvalidArgument)
		}
	}
	for key := range startReq.Labels {
		if xpumanager.ReservedAnnotation(key) || key == xpuStartPendingLabel {
			err := fmt.Errorf("label %q is managed by sandboxd", key)
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(errord.ErrInvalidArgument)
		}
	}
	extraConfig := ExtraConfig{}
	if startReq.ExtraConfig != "" {
		if err := json.Unmarshal([]byte(startReq.ExtraConfig), &extraConfig); err != nil {
			return &runtime.StartResponse{
				Code:    -1,
				Message: fmt.Sprintf("invalid extra config: %v", err),
			}, errord.ToGRPC(errord.ErrInvalidArgument)
		}
		if extraConfig.NetworkStack != "" && extraConfig.NetworkStack != "netstack" {
			return &runtime.StartResponse{
				Code:    -1,
				Message: fmt.Sprintf("unsupported network stack %q", extraConfig.NetworkStack),
			}, errord.ToGRPC(errord.ErrInvalidArgument)
		}
	}
	if extraConfig.NetworkStack != "" && startReq.Runtime != config.RuntimeNameRunsc {
		err := fmt.Errorf("networkStack is supported only by runtime %q", config.RuntimeNameRunsc)
		return &runtime.StartResponse{Code: -1, Message: err.Error()},
			errord.ToGRPC(errord.ErrInvalidArgument)
	}
	if extraConfig.EnableKVM && startReq.Runtime != config.RuntimeNameRunc {
		err := fmt.Errorf("enableKVM is supported only by runtime %q", config.RuntimeNameRunc)
		return &runtime.StartResponse{Code: -1, Message: err.Error()},
			errord.ToGRPC(errord.ErrInvalidArgument)
	}
	if len(startReq.XpuAllocations) > 0 {
		if startReq.Runtime != config.RuntimeNameRunsc && startReq.Runtime != config.RuntimeNameRunc {
			err := fmt.Errorf("XPU allocations require runtime %q or %q", config.RuntimeNameRunsc, config.RuntimeNameRunc)
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(errord.ErrInvalidArgument)
		}
		if h.xpuMgr == nil {
			err := errors.New("XPU manager is not configured")
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(errord.ErrFailedPrecondition)
		}
		if err := h.xpuMgr.ValidateRuntime(startReq.Runtime, startReq.XpuAllocations); err != nil {
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(err)
		}
	}
	if startReq.WritableLayerLimitBytes > 0 {
		if startReq.Runtime != config.RuntimeNameRunsc &&
			!config.IsFirecrackerFamily(startReq.Runtime) {
			err := fmt.Errorf(
				"writable layer limits require runtime %q, %q, or %q; runtime %q is unsupported",
				config.RuntimeNameRunsc,
				config.RuntimeNameFirecracker,
				config.RuntimeNameFirecrackerPVM,
				startReq.Runtime,
			)
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(errord.ErrInvalidArgument)
		}
		if h.config.RuntimeConfig.FilestoreDir == "" {
			err := errors.New("writable layer limits require plugin.runtime.filestore_dir")
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(errord.ErrFailedPrecondition)
		}
		if h.volumeMgr == nil {
			err := errors.New("writable layer storage manager is unavailable")
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(errord.ErrFailedPrecondition)
		}
	}

	releaseRestore, err := h.acquireRestoreAdmission(ctx, startReq.Runtime, restoreDir)
	if err != nil {
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, errord.ToGRPC(err)
	}
	defer releaseRestore()
	if err := h.checkStartRuntimeAdmission(ctx, startReq.Runtime, restoreDir); err != nil {
		return &runtime.StartResponse{
			Code:    -1,
			Message: fmt.Sprintf("runtime %q is not available: %v", startReq.Runtime, err),
		}, err
	}
	if handler, ok := h.serviceHandler.Get(startReq.Runtime); ok {
		if validator, ok := handler.(svc.StartRequestValidator); ok {
			if err := validator.ValidateStartRequest(startReq); err != nil {
				return &runtime.StartResponse{Code: -1, Message: err.Error()},
					errord.ToGRPC(fmt.Errorf("%v: %w", err, errord.ErrInvalidArgument))
			}
		}
	}
	if checkpointDir != "" {
		handler, ok := h.serviceHandler.Get(startReq.Runtime)
		if !ok {
			return &runtime.StartResponse{Code: -1, Message: "runtime is unavailable"},
				errord.ToGRPC(errord.ErrNotImplemented)
		}
		if _, ok := handler.(svc.CheckpointHandler); !ok {
			return &runtime.StartResponse{Code: -1, Message: "runtime does not support checkpoint restore"},
				errord.ToGRPC(errord.ErrNotImplemented)
		}
	}

	sandboxID, err := h.sandboxManager.ReserveID(startReq.SandboxID)
	if err != nil {
		return &runtime.StartResponse{
			Code:    -1,
			Message: fmt.Sprintf("failed to reserve sandbox id: %v", err),
		}, errord.ToGRPC(err)
	}
	// A pending capture can outlive both the bundle and native inventory.
	if startReq.SandboxID != "" && startReq.Runtime == config.RuntimeNameRunsc {
		if err := h.checkPendingCheckpoint(startReq.Runtime, sandboxID); err != nil {
			h.sandboxManager.ReleaseID(sandboxID)
			return &runtime.StartResponse{Code: -1, Message: err.Error()}, errord.ToGRPC(err)
		}
	}
	startReq.SandboxID = sandboxID
	if err := h.validateRestoreTarget(startReq.Runtime, sandboxID, restoreDir, filesystemDir != ""); err != nil {
		h.sandboxManager.ReleaseID(sandboxID)
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, errord.ToGRPC(fmt.Errorf("%v: %w", err, errord.ErrInvalidArgument))
	}
	if collection != nil {
		collection.SandboxID = sandboxID
	}
	collectionRollback, err := h.prepareDinDCollection(ctx, collection, checkpointDir)
	if err != nil {
		h.sandboxManager.ReleaseID(sandboxID)
		return &runtime.StartResponse{Code: -1, Message: err.Error()}, errord.ToGRPC(err)
	}
	defer func() {
		if collectionRollback != nil {
			collectionRollback()
		}
	}()
	var releaseOwner func()
	startSucceeded := false
	var preparedFilesystem *preparedFS
	var preparedResources *preparedStartResources
	var sandboxFiles *preparedSandboxFiles
	var filesystemCommitted bool
	var runtimeStarted bool
	var xpuRuntimeAttempted bool
	var sandboxMetadata *runtime.SandboxMetadata
	var dnatConfigured bool
	var aclAttempted bool
	var aclRegistered bool
	var xpuAcquired bool

	defer func() {
		if startSucceeded {
			return
		}
		var rollbackErr error
		if xpuRuntimeAttempted {
			rollbackErr = h.rollbackXPUStart(sandboxID, sandboxMetadata, preparedResources.OccupiedResource, collection)
		} else if runtimeStarted {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if handler, ok := h.serviceHandler.Get(startReq.Runtime); ok {
				err := handler.Delete(cleanupCtx, sandboxID)
				switch {
				case err == nil || errors.Is(err, errord.ErrNotFound):
					h.sandboxManager.CleanSandboxRoot(sandboxID)
				case collection != nil:
					// A surviving runtime needs both filesystem and DinD
					// ownership, including when DNAT failed before Commit.
					var fsErr error
					if !filesystemCommitted {
						fsErr = h.fsMgr.commit(sandboxID, preparedFilesystem, true)
					}
					rollbackErr = errors.Join(err, fsErr, h.retainDinDStart(sandboxMetadata, collection))
				default:
					logrus.Warnf("rollback runtime for sandbox %s: %v", sandboxID, err)
				}
			}
		}
		if rollbackErr != nil {
			if _, err := h.sandboxManager.Get(sandboxID); err != nil {
				// An interrupted claim or metadata write still needs Pending
				// so restart can reconcile the attempt against its OCI bind.
				collectionRollback = nil
			}
			logrus.WithError(rollbackErr).WithField("sandbox_id", sandboxID).Warn("start rollback incomplete; retaining sandbox for deletion")
			return
		}
		if releaseOwner != nil {
			releaseOwner()
		}
		if dnatConfigured {
			h.networkMgr.cleanupDnatRules(sandboxID)
		}
		if preparedResources != nil {
			if err := h.deactivateStartNetwork(preparedResources.OccupiedResource); err != nil {
				logrus.Warnf("deactivate network endpoint while rolling back sandbox %s: %v", sandboxID, err)
			}
		}
		aclCleanupFailed := aclAttempted && !aclRegistered
		if aclAttempted && h.aclMgr != nil {
			if err := h.aclMgr.Remove(sandboxID); err != nil {
				logrus.Warnf("rollback network ACL for sandbox %s: %v", sandboxID, err)
				aclCleanupFailed = true
			}
		}
		if aclCleanupFailed && preparedResources != nil {
			resource := preparedResources.Resources[config.ResourceNameInterface]
			// Never return an endpoint whose ACL registration or cleanup failed
			// to the idle pool. A successful discard destroys its TC
			// attachments; a failed discard leaves the lease quarantined in
			// the interface manager for restart recovery.
			if discardErr := h.networkMgr.Discard(resource); discardErr != nil {
				logrus.Warnf(
					"quarantine interface after ACL rollback failure for sandbox %s: %v",
					sandboxID,
					discardErr,
				)
			}
			delete(preparedResources.Resources, config.ResourceNameInterface)
		}
		if filesystemCommitted {
			if err := h.fsMgr.Release(sandboxID); err != nil {
				logrus.Warnf("rollback filesystem state for sandbox %s: %v", sandboxID, err)
			}
		} else if preparedFilesystem != nil {
			preparedFilesystem.Rollback()
		}
		if preparedResources != nil {
			if err := h.releaseStartResources(preparedResources.OccupiedResource); err != nil {
				logrus.Warnf("rollback resources for sandbox %s: %v", sandboxID, err)
			}
		}
		if xpuAcquired && h.xpuMgr != nil {
			h.xpuMgr.Release(sandboxID)
		}
		if sandboxFiles != nil {
			sandboxFiles.Rollback()
		}
		if xpuAcquired {
			// Also remove preliminary metadata if Start failed before launch.
			h.sandboxManager.CleanSandboxRoot(sandboxID)
		}
		if aclAttempted {
			h.finishACLStart(sandboxID)
		}
		h.sandboxManager.ReleaseID(sandboxID)
	}()

	fsCh := make(chan fsPrepareResult, 1)
	resourceCh := make(chan resourcePrepareResult, 1)
	go func() {
		preparedFS, err := h.fsMgr.Prepare(ctx, startReq)
		fsCh <- fsPrepareResult{fs: preparedFS, err: err}
	}()
	go func() {
		resources, err := h.prepareStartResources(startReq.Runtime, sandboxID)
		resourceCh <- resourcePrepareResult{resources: resources, err: err}
	}()

	fsResult := <-fsCh
	resourceResult := <-resourceCh
	preparedFilesystem = fsResult.fs
	if preparedFilesystem != nil {
		defer preparedFilesystem.releaseHostPaths()
	}
	preparedResources = resourceResult.resources
	if fsResult.err != nil || resourceResult.err != nil {
		err := errors.Join(fsResult.err, resourceResult.err)
		return &runtime.StartResponse{
			Code:    -1,
			Message: fmt.Sprintf("failed to prepare sandbox: %v", err),
			ID:      "",
		}, startFailure(ctx, "filesystem preparation", err)
	}
	runtimeRootfs := preparedFilesystem.RootfsPath()
	var specUpdates *svc.SpecUpdates
	if len(startReq.XpuAllocations) > 0 {
		if h.xpuMgr == nil {
			err := errors.New("XPU manager is not configured")
			return &runtime.StartResponse{Code: -1, Message: err.Error()},
				errord.ToGRPC(errord.ErrFailedPrecondition)
		}
		specUpdates, err = h.xpuMgr.Acquire(ctx, sandboxID, startReq.Runtime, startReq.XpuAllocations)
		if err != nil {
			return &runtime.StartResponse{
				Code:    -1,
				Message: fmt.Sprintf("failed to allocate XPU devices: %v", err),
			}, startFailure(ctx, "XPU allocation", err)
		}
		xpuAcquired = specUpdates != nil
	}

	env := mergeStartEnvs(preparedFilesystem.rootfs.RootFS.Env(), startReq.Envs, startReq.PreferImagePath, startReq.XpuAllocations)
	var imageProcess *imageProcessSpec
	if startReq.InjectEntrypoint != "" {
		resolvedImageProcess, resolveErr := preparedFilesystem.rootfs.RootFS.ResolveImageProcess(ctx)
		if resolveErr != nil {
			return &runtime.StartResponse{
				Code:    -1,
				Message: fmt.Sprintf("failed to resolve image process: %v", resolveErr),
			}, startFailure(ctx, "image pull (process metadata)", resolveErr)
		}
		imageProcess, err = buildImageProcessSpec(resolvedImageProcess)
		if err != nil {
			return &runtime.StartResponse{
				Code:    -1,
				Message: fmt.Sprintf("failed to prepare image process: %v", err),
			}, err
		}
	}

	annotations := copyStringMap(startReq.Labels)
	if annotations == nil {
		annotations = make(map[string]string)
	}
	for key, value := range preparedResources.ToLabels() {
		annotations[key] = value
	}

	sandboxResources := resourcesToLinux(startReq.Resources, h.config.CPULimitMode)
	if h.config.DisableCgroup {
		sandboxResources = nil
	}
	defaults := svc.SandboxDefaults{Hostname: svc.DefaultSandboxHostname}
	if handler, ok := h.serviceHandler.Get(startReq.Runtime); ok {
		if provider, ok := handler.(svc.SandboxDefaultsProvider); ok {
			defaults = provider.SandboxDefaults()
		}
	}
	if aclEnabled {
		binding, bindErr := networkBinding(sandboxID, preparedResources.network)
		if bindErr != nil {
			return &runtime.StartResponse{Code: -1, Message: bindErr.Error()}, bindErr
		}
		// Retain this owner before registration becomes visible to recovery.
		// Runtime startup and rollback need not hold the recovery barrier.
		h.beginACLStart(sandboxID)
		aclAttempted = true
		err = h.aclMgr.Register(binding, networkPolicy)
		if err != nil {
			return &runtime.StartResponse{
				Code: -1, Message: fmt.Sprintf("failed to install network ACL: %v", err),
			}, err
		}
		aclRegistered = true
	}
	sandboxFiles, err = h.prepareSandboxFiles(
		sandboxID,
		defaults,
		preparedResources.network.Ip,
		managedDNS,
		preparedFilesystem.Mounts(),
		imageProcess,
		startReq.InjectEntrypoint,
		sandboxHostsPolicy{
			runtime:       startReq.Runtime,
			dind:          collection != nil,
			rootReadonly:  svc.EffectiveRootReadonly(startReq.Rootfs.GetReadonly(), startReq.WritableLayerLimitBytes, specUpdates),
			checkpointDir: restoreDir,
			filesystem:    filesystemDir != "",
		},
	)
	if err != nil {
		return &runtime.StartResponse{
			Code:    -1,
			Message: fmt.Sprintf("failed to prepare sandbox files: %v", err),
		}, err
	}
	runtimeConfig := svc.StartConfig{
		ID:                      sandboxID,
		Hostname:                defaults.Hostname,
		Command:                 startReq.Command,
		Rootfs:                  runtimeRootfs,
		RootfsReadonly:          startReq.Rootfs.GetReadonly(),
		Resources:               sandboxResources,
		Mounts:                  sandboxFiles.Mounts(),
		Envs:                    env,
		Stdout:                  startReq.Stdout,
		Stderr:                  startReq.Stderr,
		Cwd:                     startReq.Cwd,
		CgroupPath:              preparedResources.Resources[config.ResourceNameCgroup],
		Annotations:             annotations,
		Network:                 preparedResources.network,
		DisableCgroup:           h.config.DisableCgroup,
		SpecUpdates:             specUpdates,
		WritableLayerLimitBytes: startReq.WritableLayerLimitBytes,
		ExtraConfig:             startReq.ExtraConfig,
		EnableKVM:               extraConfig.EnableKVM,
		CheckpointDir:           checkpointDir,
		FilesystemDir:           filesystemDir,
		ProcessUser:             processUser,
		InitialFiles:            sandboxFiles.InitialFiles(),
		ManagedHosts:            sandboxFiles.ManagedHosts(),
	}
	sandboxMetadata = &runtime.SandboxMetadata{
		ID:             sandboxID,
		RuntimeHandler: startReq.Runtime,
		Labels:         copyStringMap(startReq.Labels),
		MetricLabels:   copyStringMap(startReq.MetricLabels),
		Stdout:         startReq.Stdout,
		Stderr:         startReq.Stderr,
	}
	if xpuAcquired {
		// The provider-owned device lease must survive even a failed launch.
		if err := h.fsMgr.Commit(sandboxID, preparedFilesystem); err != nil {
			return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
		}
		filesystemCommitted = true
		sandboxMetadata.Labels = maps.Clone(annotations)
		sandboxMetadata.Labels[xpuStartPendingLabel] = "true"
		if err := h.sandboxManager.PersistMetadata(sandboxID, sandboxMetadata); err != nil {
			return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
		}
		xpuRuntimeAttempted = true
	}
	if err := h.startSandboxRuntime(ctx, startReq.Runtime, runtimeConfig); err != nil {
		return &runtime.StartResponse{
			Code:    -1,
			Message: fmt.Sprintf("Failed to start: %v", err),
			ID:      "",
		}, startFailure(ctx, "runtime start ("+startReq.Runtime+")", err)
	}
	runtimeStarted = true

	// If Ports are specified, set up DNAT rules using sandbox IP from startSandboxRuntime.
	if len(startReq.Ports) > 0 {
		if preparedResources.sandboxIP == "" {
			return &runtime.StartResponse{
				Code:    -1,
				Message: "Failed to get sandbox IP for DNAT",
			}, errors.New("sandbox IP not available")
		}
		if err := h.networkMgr.setupDnatRules(sandboxID, startReq.Ports, preparedResources.sandboxIP); err != nil {
			return &runtime.StartResponse{
				Code:    -1,
				Message: fmt.Sprintf("Failed to setup DNAT rules: %v", err),
			}, err
		}
		dnatConfigured = true
	}

	if !filesystemCommitted {
		if err := h.fsMgr.Commit(sandboxID, preparedFilesystem); err != nil {
			return &runtime.StartResponse{
				Code:    -1,
				Message: fmt.Sprintf("Failed to commit filesystem state: %v", err),
			}, err
		}
		filesystemCommitted = true
	}
	if collection != nil {
		releaseOwner, err = h.claimDinDSandbox(ctx, collection)
		if err != nil {
			return &runtime.StartResponse{Code: -1, Message: err.Error()}, err
		}
		sandboxMetadata.DindCollectionID = collection.CollectionID
	}
	pendingLabels := sandboxMetadata.Labels
	if xpuRuntimeAttempted {
		sandboxMetadata.Labels = copyStringMap(startReq.Labels)
	}
	if err := h.storeStartMetadata(ctx, sandboxMetadata, aclEnabled); err != nil {
		sandboxMetadata.Labels = pendingLabels
		return &runtime.StartResponse{
			Code:    -1,
			Message: fmt.Sprintf("Failed to persist sandbox metadata: %v", err),
		}, err
	}

	h.sandboxManager.ReceiveEvent(sandbox.Event{
		Type:      sandbox.EventTypeCreate,
		MetaData:  sandboxMetadata,
		SandboxID: sandboxID,
	})
	startSucceeded = true
	return &runtime.StartResponse{
		Code:      0,
		Message:   "Succeed",
		ID:        sandboxID,
		SandboxIp: preparedResources.sandboxIP,
	}, nil
}

func (h *sandboxService) Wait(ctx context.Context, request *runtime.WaitRequest) (*runtime.WaitResponse, error) {
	if request.GetID() == "" {
		return nil, errord.ToGRPC(errord.ErrInvalidArgument)
	}
	s, err := h.sandboxManager.WaitForExit(ctx, request.ID)
	if errord.IsUnavailable(err) {
		// Backend task status belongs to a different API and ID namespace.
		// Keep its diagnostic, but expose the monitor's retry decision.
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	if err != nil {
		return nil, errord.ToGRPC(err)
	}
	resp := &runtime.WaitResponse{ExitCode: s.ExitCode, ExitReason: s.ExitReason()}
	var reason string
	switch resp.ExitReason {
	case runtime.SandboxExitReason_SANDBOX_EXIT_REASON_EXITED:
		reason = "exited"
	case runtime.SandboxExitReason_SANDBOX_EXIT_REASON_RUNTIME_STOPPED:
		reason = "runtime_stopped"
		resp.Message = "sandbox runtime stopped before reporting the workload exit status"
	case runtime.SandboxExitReason_SANDBOX_EXIT_REASON_OOM_KILLED:
		reason = "oom_killed"
		resp.Message = "sandbox was oom-killed by the kernel (memory cgroup limit exceeded)"
	}
	// Older generated clients read the compatibility header or the OOM message.
	if reason != "" && grpc.ServerTransportStreamFromContext(ctx) != nil {
		if err := grpc.SetHeader(ctx, metadata.Pairs("sandboxd-exit-reason", reason)); err != nil {
			return nil, err
		}
	}
	return resp, nil
}
