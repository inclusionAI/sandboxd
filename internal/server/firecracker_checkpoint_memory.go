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
	"math"
	goruntime "runtime"
	"time"

	"github.com/containerd/cgroups/v3"
	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/runtime/firecracker"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"google.golang.org/protobuf/proto"
)

const minimumFirecrackerCheckpointHeadroom = int64(512 * 1024 * 1024)

func firecrackerCheckpointReservationOwner(sandboxID string) string {
	return "firecracker-checkpoint:" + sandboxID
}

func firecrackerCheckpointHeadroom(guestMemory int64) int64 {
	if guestMemory <= 0 {
		return 0
	}
	if guestMemory > math.MaxInt64/3*2 {
		return math.MaxInt64
	}
	headroom := guestMemory + guestMemory/2
	if headroom < minimumFirecrackerCheckpointHeadroom {
		return minimumFirecrackerCheckpointHeadroom
	}
	return headroom
}

func addResourceMemory(resource *runtime.LinuxSandboxResources, bytes int64) {
	if resource == nil || bytes <= 0 {
		return
	}
	resource.MemoryLimitInBytes = saturatingAdd(resource.MemoryLimitInBytes, bytes)
	if resource.MemorySwapLimitInBytes > 0 {
		resource.MemorySwapLimitInBytes = saturatingAdd(resource.MemorySwapLimitInBytes, bytes)
	}
}

func saturatingAdd(value, increment int64) int64 {
	if increment <= 0 {
		return value
	}
	if value > math.MaxInt64-increment {
		return math.MaxInt64
	}
	return value + increment
}

// Keep the generation check atomic with capture, including any cgroup
// expansion. Delete holds the same lock until it retires the ID.
func (h *sandboxService) acquireCaptureGeneration(ctx context.Context, id string, source *sandbox.Sandbox) (func(), error) {
	releaseSlot, err := h.acquireFirecrackerCheckpointMemorySlot(ctx)
	if err != nil {
		return nil, err
	}
	unlock, err := h.captureDeleteLocks.Acquire(ctx, id)
	if err != nil {
		releaseSlot()
		return nil, err
	}
	release := func() { unlock(); releaseSlot() }
	if current, err := h.sandboxManager.Get(id); err != nil || current.Generation() != source.Generation() {
		release()
		return nil, fmt.Errorf("checkpoint source %s generation retired: %w", id, errord.ErrFailedPrecondition)
	}
	return release, nil
}

var needsCheckpointMemoryAdmission = config.IsFirecrackerFamily

func (h *sandboxService) withTransientFirecrackerCheckpointMemory(
	ctx context.Context,
	runtimeName string,
	sandboxID string,
	checkout cgroupmanager.PublishedLease,
	guestResources *runtime.LinuxSandboxResources,
	handler svc.Handler,
	operation func() error,
) error {
	if !needsCheckpointMemoryAdmission(runtimeName) {
		return operation()
	}
	// On cgroup v2 the paused writer moves to the budgeted sibling.
	if h.cgroupMgr == nil {
		if cgroups.Mode() == cgroups.Unified {
			return operation()
		}
		return errors.New("Firecracker checkpoint requires a managed cgroup")
	}
	if h.cgroupMgr.Unified() {
		return operation()
	}
	if checkout.OwnerID != sandboxID {
		return cgroupmanager.ErrStaleLease
	}
	memory := firecrackerMemory{
		readLimit: func(path string) (int64, error) {
			return h.cgroupMgr.ReadMemoryLimitForLease(path, checkout.Lease)
		},
		prepare: func(path string, r *runtime.LinuxSandboxResources) error {
			return h.cgroupMgr.PrepareForLease(path, checkout.Lease, r)
		},
	}
	if h.resourceMod != nil {
		memory.reserve = h.resourceMod.ReserveTransientMemory
	}
	return memory.withHeadroom(ctx, sandboxID, checkout.Path, guestResources, handler, "checkpoint", false, operation)
}

// Private File mappings fault guest pages inside the normal VMM cgroup.
// Reserve for work outside it (sealed helper, digest buffers and startup).
// Retain capacity freshness and duplicate owner checks.
const privateRestoreHeadroom int64 = 32 << 20

func validateFirecrackerRestoreConfig(cfg config.ResourceConfig) error {
	if _, err := firecrackerRestoreConcurrency(cfg.FirecrackerRestoreConcurrency); err != nil {
		return fmt.Errorf("firecracker_restore_concurrency must be -1, 0 or 1..1024: %w", err)
	}
	switch cfg.FirecrackerRestoreMemoryMode {
	case config.FirecrackerRestoreLegacy, config.FirecrackerRestorePrivateFile:
		return nil
	default:
		return errors.New("firecracker_restore_memory_mode must be legacy or private_file")
	}
}

type firecrackerRestoreStats struct {
	slotWait, queue, preflight, execution time.Duration
	privateFile                           bool
	stage, reason                         string
}

func (h *sandboxService) withFirecrackerRestoreMemory(
	ctx context.Context, runtimeName string, cfg svc.StartConfig, handler svc.Handler,
	checkpoint svc.CheckpointHandler, stats *firecrackerRestoreStats, lease cgroupmanager.Lease,
) error {
	if !config.IsFirecrackerFamily(runtimeName) {
		return checkpoint.Restore(ctx, cfg)
	}
	preflight := func(admit func(string, func() error) error) error {
		if fc, ok := handler.(*firecracker.Handler); ok {
			return fc.RestoreWithMemoryAdmission(ctx, cfg, func(reason string, restore func() error) error {
				if cgroups.Mode() != cgroups.Unified {
					reason = "non_unified_cgroup"
				}
				return admit(reason, restore)
			})
		}
		return admit("unknown_handler", func() error { return checkpoint.Restore(ctx, cfg) })
	}
	return h.admitFirecrackerRestore(ctx, cfg, handler, stats, h.firecrackerMemory(lease), preflight)
}

func (h *sandboxService) admitFirecrackerRestore(
	ctx context.Context, cfg svc.StartConfig, handler svc.Handler, stats *firecrackerRestoreStats,
	memory firecrackerMemory, inspect func(admit func(string, func() error) error) error,
) error {
	started := time.Now()
	stats.stage = "restore_slot"
	release, err := h.acquireFirecrackerRestoreMemorySlot(ctx)
	stats.slotWait = time.Since(started)
	stats.queue = stats.slotWait
	if err != nil {
		return err
	}
	defer release()
	stats.stage = "preflight"
	preflight := time.Now()
	admit := func(reason string, restore func() error) error {
		stats.preflight = time.Since(preflight)
		if h.config.FirecrackerRestoreMemoryMode != config.FirecrackerRestorePrivateFile {
			reason = "legacy"
		}
		stats.privateFile = reason == ""
		stats.reason = reason
		if stats.privateFile {
			stats.reason = "private_file"
		}
		// Both pools, then node capacity, then runtime recovery(ID).
		if !stats.privateFile && h.config.FirecrackerRestoreConcurrency == config.FirecrackerRestoreAuto {
			stats.stage = "checkpoint_slot"
			before := time.Now()
			done, err := h.acquireFirecrackerCheckpointMemorySlot(ctx)
			stats.slotWait += time.Since(before)
			stats.queue = stats.slotWait
			if err != nil {
				return err
			}
			defer done()
		}
		stats.stage = "headroom"
		before := time.Now()
		err := memory.withHeadroom(ctx, cfg.ID, cfg.CgroupPath, cfg.Resources, handler, "restore", stats.privateFile, func() error {
			stats.queue = stats.slotWait + time.Since(before)
			stats.stage = "runtime"
			start := time.Now()
			err := restore()
			stats.execution = time.Since(start)
			return err
		})
		if stats.stage == "headroom" {
			stats.queue = stats.slotWait + time.Since(before)
		}
		return err
	}
	err = inspect(admit)
	if stats.stage == "preflight" {
		stats.preflight = time.Since(preflight)
	}
	return err
}

type firecrackerMemory struct {
	readLimit func(string) (int64, error)
	prepare   func(string, *runtime.LinuxSandboxResources) error
	reserve   func(string, int64) (func(), bool)
}

func (h *sandboxService) firecrackerMemory(lease cgroupmanager.Lease) firecrackerMemory {
	var m firecrackerMemory
	if h.cgroupMgr != nil {
		m.readLimit = func(path string) (int64, error) { return h.cgroupMgr.ReadMemoryLimitForLease(path, lease) }
		m.prepare = func(path string, r *runtime.LinuxSandboxResources) error {
			return h.cgroupMgr.PrepareForLease(path, lease, r)
		}
	}
	if h.resourceMod != nil {
		m.reserve = h.resourceMod.ReserveTransientMemory
	}
	return m
}

func (m firecrackerMemory) withHeadroom(
	ctx context.Context, sandboxID, cgroupPath string,
	guestResources *runtime.LinuxSandboxResources, handler svc.Handler,
	operationName string, private bool, operation func() error,
) error {
	if m.readLimit == nil || cgroupPath == "" {
		return fmt.Errorf("Firecracker %s requires a managed cgroup", operationName)
	}
	if m.reserve == nil {
		return fmt.Errorf("Firecracker %s requires node memory reservation", operationName)
	}
	normalResources := guestResources
	if provider, ok := handler.(svc.HostResourcesProvider); ok {
		normalResources = provider.HostResources(guestResources)
	} else if guestResources != nil {
		normalResources = proto.Clone(guestResources).(*runtime.LinuxSandboxResources)
	}
	if normalResources == nil || normalResources.MemoryLimitInBytes <= 0 {
		return fmt.Errorf(
			"Firecracker %s needs the persisted guest memory limit for sandbox %s", operationName,
			sandboxID,
		)
	}
	liveLimit, readErr := m.readLimit(cgroupPath)
	if readErr != nil {
		return fmt.Errorf(
			"read Firecracker %s cgroup memory limit for sandbox %s: %w", operationName,
			sandboxID, readErr,
		)
	}
	headroom, raiseLimit, err := firecrackerMemoryBudget(normalResources.MemoryLimitInBytes, liveLimit, private)
	if err != nil {
		return fmt.Errorf("validate Firecracker %s cgroup memory limit for sandbox %s: %w", operationName, sandboxID, err)
	}
	releaseReservation, reserved := m.reserve(
		firecrackerCheckpointReservationOwner(sandboxID),
		headroom,
	)
	if !reserved {
		return fmt.Errorf(
			"insufficient node memory for Firecracker %s: need %d bytes of transient headroom", operationName,
			headroom,
		)
	}
	defer releaseReservation()
	if err := ctx.Err(); err != nil {
		return err
	}
	if raiseLimit {
		expandedResources := proto.Clone(normalResources).(*runtime.LinuxSandboxResources)
		addResourceMemory(expandedResources, headroom)
		if err := m.prepare(cgroupPath, expandedResources); err != nil {
			return fmt.Errorf("raise Firecracker %s cgroup memory limit: %w", operationName, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Conservative operations retain the expanded limit for page cache.
	return operation()
}

func firecrackerMemoryBudget(normal, live int64, private bool) (int64, bool, error) {
	if private {
		if normal <= 0 || normal == math.MaxInt64 || live != normal {
			return 0, false, fmt.Errorf("expected finite private restore limit %d, got %d", normal, live)
		}
		return privateRestoreHeadroom, false, nil
	}
	headroom := firecrackerCheckpointHeadroom(normal)
	raise, err := shouldRaiseFirecrackerCheckpointMemoryLimit(normal, saturatingAdd(normal, headroom), live)
	return headroom, raise, err
}

// shouldRaiseFirecrackerCheckpointMemoryLimit recognizes both the normal
// initial limit and the exact expanded limit retained after an earlier
// checkpoint. Any other live value is ambiguous, so checkpoint fails closed
// rather than compounding headroom or overwriting an external change.
func shouldRaiseFirecrackerCheckpointMemoryLimit(
	normalLimit int64,
	expandedLimit int64,
	liveLimit int64,
) (bool, error) {
	switch {
	case normalLimit <= 0 || expandedLimit <= normalLimit:
		return false, fmt.Errorf(
			"invalid expected limits: normal=%d expanded=%d",
			normalLimit, expandedLimit,
		)
	case liveLimit == normalLimit:
		return true, nil
	case liveLimit == expandedLimit:
		return false, nil
	default:
		return false, fmt.Errorf(
			"unexpected live limit %d; expected normal %d or expanded %d",
			liveLimit, normalLimit, expandedLimit,
		)
	}
}

func firecrackerCheckpointConcurrency(value int) (int, error) {
	if value < 0 || value > 1024 {
		return 0, errors.New("Firecracker operation concurrency must be zero or between 1 and 1024")
	}
	if value == 0 {
		return 1, nil
	}
	return value, nil
}

func firecrackerRestoreConcurrency(value int) (int, error) {
	if value == config.FirecrackerRestoreAuto {
		return min(128, goruntime.GOMAXPROCS(0)), nil
	}
	return firecrackerCheckpointConcurrency(value)
}

func (h *sandboxService) acquireFirecrackerCheckpointMemorySlot(
	ctx context.Context,
) (func(), error) {
	return h.acquireFirecrackerOperationMemorySlot(ctx, false)
}

func (h *sandboxService) acquireFirecrackerRestoreMemorySlot(ctx context.Context) (func(), error) {
	if h.config.ResourceConfig.FirecrackerRestoreConcurrency == 0 {
		return h.acquireFirecrackerCheckpointMemorySlot(ctx)
	}
	return h.acquireFirecrackerOperationMemorySlot(ctx, true)
}

func (h *sandboxService) acquireFirecrackerOperationMemorySlot(ctx context.Context, independentRestore bool) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limit, err := firecrackerCheckpointConcurrency(h.config.FirecrackerCheckpointConcurrency)
	if independentRestore {
		limit, err = firecrackerRestoreConcurrency(h.config.FirecrackerRestoreConcurrency)
	}
	if err != nil {
		return nil, err
	}
	h.firecrackerCheckpointMemorySlotMu.Lock()
	slotPtr := &h.firecrackerCheckpointMemorySlot
	if independentRestore {
		slotPtr = &h.firecrackerRestoreMemorySlot
	}
	if *slotPtr == nil {
		*slotPtr = make(chan struct{}, limit)
	}
	slot := *slotPtr
	h.firecrackerCheckpointMemorySlotMu.Unlock()

	select {
	case slot <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-slot
			return nil, err
		}
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
