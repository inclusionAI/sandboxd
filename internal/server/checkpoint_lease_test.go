// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/runtime/firecracker"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/stretchr/testify/require"
)

type v1CheckpointPool struct {
	cgroupPool
	active         cgroupmanager.Lease
	path           string
	serial         uint64
	limit          int64
	reads, updates int
}

func (*v1CheckpointPool) Unified() bool { return false }
func (p *v1CheckpointPool) AllocateWithStats(ctx context.Context, id string) (string, cgroupmanager.Lease, cgroupmanager.AllocationStats, error) {
	if err := ctx.Err(); err != nil {
		return "", cgroupmanager.Lease{}, cgroupmanager.AllocationStats{}, err
	}
	path, lease, err := p.AllocateFor(id)
	return path, lease, cgroupmanager.AllocationStats{}, err
}
func (p *v1CheckpointPool) AllocateFor(id string) (string, cgroupmanager.Lease, error) {
	if p.active.OwnerID != "" {
		return "", cgroupmanager.Lease{}, cgroupmanager.ErrStaleLease
	}
	p.serial++
	p.active = cgroupmanager.Lease{OwnerID: id, Serial: p.serial}
	p.limit = 1088 << 20
	return p.path, p.active, nil
}
func (p *v1CheckpointPool) RecycleLease(path string, lease cgroupmanager.Lease) error {
	if path != p.path || lease != p.active {
		return cgroupmanager.ErrStaleLease
	}
	p.active = cgroupmanager.Lease{}
	return nil
}
func (p *v1CheckpointPool) ReadMemoryLimitForLease(path string, lease cgroupmanager.Lease) (int64, error) {
	if path != p.path || lease != p.active {
		return 0, cgroupmanager.ErrStaleLease
	}
	return p.ReadMemoryLimit(path)
}
func (p *v1CheckpointPool) ReadMemoryLimit(string) (int64, error) { p.reads++; return p.limit, nil }
func (p *v1CheckpointPool) PrepareForLease(path string, lease cgroupmanager.Lease, r *runtime.LinuxSandboxResources) error {
	if path != p.path || lease != p.active {
		return cgroupmanager.ErrStaleLease
	}
	return p.Prepare(path, r)
}
func (p *v1CheckpointPool) Prepare(_ string, r *runtime.LinuxSandboxResources) error {
	p.updates++
	p.limit = r.MemoryLimitInBytes
	return nil
}

type ampleCheckpointCapacity struct{ nodeCapacity }

func (ampleCheckpointCapacity) ReserveTransientMemory(string, int64) (func(), bool) {
	return func() {}, true
}
func (ampleCheckpointCapacity) ReleaseTransientMemory(string) {}
func (ampleCheckpointCapacity) Healthy() bool                 { return true }

type guestCheckpointHandler struct{ *checkpointTestHandler }

func (*guestCheckpointHandler) HostResources(r *runtime.LinuxSandboxResources) *runtime.LinuxSandboxResources {
	return (&firecracker.Handler{}).HostResources(r)
}

func TestQueuedCheckpointAfterPartialDeletePreservesV1Successor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const id = "sbox-a"
		handler := &guestCheckpointHandler{newCheckpointTestHandler()}
		h := newTestService(t, map[string]svc.Handler{config.RuntimeNameFirecracker: handler})
		pool := &v1CheckpointPool{path: "/sandbox/shared"}
		h.cgroupMgr = pool
		h.resourceMod = ampleCheckpointCapacity{}
		tap := &retryTAP{}
		h.networkMgr.iface = tap
		path, lease, err := pool.AllocateFor(id)
		require.NoError(t, err)
		r := sandbox.OccupiedResource{ID: id, CgroupLease: lease, Resources: map[string]string{
			config.ResourceNameCgroup:    path,
			config.ResourceNameInterface: (&networkmanager.NetResource{OwnerID: id, LeaseID: "tap-a"}).ToString(),
		}}
		require.NoError(t, h.sandboxManager.PersistCgroupLease(r))
		data, err := json.Marshal(map[string]any{
			"linux":       map[string]any{"cgroupsPath": path, "resources": map[string]any{"memory": map[string]int{"limit": 1 << 30}}},
			"annotations": r.ToLabels(),
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(h.config.RootDir, "containers", id, config.SandboxSpecFile), data, 0600))
		storeRunningSandbox(t, h, id, config.RuntimeNameFirecracker)
		original, err := h.sandboxManager.Get(id)
		require.NoError(t, err)
		require.EqualValues(t, 1088<<20, handler.HostResources(checkpointGuestMemoryResources(original.Spec)).MemoryLimitInBytes)
		unblock, err := h.acquireFirecrackerCheckpointMemorySlot(t.Context())
		require.NoError(t, err)
		result := make(chan error, 1)
		dir := filepath.Join(t.TempDir(), "queued")
		go func() {
			_, err := h.Checkpoint(t.Context(), &runtime.CheckpointRequest{ID: id, CheckpointDir: dir, TimeoutSeconds: 60})
			result <- err
		}()
		synctest.Wait()
		require.Contains(t, h.checkpointing, id)
		require.ErrorContains(t, h.deleteSandbox(t.Context(), id), "injected second TAP lookup")
		retained, err := h.sandboxManager.Get(id)
		require.NoError(t, err)
		require.Equal(t, original.Generation(), retained.Generation())
		other, b, err := pool.AllocateFor("sbox-b")
		require.NoError(t, err)
		require.Equal(t, path, other)
		unblock()
		require.ErrorContains(t, <-result, cgroupmanager.ErrStaleLease.Error())
		require.Equal(t, b, pool.active)
		require.Zero(t, pool.reads)
		require.Zero(t, pool.updates)
		require.EqualValues(t, 1088<<20, pool.limit)
		require.Empty(t, handler.checkpoints)
		require.Empty(t, h.checkpointing)
		require.NoDirExists(t, dir)
	})
}
