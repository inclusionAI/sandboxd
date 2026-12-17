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
	"math"
	"sync"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/runtime/firecracker"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFirecrackerCheckpointHeadroom(t *testing.T) {
	assert.Zero(t, firecrackerCheckpointHeadroom(0))
	assert.Equal(t, minimumFirecrackerCheckpointHeadroom, firecrackerCheckpointHeadroom(64<<20))
	assert.Equal(t, int64(6<<30), firecrackerCheckpointHeadroom(4<<30))
	assert.Equal(t, int64(math.MaxInt64), firecrackerCheckpointHeadroom(math.MaxInt64))
}

func TestAddResourceMemory(t *testing.T) {
	resources := &runtime.LinuxSandboxResources{
		MemoryLimitInBytes:     4 << 30,
		MemorySwapLimitInBytes: 4 << 30,
	}
	addResourceMemory(resources, 6<<30)
	assert.Equal(t, int64(10<<30), resources.MemoryLimitInBytes)
	assert.Equal(t, int64(10<<30), resources.MemorySwapLimitInBytes)

	resources.MemoryLimitInBytes = math.MaxInt64 - 1
	addResourceMemory(resources, 2)
	assert.Equal(t, int64(math.MaxInt64), resources.MemoryLimitInBytes)
}

func TestFirecrackerCheckpointMemorySlotHonorsCancellation(t *testing.T) {
	service := &sandboxService{}
	release, err := service.acquireFirecrackerCheckpointMemorySlot(
		context.Background(),
	)
	assert.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err = service.acquireFirecrackerCheckpointMemorySlot(ctx)
	assert.ErrorIs(t, err, context.DeadlineExceeded)

	release()
	release, err = service.acquireFirecrackerCheckpointMemorySlot(
		context.Background(),
	)
	assert.NoError(t, err)
	release()
}

func TestFirecrackerCheckpointConcurrencyValidation(t *testing.T) {
	for _, value := range []int{-1, 1025} {
		_, err := firecrackerCheckpointConcurrency(value)
		require.Error(t, err)
	}
	for _, value := range []int{0, 1, 4, 32, 1024} {
		limit, err := firecrackerCheckpointConcurrency(value)
		require.NoError(t, err)
		require.Equal(t, max(1, value), limit)
	}
}

func TestFirecrackerRestoreMemorySlotsDefaultToSharedPool(t *testing.T) {
	service := &sandboxService{}
	release, err := service.acquireFirecrackerCheckpointMemorySlot(context.Background())
	require.NoError(t, err)
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err = service.acquireFirecrackerRestoreMemorySlot(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestFirecrackerRestoreMemorySlotsCanBeBoundedIndependently(t *testing.T) {
	service := &sandboxService{}
	service.config.ResourceConfig.FirecrackerRestoreConcurrency = 4
	releaseCheckpoint, err := service.acquireFirecrackerCheckpointMemorySlot(context.Background())
	require.NoError(t, err)
	defer releaseCheckpoint()
	var releases []func()
	for range 4 {
		release, err := service.acquireFirecrackerRestoreMemorySlot(context.Background())
		require.NoError(t, err)
		releases = append(releases, release)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err = service.acquireFirecrackerRestoreMemorySlot(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	_, err = service.acquireFirecrackerCheckpointMemorySlot(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	releases[0]()
	release, err := service.acquireFirecrackerRestoreMemorySlot(context.Background())
	require.NoError(t, err)
	release()
	for _, release := range releases[1:] {
		release()
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	_, err = service.acquireFirecrackerRestoreMemorySlot(ctx)
	require.ErrorIs(t, err, context.Canceled)
}

func TestFirecrackerCheckpointMemorySlotsBoundAndReuseCapacity(t *testing.T) {
	service := &sandboxService{}
	service.config.ResourceConfig.FirecrackerCheckpointConcurrency = 4
	var releases []func()
	for range 4 {
		release, err := service.acquireFirecrackerCheckpointMemorySlot(context.Background())
		require.NoError(t, err)
		releases = append(releases, release)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := service.acquireFirecrackerCheckpointMemorySlot(ctx)
	require.ErrorIs(t, err, context.Canceled)
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = service.acquireFirecrackerCheckpointMemorySlot(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	releases[0]()
	release, err := service.acquireFirecrackerCheckpointMemorySlot(context.Background())
	require.NoError(t, err)
	release()
	for _, release := range releases[1:] {
		release()
	}
	// A cancelled request must not consume even an immediately available slot.
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	_, err = service.acquireFirecrackerCheckpointMemorySlot(ctx)
	require.ErrorIs(t, err, context.Canceled)
	for range 4 {
		release, err := service.acquireFirecrackerCheckpointMemorySlot(context.Background())
		require.NoError(t, err)
		t.Cleanup(release)
	}
}

func TestShouldRaiseFirecrackerCheckpointMemoryLimit(t *testing.T) {
	tests := []struct {
		name      string
		live      int64
		wantRaise bool
		wantErr   bool
	}{
		{name: "normal", live: 320 << 20, wantRaise: true},
		{name: "retained expanded", live: 832 << 20},
		{name: "unexpected", live: 576 << 20, wantErr: true},
		{name: "unlimited or invalid", live: 0, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raise, err := shouldRaiseFirecrackerCheckpointMemoryLimit(
				320<<20,
				832<<20,
				test.live,
			)
			if test.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, test.wantRaise, raise)
		})
	}
}

func TestSandboxMemoryUsageIncludesBothCheckpointGroups(t *testing.T) {
	stats := func() (cgroupmanager.Stats, error) { return cgroupmanager.Stats{MemoryUsageBytes: 100}, nil }
	budget := firecracker.CheckpointCgroupPathForRoot("/tenant")
	values := map[string]uint64{firecracker.CheckpointCgroupPath(): 7, budget: 13}
	usage, err := sandboxMemoryUsage("/tenant", stats, func(path string) (uint64, error) { return values[path], nil })
	require.NoError(t, err)
	require.Equal(t, uint64(120), usage)
	failed := errors.New("unreadable budget")
	usage, err = sandboxMemoryUsage("/tenant", stats, func(path string) (uint64, error) {
		if path == budget {
			return 0, failed
		}
		return values[path], nil
	})
	require.ErrorIs(t, err, failed)
	require.Zero(t, usage)
}

func TestFirecrackerPrivateRestoreBudget(t *testing.T) {
	const normal = (1024 + 64) << 20
	light, raise, err := firecrackerMemoryBudget(normal, normal, true)
	require.NoError(t, err)
	require.False(t, raise)
	require.Equal(t, int64(32<<20), light)
	heavy, raise, err := firecrackerMemoryBudget(normal, normal, false)
	require.NoError(t, err)
	require.True(t, raise)
	require.Equal(t, int64(1632<<20), heavy)
	require.Less(t, light*100, int64(24<<30))
	require.Greater(t, heavy*100, int64(24<<30))
	for _, live := range []int64{-1, 0, normal - 4096, normal + heavy, math.MaxInt64} {
		_, _, err := firecrackerMemoryBudget(normal, live, true)
		require.Error(t, err)
	}
	_, raise, err = firecrackerMemoryBudget(normal, normal+heavy, false)
	require.NoError(t, err)
	require.False(t, raise)
}

func TestFirecrackerAutoRestoreConfiguration(t *testing.T) {
	for line, want := range map[string]int{"": 0, "firecracker_restore_concurrency = 0": 0, "firecracker_restore_concurrency = 47": 47} {
		cfg := config.DefaultConfig()
		require.NoError(t, toml.Unmarshal([]byte("[plugin.resource]\nfirecracker_checkpoint_concurrency = 8\n"+line), &cfg))
		require.Equal(t, want, cfg.FirecrackerRestoreConcurrency)
	}
	for _, v := range []int{-2, 1025} {
		_, err := firecrackerRestoreConcurrency(v)
		require.Error(t, err)
	}
	h := &sandboxService{config: config.DefaultConfig()}
	h.config.FirecrackerRestoreConcurrency = config.FirecrackerRestoreAuto
	release, err := h.acquireFirecrackerCheckpointMemorySlot(context.Background())
	require.NoError(t, err)
	defer release()
	done, err := h.acquireFirecrackerRestoreMemorySlot(context.Background())
	require.NoError(t, err)
	require.Positive(t, cap(h.firecrackerRestoreMemorySlot))
	require.LessOrEqual(t, cap(h.firecrackerRestoreMemorySlot), 128)
	done()
	// Unknown handlers must also wait for the shared checkpoint permit.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	fake := &checkpointTestHandler{}
	err = h.withFirecrackerRestoreMemory(ctx, config.RuntimeNameFirecracker, svc.StartConfig{}, fake, fake, &firecrackerRestoreStats{}, cgroupmanager.Lease{})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Empty(t, h.firecrackerRestoreMemorySlot)
}

func TestFirecrackerRestoreCancellationStorm(t *testing.T) {
	h := &sandboxService{}
	h.config.FirecrackerRestoreConcurrency = 100
	var releases []func()
	for range 100 {
		done, err := h.acquireFirecrackerRestoreMemorySlot(context.Background())
		require.NoError(t, err)
		releases = append(releases, done)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for range 256 {
		wg.Go(func() {
			release, err := h.acquireFirecrackerRestoreMemorySlot(ctx)
			if err == nil {
				release()
				return
			}
			assert.ErrorIs(t, err, context.Canceled)
		})
	}
	wg.Go(cancel)
	for _, release := range releases {
		release()
	}
	wg.Wait()
	require.Empty(t, h.firecrackerRestoreMemorySlot)
}
