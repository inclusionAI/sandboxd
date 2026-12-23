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
	"sync"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequiredStartResourcesWithoutCgroup(t *testing.T) {
	resources, err := requiredStartResources(config.RuntimeNameRunsc, true)
	require.NoError(t, err)
	assert.Equal(t, []string{config.ResourceNameInterface}, resources)
}

func TestRequiredStartResourcesWithCgroup(t *testing.T) {
	resources, err := requiredStartResources(config.RuntimeNameRunsc, false)
	require.NoError(t, err)
	assert.Equal(t, config.RuntimeResources[config.RuntimeNameRunsc], resources)
}

func TestFirecrackerRequiresCgroup(t *testing.T) {
	_, err := requiredStartResources(config.RuntimeNameFirecracker, true)
	require.ErrorContains(t, err, "requires cgroup management")

	resources, err := requiredStartResources(config.RuntimeNameFirecracker, false)
	require.NoError(t, err)
	assert.Equal(t, config.RuntimeResources[config.RuntimeNameFirecracker], resources)
}

func TestPrepareRequiredStartResourcesReturnsErrorInDeclaredOrder(t *testing.T) {
	secondFinished := make(chan struct{})
	resultCh := make(chan error, 1)

	go func() {
		_, err := prepareRequiredStartResources(context.Background(),
			"sandbox-id",
			[]string{"first", "second"},
			func(name string, _ *cgroupmanager.Lease) (string, *networkmanager.NetResource, error) {
				if name == "first" {
					<-secondFinished
					return "", nil, errors.New("first error")
				}
				close(secondFinished)
				return "", nil, errors.New("second error")
			},
			func(sandbox.OccupiedResource) error { return nil },
		)
		resultCh <- err
	}()

	select {
	case err := <-resultCh:
		require.ErrorContains(t, err, "allocate resource first failed: first error")
	case <-time.After(5 * time.Second):
		t.Fatal("resource allocations did not run concurrently")
	}
}

func TestPrepareRequiredStartResourcesRollsBackSuccessfulAllocations(t *testing.T) {
	var mu sync.Mutex
	allocated := make(map[string]struct{})
	var released sandbox.OccupiedResource

	resources, err := prepareRequiredStartResources(context.Background(),
		"sandbox-id",
		[]string{"successful", "broken"},
		func(name string, _ *cgroupmanager.Lease) (string, *networkmanager.NetResource, error) {
			mu.Lock()
			allocated[name] = struct{}{}
			mu.Unlock()
			if name == "broken" {
				return "", nil, errors.New("allocation failed")
			}
			return "resource-value", nil, nil
		},
		func(resources sandbox.OccupiedResource) error {
			released = resources
			return nil
		},
	)

	require.ErrorContains(t, err, "allocate resource broken failed: allocation failed")
	assert.Nil(t, resources)
	assert.Equal(t, map[string]struct{}{
		"successful": {},
		"broken":     {},
	}, allocated)
	assert.Equal(t, "sandbox-id", released.ID)
	assert.Equal(t, map[string]string{"successful": "resource-value"}, released.Resources)
}

func TestOnlyRegisteredOwnerCanActOnNetworkLease(t *testing.T) {
	tap := &retryTAP{}
	legacy := (&networkmanager.NetResource{}).ToString()
	issued := (&networkmanager.NetResource{OwnerID: "sbox-b", LeaseID: "fresh"}).ToString()
	m := networkManager{iface: tap, legacyOwners: map[string]string{legacy: "sbox-b"}}
	for _, key := range []string{legacy, issued} {
		for _, action := range []func(endpointPool, string) error{endpointPool.Deactivate, endpointPool.Release, endpointPool.Discard} {
			require.NoError(t, m.withLease("sbox-a", key, action))
		}
	}
	require.Zero(t, tap.calls)
	require.NoError(t, m.withLease("sbox-b", legacy, endpointPool.Deactivate))
	require.NoError(t, m.withLease("sbox-b", issued, endpointPool.Deactivate))
	require.Equal(t, 2, tap.calls)
}

func TestPoolCancelAfterCheckout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lease := cgroupmanager.Lease{OwnerID: "sbox-a", Serial: 7}
	calls := 0
	r, err := prepareRequiredStartResources(ctx, lease.OwnerID, []string{config.ResourceNameCgroup}, func(name string, out *cgroupmanager.Lease) (string, *networkmanager.NetResource, error) {
		*out = lease
		cancel()
		return "/sandbox/a", nil, nil
	}, func(r sandbox.OccupiedResource) error {
		calls++
		require.Equal(t, lease, r.CgroupLease)
		require.Equal(t, "/sandbox/a", r.Resources[config.ResourceNameCgroup])
		return nil
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, r)
	require.Equal(t, 1, calls)
}

func TestPoolUnpublishedStartDropsFailedRelease(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	failure := errors.New("retirement store unavailable")
	pool := &v1CheckpointPool{path: "/sandbox/a"}
	var released cgroupmanager.Lease
	calls := 0
	r, err := prepareRequiredStartResources(ctx, "sbox-a", []string{config.ResourceNameCgroup},
		func(_ string, out *cgroupmanager.Lease) (string, *networkmanager.NetResource, error) {
			path, lease, err := pool.AllocateFor("sbox-a")
			*out = lease
			cancel()
			return path, nil, err
		}, func(r sandbox.OccupiedResource) error {
			calls++
			released = r.CgroupLease
			require.Equal(t, pool.path, r.Resources[config.ResourceNameCgroup])
			return failure
		})
	require.Nil(t, r)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, calls)
	require.Equal(t, pool.active, released)
}

func TestCgroupPoolDecode(t *testing.T) {
	const prefix = "[plugin.resource]\ncgroup_cache_size = 16\nmax_instance_num = 8\n"
	for _, bad := range []string{"cgroup_prewarm_size = -1", "cgroup_prewarm_size = 17", "cgroup_create_concurrency = 33", "cgroup_refill_low_watermark = 9"} {
		var cfg config.Config
		err := decodeNodeConfig([]byte(prefix+bad), &cfg)
		require.Error(t, err)
	}
	var c config.Config
	err := decodeNodeConfig([]byte(prefix+"cgroup_prewarm_size = 0"), &c)
	require.NoError(t, err)
	require.NotNil(t, c.CgroupPrewarmSize)
	require.Zero(t, *c.CgroupPrewarmSize)
}
