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

package xpumanager

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	api "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sampleNvidiaInfo = `
NVRM version:   570.195.03
CUDA version:   12.8

Device Index:   2
Device Minor:   2
Model:          NVIDIA L20
Brand:          Tesla
GPU UUID:       GPU-uuid-2

Device Index:   0
Device Minor:   0
Model:          NVIDIA L20
Brand:          Tesla
GPU UUID:       GPU-uuid-0
`

func testNVIDIAProvider(t *testing.T) *nvidiaProvider {
	t.Helper()
	_, devices, err := parseNVIDIAInfo(sampleNvidiaInfo)
	require.NoError(t, err)
	return &nvidiaProvider{
		devices:     devices,
		resources:   buildResources(devices),
		leases:      make(map[string]string),
		healthy:     true,
		runscReady:  true,
		runcEnabled: true,
	}
}

func TestNVIDIARuntimeSupportIsIndependent(t *testing.T) {
	provider := &nvidiaProvider{
		runscBinary: "/usr/local/bin/runsc",
		runcEnabled: true,
		run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("570.195.03\n"), nil
		},
	}
	require.NoError(t, provider.configureRuntimeSupport(context.Background(), "470.223.02"))
	assert.False(t, provider.SupportsRuntime(config.RuntimeNameRunsc))
	assert.True(t, provider.SupportsRuntime(config.RuntimeNameRunc))

	provider.runcEnabled = false
	require.ErrorContains(
		t,
		provider.configureRuntimeSupport(context.Background(), "470.223.02"),
		"not supported",
	)

	provider.run = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("470.223.02\n"), nil
	}
	require.NoError(t, provider.configureRuntimeSupport(context.Background(), "470.223.02"))
	assert.True(t, provider.SupportsRuntime(config.RuntimeNameRunsc))
}

func TestRunscCheckpointGPUAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, mode    string
		runc, nvproxy bool
	}{
		{"default", "", false, true},
		{"full", "full", false, true},
		{"incremental", "incremental", false, false},
		{"mixed", " Incremental ", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.RuntimeConfig{
				RuntimeBinary: map[string]string{config.RuntimeNameRunsc: "runsc"},
				Runsc:         config.RunscConfig{CheckpointMode: tc.mode},
			}
			gpu := testNVIDIAProvider(t)
			gpu.runscReady = false
			gpu.runscBinary = cfg.RunscNVProxyBinary()
			gpu.runcEnabled = tc.runc
			gpu.run = func(context.Context, string, ...string) ([]byte, error) {
				require.True(t, tc.nvproxy)
				return []byte("570.195.03\n"), nil
			}
			require.NoError(t, gpu.configureRuntimeSupport(t.Context(), "570.195.03"))
			device := gpu.devices[0]
			device.ProductModel = "tesla-t4"
			gpu.devices[0] = device
			gpu.resources = buildResources(gpu.devices)
			manager := &Manager{providers: map[string]Provider{TypeGPU: gpu}}
			req := []*api.XpuAllocation{{Type: TypeGPU, DeviceIds: []uint32{0}}}
			require.NoError(t, manager.ValidateRuntime(config.RuntimeNameRunsc, nil))
			err := manager.ValidateRuntime(config.RuntimeNameRunsc, req)
			if tc.nvproxy {
				require.NoError(t, err)
				require.Equal(t, gpu.Resources(), manager.Resources())
			} else {
				require.ErrorIs(t, err, errord.ErrInvalidArgument)
				if tc.runc {
					require.NoError(t, manager.ValidateRuntime(config.RuntimeNameRunc, req))
					require.Equal(t, []Resource{{Type: TypeGPU, ProductModel: "tesla-t4", DeviceIDs: []uint32{0}}}, manager.Resources())
				} else {
					require.Empty(t, manager.Resources())
				}
			}
			require.Empty(t, gpu.leases)
		})
	}
}

func TestParseNVIDIAInfoAndResources(t *testing.T) {
	driver, devices, err := parseNVIDIAInfo(sampleNvidiaInfo)
	require.NoError(t, err)
	assert.Equal(t, "570.195.03", driver)
	assert.Equal(t, "l20", devices[0].ProductModel)
	assert.Equal(t, "GPU-uuid-2", devices[2].UUID)
	assert.Equal(t, []Resource{{
		Type:         TypeGPU,
		ProductModel: "l20",
		DeviceIDs:    []uint32{0, 2},
	}}, buildResources(devices))
}

func TestValidateNVIDIARuntimeHook(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nvidia-container-runtime-hook")
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"), 0644))
	require.ErrorContains(t, validateNVIDIARuntimeHook(path, os.Stat), "executable regular file")
	require.NoError(t, os.Chmod(path, 0755))
	require.NoError(t, validateNVIDIARuntimeHook(path, os.Stat))
}

func TestAcquireMultipleGPUs(t *testing.T) {
	for _, runtimeName := range []string{config.RuntimeNameRunsc, config.RuntimeNameRunc} {
		t.Run(runtimeName, func(t *testing.T) {
			provider := testNVIDIAProvider(t)
			updates, err := provider.Acquire(context.Background(), "sbox-gpu", runtimeName, &api.XpuAllocation{
				Type:      "gpu",
				DeviceIds: []uint32{0, 2},
			})
			require.NoError(t, err)
			require.Len(t, updates.Prestart, 1)
			assert.Equal(t, runtimeName == config.RuntimeNameRunsc, updates.RequiresHostWritableRootfs)
			assert.Equal(t, nvidiaRuntimeHookPath, updates.Prestart[0].Path)
			assert.Equal(t, "GPU-uuid-0,GPU-uuid-2", updates.Envs[0].Value)
			assert.Equal(t, "compute,utility", updates.Envs[1].Value)
			assert.Equal(t, "0,1", updates.Envs[2].Value)

			var record leaseRecord
			require.NoError(t, json.Unmarshal([]byte(updates.Annotations[AllocationAnnotation]), &record))
			assert.Equal(t, runtimeName, record.Runtime)
			assert.Equal(t, []uint32{0, 2}, record.SchedulerIDs)
			assert.Equal(t, []string{"GPU-uuid-0", "GPU-uuid-2"}, record.StableIDs)
		})
	}
}

func TestAcquireIsAtomicAndReleaseIsIdempotent(t *testing.T) {
	provider := testNVIDIAProvider(t)
	_, err := provider.Acquire(context.Background(), "sbox-owner", config.RuntimeNameRunsc, &api.XpuAllocation{
		Type:      "gpu",
		DeviceIds: []uint32{0},
	})
	require.NoError(t, err)

	_, err = provider.Acquire(context.Background(), "sbox-other", config.RuntimeNameRunsc, &api.XpuAllocation{
		Type:      "gpu",
		DeviceIds: []uint32{2, 0},
	})
	require.ErrorContains(t, err, "already leased")
	require.ErrorIs(t, err, errord.ErrResourceExhausted)
	require.NotContains(t, err.Error(), "sbox-owner")
	assert.NotContains(t, provider.leases, "GPU-uuid-2")

	provider.Release("sbox-owner")
	provider.Release("sbox-owner")
	_, err = provider.Acquire(context.Background(), "sbox-other", config.RuntimeNameRunsc, &api.XpuAllocation{
		Type:      "gpu",
		DeviceIds: []uint32{2, 0},
	})
	require.NoError(t, err)
}

func TestAcquireRejectsInvalidAllocations(t *testing.T) {
	tests := []struct {
		name       string
		allocation *api.XpuAllocation
		errorText  string
	}{
		{name: "empty", allocation: &api.XpuAllocation{Type: "gpu"}, errorText: "must not be empty"},
		{name: "duplicate", allocation: &api.XpuAllocation{Type: "gpu", DeviceIds: []uint32{0, 0}}, errorText: "duplicate"},
		{name: "unknown ID", allocation: &api.XpuAllocation{Type: "gpu", DeviceIds: []uint32{1}}, errorText: "not in the node inventory"},
		{name: "unknown type", allocation: &api.XpuAllocation{Type: "npu", DeviceIds: []uint32{0}}, errorText: "invalid GPU"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := testNVIDIAProvider(t).Acquire(context.Background(), "sbox-test", config.RuntimeNameRunsc, test.allocation)
			require.ErrorContains(t, err, test.errorText)
		})
	}
}

func TestResourcesAreStableAcrossLeases(t *testing.T) {
	provider := testNVIDIAProvider(t)
	before := provider.Resources()
	_, err := provider.Acquire(context.Background(), "sbox-test", config.RuntimeNameRunsc, &api.XpuAllocation{
		Type:      "gpu",
		DeviceIds: []uint32{0},
	})
	require.NoError(t, err)
	assert.Equal(t, before, provider.Resources())
}

func TestReservedEnv(t *testing.T) {
	for _, allocations := range [][]*api.XpuAllocation{
		nil, {nil}, {{Type: TypeGPU}}, {{Type: " NPU "}},
	} {
		assert.True(t, ReservedEnv("NVIDIA_VISIBLE_DEVICES", allocations))
		assert.True(t, ReservedEnv("NVIDIA_DRIVER_CAPABILITIES", allocations))
		assert.True(t, ReservedEnv("CUDA_VISIBLE_DEVICES", allocations))
		assert.False(t, ReservedEnv("CUDA_VERSION", allocations))
	}
	for _, key := range []string{"ASCEND_VISIBLE_DEVICES", "ASCEND_RT_VISIBLE_DEVICES"} {
		assert.False(t, ReservedEnv(key, nil))
		assert.False(t, ReservedEnv(key, []*api.XpuAllocation{{Type: TypeGPU}}))
		assert.True(t, ReservedEnv(key, []*api.XpuAllocation{{Type: " NPU "}}))
	}
}

func TestManagerRejectsMixedOrUnsupportedRuntime(t *testing.T) {
	manager := &Manager{providers: map[string]Provider{TypeGPU: testNVIDIAProvider(t)}}
	require.NoError(t, manager.ValidateRuntime(config.RuntimeNameRunsc, []*api.XpuAllocation{{
		Type: TypeGPU, DeviceIds: []uint32{0},
	}}))
	require.ErrorContains(t, manager.ValidateRuntime(config.RuntimeNameKata, []*api.XpuAllocation{{
		Type: TypeGPU, DeviceIds: []uint32{0},
	}}), "does not support runtime")
	require.ErrorContains(t, manager.ValidateRuntime(config.RuntimeNameRunsc, []*api.XpuAllocation{
		{Type: TypeGPU, DeviceIds: []uint32{0}},
		{Type: TypeNPU, DeviceIds: []uint32{1}},
	}), "exactly one")
	require.ErrorContains(t, manager.ValidateRuntime(config.RuntimeNameRunc, []*api.XpuAllocation{{
		Type: TypeNPU, DeviceIds: []uint32{1},
	}}), "unsupported XPU type")
}

func TestManagerLimitsRuncModelsWithoutChangingRunscOrProviderIdentity(t *testing.T) {
	gpu := testNVIDIAProvider(t)
	device := gpu.devices[0]
	device.ProductModel = "tesla-t4"
	gpu.devices[0] = device
	gpu.resources = buildResources(gpu.devices)
	npu := &ascendProvider{healthy: true, resources: []Resource{
		{Type: TypeNPU, ProductModel: "ascend310p3", DeviceIDs: []uint32{0}},
		{Type: TypeNPU, ProductModel: "ascend910b4", DeviceIDs: []uint32{1}},
	}}
	manager := &Manager{providers: map[string]Provider{TypeGPU: gpu, TypeNPU: npu}}
	beforeGPU, beforeNPU := gpu.Resources(), npu.Resources()
	for _, test := range []struct {
		name, runtimeName, typeName string
		ids                         []uint32
		valid                       bool
	}{
		{"T4 runc", config.RuntimeNameRunc, TypeGPU, []uint32{0}, true},
		{"L20 runc", config.RuntimeNameRunc, TypeGPU, []uint32{2}, false},
		{"L20 runsc", config.RuntimeNameRunsc, TypeGPU, []uint32{2}, true},
		{"310P3 runc", config.RuntimeNameRunc, TypeNPU, []uint32{0}, true},
		{"A2 runc", config.RuntimeNameRunc, TypeNPU, []uint32{1}, false},
		{"unknown ID", config.RuntimeNameRunc, TypeGPU, []uint32{7}, false},
		{"empty IDs", config.RuntimeNameRunc, TypeGPU, nil, false},
		{"duplicate IDs", config.RuntimeNameRunc, TypeGPU, []uint32{0, 0}, false},
		{"mixed models", config.RuntimeNameRunsc, TypeGPU, []uint32{0, 2}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			allocation := []*api.XpuAllocation{{Type: test.typeName, DeviceIds: test.ids}}
			manager.SetRuntimeAvailable(func(string) bool { return true })
			err := manager.ValidateRuntime(test.runtimeName, allocation)
			if test.valid {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errord.ErrInvalidArgument)
			}
			manager.SetRuntimeAvailable(func(string) bool { return false })
			_, err = manager.Acquire(context.Background(), "qualification", test.runtimeName, allocation)
			if test.valid {
				require.ErrorIs(t, err, errord.ErrUnavailable)
			} else {
				require.ErrorIs(t, err, errord.ErrInvalidArgument)
			}
		})
	}
	manager.SetRuntimeAvailable(func(string) bool { return true })
	require.Equal(t, []Resource{beforeGPU[0], beforeGPU[1], beforeNPU[0]}, manager.Resources())
	gpu.runscReady = false
	require.Equal(t, []Resource{beforeGPU[1], beforeNPU[0]}, manager.Resources())
	require.Equal(t, beforeGPU, gpu.Resources())
	require.Equal(t, beforeNPU, npu.Resources())
	require.Equal(t, "l20", gpu.devices[2].ProductModel)
}

func TestReservedAnnotation(t *testing.T) {
	assert.True(t, ReservedAnnotation(AllocationAnnotation))
	assert.False(t, ReservedAnnotation("sandbox.akernel.dev/env-id"))
}

func TestRestoreLeases(t *testing.T) {
	provider := testNVIDIAProvider(t)
	provider.sandboxRoot = t.TempDir()
	writeLeaseSpec(t, provider.sandboxRoot, leaseRecord{
		SandboxID:  "sbox-recovered",
		Type:       TypeGPU,
		DeviceIDs:  []uint32{0, 2},
		DeviceUUID: []string{"GPU-uuid-0", "GPU-uuid-2"},
	})

	require.NoError(t, provider.restoreLeases())
	assert.Equal(t, "sbox-recovered", provider.leases["GPU-uuid-0"])
	assert.Equal(t, "sbox-recovered", provider.leases["GPU-uuid-2"])
}

func TestRestoreRuncLease(t *testing.T) {
	provider := testNVIDIAProvider(t)
	provider.sandboxRoot = t.TempDir()
	writeLeaseSpec(t, provider.sandboxRoot, leaseRecord{
		SchemaVersion: leaseSchemaVersion,
		SandboxID:     "sbox-runc-recovered",
		Type:          TypeGPU,
		Runtime:       config.RuntimeNameRunc,
		ProductModel:  "l20",
		SchedulerIDs:  []uint32{0},
		StableIDs:     []string{"GPU-uuid-0"},
		Provider:      "nvidia",
	})

	require.NoError(t, provider.restoreLeases())
	assert.Equal(t, "sbox-runc-recovered", provider.leases["GPU-uuid-0"])
}

func TestRestoreLeaseRejectsUnsupportedRuntime(t *testing.T) {
	provider := testNVIDIAProvider(t)
	provider.sandboxRoot = t.TempDir()
	writeLeaseSpec(t, provider.sandboxRoot, leaseRecord{
		SchemaVersion: leaseSchemaVersion,
		SandboxID:     "sbox-kata",
		Type:          TypeGPU,
		Runtime:       config.RuntimeNameKata,
		ProductModel:  "l20",
		SchedulerIDs:  []uint32{0},
		StableIDs:     []string{"GPU-uuid-0"},
		Provider:      "nvidia",
	})

	require.ErrorContains(t, provider.restoreLeases(), "invalid GPU runtime")
}

func TestRestoreLeasesFailsClosedOnDuplicateUUID(t *testing.T) {
	provider := testNVIDIAProvider(t)
	provider.sandboxRoot = t.TempDir()
	writeLeaseSpec(t, provider.sandboxRoot, leaseRecord{
		SandboxID:  "sbox-first",
		Type:       TypeGPU,
		DeviceIDs:  []uint32{0},
		DeviceUUID: []string{"GPU-uuid-0"},
	})
	writeLeaseSpec(t, provider.sandboxRoot, leaseRecord{
		SandboxID:  "sbox-second",
		Type:       TypeGPU,
		DeviceIDs:  []uint32{0},
		DeviceUUID: []string{"GPU-uuid-0"},
	})

	require.ErrorContains(t, provider.restoreLeases(), "assigned to both")
}

func writeLeaseSpec(t *testing.T, sandboxRoot string, record leaseRecord) {
	t.Helper()
	rawRecord, err := json.Marshal(record)
	require.NoError(t, err)
	rawSpec, err := json.Marshal(map[string]any{
		"annotations": map[string]string{
			AllocationAnnotation: string(rawRecord),
		},
	})
	require.NoError(t, err)
	bundlePath := filepath.Join(sandboxRoot, record.SandboxID)
	require.NoError(t, os.MkdirAll(bundlePath, 0755))
	require.NoError(t, os.WriteFile(
		filepath.Join(bundlePath, config.SandboxSpecFile),
		rawSpec,
		0600,
	))
}

func TestRetireKeepsLeaseUntilDurableRecordClears(t *testing.T) {
	provider := testNVIDIAProvider(t)
	const id = "sbox-durable"
	updates, err := provider.Acquire(context.Background(), id, config.RuntimeNameRunsc,
		&api.XpuAllocation{Type: TypeGPU, DeviceIds: []uint32{0}})
	require.NoError(t, err)

	manager := &Manager{sandboxRoot: t.TempDir(), providers: map[string]Provider{TypeGPU: provider}}
	bundle := filepath.Join(manager.sandboxRoot, id)
	require.NoError(t, os.MkdirAll(bundle, 0700))
	path := filepath.Join(bundle, config.SandboxSpecFile)
	require.NoError(t, os.WriteFile(path, []byte("incomplete config"), 0600))
	require.Error(t, manager.Retire(id))
	_, err = provider.Acquire(context.Background(), "sbox-other", config.RuntimeNameRunsc,
		&api.XpuAllocation{Type: TypeGPU, DeviceIds: []uint32{0}})
	require.ErrorContains(t, err, "already leased")

	spec, err := json.Marshal(map[string]any{"annotations": updates.Annotations, "ociVersion": "1.0.2"})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, spec, 0600))
	require.NoError(t, manager.Retire(id))
	require.NoError(t, manager.Retire(id))
	recovered, err := readPersistedLeases(manager.sandboxRoot)
	require.NoError(t, err)
	require.Empty(t, recovered)
	_, err = provider.Acquire(context.Background(), "sbox-other", config.RuntimeNameRunsc,
		&api.XpuAllocation{Type: TypeGPU, DeviceIds: []uint32{0}})
	require.NoError(t, err)
}
