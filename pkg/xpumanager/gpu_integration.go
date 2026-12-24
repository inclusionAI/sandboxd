//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package xpumanager

// NewTestGPUManager supplies one synthetic device to the normal NVIDIA
// allocation and lease paths without probing the network test host.
func NewTestGPUManager(sandboxRoot string) *Manager {
	devices := map[uint32]Device{0: {ID: 0, UUID: "GPU-test-0", ProductModel: "l20"}}
	m := &Manager{sandboxRoot: sandboxRoot, providers: make(map[string]Provider)}
	m.register(&nvidiaProvider{
		sandboxRoot: sandboxRoot,
		devices:     devices,
		resources:   buildResources(devices),
		leases:      make(map[string]string),
		healthy:     true,
		runscReady:  true,
	})
	return m
}
