//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package cgroupmanager

import (
	"path/filepath"

	"github.com/containerd/cgroups/v3"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/opencontainers/runtime-spec/specs-go"
)

// NewTestCgroupManager runs the normal one-slot pool and recovery code in
// the network test namespace, which has no delegated cgroup controllers.
// Only the kernel operations on the persistent child are simulated.
func NewTestCgroupManager(db store.DbStore, bundleLeases ...string) (*CgroupManager, error) {
	cfg := config.ResourceConfig{CgroupRootName: "/test", CgroupCacheSize: 1}
	return newCgroupManager(db, cfg, 1, bundleLeases, func() (cgroupOps, error) {
		return testCgroupOps{}, nil
	})
}

type testCgroupOps struct{ cgroupOps }

func (testCgroupOps) mode() cgroups.CGMode            { return cgroups.Unified }
func (testCgroupOps) prepareRoot(string, int64) error { return nil }
func (testCgroupOps) list(root string) ([]string, error) {
	return []string{filepath.Join(root, "slot")}, nil
}
func (testCgroupOps) reset(string) error                         { return nil }
func (testCgroupOps) setPidsLimit(string, int64) error           { return nil }
func (testCgroupOps) update(string, *specs.LinuxResources) error { return nil }
func (testCgroupOps) newOOMWatcher() (oomWatcher, error)         { return testOOMWatcher{}, nil }
func (testCgroupOps) kill(string) error                          { return nil }

type testOOMWatcher struct{}

func (testOOMWatcher) Add(string) error               { return nil }
func (testOOMWatcher) Remove(string)                  {}
func (testOOMWatcher) Reset(string) error             { return nil }
func (testOOMWatcher) OOMKilled(string) (bool, error) { return false, nil }
func (testOOMWatcher) Close() error                   { return nil }
