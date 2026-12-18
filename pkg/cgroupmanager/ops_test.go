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

package cgroupmanager

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/store"

	"github.com/containerd/cgroups/v3"
	"github.com/containerd/cgroups/v3/cgroup2"
	"github.com/opencontainers/runtime-spec/specs-go"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestNewCgroupOpsSelectsDetectedMode(t *testing.T) {
	original := detectCgroupMode
	t.Cleanup(func() { detectCgroupMode = original })

	for _, test := range []struct {
		mode    cgroups.CGMode
		version int
		wantErr bool
	}{
		{mode: cgroups.Legacy, version: 1},
		{mode: cgroups.Hybrid, version: 1},
		{mode: cgroups.Unified, version: 2},
		{mode: cgroups.Unavailable, wantErr: true},
	} {
		detectCgroupMode = func() cgroups.CGMode { return test.mode }
		ops, err := newCgroupOps()
		if test.wantErr {
			assert.Error(t, err)
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, test.version, cgroupVersion(ops.mode()))
		assert.Equal(t, test.mode, ops.mode())
		manager := &CgroupManager{ops: ops}
		assert.Equal(t, test.mode == cgroups.Unified, manager.SupportsWorkloadInventory())
	}
}

func TestReadV2PidsCurrent(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	value, tracked, err := readV2PidsCurrent(missing)
	require.NoError(t, err)
	assert.Zero(t, value)
	assert.False(t, tracked)

	filename := filepath.Join(t.TempDir(), "pids.current")
	require.NoError(t, os.WriteFile(filename, []byte("17\n"), 0644))
	value, tracked, err = readV2PidsCurrent(filename)
	require.NoError(t, err)
	assert.Equal(t, uint64(17), value)
	assert.True(t, tracked)

	require.NoError(t, os.WriteFile(filename, []byte("invalid\n"), 0644))
	_, tracked, err = readV2PidsCurrent(filename)
	assert.Error(t, err)
	assert.True(t, tracked)

	require.NoError(t, os.WriteFile(filename, []byte(strconv.FormatUint(^uint64(0), 10)), 0644))
	value, tracked, err = readV2PidsCurrent(filename)
	require.NoError(t, err)
	assert.Equal(t, ^uint64(0), value)
	assert.True(t, tracked)
}

func TestCgroupV2KillRejectsZeroPID(t *testing.T) {
	const helperEnv = "SANDBOXD_TEST_ZERO_PID_HELPER"
	if os.Getenv(helperEnv) != "1" {
		// The old implementation calls kill(0, SIGKILL). Run it only in a
		// dedicated process group so a regression cannot kill the test runner.
		cmd := exec.Command(os.Args[0], "-test.run=^TestCgroupV2KillRejectsZeroPID$")
		cmd.Env = append(os.Environ(), helperEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "isolated cleanup helper failed: %s", output)
		return
	}
	group, err := syscall.Getpgid(0)
	require.NoError(t, err)
	require.Equal(t, os.Getpid(), group, "unsafe to run outside an isolated process group")
	mountpoint := t.TempDir()
	name := "/sandbox/zero-pid"
	groupPath := filepath.Join(mountpoint, name)
	require.NoError(t, os.MkdirAll(groupPath, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(groupPath, "cgroup.procs"), []byte("0\n"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(groupPath, "pids.current"), []byte("1\n"), 0644))
	ops := &cgroupV2{mountpoint: mountpoint}
	require.ErrorContains(t, ops.kill(name), "unsafe cgroup PID")
}

func TestValidateCgroupProcessesRejectsUnsafePIDs(t *testing.T) {
	// Only validate here: a regression must not signal the test runner.
	for _, pid := range []uint64{1, uint64(os.Getpid()), math.MaxInt32 + 1, math.MaxUint64} {
		require.ErrorContains(t, validateCgroupProcesses([]uint64{pid}), "unsafe cgroup PID", "pid=%d", pid)
	}
}

func TestCgroupV2KillUsesExplicitSignals(t *testing.T) {
	mountpoint := t.TempDir()
	name := "/sandbox/test"
	groupPath := filepath.Join(mountpoint, name)
	require.NoError(t, os.MkdirAll(groupPath, 0755))

	cmd := exec.Command("sleep", "30")
	require.NoError(t, cmd.Start())
	drained := make(chan error, 1)
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	procsPath := filepath.Join(groupPath, "cgroup.procs")
	pidsCurrentPath := filepath.Join(groupPath, "pids.current")
	killPath := filepath.Join(groupPath, "cgroup.kill")
	require.NoError(t, os.WriteFile(
		procsPath,
		[]byte(strconv.Itoa(cmd.Process.Pid)),
		0644,
	))
	require.NoError(t, os.WriteFile(pidsCurrentPath, []byte("1\n"), 0644))
	require.NoError(t, os.WriteFile(killPath, []byte("untouched\n"), 0644))

	go func() {
		_ = cmd.Wait()
		err := os.WriteFile(procsPath, nil, 0644)
		// Real cgroup counters are read atomically. Replacing the fixture
		// avoids a truncate/write window that can expose an empty counter.
		pidsErr := os.WriteFile(pidsCurrentPath+".next", []byte("0\n"), 0644)
		if pidsErr == nil {
			pidsErr = os.Rename(pidsCurrentPath+".next", pidsCurrentPath)
		}
		if err == nil {
			err = pidsErr
		}
		drained <- err
	}()

	ops := &cgroupV2{mountpoint: mountpoint}
	require.NoError(t, ops.kill(name))
	require.NoError(t, <-drained)
	data, err := os.ReadFile(killPath)
	require.NoError(t, err)
	assert.Equal(t, "untouched\n", string(data))
}

func TestCgroupV2ExplicitKillDoesNotPoisonReusedGroup(t *testing.T) {
	if os.Getenv("SANDBOXD_RUN_CGROUP_INTEGRATION") != "1" {
		t.Skip("set SANDBOXD_RUN_CGROUP_INTEGRATION=1 to run")
	}
	if detectCgroupMode() != cgroups.Unified {
		t.Skip("requires cgroup v2")
	}

	ops := &cgroupV2{mountpoint: cgroupMountpoint}
	name := "/sandboxd-explicit-kill-test-" + strconv.Itoa(os.Getpid())
	require.NoError(t, ops.create(name, &specs.LinuxResources{}))
	t.Cleanup(func() {
		_ = ops.kill(name)
		_ = ops.delete(name)
	})

	groupFD, err := unix.Open(
		filepath.Join(cgroupMountpoint, name),
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC,
		0,
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(groupFD) })

	sleeper := exec.Command("sleep", "30")
	sleeper.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD:    groupFD,
	}
	require.NoError(t, sleeper.Start())
	waited := make(chan error, 1)
	go func() { waited <- sleeper.Wait() }()

	require.NoError(t, ops.kill(name))
	waitErr := <-waited
	var exitErr *exec.ExitError
	require.ErrorAs(t, waitErr, &exitErr)
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	assert.Equal(t, syscall.SIGKILL, status.Signal())

	next := exec.Command("true")
	next.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD:    groupFD,
	}
	require.NoError(t, next.Run(), "reused cgroup killed the next process")
}

func TestSandboxResourcesConvertCoreControls(t *testing.T) {
	resource := &runtime.LinuxSandboxResources{
		CpuShares:          1024,
		CpuQuota:           50000,
		CpuPeriod:          100000,
		CpusetCpus:         "0-1",
		CpusetMems:         "0",
		MemoryLimitInBytes: 256 << 20,
	}
	linux := sandboxResources(resource)
	require.NotNil(t, linux.CPU)
	require.NotNil(t, linux.Memory)
	assert.Equal(t, resource.CpuShares, *linux.CPU.Shares)
	assert.Equal(t, resource.CpuQuota, *linux.CPU.Quota)
	assert.Equal(t, resource.CpuPeriod, *linux.CPU.Period)
	assert.Empty(t, linux.CPU.Cpus)
	assert.Empty(t, linux.CPU.Mems)
	assert.Equal(t, resource.MemoryLimitInBytes, *linux.Memory.Limit)

	v2 := cgroup2.ToResources(linux)
	require.NotNil(t, v2.CPU)
	require.NotNil(t, v2.CPU.Weight)
	assert.Equal(t, uint64(1+((1024-2)*9999)/262142), *v2.CPU.Weight)
	assert.Equal(t, "50000 100000", string(v2.CPU.Max))
	require.NotNil(t, v2.Memory)
	assert.Equal(t, resource.MemoryLimitInBytes, *v2.Memory.Max)
}

type fakeCgroupOps struct {
	calls            []string
	stats            Stats
	createdResources *specs.LinuxResources
	oom              *fakeOOMWatcher
	killErr          error
}

func (f *fakeCgroupOps) mode() cgroups.CGMode { return cgroups.Unified }
func (f *fakeCgroupOps) prepareRoot(string, int64) error {
	f.calls = append(f.calls, "prepare-root")
	return nil
}
func (f *fakeCgroupOps) list(string) ([]string, error) { return nil, nil }
func (f *fakeCgroupOps) verifyEmpty(string) error      { return nil }
func (f *fakeCgroupOps) createFresh(_, name string, pids int64) (bool, error) {
	r := &specs.LinuxResources{}
	if pids > 0 {
		r.Pids = &specs.LinuxPids{Limit: pids}
	}
	return true, f.create(name, r)
}
func (f *fakeCgroupOps) create(_ string, resources *specs.LinuxResources) error {
	f.calls = append(f.calls, "create")
	f.createdResources = resources
	return nil
}
func (f *fakeCgroupOps) reset(string) error {
	f.calls = append(f.calls, "reset")
	return nil
}
func (f *fakeCgroupOps) setPidsLimit(string, int64) error {
	f.calls = append(f.calls, "pids")
	return nil
}
func (f *fakeCgroupOps) update(string, *specs.LinuxResources) error {
	f.calls = append(f.calls, "update")
	return nil
}
func (f *fakeCgroupOps) stat(string) (Stats, error) { return f.stats, nil }
func (f *fakeCgroupOps) statRoot(string) (Stats, error) {
	f.calls = append(f.calls, "stat-root")
	return f.stats, nil
}
func (f *fakeCgroupOps) newOOMWatcher() (oomWatcher, error) {
	if f.oom == nil {
		f.oom = newFakeOOMWatcher()
	}
	return f.oom, nil
}
func (f *fakeCgroupOps) kill(string) error {
	f.calls = append(f.calls, "kill")
	return f.killErr
}
func (f *fakeCgroupOps) rollback(name string) error { return f.delete(name) }
func (f *fakeCgroupOps) delete(string) error {
	f.calls = append(f.calls, "delete")
	return nil
}

type fakeOOMWatcher struct {
	mu       sync.Mutex
	flags    map[string]bool
	calls    []string
	closed   bool
	resetErr error
}

func newFakeOOMWatcher() *fakeOOMWatcher {
	return &fakeOOMWatcher{flags: make(map[string]bool)}
}

func (w *fakeOOMWatcher) healthy() bool              { return true }
func (w *fakeOOMWatcher) AddFresh(name string) error { return w.Add(name) }
func (w *fakeOOMWatcher) Add(name string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls = append(w.calls, "add:"+name)
	w.flags[name] = false
	return nil
}

func (w *fakeOOMWatcher) Remove(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls = append(w.calls, "remove:"+name)
	delete(w.flags, name)
}

func (w *fakeOOMWatcher) Reset(name string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls = append(w.calls, "reset:"+name)
	if w.resetErr != nil {
		return w.resetErr
	}
	if _, ok := w.flags[name]; !ok {
		return errors.New("not registered")
	}
	w.flags[name] = false
	return nil
}

func (w *fakeOOMWatcher) OOMKilled(name string) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	flag, ok := w.flags[name]
	if !ok {
		return false, errors.New("not registered")
	}
	return flag, nil
}

func (w *fakeOOMWatcher) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

func (w *fakeOOMWatcher) trigger(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flags[name] = true
}

func TestPrepareOnlyAppliesLeaseResources(t *testing.T) {
	oom := newFakeOOMWatcher()
	ops := &fakeCgroupOps{oom: oom}
	name := "/sandbox/lease"
	manager := &CgroupManager{
		rootName: "/sandbox",
		pidsMax:  64,
		usingID:  cmap.New[Lease](),
		idleID:   util.New(""),
		cgroups:  cmap.New[struct{}](),
		ops:      ops,
		oom:      oom,
	}
	manager.cgroups.Set(name, struct{}{})
	manager.usingID.Set(name, Lease{OwnerID: "sbox-legacy"})
	require.NoError(t, oom.Add(name))

	require.NoError(t, manager.Prepare(name, &runtime.LinuxSandboxResources{
		CpuShares:          512,
		MemoryLimitInBytes: 128 << 20,
	}))
	assert.Equal(t, []string{"update"}, ops.calls)
	killed, err := manager.OOMKilled(name)
	require.NoError(t, err)
	assert.False(t, killed)
	oom.trigger(name)
	killed, err = manager.OOMKilled(name)
	require.NoError(t, err)
	assert.True(t, killed)
}

func TestRecycleOnlyReturnsActiveOwnedCgroups(t *testing.T) {
	oom := newFakeOOMWatcher()
	ops := &fakeCgroupOps{oom: oom}
	manager := &CgroupManager{
		db: store.NewMockStore(), max: 1,
		rootName:  "/sandbox",
		cacheSize: 1,
		usingID:   cmap.New[Lease](),
		idleID:    util.New(""),
		cgroups:   cmap.New[struct{}](),
		gcQueue:   util.New(""),
		gcWake:    make(chan struct{}, 1),
		ops:       ops,
		oom:       oom,
		total:     1,
	}
	name := "/sandbox/lease"
	manager.cgroups.Set(name, struct{}{})
	manager.usingID.Set(name, Lease{OwnerID: "sbox-legacy"})
	require.NoError(t, oom.Add(name))

	require.NoError(t, manager.RecycleLease("/sandbox/not-active", Lease{}))
	assert.Empty(t, manager.idleID.List())

	require.NoError(t, manager.RecycleLease(name, Lease{OwnerID: "sbox-legacy"}))
	assert.Equal(t, []string{name}, manager.idleID.List())
	assert.Equal(t, []string{"kill", "reset"}, ops.calls)
	assert.Equal(t, []string{"add:" + name, "reset:" + name}, oom.calls)

	require.NoError(t, manager.RecycleLease(name, Lease{OwnerID: "sbox-legacy"}))
	assert.Equal(t, []string{name}, manager.idleID.List(), "duplicate recycle must not duplicate a cache entry")
}

func TestRecycleDestroysCgroupWhenCleanupFails(t *testing.T) {
	name := "/sandbox/lease"
	oom := newFakeOOMWatcher()
	ops := &fakeCgroupOps{oom: oom, killErr: assert.AnError}
	manager := &CgroupManager{
		db: store.NewMockStore(), max: 1,
		rootName:  "/sandbox",
		cacheSize: 1,
		usingID:   cmap.New[Lease](),
		idleID:    util.New(""),
		cgroups:   cmap.New[struct{}](),
		gcQueue:   util.New(""),
		gcWake:    make(chan struct{}, 1),
		ops:       ops,
		oom:       oom,
		total:     1,
	}
	manager.cgroups.Set(name, struct{}{})
	manager.usingID.Set(name, Lease{OwnerID: "sbox-legacy"})
	require.NoError(t, oom.Add(name))

	require.NoError(t, manager.RecycleLease(name, Lease{OwnerID: "sbox-legacy"}))
	assert.Empty(t, manager.idleID.List())
	assert.False(t, manager.cgroups.Has(name))
	assert.Equal(t, []string{name}, manager.gcQueue.List())
	assert.Zero(t, manager.total)
	assert.Equal(t, []string{"kill"}, ops.calls)
	assert.Equal(t, []string{"add:" + name, "remove:" + name}, oom.calls)
}

func TestRecycleDestroysCleanCgroupWhenCacheIsFull(t *testing.T) {
	name := "/sandbox/lease"
	oom := newFakeOOMWatcher()
	ops := &fakeCgroupOps{oom: oom}
	manager := &CgroupManager{
		db: store.NewMockStore(), max: 1,
		rootName:  "/sandbox",
		cacheSize: 0,
		usingID:   cmap.New[Lease](),
		idleID:    util.New(""),
		cgroups:   cmap.New[struct{}](),
		gcQueue:   util.New(""),
		gcWake:    make(chan struct{}, 1),
		ops:       ops,
		oom:       oom,
		total:     1,
	}
	manager.cgroups.Set(name, struct{}{})
	manager.usingID.Set(name, Lease{OwnerID: "sbox-legacy"})
	require.NoError(t, oom.Add(name))

	require.NoError(t, manager.RecycleLease(name, Lease{OwnerID: "sbox-legacy"}))
	assert.Empty(t, manager.idleID.List())
	assert.Equal(t, []string{name}, manager.gcQueue.List())
	assert.Zero(t, manager.total)
	assert.Equal(t, []string{"kill", "reset"}, ops.calls)
	assert.Equal(
		t,
		[]string{"add:" + name, "reset:" + name, "remove:" + name},
		oom.calls,
	)
}

func TestDoCreateCarriesPidsLimitIntoOps(t *testing.T) {
	ops := &fakeCgroupOps{}
	oom := newFakeOOMWatcher()
	manager := &CgroupManager{
		pidsMax:   4096,
		cgroups:   cmap.New[struct{}](),
		generator: util.NewFixedLengthIDGenerator(12, nil, util.PrefixID("/sandbox/")),
		ops:       ops,
		oom:       oom,
	}

	manager.rootName = "/sandbox"
	id, err := manager.build(context.Background(), &AllocationStats{})
	require.NoError(t, err)
	assert.NotEmpty(t, id)
	assert.Equal(t, []string{"create"}, ops.calls)
	assert.Contains(t, oom.calls, "add:"+id)
	if assert.NotNil(t, ops.createdResources) &&
		assert.NotNil(t, ops.createdResources.Pids) {
		assert.Equal(t, int64(4096), ops.createdResources.Pids.Limit)
	}
}

func TestCgroupResourcesDefaultsToUnlimitedPids(t *testing.T) {
	ops := &fakeCgroupOps{}
	_, err := ops.createFresh("/sandbox", "/sandbox/a", 0)
	require.NoError(t, err)
	assert.Nil(t, ops.createdResources.Pids)
}

func TestV2ResetAndStats(t *testing.T) {
	mountpoint := t.TempDir()
	name := "/sandbox/lease"
	groupPath := filepath.Join(mountpoint, name)
	require.NoError(t, os.MkdirAll(groupPath, 0755))

	writeTestFile(t, filepath.Join(groupPath, "cpu.weight"), "39")
	writeTestFile(t, filepath.Join(groupPath, "cpu.max"), "50000 100000")
	writeTestFile(t, filepath.Join(groupPath, "memory.max"), "268435456")
	writeTestFile(t, filepath.Join(groupPath, "memory.swap.max"), "268435456")
	writeTestFile(t, filepath.Join(groupPath, "pids.max"), "1024")
	writeTestFile(t, filepath.Join(groupPath, "cpuset.cpus"), "0")
	writeTestFile(t, filepath.Join(groupPath, "cpuset.mems"), "0")

	ops := &cgroupV2{mountpoint: mountpoint}
	require.NoError(t, ops.reset(name))
	assertFileContents(t, filepath.Join(groupPath, "cpu.weight"), "100")
	assertFileContents(t, filepath.Join(groupPath, "cpu.max"), "max 100000")
	assertFileContents(t, filepath.Join(groupPath, "memory.max"), "max")
	assertFileContents(t, filepath.Join(groupPath, "memory.swap.max"), "268435456")
	assertFileContents(t, filepath.Join(groupPath, "pids.max"), "1024")
	assertFileContents(t, filepath.Join(groupPath, "cpuset.cpus"), "0")
	assertFileContents(t, filepath.Join(groupPath, "cpuset.mems"), "0")

	writeTestFile(t, filepath.Join(groupPath, "cgroup.controllers"), "cpu memory")
	writeTestFile(t, filepath.Join(groupPath, "cpu.stat"), "usage_usec 123\nuser_usec 80\nsystem_usec 43\n")
	writeTestFile(t, filepath.Join(groupPath, "memory.stat"), "anon 100\n")
	writeTestFile(t, filepath.Join(groupPath, "memory.current"), "4096")
	writeTestFile(t, filepath.Join(groupPath, "memory.max"), "8192")
	writeTestFile(t, filepath.Join(groupPath, "memory.peak"), "6144")
	writeTestFile(t, filepath.Join(groupPath, "memory.swap.current"), "0")
	writeTestFile(t, filepath.Join(groupPath, "memory.swap.max"), "max")
	writeTestFile(t, filepath.Join(groupPath, "memory.events"), "oom_kill 0\n")

	stats, err := ops.stat(name)
	require.NoError(t, err)
	assert.Equal(t, uint64(123000), stats.CPUUsageNanos)
	assert.Equal(t, uint64(80000), stats.CPUUserNanos)
	assert.Equal(t, uint64(43000), stats.CPUKernelNanos)
	assert.Equal(t, uint64(4096), stats.MemoryUsageBytes)
	assert.Equal(t, uint64(8192), stats.MemoryLimitBytes)
	assert.Equal(t, uint64(6144), stats.MemoryMaxUsageBytes)
}

func TestV2RootStatsWithoutMemoryControllerFiles(t *testing.T) {
	mountpoint := t.TempDir()
	writeTestFile(t, filepath.Join(mountpoint, "cgroup.controllers"), "cpu memory")
	writeTestFile(t, filepath.Join(mountpoint, "cpu.stat"), "usage_usec 123\nuser_usec 80\nsystem_usec 43\n")
	// The real unified hierarchy root has no memory.current or memory.max.
	mgr := &CgroupManager{ops: &cgroupV2{mountpoint: mountpoint}}
	stats, err := mgr.Stats("/")
	require.NoError(t, err)
	assert.Equal(t, uint64(123000), stats.CPUUsageNanos)
	assert.Equal(t, uint64(80000), stats.CPUUserNanos)
	assert.Equal(t, uint64(43000), stats.CPUKernelNanos)
	assert.Zero(t, stats.MemoryUsageBytes)
	assert.Zero(t, stats.MemoryLimitBytes)
	assert.Zero(t, stats.MemoryMaxUsageBytes)
}

func TestV2StatPropagatesMemoryCurrentReadError(t *testing.T) {
	// The containerd/cgroups library reads memory.current through a helper
	// that swallows errors and reports 0; sandboxd reads it directly so an
	// unreadable control file surfaces as an error instead of an idle-looking
	// sandbox. Capacity accounting fails closed.
	mountpoint := t.TempDir()
	name := "/sandbox/lease"
	groupPath := filepath.Join(mountpoint, name)
	require.NoError(t, os.MkdirAll(groupPath, 0755))
	writeTestFile(t, filepath.Join(groupPath, "cgroup.controllers"), "cpu memory")
	writeTestFile(t, filepath.Join(groupPath, "cpu.stat"), "usage_usec 0\n")
	writeTestFile(t, filepath.Join(groupPath, "memory.stat"), "anon 0\n")
	writeTestFile(t, filepath.Join(groupPath, "memory.max"), "8192")
	// memory.current intentionally absent.

	ops := &cgroupV2{mountpoint: mountpoint}
	_, err := ops.stat(name)
	require.Error(t, err,
		"missing memory.current must fail the stat, not read as usage 0")
	assert.Contains(t, err.Error(), "memory.current")
}

func TestReadCgroupUintFileZeroAndMaxAndGarbage(t *testing.T) {
	// The error-propagating reader backs capacity accounting: a genuine
	// zero, the "max" sentinel, and unparsable content must be told apart,
	// with only the last two producing errors (a real zero is healthy data).
	dir := t.TempDir()

	zeroFile := filepath.Join(dir, "zero")
	writeTestFile(t, zeroFile, "0")
	value, err := readCgroupUintFile(zeroFile)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), value, "a genuine zero must be data, not an error")

	maxFile := filepath.Join(dir, "max")
	writeTestFile(t, maxFile, "max")
	value, err = readCgroupUintFile(maxFile)
	require.NoError(t, err)
	assert.Equal(t, ^uint64(0), value)

	garbageFile := filepath.Join(dir, "garbage")
	writeTestFile(t, garbageFile, "not-a-number")
	_, err = readCgroupUintFile(garbageFile)
	require.Error(t, err, "unparsable content must surface as an error")

	missingFile := filepath.Join(dir, "missing")
	_, err = readCgroupUintFile(missingFile)
	require.Error(t, err, "an unreadable file must surface as an error")
}

func TestSiblingMemoryUsageMissingPresentAndError(t *testing.T) {
	// The sibling rollup backs the sandbox_mem_usage observation: an absent
	// sibling (runtime checkpoint cgroup comes and goes) reads as zero, a
	// present one reports its usage, and only genuine failures beyond
	// "not there" propagate.
	mountpoint := t.TempDir()
	mgr := &CgroupManager{ops: &cgroupV2{mountpoint: mountpoint}}

	// Absent sibling: zero, no error — absence means nothing to charge.
	usage, err := mgr.SiblingMemoryUsage("/sandboxd-firecracker-checkpoint")
	require.NoError(t, err)
	assert.Zero(t, usage)

	// Empty path short-circuits to zero without touching the filesystem.
	usage, err = mgr.SiblingMemoryUsage("")
	require.NoError(t, err)
	assert.Zero(t, usage)

	// Present sibling: usage read from memory.current.
	sibling := filepath.Join(mountpoint, "/sandboxd-firecracker-checkpoint")
	require.NoError(t, os.MkdirAll(sibling, 0755))
	writeTestFile(t, filepath.Join(sibling, "cgroup.controllers"), "memory")
	writeTestFile(t, filepath.Join(sibling, "memory.stat"), "anon 0\n")
	writeTestFile(t, filepath.Join(sibling, "memory.current"), "1048576")
	usage, err = mgr.SiblingMemoryUsage("/sandboxd-firecracker-checkpoint")
	require.NoError(t, err)
	assert.Equal(t, uint64(1<<20), usage)

	require.NoError(t, os.Remove(filepath.Join(sibling, "memory.current")))
	_, err = mgr.SiblingMemoryUsage("/sandboxd-firecracker-checkpoint")
	require.ErrorIs(t, err, os.ErrNotExist, "an existing group must expose memory.current")

	writeTestFile(t, filepath.Join(sibling, "memory.current"), "max")
	_, err = mgr.SiblingMemoryUsage("/sandboxd-firecracker-checkpoint")
	require.ErrorContains(t, err, "usage cannot be unlimited")

	// Present sibling with an unreadable memory.current: a genuine read
	// failure (content garbage here — permission denial behaves the same)
	// must propagate as an error, never collapse to "nothing to charge":
	// only "not there" reads as zero.
	writeTestFile(t, filepath.Join(sibling, "memory.current"), "not-a-number")
	_, err = mgr.SiblingMemoryUsage("/sandboxd-firecracker-checkpoint")
	require.Error(t, err,
		"a corrupt sibling memory.current must surface as an error, not zero")
	assert.Contains(t, err.Error(), "memory.current")
}

func TestSiblingMemoryUsageDoesNotDoubleCountOwnedRoot(t *testing.T) {
	mountpoint := t.TempDir()
	manager := &CgroupManager{ops: &cgroupV2{mountpoint: mountpoint}, rootName: "/tenant/sandbox"}
	for _, group := range []string{"/tenant", "/tenant/sandbox", "/tenant/sandbox/checkpoint", "/tenant/sandbox-checkpoint"} {
		dir := filepath.Join(mountpoint, group)
		require.NoError(t, os.MkdirAll(dir, 0755))
		writeTestFile(t, filepath.Join(dir, "memory.current"), "1048576")
	}

	for _, accounted := range []string{"/tenant/sandbox", "/tenant/sandbox/checkpoint"} {
		usage, err := manager.SiblingMemoryUsage(accounted)
		require.NoError(t, err)
		require.Zero(t, usage)
	}
	_, err := manager.SiblingMemoryUsage("/tenant")
	require.ErrorContains(t, err, "contains owned root")

	usage, err := manager.SiblingMemoryUsage("/tenant/sandbox-checkpoint")
	require.NoError(t, err)
	require.Equal(t, uint64(1<<20), usage)
}

func TestV2OOMWatcherUsesCgroupBaseline(t *testing.T) {
	mountpoint := t.TempDir()
	name := "/sandbox/lease"
	groupPath := filepath.Join(mountpoint, name)
	require.NoError(t, os.MkdirAll(groupPath, 0755))
	memoryEvents := filepath.Join(groupPath, "memory.events")
	writeTestFile(t, memoryEvents, "low 0\nhigh 0\nmax 3\noom 3\noom_kill 3\n")
	writeTestFile(t, filepath.Join(groupPath, "cgroup.events"), "populated 0\n")

	watcher, err := newV2OOMWatcher(mountpoint)
	require.NoError(t, err)
	defer watcher.Close()
	require.NoError(t, watcher.Add(name))
	writeTestFile(t, filepath.Join(groupPath, "cgroup.events"), "populated 0\n")
	killed, err := watcher.OOMKilled(name)
	require.NoError(t, err)
	assert.False(t, killed, "historical oom_kill count must not fire")

	watcher.eventsMu.Lock()
	writeTestFile(t, memoryEvents, "low 0\nhigh 0\nmax 4\noom 4\noom_kill 4\n")
	watcher.eventsMu.Unlock()
	killed, err = watcher.OOMKilled(name)
	require.NoError(t, err)
	assert.True(t, killed)

	require.NoError(t, watcher.Reset(name))
	writeTestFile(t, filepath.Join(groupPath, "cgroup.events"), "populated 0\n")
	killed, err = watcher.OOMKilled(name)
	require.NoError(t, err)
	assert.False(t, killed)
	watcher.Remove(name)
	_, err = watcher.OOMKilled(name)
	assert.Error(t, err)
}

func TestV2OOMEventAndStaleLease(t *testing.T) {
	mountpoint := t.TempDir()
	name := "/sandbox/lease"
	group := filepath.Join(mountpoint, name)
	require.NoError(t, os.MkdirAll(group, 0755))
	writeTestFile(t, filepath.Join(group, "memory.events"), "oom_kill 0\n")
	writeTestFile(t, filepath.Join(group, "cgroup.events"), "populated 1\n")
	w, err := newV2OOMWatcher(mountpoint)
	require.NoError(t, err)
	defer w.Close()
	require.NoError(t, w.Add(name))
	event, err := w.OOMEvent(name)
	require.NoError(t, err)
	writeTestFile(t, filepath.Join(group, "memory.events"), "oom_kill 1\n")
	select {
	case <-event:
	case <-time.After(time.Second):
		t.Fatal("OOM event waited for empty cgroup")
	}
	calls := 0
	require.NoError(t, w.killOnOOM(name, event, func() error { calls++; return nil }))
	require.NoError(t, w.Reset(name))
	fresh, err := w.OOMEvent(name)
	require.NoError(t, err)
	assert.NotEqual(t, event, fresh)
	assert.Error(t, w.killOnOOM(name, event, func() error { calls++; return nil }))
	assert.Equal(t, 1, calls, "old monitor must not kill reused cgroup")
	select {
	case <-fresh:
		t.Fatal("new lease inherited old OOM")
	default:
	}
}

func TestV2OOMWatcherWaitsForFinalMemoryEvent(t *testing.T) {
	mountpoint := t.TempDir()
	name := "/sandbox/lease"
	groupPath := filepath.Join(mountpoint, name)
	require.NoError(t, os.MkdirAll(groupPath, 0755))
	memoryEvents := filepath.Join(groupPath, "memory.events")
	writeTestFile(t, memoryEvents, "oom_kill 0\n")
	writeTestFile(t, filepath.Join(groupPath, "cgroup.events"), "populated 1\n")

	watcher, err := newV2OOMWatcher(mountpoint)
	require.NoError(t, err)
	defer watcher.Close()
	require.NoError(t, watcher.Add(name))

	writeDone := make(chan error, 1)
	go func() {
		time.Sleep(20 * time.Millisecond)
		writeDone <- os.WriteFile(memoryEvents, []byte("oom_kill 1\n"), 0644)
	}()
	killed, err := watcher.OOMKilled(name)
	require.NoError(t, <-writeDone)
	require.NoError(t, err)
	assert.True(t, killed)
}

func TestV1OOMWatcherMultiplexesEventFDs(t *testing.T) {
	watcher, err := newV1OOMWatcher()
	require.NoError(t, err)
	defer watcher.Close()

	for _, name := range []string{"/sandbox/a", "/sandbox/b"} {
		fd, fdErr := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
		require.NoError(t, fdErr)
		require.NoError(t, watcher.addFD(name, fd))
	}

	wakeEventFD(watcher.byName["/sandbox/b"].fd)
	require.Eventually(t, func() bool {
		killed, getErr := watcher.OOMKilled("/sandbox/b")
		return getErr == nil && killed
	}, 2*time.Second, 10*time.Millisecond)
	killed, err := watcher.OOMKilled("/sandbox/a")
	require.NoError(t, err)
	assert.False(t, killed)

	require.NoError(t, watcher.Reset("/sandbox/b"))
	killed, err = watcher.OOMKilled("/sandbox/b")
	require.NoError(t, err)
	assert.False(t, killed)
	watcher.Remove("/sandbox/b")
	_, err = watcher.OOMKilled("/sandbox/b")
	assert.Error(t, err)
}

func TestV1OOMEventAndStaleLease(t *testing.T) {
	w, err := newV1OOMWatcher()
	require.NoError(t, err)
	defer w.Close()
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	require.NoError(t, err)
	const name = "/sandbox/lease"
	require.NoError(t, w.addFD(name, fd))
	event, err := w.OOMEvent(name)
	require.NoError(t, err)
	wakeEventFD(fd)
	select {
	case <-event:
	case <-time.After(time.Second):
		t.Fatal("v1 OOM event was not delivered")
	}
	require.NoError(t, w.Reset(name))
	err = w.killOnOOM(name, event, func() error { t.Fatal("old v1 lease was killed"); return nil })
	require.ErrorIs(t, err, ErrStaleOOMLease)
}

func TestV1OOMKilledDrainsPendingEventFD(t *testing.T) {
	const name = "/sandbox/lease"
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	require.NoError(t, err)
	defer unix.Close(fd)

	entry := &v1OOMEntry{name: name, fd: fd}
	watcher := &v1OOMWatcher{
		byName: map[string]*v1OOMEntry{name: entry},
	}
	wakeEventFD(fd)

	killed, err := watcher.OOMKilled(name)
	require.NoError(t, err)
	assert.True(t, killed)

	killed, err = watcher.OOMKilled(name)
	require.NoError(t, err)
	assert.True(t, killed, "OOM flag must remain set after the eventfd is drained")
}

func TestNewCgroupManagerRejectsNegativePidsMax(t *testing.T) {
	_, err := NewCgroupManager(nil, config.ResourceConfig{PidsMax: -1}, 1)
	assert.EqualError(t, err, "pids_max must be non-negative")
}

func writeTestFile(t *testing.T, name, contents string) {
	t.Helper()
	require.NoError(t, os.WriteFile(name, []byte(contents), 0644))
}

func assertFileContents(t *testing.T, name, expected string) {
	t.Helper()
	data, err := os.ReadFile(name)
	require.NoError(t, err)
	assert.Equal(t, expected, string(data))
}

// saveStateStore overrides only raw writes while reusing the existing store.
type saveStateStore struct {
	store.DbStore
	write func(string, []byte) error
}

func (s *saveStateStore) StoreRaw(key string, value []byte) error { return s.write(key, value) }

func requireSavedCgroupIDs(t *testing.T, db store.DbStore, ids ...string) {
	t.Helper()
	data, err := db.LoadRaw(config.CgroupBucket)
	require.NoError(t, err)
	var saved storedCgroupIDs
	require.NoError(t, json.Unmarshal(data, &saved))
	require.ElementsMatch(t, ids, saved.Items)
}

func TestSaveStatePreservesActiveLeasesWithoutStopping(t *testing.T) {
	db := store.NewMockStore()
	ops, watcher := &fakeCgroupOps{}, newFakeOOMWatcher()
	c := &CgroupManager{
		db: db, usingID: cmap.New[Lease](), ops: ops, oom: watcher,
		stopCh: make(chan struct{}),
	}
	c.usingID.Set("/sandbox/live", Lease{})
	c.storeDirty.Store(true)
	require.NoError(t, c.SaveState())
	requireSavedCgroupIDs(t, db, "/sandbox/live")
	assert.True(t, c.usingID.Has("/sandbox/live"))
	assert.True(t, c.storeDirty.Load(), "saving must not consume a concurrent dirty mark")
	assert.False(t, c.stopped.Load())
	assert.Empty(t, ops.calls, "saving must not kill, reset or delete a cgroup")
	assert.False(t, watcher.closed)
	select {
	case <-c.stopCh:
		t.Fatal("saving must not stop manager workers")
	default:
	}
}

func TestSaveStateWriteFailureRemainsRetryable(t *testing.T) {
	db := store.NewMockStore()
	wantErr := errors.New("write unavailable")
	failing := &saveStateStore{DbStore: db, write: func(string, []byte) error { return wantErr }}
	c := &CgroupManager{db: failing, usingID: cmap.New[Lease]()}
	c.usingID.Set("/sandbox/live", Lease{})
	require.ErrorIs(t, c.SaveState(), wantErr)
	assert.True(t, c.storeDirty.Load(), "periodic persistence must retry a failed explicit save")
	assert.True(t, c.usingID.Has("/sandbox/live"))
	failing.write = db.StoreRaw
	require.NoError(t, c.SaveState())
	requireSavedCgroupIDs(t, db, "/sandbox/live")
}

func TestSaveStateWaitsForOlderSnapshotBeforeSavingNewLease(t *testing.T) {
	db := store.NewMockStore()
	oldStarted, releaseOld := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseOld) }) }
	t.Cleanup(release)
	var writes atomic.Int32
	blocking := &saveStateStore{DbStore: db, write: func(key string, data []byte) error {
		if writes.Add(1) == 1 {
			close(oldStarted)
			<-releaseOld
		}
		return db.StoreRaw(key, data)
	}}
	c := &CgroupManager{db: blocking, usingID: cmap.New[Lease]()}
	c.usingID.Set("/sandbox/old", Lease{})
	oldDone := make(chan error, 1)
	go func() { oldDone <- c.store() }() // a periodic save with an old snapshot
	select {
	case <-oldStarted:
	case <-time.After(time.Second):
		t.Fatal("old save did not reach the store")
	}
	c.usingID.Set("/sandbox/new", Lease{})
	c.storeDirty.Store(true)
	var saveErr error
	saved := make(chan struct{})
	go func() { saveErr = c.SaveState(); close(saved) }()
	select {
	case <-saved:
		t.Error("new save returned while an older snapshot could still overwrite it")
	case <-time.After(20 * time.Millisecond):
	}
	release()
	select {
	case err := <-oldDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("old save did not finish")
	}
	select {
	case <-saved:
		require.NoError(t, saveErr)
	case <-time.After(time.Second):
		t.Fatal("new save did not finish")
	}
	requireSavedCgroupIDs(t, db, "/sandbox/old", "/sandbox/new")
	assert.True(t, c.storeDirty.Load())
}

// The server integration case drives real Delete and cgroup v2. This
// unprivileged counterpart also detects transient resets hidden by a
// subsequent Prepare, and covers a new checkout by the same sandbox ID.
func TestPartialDeleteRetryCannotDrainNewCheckout(t *testing.T) {
	const name = "/sandbox/shared"
	for _, owner := range []string{"sbox-b", "sbox-a"} {
		t.Run(owner, func(t *testing.T) {
			oom := newFakeOOMWatcher()
			ops := &fakeCgroupOps{oom: oom}
			c := &CgroupManager{db: store.NewMockStore(), rootName: "/sandbox", max: 1, total: 1, cacheSize: 1, usingID: cmap.New[Lease](), idleID: util.New(""), cgroups: cmap.New[struct{}](), ops: ops, oom: oom}
			c.cgroups.Set(name, struct{}{})
			c.idleID.Push(name)
			require.NoError(t, oom.Add(name))
			path, a, err := c.AllocateFor("sbox-a")
			require.NoError(t, err)
			require.NoError(t, c.RecycleLease(path, a))
			retry := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				<-retry
				done <- errors.Join(c.KillLease(path, a), c.RecycleLease(path, a))
			}()
			other, b, err := c.AllocateFor(owner)
			require.NoError(t, err)
			require.Equal(t, path, other)
			require.Greater(t, b.Serial, a.Serial)
			require.NoError(t, c.Prepare(path, &runtime.LinuxSandboxResources{MemoryLimitInBytes: 137 << 20}))
			oom.trigger(path)
			close(retry)
			require.NoError(t, <-done)
			require.NoError(t, c.RecycleLease(path, Lease{OwnerID: owner}))
			current, ok := c.usingID.Get(path)
			require.True(t, ok)
			require.Equal(t, b, current)
			require.Empty(t, c.idleID.List())
			require.Equal(t, []string{"kill", "reset", "update"}, ops.calls)
			require.Equal(t, []string{"add:" + name, "reset:" + name}, oom.calls)
			killed, err := c.OOMKilled(name)
			require.NoError(t, err)
			require.True(t, killed)
			require.NoError(t, c.RecycleLease(path, b))
			require.NoError(t, c.RecycleLease(path, b))
			require.False(t, c.usingID.Has(path))
			require.Equal(t, []string{name}, c.idleID.List())
			require.Equal(t, []string{"kill", "reset", "update", "kill", "reset"}, ops.calls)
		})
	}
}
