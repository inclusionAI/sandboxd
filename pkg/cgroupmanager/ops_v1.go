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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inclusionAI/sandboxd/config"

	"github.com/containerd/cgroups/v3"
	cg "github.com/containerd/cgroups/v3/cgroup1"
	"github.com/opencontainers/runtime-spec/specs-go"
)

const (
	defaultV1CPUShares  = uint64(1024)
	defaultV1CPUQuota   = int64(-1)
	defaultV1MemoryMax  = int64(-1)
	unlimitedPidsString = "max"
)

type cgroupV1 struct {
	detectedMode cgroups.CGMode
}

func (o *cgroupV1) mode() cgroups.CGMode {
	if o.detectedMode == cgroups.Hybrid {
		return cgroups.Hybrid
	}
	return cgroups.Legacy
}

func (*cgroupV1) prepareRoot(root string, _ int64) error {
	return prepareV1MemoryRoot(filepath.Join(cgroupMountpoint, "memory"), root)
}

func (*cgroupV1) list(root string) ([]string, error) {
	subs, err := cg.Default()
	if err != nil {
		return nil, err
	}
	return listV1Children(root, subs)
}

// Partial creates and deletes can leave a name in any enabled hierarchy.
// Use the same inode-based alias detection as deletion for co-mounts.
func listV1Children(root string, subs []cg.Subsystem) ([]string, error) {
	distinct, err := v1DeleteSubsystems(root, subs)
	if err != nil || len(distinct) == 0 {
		return nil, err
	}
	roots, err := v1Paths(root, distinct)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var result []string
	for _, path := range roots {
		dirs, err := os.ReadDir(path)
		if err != nil {
			return nil, err
		}
		for _, dir := range dirs {
			if dir.IsDir() && !seen[dir.Name()] {
				seen[dir.Name()] = true
				result = append(result, filepath.Join(root, dir.Name()))
			}
		}
	}
	slices.Sort(result)
	return result, nil
}

func v1Paths(name string, subsystems []cg.Subsystem) ([]string, error) {
	var paths []string
	for _, sub := range subsystems {
		if pather, ok := sub.(interface{ Path(string) string }); ok {
			paths = append(paths, pather.Path(name))
		}
	}
	if len(paths) == 0 {
		return nil, errOwnership
	}
	return paths, nil
}

// Check every hierarchy, including aliases, before cg.New can accept
// an existing path. The daemon is the sole writer under these roots.
func (o *cgroupV1) createFresh(root, name string, pids int64) (bool, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name || !belongsToRoot(name, root) || root == "/" {
		return false, errOwnership
	}
	subs, err := cg.Default()
	if err != nil {
		return false, err
	}
	paths, err := v1Paths(name, subs)
	if err != nil {
		return false, err
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return false, fmt.Errorf("%w: %s: %v", errOwnership, path, err)
		}
	}
	r := &specs.LinuxResources{}
	if pids > 0 {
		r.Pids = &specs.LinuxPids{Limit: pids}
	}
	_, err = cg.New(cg.StaticPath(name), r, cg.WithHiearchy(func() ([]cg.Subsystem, error) { return subs, nil }))
	return true, err
}

func (*cgroupV1) verifyHierarchy(name string) error {
	subs, err := cg.Default()
	if err != nil {
		return err
	}
	return verifyV1Child(name, subs, false)
}

func (*cgroupV1) verifyEmpty(name string) error {
	subs, err := cg.Default()
	if err != nil {
		return err
	}
	return verifyV1Child(name, subs, true)
}

func verifyV1Child(name string, subs []cg.Subsystem, empty bool) error {
	paths, err := v1Paths(name, subs)
	if err != nil {
		return err
	}
	for _, dir := range paths {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: %s is not a directory", errOwnership, dir)
		}
		if !empty {
			continue
		}
		tasks, err := os.ReadFile(filepath.Join(dir, "tasks"))
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(tasks)) != "" {
			return fmt.Errorf("%s has tasks", dir)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				return fmt.Errorf("%s has descendants", dir)
			}
		}
	}
	return nil
}

func (*cgroupV1) reset(name string) error {
	shares := defaultV1CPUShares
	period := config.DefaultCPUPeriodMicros
	quota := defaultV1CPUQuota
	memoryLimit := defaultV1MemoryMax
	resources := &specs.LinuxResources{
		CPU: &specs.LinuxCPU{
			Shares: &shares,
			Period: &period,
			Quota:  &quota,
		},
		Memory: &specs.LinuxMemory{Limit: &memoryLimit},
	}
	group, err := cg.Load(cg.StaticPath(name), cg.WithHiearchy(cg.Default))
	if err != nil {
		return err
	}
	return group.Update(resources)
}

func (*cgroupV1) setPidsLimit(name string, limit int64) error {
	pidsPath := filepath.Join(cgroupMountpoint, "pids", name, "pids.max")
	if _, err := os.Stat(pidsPath); err != nil {
		if os.IsNotExist(err) && limit == 0 {
			return nil
		}
		return err
	}
	value := unlimitedPidsString
	if limit > 0 {
		value = strconv.FormatInt(limit, 10)
	}
	if err := os.WriteFile(pidsPath, []byte(value), 0644); err != nil {
		return fmt.Errorf("set pids.max for cgroup %s: %w", name, err)
	}
	return nil
}

func (*cgroupV1) update(name string, resources *specs.LinuxResources) error {
	group, err := cg.Load(cg.StaticPath(name), cg.WithHiearchy(cg.Default))
	if err != nil {
		return err
	}
	return group.Update(resources)
}

func (*cgroupV1) stat(name string) (Stats, error) {
	group, err := cg.Load(cg.StaticPath(name), cg.WithHiearchy(cg.Default))
	if err != nil {
		return Stats{}, err
	}
	metrics, err := group.Stat()
	if err != nil {
		return Stats{}, err
	}
	result := Stats{}
	if metrics.CPU != nil && metrics.CPU.Usage != nil {
		result.CPUUsageNanos = metrics.CPU.Usage.Total
		result.CPUUserNanos = metrics.CPU.Usage.User
		result.CPUKernelNanos = metrics.CPU.Usage.Kernel
	}
	if metrics.Memory != nil && metrics.Memory.Usage != nil {
		result.MemoryUsageBytes = metrics.Memory.Usage.Usage
		result.MemoryLimitBytes = metrics.Memory.Usage.Limit
		result.MemoryMaxUsageBytes = metrics.Memory.Usage.Max
	}
	return result, nil
}

func (o *cgroupV1) statRoot(name string) (Stats, error) {
	usage, err := readV1RootMemoryUsage(filepath.Join(cgroupMountpoint, "memory", name))
	if err != nil {
		return Stats{}, err
	}
	stats, err := o.stat(name)
	if err != nil {
		return Stats{}, err
	}
	// cg.Load can skip an unavailable controller. The aggregate must come
	// from a strict memory read, never an absent Memory metric's zero value.
	stats.MemoryUsageBytes = usage
	return stats, nil
}

func (*cgroupV1) newOOMWatcher() (oomWatcher, error) {
	return newV1OOMWatcher()
}

func (*cgroupV1) kill(name string) error {
	group, err := cg.Load(cg.StaticPath(name), cg.WithHiearchy(cg.Default))
	if err != nil {
		return err
	}
	processes, err := group.Processes(cg.Memory, true)
	if err != nil {
		return err
	}
	pids := make([]uint64, 0, len(processes))
	for _, process := range processes {
		pids = append(pids, uint64(process.Pid))
	}
	if err := killCgroupProcesses(pids); err != nil {
		return fmt.Errorf("drain cgroup %s: %w", name, err)
	}
	for deadline := time.Now().Add(cgroupDrainTimeout); ; {
		processes, err = group.Processes(cg.Memory, true)
		if err != nil {
			return err
		}
		if len(processes) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %d processes to leave cgroup %s", len(processes), name)
		}
		time.Sleep(cgroupDrainPoll)
	}
}

func (o *cgroupV1) rollback(name string) error { return o.delete(name) }

func (*cgroupV1) delete(name string) error {
	subsystems, err := cg.Default()
	if err != nil {
		return err
	}
	subsystems, err = v1DeleteSubsystems(name, subsystems)
	if err != nil || len(subsystems) == 0 {
		return err
	}
	// Delete checks membership and removes each registered hierarchy. Co-mounted
	// controllers are aliases of one directory: removing both makes its second
	// membership scan fail with ENOENT before the remaining controllers are
	// removed. Use one subsystem per existing directory for deletion only.
	group, err := cg.Load(cg.StaticPath(name), cg.WithHiearchy(func() ([]cg.Subsystem, error) {
		return subsystems, nil
	}))
	if err == nil {
		err = group.Delete()
	}
	if err != nil && !errors.Is(err, cg.ErrCgroupDeleted) {
		return err
	}
	// A missing controller does not prove that a partial create or a
	// co-mounted sibling disappeared. Only free the name after checking.
	for _, subsystem := range subsystems {
		if pather, ok := subsystem.(interface{ Path(string) string }); ok {
			if err := verifyDeleted(pather.Path(name)); err != nil {
				return err
			}
		}
	}
	return nil
}

func v1DeleteSubsystems(name string, subsystems []cg.Subsystem) ([]cg.Subsystem, error) {
	var result []cg.Subsystem
	var directories []os.FileInfo
	for _, subsystem := range subsystems {
		pather, ok := subsystem.(interface{ Path(string) string })
		if !ok {
			result = append(result, subsystem)
			continue
		}
		info, err := os.Stat(pather.Path(name))
		if os.IsNotExist(err) {
			// A previous partial deletion may already have removed this path.
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("stat cgroup %s controller %s: %w", name, subsystem.Name(), err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("cgroup %s controller %s is not a directory", name, subsystem.Name())
		}
		duplicate := false
		for _, previous := range directories {
			if os.SameFile(previous, info) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			directories = append(directories, info)
			result = append(result, subsystem)
		}
	}
	return result, nil
}
