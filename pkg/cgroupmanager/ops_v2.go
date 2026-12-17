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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/inclusionAI/sandboxd/config"

	"github.com/containerd/cgroups/v3"
	"github.com/containerd/cgroups/v3/cgroup2"
	"github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

const (
	defaultV2CPUWeight = "100"
	defaultV2MemoryMax = "max"
)

type cgroupV2 struct {
	mountpoint string
	prepared   os.FileInfo
	// A name stays reserved through the last GC attempt. Bind rollback
	// to the inode seen at mkdir (or initial inventory), never at dequeue.
	leaves   sync.Map // name -> v2Leaf
	unlinkat func(int, string, int) error
}

func (*cgroupV2) mode() cgroups.CGMode { return cgroups.Unified }

func (o *cgroupV2) prepareRoot(root string, pidsMax int64) error {
	required := []string{"cpu", "memory"}
	if pidsMax > 0 {
		required = append(required, "pids")
	}
	if err := o.enableControllers(root, required); err != nil {
		return err
	}
	info, err := os.Lstat(filepath.Join(o.mountpoint, root))
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errOwnership
	}
	o.prepared = info
	return nil
}

func (o *cgroupV2) enableControllers(group string, controllers []string) error {
	current := o.mountpoint
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(group), "/"), "/")
	for _, part := range append([]string{""}, parts...) {
		if part != "" {
			current = filepath.Join(current, part)
			if err := os.MkdirAll(current, 0755); err != nil {
				return fmt.Errorf("create delegated cgroup %s: %w", current, err)
			}
		}
		availableData, err := os.ReadFile(filepath.Join(current, "cgroup.controllers"))
		if err != nil {
			return fmt.Errorf("read controllers at %s: %w", current, err)
		}
		available := make(map[string]struct{})
		for controller := range strings.FieldsSeq(string(availableData)) {
			available[controller] = struct{}{}
		}
		for _, controller := range controllers {
			if _, ok := available[controller]; !ok {
				return fmt.Errorf(
					"cgroup v2 controller %q is not delegated at %s (available: %s)",
					controller,
					current,
					strings.TrimSpace(string(availableData)),
				)
			}
		}
		value := make([]string, 0, len(controllers))
		for _, controller := range controllers {
			value = append(value, "+"+controller)
		}
		if err := os.WriteFile(
			filepath.Join(current, "cgroup.subtree_control"),
			[]byte(strings.Join(value, " ")),
			0644,
		); err != nil {
			return fmt.Errorf(
				"enable cgroup v2 controllers %v at %s: %w",
				controllers,
				current,
				err,
			)
		}
	}
	return nil
}

func (o *cgroupV2) list(root string) ([]string, error) {
	groupDirs, err := os.ReadDir(filepath.Join(o.mountpoint, root))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	result := make([]string, 0, len(groupDirs))
	for _, dir := range groupDirs {
		if dir.IsDir() {
			name := filepath.Join(root, dir.Name())
			if err := o.rememberLeaf(name); err != nil {
				return nil, err
			}
			result = append(result, name)
		}
	}
	return result, nil
}

func (o *cgroupV2) create(name string, resources *specs.LinuxResources) error {
	_, err := cgroup2.NewManager(o.mountpoint, name, cgroup2.ToResources(resources))
	return err
}

// prepareRoot already enabled all required controllers. Never touch an
// ancestor or open a control with O_CREATE on the allocation path.
func (o *cgroupV2) createFresh(root, name string, pids int64) (bool, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name || !belongsToRoot(name, root) || root == "/" || o.prepared == nil {
		return false, errOwnership
	}
	parent, err := os.Lstat(filepath.Join(o.mountpoint, root))
	if err != nil || !os.SameFile(parent, o.prepared) {
		return false, fmt.Errorf("%w: delegated root %s changed", errOwnership, root)
	}
	dir := filepath.Join(o.mountpoint, name)
	if err := os.Mkdir(dir, 0755); err != nil {
		if os.IsExist(err) {
			return false, errors.Join(errOwnership, err)
		}
		return false, err
	}
	if err := o.rememberLeaf(name); err != nil {
		return true, err
	}
	for _, file := range []string{"cpu.max", "cpu.weight", "memory.max", "cgroup.procs"} {
		if _, err := os.Stat(filepath.Join(dir, file)); err != nil {
			return true, err
		}
	}
	if pids > 0 {
		path := filepath.Join(dir, "pids.max")
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return true, err
		}
		_, err = f.WriteString(strconv.FormatInt(pids, 10))
		if err = errors.Join(err, f.Close()); err != nil {
			return true, err
		}
		limit, err := readCgroupUintFile(path)
		if err != nil || limit != uint64(pids) {
			return true, fmt.Errorf("verify %s: got %d, want %d: %v", path, limit, pids, err)
		}
	}
	return true, nil
}

func (o *cgroupV2) verifyEmpty(name string) error {
	dir := filepath.Join(o.mountpoint, name)
	populated, err := readCgroupPopulated(filepath.Join(dir, "cgroup.events"))
	if err != nil {
		return err
	}
	if populated {
		return fmt.Errorf("%s is populated", name)
	}
	entries, err := os.ReadDir(dir)
	return errors.Join(err, checkLeafChildren(name, entries))
}

func checkLeafChildren(name string, entries []os.DirEntry) error {
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s has unexpected child %s", errOwnership, name, entry.Name())
		}
	}
	return nil
}

func (o *cgroupV2) reset(name string) error {
	groupPath := filepath.Join(o.mountpoint, name)
	values := map[string]string{
		"cpu.weight": defaultV2CPUWeight,
		"cpu.max":    "max " + strconv.FormatUint(config.DefaultCPUPeriodMicros, 10),
		"memory.max": defaultV2MemoryMax,
	}
	for filename, value := range values {
		if err := os.WriteFile(filepath.Join(groupPath, filename), []byte(value), 0644); err != nil {
			return fmt.Errorf("reset %s for cgroup %s: %w", filename, name, err)
		}
	}
	return nil
}

func (o *cgroupV2) setPidsLimit(name string, limit int64) error {
	pidsPath := filepath.Join(o.mountpoint, name, "pids.max")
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

func (o *cgroupV2) update(name string, resources *specs.LinuxResources) error {
	if resources == nil {
		return nil
	}
	group, err := cgroup2.Load(name, cgroup2.WithMountpoint(o.mountpoint))
	if err != nil {
		return err
	}
	return group.Update(cgroup2.ToResources(resources))
}

func (o *cgroupV2) stat(name string) (Stats, error) {
	group, err := cgroup2.Load(name, cgroup2.WithMountpoint(o.mountpoint))
	if err != nil {
		return Stats{}, err
	}
	metrics, err := group.Stat()
	if err != nil {
		return Stats{}, err
	}
	result := Stats{}
	if metrics.CPU != nil {
		result.CPUUsageNanos = usecToNS(metrics.CPU.UsageUsec)
		result.CPUUserNanos = usecToNS(metrics.CPU.UserUsec)
		result.CPUKernelNanos = usecToNS(metrics.CPU.SystemUsec)
	}
	// The unified hierarchy root exposes CPU accounting but deliberately has
	// no memory.current. It is used for node CPU metrics, never sandbox memory
	// accounting. Keep memory reads strict for every non-root cgroup.
	if metrics.Memory != nil && filepath.Clean(name) != "/" {
		result.MemoryLimitBytes = metrics.Memory.UsageLimit
		// The library reads memory.current through a helper that swallows
		// read errors and reports Usage=0 (containerd/cgroups v3
		// cgroup2.getStatFileContentUint64): a missing or unreadable file
		// would silently look like a genuinely idle sandbox. Read the file
		// ourselves so callers can distinguish missing data from zero usage.
		usage, uerr := readMemoryCurrent(filepath.Join(o.mountpoint, name))
		if uerr != nil {
			return Stats{}, fmt.Errorf("read memory.current for %s: %w", name, uerr)
		}
		result.MemoryUsageBytes = usage
		result.MemoryMaxUsageBytes = readUintFile(filepath.Join(o.mountpoint, name, "memory.peak"))
		if result.MemoryMaxUsageBytes == 0 {
			result.MemoryMaxUsageBytes = result.MemoryUsageBytes
		}
	}
	return result, nil
}

func (o *cgroupV2) statRoot(name string) (Stats, error) {
	return o.stat(name)
}

func readMemoryCurrent(group string) (uint64, error) {
	usage, err := readCgroupUintFile(filepath.Join(group, "memory.current"))
	if err != nil {
		return 0, err
	}
	if usage == ^uint64(0) {
		return 0, fmt.Errorf("invalid memory.current in %s: usage cannot be unlimited", group)
	}
	return usage, nil
}

func readUintFile(filename string) uint64 {
	value, err := readCgroupUintFile(filename)
	if err != nil {
		return 0
	}
	return value
}

// readCgroupUintFile is the error-propagating form of readUintFile: callers
// charging capacity from these figures must distinguish a true zero from an
// unreadable control file instead of treating both as "idle".
func readCgroupUintFile(filename string) (uint64, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return 0, err
	}
	value := strings.TrimSpace(string(data))
	if value == "max" {
		return ^uint64(0), nil
	}
	result, perr := strconv.ParseUint(value, 10, 64)
	if perr != nil {
		return 0, fmt.Errorf("parse %q as uint from %s: %w", value, filename, perr)
	}
	return result, nil
}

func (o *cgroupV2) newOOMWatcher() (oomWatcher, error) {
	return newV2OOMWatcher(o.mountpoint)
}

func (o *cgroupV2) kill(name string) error {
	group, err := cgroup2.Load(name, cgroup2.WithMountpoint(o.mountpoint))
	if err != nil {
		return err
	}
	// Do not use cgroup.kill while supported kernels may lack Linux commit
	// 8e3599202166 ("cgroup: fix spurious SIGKILL of CLONE_INTO_CGROUP
	// children"). On affected kernels, cgroup.kill changes a persistent
	// sequence number that can cause future processes cloned into this cached
	// cgroup to be killed. Explicit signals avoid changing that sequence.
	processes, err := group.Procs(true)
	if err != nil {
		return err
	}
	if err := killCgroupProcesses(processes); err != nil {
		return fmt.Errorf("drain cgroup %s: %w", name, err)
	}

	for deadline := time.Now().Add(cgroupDrainTimeout); ; {
		processes, err = group.Procs(true)
		if err != nil {
			return err
		}
		tasks, tracksTasks, err := readV2PidsCurrent(
			filepath.Join(o.mountpoint, name, "pids.current"),
		)
		if err != nil {
			return err
		}
		if len(processes) == 0 && (!tracksTasks || tasks == 0) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf(
				"timed out waiting for cgroup %s to drain (%d processes, %d tasks)",
				name,
				len(processes),
				tasks,
			)
		}
		time.Sleep(cgroupDrainPoll)
	}
}

func readV2PidsCurrent(filename string) (uint64, bool, error) {
	data, err := os.ReadFile(filename)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("read %s: %w", filename, err)
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, true, fmt.Errorf("parse %s: %w", filename, err)
	}
	return value, true, nil
}

type v2Leaf struct {
	dev, ino uint64
}

func (o *cgroupV2) rememberLeaf(name string) error {
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(o.mountpoint, name), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errOwnership
	}
	o.leaves.Store(name, v2Leaf{st.Dev, st.Ino})
	return nil
}

// The delegated root has a single writer. Pin it through rmdir, refuse
// replacement leaves and let the kernel reject any unexpected descendants.
func (o *cgroupV2) rollback(name string) error {
	leaf, ok := o.leaves.Load(name)
	if !ok || o.prepared == nil || filepath.Clean(name) != name {
		return errOwnership
	}
	parent := filepath.Join(o.mountpoint, filepath.Dir(name))
	dir, err := os.OpenFile(parent, unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if os.IsNotExist(err) || errors.Is(err, unix.ENOTDIR) {
		return errors.Join(errOwnership, err)
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || !os.SameFile(info, o.prepared) {
		return fmt.Errorf("%w: changed parent %s", errOwnership, parent)
	}
	fd, base := int(dir.Fd()), filepath.Base(name)
	var st unix.Stat_t
	if err := unix.Fstatat(fd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if os.IsNotExist(err) {
			return errors.Join(errOwnership, err)
		}
		return fmt.Errorf("verify rollback leaf %s: %w", name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || leaf != (v2Leaf{st.Dev, st.Ino}) {
		return fmt.Errorf("%w: changed leaf %s", errOwnership, name)
	}
	unlinkat := o.unlinkat
	if unlinkat == nil {
		unlinkat = unix.Unlinkat
	}
	if err := unlinkat(fd, base, unix.AT_REMOVEDIR); err != nil {
		if errors.Is(err, unix.EBUSY) {
			// cgroupfs reports EBUSY for both live tasks and empty subgroups.
			if checkErr := checkBusyLeaf(dir, base, leaf.(v2Leaf)); checkErr != nil {
				return errors.Join(err, checkErr)
			}
		}
		if errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) || os.IsNotExist(err) {
			return errors.Join(errOwnership, err)
		}
		return err
	}
	o.leaves.Delete(name)
	return nil
}

func checkBusyLeaf(parent *os.File, base string, expected v2Leaf) error {
	fd, err := unix.Openat(int(parent.Fd()), base, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return errors.Join(errOwnership, err)
	}
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(fd), filepath.Join(parent.Name(), base))
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if expected != (v2Leaf{st.Dev, st.Ino}) {
		return errOwnership
	}
	entries, err := dir.ReadDir(-1)
	return errors.Join(err, checkLeafChildren(base, entries))
}

func (o *cgroupV2) delete(name string) error {
	group, err := cgroup2.Load(name, cgroup2.WithMountpoint(o.mountpoint))
	if err != nil {
		return err
	}
	if err := group.Delete(); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := verifyDeleted(filepath.Join(o.mountpoint, name)); err != nil {
		return err
	}
	o.leaves.Delete(name)
	return nil
}
