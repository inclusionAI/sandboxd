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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/containerd/cgroups/v3"
	"github.com/containerd/cgroups/v3/cgroup2"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
)

// SupportsWorkloadInventory reports whether the selected backend can verify
// recursive workload emptiness.
func (c *CgroupManager) SupportsWorkloadInventory() bool {
	v2, _ := c.ops.(*cgroupV2)
	return v2 != nil
}

// WorkloadsEmpty verifies that the owned cgroup v2 subtree and the optional
// runtime sibling have no processes, including processes absent from runtime
// inventories. A missing owned cgroup is never evidence of an empty node.
func (c *CgroupManager) WorkloadsEmpty(sibling string) (bool, error) {
	if !c.begin() {
		return false, errCgroupManagerStopped
	}
	defer c.opWG.Done()

	if !c.SupportsWorkloadInventory() {
		return false, fmt.Errorf("workload emptiness requires a cgroup v2 hierarchy")
	}
	v2 := c.ops.(*cgroupV2)
	root := filepath.Join(v2.mountpoint, c.rootName)
	populated, err := readCgroupPopulated(filepath.Join(root, "cgroup.events"))
	if err != nil || populated || sibling == "" {
		return err == nil && !populated, err
	}
	sibling, err = normalizeCgroupRoot(sibling)
	if err != nil {
		return false, err
	}
	dir := filepath.Join(v2.mountpoint, sibling)
	populated, err = readCgroupPopulated(filepath.Join(dir, "cgroup.events"))
	if os.IsNotExist(err) {
		// An absent sibling is expected before the first checkpoint. A
		// present sibling with unreadable or missing controls is unknown.
		if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
			return true, nil
		}
	}
	return err == nil && !populated, err
}

// Unified reports whether checkpoint writers use the separate v2 subtree.
func (c *CgroupManager) Unified() bool {
	return c.ops.mode() == cgroups.Unified
}

var ErrStaleLease = errors.New("stale cgroup lease")

// Hold the same path lock as RecycleLease until the actual control-file
// operation finishes. A prior read does not authorize a later write.
func (c *CgroupManager) lockLease(name string, expected Lease) (func(), error) {
	unlock, _ := c.leaseLocks.Acquire(context.Background(), name)
	if active, ok := c.usingID.Get(name); !ok || expected.OwnerID == "" || active != expected {
		unlock()
		return nil, fmt.Errorf("%w for %s", ErrStaleLease, name)
	}
	return unlock, nil
}

func (c *CgroupManager) ReadMemoryLimitForLease(name string, expected Lease) (int64, error) {
	if !c.begin() {
		return 0, errCgroupManagerStopped
	}
	defer c.opWG.Done()

	unlock, err := c.lockLease(name, expected)
	if err != nil {
		return 0, err
	}
	defer unlock()
	return c.readMemoryLimit(name)
}

func (c *CgroupManager) PrepareForLease(name string, expected Lease, resource *runtime.LinuxSandboxResources) error {
	if !c.begin() {
		return errCgroupManagerStopped
	}
	defer c.opWG.Done()

	unlock, err := c.lockLease(name, expected)
	if err != nil {
		return err
	}
	defer unlock()
	return c.prepare(name, resource)
}

// Prepare applies the per-sandbox controls to an allocated, already-clean
// cgroup. Cleanup and OOM state reset happen when the previous owner recycles
// the cgroup.
func (c *CgroupManager) Prepare(
	name string,
	resource *runtime.LinuxSandboxResources,
) error {
	if !c.begin() {
		return errCgroupManagerStopped
	}
	defer c.opWG.Done()

	return c.prepare(name, resource)
}

func (c *CgroupManager) prepare(
	name string,
	resource *runtime.LinuxSandboxResources,
) error {
	if active, ok := c.usingID.Get(name); !belongsToRoot(name, c.rootName) || !ok || active.OwnerID == "" {
		return fmt.Errorf("cgroup %s is not an allocated child of %s", name, c.rootName)
	}
	if err := c.ops.update(name, sandboxResources(resource)); err != nil {
		return fmt.Errorf("update cgroup %s: %w", name, err)
	}
	return nil
}

// OOMKilled reports the flag maintained by the manager-level kernel watcher.
func (c *CgroupManager) OOMKilled(name string) (bool, error) {
	if !c.begin() {
		return false, errCgroupManagerStopped
	}
	defer c.opWG.Done()

	return c.oomKilled(name)
}

func (c *CgroupManager) oomKilled(name string) (bool, error) {
	if !belongsToRoot(name, c.rootName) ||
		!c.cgroups.Has(name) ||
		!c.usingID.Has(name) {
		return false, fmt.Errorf("cgroup %s is not an active child of %s", name, c.rootName)
	}
	return c.oom.OOMKilled(name)
}

type oomLeaseWatcher interface {
	OOMEvent(string) (<-chan struct{}, error)
	killOnOOM(string, <-chan struct{}, func() error) error
}

// ErrStaleOOMLease means the notification belongs to a released/reused lease.
var ErrStaleOOMLease = errors.New("stale cgroup OOM lease")

// OOMEvent closes on the first OOM of this lease, independently of runtime
// exit. Cached cgroups receive a fresh event channel when reset.
func (c *CgroupManager) OOMEvent(name string) (<-chan struct{}, error) {
	if !c.begin() {
		return nil, errCgroupManagerStopped
	}
	defer c.opWG.Done()

	return c.oomEvent(name)
}

func (c *CgroupManager) oomEvent(name string) (<-chan struct{}, error) {
	if active, ok := c.usingID.Get(name); !belongsToRoot(name, c.rootName) || !ok || active.OwnerID == "" {
		return nil, fmt.Errorf("cgroup %s is not active", name)
	}
	w, ok := c.oom.(oomLeaseWatcher)
	if !ok {
		return nil, fmt.Errorf("cgroup OOM notifications unavailable")
	}
	return w.OOMEvent(name)
}

// KillOnOOM drains a failed sandbox while holding its OOM lease against reset.
// Delayed notifications cannot kill a reused cached cgroup.
func (c *CgroupManager) KillOnOOM(name string, event <-chan struct{}) error {
	if !c.begin() {
		return errCgroupManagerStopped
	}
	defer c.opWG.Done()

	w, ok := c.oom.(oomLeaseWatcher)
	if !ok {
		return fmt.Errorf("cgroup OOM notifications unavailable")
	}
	return w.killOnOOM(name, event, func() error { return c.killActive(name) })
}

// KillLease serializes timeout escalation with checkout consumption. It
// must never drain a successor even if the runtime timed out on a retry.
func (c *CgroupManager) KillLease(name string, expected Lease) error {
	if !c.begin() {
		return errCgroupManagerStopped
	}
	defer c.opWG.Done()

	unlock, err := c.lockLease(name, expected)
	if err != nil {
		return nil
	}
	defer unlock()
	return c.killActive(name)
}

// OOMEventFor rejects a stale bundle before it can bind a successor's event.
func (c *CgroupManager) OOMEventFor(name string, expected Lease) (<-chan struct{}, error) {
	if !c.begin() {
		return nil, errCgroupManagerStopped
	}
	defer c.opWG.Done()

	unlock, err := c.lockLease(name, expected)
	if err != nil {
		return nil, ErrStaleOOMLease
	}
	defer unlock()
	return c.oomEvent(name)
}

// killActive drains only an allocated child. It does not release the lease; runtime
// cleanup must succeed before resource accounting can be recycled.
func (c *CgroupManager) killActive(name string) error {
	if !belongsToRoot(name, c.rootName) || !c.cgroups.Has(name) || !c.usingID.Has(name) {
		return fmt.Errorf("cgroup %s is not an active child of %s", name, c.rootName)
	}
	return c.ops.kill(name)
}

// Stats loads normalized accounting for a sandbox path or the logical root
// path "/".
func (c *CgroupManager) Stats(name string) (Stats, error) {
	if !c.begin() {
		return Stats{}, errCgroupManagerStopped
	}
	defer c.opWG.Done()

	return c.stats(name)
}

func (c *CgroupManager) stats(name string) (Stats, error) {
	if name != "/" && !belongsToRoot(name, c.rootName) {
		return Stats{}, fmt.Errorf("cgroup %s is outside owned root %s", name, c.rootName)
	}
	return c.ops.stat(name)
}

// StatsRoot returns aggregate accounting for the owned root cgroup itself —
// every sandbox cgroup's parent. Stats(rootName) is rejected by the
// child-only guard above, and Stats("/") supplies node CPU accounting, not
// sandbox memory. This rollup is a usage observation, not schedulable capacity
// or host memory pressure (which uses /proc/meminfo).
// An unsupported or unreadable rollup returns an error: in particular, a v1
// root without hierarchical memory accounting cannot supply aggregate usage.
func (c *CgroupManager) StatsRoot() (Stats, error) {
	if !c.begin() {
		return Stats{}, errCgroupManagerStopped
	}
	defer c.opWG.Done()

	return c.ops.statRoot(c.rootName)
}

// SiblingMemoryUsage reports memory usage of a cgroup v2 path outside the
// manager-owned root — e.g. the transient Firecracker checkpoint subtree,
// which node-level memory accounting must not miss just because it is a
// sibling of the sandbox root. A missing path reads
// as zero: sibling bookkeeping cgroups appear and disappear with runtime
// activity, and absence simply means nothing to charge.
// The owned root already accounts for itself and its descendants. An
// ancestor's aggregate cannot be added without counting the owned root twice.
func (c *CgroupManager) SiblingMemoryUsage(path string) (uint64, error) {
	if !c.begin() {
		return 0, errCgroupManagerStopped
	}
	defer c.opWG.Done()

	v2, ok := c.ops.(*cgroupV2)
	if path == "" || !ok {
		return 0, nil
	}
	if err := cgroup2.VerifyGroupPath(path); err != nil {
		return 0, err
	}
	if c.rootName != "" && (path == c.rootName || strings.HasPrefix(path, c.rootName+"/")) {
		return 0, nil
	}
	if strings.HasPrefix(c.rootName, path+"/") {
		return 0, fmt.Errorf("cgroup %s contains owned root %s", path, c.rootName)
	}
	group := filepath.Join(v2.mountpoint, path)
	usage, err := readMemoryCurrent(group)
	// Only absence of the group is normal. A present group without a
	// usable memory controller must not be reported as idle.
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Stat(group); errors.Is(statErr, os.ErrNotExist) {
			return 0, nil
		}
	}
	return usage, err
}

// ReadMemoryLimit reports the current memory.max (cgroup v2) or
// memory.limit_in_bytes (cgroup v1) of the named cgroup in bytes.
// Callers use it to validate live kernel state against their persisted
// steady-state limit; it must not be treated as that steady-state source
// because it may include a transient expansion left by a previous process.
func (c *CgroupManager) ReadMemoryLimit(name string) (int64, error) {
	if !c.begin() {
		return 0, errCgroupManagerStopped
	}
	defer c.opWG.Done()

	return c.readMemoryLimit(name)
}

func (c *CgroupManager) readMemoryLimit(name string) (int64, error) {
	// Admission needs one live control. Collecting every controller's
	// statistics here can stall concurrent restores on unrelated accounting.
	if v2, ok := c.ops.(*cgroupV2); ok && name != "/" {
		if !belongsToRoot(name, c.rootName) || name != filepath.Clean(name) {
			return 0, fmt.Errorf("invalid cgroup %s under owned root %s", name, c.rootName)
		}
		return readMemoryMax(filepath.Join(v2.mountpoint, name, "memory.max"))
	}
	stats, err := c.stats(name)
	if err != nil {
		return 0, err
	}
	return int64(stats.MemoryLimitBytes), nil
}

// OOMKilledFor pins the checkout while waiting for the final kernel
// event. The original subscription is the monitor's generation token.
func (c *CgroupManager) OOMKilledFor(name string, event <-chan struct{}) (bool, error) {
	if !c.begin() {
		return false, errCgroupManagerStopped
	}
	defer c.opWG.Done()

	unlock, _ := c.leaseLocks.Acquire(context.Background(), name)
	defer unlock()
	current, err := c.oomEvent(name)
	if err != nil || event == nil || event != current {
		return false, ErrStaleOOMLease
	}
	return c.oomKilled(name)
}
