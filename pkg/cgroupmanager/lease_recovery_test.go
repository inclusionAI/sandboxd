// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package cgroupmanager

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/containerd/cgroups/v3"
	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/require"
)

const recoveredChild = "/sandbox/shared"

type recoveryOps struct {
	fakeCgroupOps
	reads, updates int
	beforeControl  func()
	child          *exec.Cmd
}

func (*recoveryOps) mode() cgroups.CGMode          { return cgroups.Legacy }
func (*recoveryOps) list(string) ([]string, error) { return []string{recoveredChild}, nil }
func (o *recoveryOps) stat(string) (Stats, error) {
	if o.beforeControl != nil {
		o.beforeControl()
	}
	o.reads++
	return o.stats, nil
}
func (o *recoveryOps) kill(name string) error {
	if o.child != nil {
		return o.child.Process.Kill()
	}
	return o.fakeCgroupOps.kill(name)
}
func (o *recoveryOps) update(_ string, r *specs.LinuxResources) error {
	if o.beforeControl != nil {
		o.beforeControl()
	}
	o.updates++
	o.stats.MemoryLimitBytes = uint64(*r.Memory.Limit)
	return nil
}

func recoverChild(t *testing.T, leases ...Lease) (*CgroupManager, *recoveryOps) {
	t.Helper()
	var published []PublishedLease
	for _, l := range leases {
		published = append(published, PublishedLease{Path: recoveredChild, Lease: l})
	}
	ops := &recoveryOps{}
	ops.stats.MemoryLimitBytes = 1088 << 20
	c, err := recoverCgroupManager(store.NewMockStore(), config.ResourceConfig{CgroupCacheSize: 1}, 1, "/sandbox", 0, ops, published)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.ShutDown()) })
	return c, ops
}

func TestAmbiguousCgroupRecoveryQuarantinesEveryOrder(t *testing.T) {
	a, b := Lease{OwnerID: "sbox-a"}, Lease{OwnerID: "sbox-b"}
	high := Lease{OwnerID: "sbox-c", Serial: 12}
	forkA, forkB := Lease{OwnerID: a.OwnerID, Serial: 7}, Lease{OwnerID: b.OwnerID, Serial: 7}
	for _, group := range [][]Lease{{a, b}, {a, high}, {forkA, forkB}, {a, b, high}, {forkA, forkB, high}} {
		var permute func(int)
		permute = func(i int) {
			if i < len(group) {
				for j := i; j < len(group); j++ {
					group[i], group[j] = group[j], group[i]
					permute(i + 1)
					group[i], group[j] = group[j], group[i]
				}
				return
			}
			t.Run(fmt.Sprint(group), func(t *testing.T) {
				c, ops := recoverChild(t, group...)
				for _, stale := range []Lease{a, b, forkA, forkB, high} {
					require.NoError(t, c.KillLease(recoveredChild, stale))
					require.NoError(t, c.RecycleLease(recoveredChild, stale))
					_, err := c.OOMEventFor(recoveredChild, stale)
					require.ErrorIs(t, err, ErrStaleOOMLease)
					require.ErrorIs(t, c.PrepareForLease(recoveredChild, stale, &runtime.LinuxSandboxResources{MemoryLimitInBytes: 2720 << 20}), ErrStaleLease)
				}
				_, _, err := c.AllocateFor("sbox-next")
				require.ErrorIs(t, err, errord.ErrResourceExhausted)
				using, idle := c.Status()
				require.Equal(t, []string{recoveredChild}, using)
				require.Empty(t, idle)
				require.Empty(t, ops.calls)
				require.Empty(t, ops.oom.calls)
				require.Zero(t, ops.updates)
				require.EqualValues(t, 1088<<20, ops.stats.MemoryLimitBytes)
			})
		}
		permute(0)
	}
}

func TestRecoveredLeaseChecksEachV1ControlAccess(t *testing.T) {
	legacy := Lease{OwnerID: "sbox-a"}
	a, b := Lease{OwnerID: "sbox-a", Serial: 7}, Lease{OwnerID: "sbox-b", Serial: 11}
	for _, tc := range []struct {
		leases []Lease
		active Lease
	}{
		{[]Lease{legacy}, legacy}, {[]Lease{a, b}, b}, {[]Lease{b, a}, b},
	} {
		t.Run(fmt.Sprint(tc.leases), func(t *testing.T) {
			c, ops := recoverChild(t, tc.leases...)
			limit, err := c.ReadMemoryLimitForLease(recoveredChild, tc.active)
			require.NoError(t, err)
			require.EqualValues(t, 1088<<20, limit)
			// Reuse the path between a valid read and a delayed update.
			require.NoError(t, c.RecycleLease(recoveredChild, tc.active))
			path, next, err := c.AllocateFor(tc.active.OwnerID)
			require.NoError(t, err)
			require.Equal(t, recoveredChild, path)
			require.Greater(t, next.Serial, tc.active.Serial)
			for _, stale := range []Lease{tc.active, {OwnerID: "sbox-other", Serial: next.Serial}} {
				_, err = c.ReadMemoryLimitForLease(path, stale)
				require.ErrorIs(t, err, ErrStaleLease)
				require.ErrorIs(t, c.PrepareForLease(path, stale, &runtime.LinuxSandboxResources{MemoryLimitInBytes: 2720 << 20}), ErrStaleLease)
			}
			require.Equal(t, 1, ops.reads)
			require.Zero(t, ops.updates)
			require.EqualValues(t, 1088<<20, ops.stats.MemoryLimitBytes)
			require.NoError(t, c.PrepareForLease(path, next, &runtime.LinuxSandboxResources{MemoryLimitInBytes: 2720 << 20}))
			require.Equal(t, 1, ops.updates)
		})
	}
}

// Exercise timeout and Delete retries with a real child as the fake
// backend's drain target, without requiring a writable cgroup mount.
func TestLegacyRetryCannotDrainLivePID(t *testing.T) {
	a, b := Lease{OwnerID: "sbox-a"}, Lease{OwnerID: "sbox-b"}
	c, ops := recoverChild(t, a, b)
	child := exec.Command("sleep", "30")
	require.NoError(t, child.Start())
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	ops.child = child
	require.NoError(t, c.KillLease(recoveredChild, a))
	require.NoError(t, c.RecycleLease(recoveredChild, a))
	_, err := c.OOMEventFor(recoveredChild, a)
	require.ErrorIs(t, err, ErrStaleOOMLease)
	_, _, err = c.AllocateFor("sbox-next")
	require.ErrorIs(t, err, errord.ErrResourceExhausted)
	require.EqualValues(t, 1088<<20, ops.stats.MemoryLimitBytes)
	require.NoError(t, child.Process.Signal(syscall.Signal(0)))
}

// Pause inside the backend. Recycle cannot consume this lease while
// either control-file operation still has access to the physical child.
func TestControlAccessPinsCheckoutUntilBackendReturns(t *testing.T) {
	for _, write := range []bool{false, true} {
		t.Run(fmt.Sprintf("write=%t", write), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := Lease{OwnerID: "sbox-a", Serial: 5}
				c, ops := recoverChild(t, a)
				entered, resume := make(chan struct{}), make(chan struct{})
				ops.beforeControl = func() { close(entered); <-resume }
				access, release := make(chan error, 1), make(chan error, 1)
				go func() {
					if write {
						access <- c.PrepareForLease(recoveredChild, a, &runtime.LinuxSandboxResources{MemoryLimitInBytes: 2720 << 20})
					} else {
						_, err := c.ReadMemoryLimitForLease(recoveredChild, a)
						access <- err
					}
				}()
				<-entered
				go func() { release <- c.RecycleLease(recoveredChild, a) }()
				synctest.Wait()
				require.True(t, c.usingID.Has(recoveredChild))
				select {
				case <-release:
					t.Fatal("recycled during control access")
				default:
				}
				close(resume)
				require.NoError(t, <-access)
				require.NoError(t, <-release)
				require.False(t, c.usingID.Has(recoveredChild))
			})
		})
	}
}

type interruptedOps struct {
	recoveryOps
	busy bool
}

func (o *interruptedOps) verifyEmpty(string) error {
	if o.busy {
		return fmt.Errorf("populated")
	}
	return nil
}
func TestInterruptedCheckoutTwoRestarts(t *testing.T) {
	for _, busy := range []bool{false, true} {
		file := filepath.Join(t.TempDir(), "pool.db")
		leases := []PublishedLease{{Path: recoveredChild, Lease: Lease{Serial: 17}}}
		for i := 0; i < 2; i++ {
			db, err := store.Open(file)
			require.NoError(t, err)
			ops := &interruptedOps{busy: busy}
			c, err := recoverCgroupManager(db, config.ResourceConfig{CgroupCacheSize: 1}, 1, "/sandbox", 0, ops, leases)
			require.NoError(t, err)
			path, next, err := c.AllocateFor("sbox-b")
			if busy {
				require.ErrorIs(t, err, errord.ErrResourceExhausted)
				require.NotContains(t, ops.calls, "reset")
			} else {
				require.NoError(t, err)
				require.Equal(t, recoveredChild, path)
				require.EqualValues(t, 18+i, next.Serial)
				require.Contains(t, ops.calls, "reset")
			}
			require.NoError(t, c.ShutDown())
			require.NotContains(t, ops.calls, "kill")
			require.NoError(t, db.Close())
			t.Logf("restart=%d busy=%t serial=%d operations=%v", i+1, busy, next.Serial, ops.calls)
			leases = nil
		}
	}
}
