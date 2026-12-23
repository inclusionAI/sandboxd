// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package cgroupmanager

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
)

type poolBackend struct {
	fakeCgroupOps
	created, killed, deleted atomic.Int32
	createFn                 func(string) (bool, error)
	deleteFn                 func(string) error
	watch                    oomWatcher
}

func (o *poolBackend) createFresh(_, id string, _ int64) (bool, error) {
	o.created.Add(1)
	if o.createFn != nil {
		return o.createFn(id)
	}
	return true, nil
}
func (o *poolBackend) kill(string) error        { o.killed.Add(1); return nil }
func (o *poolBackend) reset(string) error       { return nil }
func (o *poolBackend) rollback(id string) error { return o.delete(id) }
func (o *poolBackend) delete(id string) error {
	o.deleted.Add(1)
	if o.deleteFn != nil {
		return o.deleteFn(id)
	}
	return nil
}
func (o *poolBackend) newOOMWatcher() (oomWatcher, error) {
	if o.watch != nil {
		return o.watch, nil
	}
	return o.fakeCgroupOps.newOOMWatcher()
}

func testPool(t *testing.T, o *poolBackend, m, h, w, warm, low int, db store.DbStore) *CgroupManager {
	t.Helper()
	c, err := recoverCgroupManager(db, config.ResourceConfig{CgroupCacheSize: h, CgroupCreateConcurrency: w, CgroupPrewarmSize: &warm, CgroupRefillLowWatermark: low}, m, "/sandbox", 0, o, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.ShutDown()) })
	return c
}

func checkPool(t *testing.T, c *CgroupManager, waiting int) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	require.Equal(t, waiting, c.waiters.Len())
	require.Equal(t, c.total, c.usingID.Count()+c.idleID.Length()+c.creating+c.checking+len(c.retiring))
	require.LessOrEqual(t, c.total+c.gcPending, c.max)
	require.LessOrEqual(t, c.idleID.Length(), c.high())
	require.LessOrEqual(t, c.creating, c.workers)
	for _, id := range c.idleID.List() {
		require.False(t, c.usingID.Has(id))
		require.True(t, c.cgroups.Has(id))
	}
}

type gatedWatcher struct {
	*fakeOOMWatcher
	add func(string) error
}

func (w *gatedWatcher) AddFresh(id string) error {
	if err := w.add(id); err != nil {
		return err
	}
	return w.Add(id)
}

func TestPoolConcurrentPermits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		enter, resume := make(chan string, 5), make(chan struct{})
		add, finish := make(chan string, 5), make(chan struct{})
		o := &poolBackend{createFn: func(id string) (bool, error) { enter <- id; <-resume; return true, nil },
			watch: &gatedWatcher{newFakeOOMWatcher(), func(id string) error { add <- id; <-finish; return nil }}}
		c := testPool(t, o, 5, 1, 4, 0, 0, store.NewMockStore())
		result := make(chan error, 5)
		for range 5 {
			go func() { _, _, err := c.AllocateFor("same"); result <- err }()
		}
		synctest.Wait()
		checkPool(t, c, 1)
		require.Len(t, enter, 4)
		close(resume)
		synctest.Wait()
		require.Len(t, add, 4)
		checkPool(t, c, 1)
		finish <- struct{}{}
		synctest.Wait()
		require.Len(t, add, 5)
		close(finish)
		for range 5 {
			require.NoError(t, <-result)
		}
		checkPool(t, c, 0)
		_, _, err := c.AllocateFor("full")
		require.ErrorIs(t, err, errord.ErrResourceExhausted)
	})
}

func TestPoolCapacity(t *testing.T) {
	for _, tc := range [][3]int{{1, 1, 0}, {2, 1, 1}, {17, 8, 16}, {100, 8, 0}, {100, 8, 16}, {100, 32, 100}, {128, 32, 16}, {1000, 32, 16}} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, w, h := tc[0], tc[1], tc[2]
				o := &poolBackend{}
				c := testPool(t, o, n, max(1, h), w, h, 0, store.NewMockStore())
				synctest.Wait()
				require.EqualValues(t, h, o.created.Load())
				_, before := c.Status()
				results := make(chan PublishedLease, n)
				for range n {
					go func() {
						id, l, err := c.AllocateFor("same")
						if err != nil {
							t.Error(err)
						}
						results <- PublishedLease{id, l}
					}()
				}
				seen := map[string]Lease{}
				serials := map[uint64]bool{}
				for range n {
					r := <-results
					seen[r.Path] = r.Lease
					serials[r.Serial] = true
				}
				require.Len(t, seen, n)
				require.Len(t, serials, n)
				for _, id := range before {
					require.Contains(t, seen, id)
				}
				require.EqualValues(t, n-h, int(o.created.Load())-h)
				checkPool(t, c, 0)
				var wg sync.WaitGroup
				for id, l := range seen {
					wg.Go(func() {
						if err := c.RecycleLease(id, l); err != nil {
							t.Error(err)
						}
					})
				}
				wg.Wait()
				synctest.Wait()
				checkPool(t, c, 0)
				require.Equal(t, c.high(), c.generator.Len())
				require.Zero(t, c.gcPending)
				require.Len(t, o.oom.flags, c.high())
			})
		})
	}
}

func TestPoolCancelFIFO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resume := make(chan struct{})
		o := &poolBackend{createFn: func(string) (bool, error) { <-resume; return true, nil }}
		c := testPool(t, o, 4, 2, 1, 0, 0, store.NewMockStore())
		var cancels []context.CancelFunc
		out := make(chan error, 4)
		for i := range 4 {
			ctx, cancel := context.WithCancel(context.Background())
			cancels = append(cancels, cancel)
			go func() { _, _, err := c.AllocateForContext(ctx, "same"); out <- err }()
			synctest.Wait()
			checkPool(t, c, i)
		}
		for _, i := range []int{2, 1} {
			cancels[i]()
			require.ErrorIs(t, <-out, context.Canceled)
			synctest.Wait()
			checkPool(t, c, i)
		}
		cancels[0]()
		close(resume)
		errs := []error{<-out, <-out}
		require.True(t, errors.Is(errs[0], context.Canceled) != errors.Is(errs[1], context.Canceled))
		cancels[3]()
		synctest.Wait()
		checkPool(t, c, 0)
		require.EqualValues(t, 1, o.deleted.Load())
		require.Zero(t, o.killed.Load())
		c.nextLease.Store(math.MaxUint64 - 1)
		_, _, err := c.AllocateFor("wrap")
		require.Error(t, err)
		require.Equal(t, uint64(math.MaxUint64-1), c.nextLease.Load())
	})
}

func TestPoolConcurrentConflictAndRollback(t *testing.T) {
	for _, conflict := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			o := &poolBackend{createFn: func(string) (bool, error) {
				if conflict {
					return false, errOwnership
				}
				return true, os.ErrPermission
			}}
			c := testPool(t, o, 2, 1, 1, 0, 0, store.NewMockStore())
			for range 2 {
				_, _, err := c.AllocateFor("a")
				require.Error(t, err)
			}
			synctest.Wait()
			checkPool(t, c, 0)
			require.Zero(t, o.killed.Load())
			if conflict {
				require.EqualValues(t, 1, o.created.Load())
				require.Equal(t, 1, c.generator.Len())
				require.Zero(t, o.deleted.Load())
			} else {
				require.Zero(t, c.generator.Len())
				require.EqualValues(t, 2, o.deleted.Load())
			}
		})
	}
}

func TestPoolConcurrentExclusiveLeaf(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "sandbox")
	require.NoError(t, os.Mkdir(root, 0755))
	info, err := os.Stat(root)
	require.NoError(t, err)
	o := &cgroupV2{mountpoint: dir, prepared: info}
	owned, err := o.createFresh("/sandbox", "/sandbox/a", 4096)
	require.True(t, owned)
	require.Error(t, err)
	owned, err = o.createFresh("/sandbox", "/sandbox/a", 4096)
	require.False(t, owned)
	require.ErrorIs(t, err, errOwnership)
	require.DirExists(t, filepath.Join(root, "a"))
	require.Error(t, verifyDeleted(filepath.Join(root, "a")))
	require.NoError(t, verifyDeleted(filepath.Join(root, "missing")))
	require.NoFileExists(t, filepath.Join(root, "a/pids.max"))
}

func TestPoolCancelWatchAndHandoff(t *testing.T) {
	for _, fail := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			w := &gatedWatcher{newFakeOOMWatcher(), func(string) error {
				cancel()
				if fail {
					return os.ErrPermission
				}
				return nil
			}}
			o := &poolBackend{watch: w}
			c := testPool(t, o, 1, 1, 1, 0, 0, store.NewMockStore())
			_, _, err := c.AllocateForContext(ctx, "a")
			require.Error(t, err)
			synctest.Wait()
			checkPool(t, c, 0)
			require.Zero(t, c.nextLease.Load())
			if fail {
				require.Zero(t, c.total)
				require.Zero(t, c.generator.Len())
				require.Zero(t, o.killed.Load())
				return
			}
			require.Len(t, c.idleID.List(), 1)
			id := c.idleID.Top()
			unlock, err := c.leaseLocks.Acquire(context.Background(), id)
			require.NoError(t, err)
			ctx, stop := context.WithCancel(context.Background())
			done := make(chan error)
			go func() { _, _, err := c.AllocateForContext(ctx, "b"); done <- err }()
			synctest.Wait()
			require.Equal(t, 1, c.checking)
			stop()
			require.ErrorIs(t, <-done, context.Canceled)
			unlock()
			checkPool(t, c, 0)
			next, lease, err := c.AllocateFor("c")
			require.NoError(t, err)
			require.Equal(t, id, next)
			require.EqualValues(t, 1, lease.Serial)
		})
	}
}

type inventoryBackend struct {
	poolBackend
	names []string
}

func (o *inventoryBackend) list(string) ([]string, error) { return o.names, nil }

func (o *inventoryBackend) verifyEmpty(id string) error {
	if id == "/sandbox/unknown" {
		return fmt.Errorf("still populated")
	}
	return nil
}

func TestPoolHistoricalExcess(t *testing.T) {
	for _, limit := range []int{1, 3} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const unknown = "/sandbox/unknown"
				o := &inventoryBackend{names: []string{unknown}}
				var leases []PublishedLease
				for i := range 2*limit - 1 {
					id := fmt.Sprintf("/sandbox/live%d", i)
					o.names = append(o.names, id)
					leases = append(leases, PublishedLease{id, Lease{OwnerID: id, Serial: uint64(i + 1)}})
				}
				var offline atomic.Bool
				offline.Store(true)
				o.deleteFn = func(id string) error {
					if id == unknown {
						t.Error("quarantined group deleted")
					}
					if offline.Load() {
						return os.ErrPermission
					}
					return nil
				}
				db := store.NewMockStore()
				require.NoError(t, db.StoreRaw(config.CgroupBucket, []byte(`{"items":["/sandbox/unknown"]}`)))
				c, err := recoverCgroupManager(db, config.ResourceConfig{CgroupCacheSize: limit}, limit, "/sandbox", 0, o, leases)
				require.NoError(t, err)
				t.Cleanup(func() { offline.Store(false); require.NoError(t, c.ShutDown()) })
				synctest.Wait()
				require.Equal(t, 2*limit, c.total)
				require.Equal(t, c.total, c.usingID.Count())
				_, _, err = c.AllocateFor("over")
				require.ErrorIs(t, err, errord.ErrResourceExhausted)
				require.Zero(t, o.killed.Load())
				var wg sync.WaitGroup
				for _, l := range leases {
					wg.Go(func() {
						if err := c.RecycleLease(l.Path, l.Lease); err != nil {
							t.Error(err)
						}
					})
				}
				wg.Wait()
				synctest.Wait()
				using, idle := c.Status()
				require.Equal(t, []string{unknown}, using)
				require.Len(t, idle, limit-1)
				require.Equal(t, limit, c.total)
				require.Equal(t, limit, c.gcPending)
				require.EqualValues(t, limit, o.deleted.Load())
				// Hold all candidate gates until parallel claimants have
				// consumed D. No caller can borrow the quarantined slot.
				var release []func()
				for _, id := range idle {
					unlock, err := c.leaseLocks.Acquire(context.Background(), id)
					require.NoError(t, err)
					release = append(release, unlock)
				}
				done := make(chan error, 2*limit)
				for range cap(done) {
					go func() { _, _, err := c.AllocateFor("new"); done <- err }()
				}
				synctest.Wait()
				require.Equal(t, limit-1, c.checking)
				for _, unlock := range release {
					unlock()
				}
				var successes int
				for range cap(done) {
					if err := <-done; err == nil {
						successes++
					} else {
						require.ErrorIs(t, err, errord.ErrResourceExhausted)
					}
				}
				require.Equal(t, limit-1, successes)
				require.Equal(t, limit, c.usingID.Count())
				require.Empty(t, c.idleID.List())
				require.Zero(t, o.created.Load())
				offline.Store(false)
				time.Sleep(gcInitialBackoff)
				synctest.Wait()
				require.Zero(t, c.gcPending)
				checkPool(t, c, 0)
			})
		})
	}
}

func TestPoolRechecksClaimBeforePublish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := &poolBackend{}
		c := testPool(t, o, 3, 3, 1, 3, 0, store.NewMockStore())
		synctest.Wait()
		_, _, err := c.AllocateFor("live")
		require.NoError(t, err)
		unlock, err := c.leaseLocks.Acquire(context.Background(), c.idleID.Top())
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() { _, _, err := c.AllocateFor("pending"); done <- err }()
		synctest.Wait()
		require.Equal(t, 1, c.checking)
		// Force the historical boundary between reserve and publication.
		c.mu.Lock()
		c.max = 1
		c.mu.Unlock()
		_, _, err = c.AllocateFor("must not pop")
		require.ErrorIs(t, err, errord.ErrResourceExhausted)
		unlock()
		require.ErrorIs(t, <-done, errord.ErrResourceExhausted)
		synctest.Wait()
		require.Equal(t, 1, c.usingID.Count())
		require.Zero(t, c.checking)
		require.Equal(t, 1, c.idleID.Length())
		require.EqualValues(t, 1, o.deleted.Load())
		require.Zero(t, o.killed.Load())
	})
}

func TestPoolGCRetryUnderContinuousLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := &poolBackend{}
		c := testPool(t, o, 10, 0, 1, 0, 0, store.NewMockStore())
		var order []string
		const first = "/sandbox/early"
		enqueue := func(id string) {
			c.generator.Reserve(id)
			c.mu.Lock()
			c.gcPending++
			c.mu.Unlock()
			c.enqueueGC(id, true, false)
		}
		o.deleteFn = func(id string) error {
			order = append(order, id)
			if len(order) == 1 {
				enqueue("/sandbox/fresh")
				return os.ErrPermission
			}
			if id != first && len(order) < 10 {
				enqueue(fmt.Sprintf("/sandbox/fresh%d", len(order)))
				time.Sleep(gcInitialBackoff)
			}
			return nil
		}
		enqueue(first)
		time.Sleep(12 * gcInitialBackoff)
		synctest.Wait()
		require.Equal(t, []string{first, "/sandbox/fresh", first}, order[:3])
		require.Zero(t, c.gcPending)
		require.Zero(t, c.generator.Len())
		require.Zero(t, o.killed.Load())
	})
}

func TestPoolAllocationStats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := &poolBackend{
			createFn: func(string) (bool, error) { time.Sleep(3 * time.Millisecond); return true, nil },
			watch:    &gatedWatcher{newFakeOOMWatcher(), func(string) error { time.Sleep(2 * time.Millisecond); return nil }},
		}
		c := testPool(t, o, 1, 1, 1, 0, 0, store.NewMockStore())
		id, lease, cold, err := c.AllocateWithStats(context.Background(), "first")
		require.NoError(t, err)
		require.Equal(t, AllocationStats{Create: 3 * time.Millisecond, Watch: 2 * time.Millisecond, Elapsed: 5 * time.Millisecond}, cold)
		require.NoError(t, c.RecycleLease(id, lease))
		_, _, hot, err := c.AllocateWithStats(context.Background(), "second")
		require.NoError(t, err)
		require.Equal(t, AllocationStats{Hit: true}, hot)
	})
}
