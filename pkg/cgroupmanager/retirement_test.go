// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package cgroupmanager

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
)

func TestRetirementImmediateRestart(t *testing.T) {
	db := store.NewMockStore()
	recover := func() *CgroupManager {
		c, err := recoverCgroupManager(db, config.ResourceConfig{CgroupCacheSize: 1}, 1, "/sandbox", 0, &recoveryOps{}, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, c.ShutDown()) })
		return c
	}
	a := recover()
	id, l, err := a.AllocateFor("a")
	require.NoError(t, err)
	require.NoError(t, a.SaveState())
	requireSavedCgroupIDs(t, db, id)
	require.NoError(t, a.RecycleLease(id, l))
	requireSavedCgroupIDs(t, db)
	// Simulate loss of the daemon without allowing its shutdown save.
	b := recover()
	next, _, err := b.AllocateFor("b")
	require.NoError(t, err)
	require.Equal(t, id, next)
}

func TestRetirementRetry(t *testing.T) {
	db := store.NewMockStore()
	failure := errors.New("injected store failure")
	var fail atomic.Bool
	backing := &saveStateStore{DbStore: db, write: func(k string, data []byte) error {
		if fail.Load() {
			return failure
		}
		return db.StoreRaw(k, data)
	}}
	o := &poolBackend{}
	c := testPool(t, o, 1, 1, 1, 0, 0, backing)
	id, l, err := c.AllocateFor("a")
	require.NoError(t, err)
	require.NoError(t, c.SaveState())
	fail.Store(true)
	for range 2 {
		require.ErrorIs(t, c.RecycleLease(id, l), failure)
		checkPool(t, c, 0)
		require.Empty(t, c.idleID.List())
		requireSavedCgroupIDs(t, db, id)
	}
	fail.Store(false)
	require.NoError(t, c.RecycleLease(id, l))
	require.EqualValues(t, 1, o.killed.Load())
	requireSavedCgroupIDs(t, db)
	next, b, err := c.AllocateFor("b")
	require.NoError(t, err)
	require.Equal(t, id, next)
	require.NotEqual(t, l, b)
}

func TestRetirementOlderWriteAndBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := store.NewMockStore()
		var writes atomic.Int32
		blocked := make(chan struct{})
		backing := &saveStateStore{DbStore: db, write: func(k string, data []byte) error {
			if writes.Add(1) == 1 {
				<-blocked
			}
			return db.StoreRaw(k, data)
		}}
		c := testPool(t, &poolBackend{}, 16, 16, 4, 0, 0, backing)
		var paths []PublishedLease
		for range 16 {
			id, l, err := c.AllocateFor("a")
			require.NoError(t, err)
			paths = append(paths, PublishedLease{id, l})
		}
		result := make(chan error, 33)
		go func() { result <- c.SaveState() }()
		synctest.Wait()
		for _, r := range paths {
			for range 2 {
				go func() { result <- c.RecycleLease(r.Path, r.Lease) }()
			}
		}
		synctest.Wait()
		checkPool(t, c, 0)
		require.Empty(t, result)
		require.Empty(t, c.idleID.List())
		require.Len(t, c.retiring, 16)
		close(blocked)
		for range 33 {
			require.NoError(t, <-result)
		}
		require.EqualValues(t, 2, writes.Load())
		requireSavedCgroupIDs(t, db)
		require.Len(t, c.idleID.List(), 16)
	})
}

func TestRetirementAbandonedStartRollback(t *testing.T) {
	for _, mode := range []string{"save", "periodic", "shutdown"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				db := store.NewMockStore()
				failure := errors.New("store offline")
				var offline atomic.Bool
				backing := &saveStateStore{DbStore: db, write: func(k string, data []byte) error {
					if offline.Load() {
						return failure
					}
					return db.StoreRaw(k, data)
				}}
				o := &poolBackend{}
				c := testPool(t, o, 1, 1, 1, 0, 0, backing)
				synctest.Wait()
				// An unpublished Start can drop the only copy of its lease
				// after cancellation, even when rollback failed.
				rollback := func() string {
					ctx, cancel := context.WithCancel(context.Background())
					id, lease, err := c.AllocateForContext(ctx, "start")
					cancel()
					require.NoError(t, err)
					require.ErrorIs(t, ctx.Err(), context.Canceled)
					require.NoError(t, c.SaveState())
					offline.Store(true)
					require.ErrorIs(t, c.RecycleLease(id, lease), failure)
					return id
				}
				id := rollback()
				requireSavedCgroupIDs(t, db, id)
				require.Len(t, c.retiring, 1)
				require.Empty(t, c.idleID.List())
				require.True(t, c.storeDirty.Load())
				offline.Store(false)
				if mode == "shutdown" {
					require.NoError(t, c.ShutDown())
					require.Empty(t, c.retiring)
					require.Zero(t, c.total)
					require.Zero(t, c.gcPending)
					require.EqualValues(t, 1, o.deleted.Load())
					return
				}
				if mode == "periodic" {
					time.Sleep(storeInterval - time.Second)
				}
				done := make(chan error, 1)
				go func() {
					next, _, stats, err := c.AllocateWithStats(context.Background(), "successor")
					if err == nil && (next != id || !stats.Hit || stats.Create != 0 || stats.Watch != 0) {
						err = errors.New("did not reuse the retired group")
					}
					done <- err
				}()
				synctest.Wait()
				checkPool(t, c, 1)
				if mode == "save" {
					require.NoError(t, c.SaveState())
				}
				require.NoError(t, <-done)
				requireSavedCgroupIDs(t, db)
				require.Empty(t, c.retiring)
				require.EqualValues(t, 1, o.killed.Load())
				checkPool(t, c, 0)
			})
		})
	}
}

func TestRetirementPersistentFailureAtShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("database unavailable")
		var writes atomic.Int32
		db := &saveStateStore{DbStore: store.NewMockStore(), write: func(string, []byte) error {
			writes.Add(1)
			return failure
		}}
		o := &poolBackend{}
		c, err := recoverCgroupManager(db, config.ResourceConfig{CgroupCacheSize: 1}, 1, "/sandbox", 0, o, nil)
		require.NoError(t, err)
		id, lease, err := c.AllocateFor("abandoned")
		require.NoError(t, err)
		require.ErrorIs(t, c.RecycleLease(id, lease), failure)
		time.Sleep(2 * storeInterval)
		synctest.Wait()
		require.GreaterOrEqual(t, writes.Load(), int32(3))
		require.True(t, c.storeDirty.Load())
		err = c.ShutDown()
		require.ErrorIs(t, err, failure)
		require.ErrorContains(t, err, "unresolved cgroup retirement "+id)
		require.Len(t, c.retiring, 1)
		require.Equal(t, 1, c.total)
		require.Empty(t, c.idleID.List())
		require.Zero(t, o.deleted.Load())
	})
}

func TestRetirementSaveRacesDuplicateDelete(t *testing.T) {
	for _, cache := range []int{0, 1} {
		synctest.Test(t, func(t *testing.T) {
			db := store.NewMockStore()
			var writes atomic.Int32
			gate := make(chan struct{})
			backing := &saveStateStore{DbStore: db, write: func(k string, data []byte) error {
				switch writes.Add(1) {
				case 1:
					return errors.New("first commit failed")
				case 2:
					<-gate
				}
				return db.StoreRaw(k, data)
			}}
			o := &poolBackend{}
			c := testPool(t, o, 1, cache, 1, 0, 0, backing)
			id, lease, err := c.AllocateFor("a")
			require.NoError(t, err)
			require.Error(t, c.RecycleLease(id, lease))
			done := make(chan error, 9)
			go func() { done <- c.SaveState() }()
			synctest.Wait()
			for range 8 {
				go func() { done <- c.RecycleLease(id, lease) }()
			}
			synctest.Wait()
			require.NotNil(t, c.retiring[id].attempt)
			require.Empty(t, done)
			close(gate)
			for range 9 {
				require.NoError(t, <-done)
			}
			synctest.Wait()
			require.NoError(t, c.RecycleLease(id, lease))
			require.EqualValues(t, 2, writes.Load())
			require.EqualValues(t, 1, o.killed.Load())
			require.EqualValues(t, 1-cache, o.deleted.Load())
			require.Equal(t, cache, c.total)
			require.Equal(t, cache, c.idleID.Length())
			require.Empty(t, c.retiring)
			require.Zero(t, c.gcPending)
			checkPool(t, c, 0)
		})
	}
}

func TestRetirementLaterBatchCoversFailedCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := store.NewMockStore()
		var writes atomic.Int32
		backing := &saveStateStore{DbStore: db, write: func(k string, data []byte) error {
			if writes.Add(1) == 1 {
				return errors.New("first commit failed")
			}
			return db.StoreRaw(k, data)
		}}
		o := &poolBackend{}
		c := testPool(t, o, 2, 2, 1, 0, 0, backing)
		a, first, err := c.AllocateFor("first")
		require.NoError(t, err)
		b, second, err := c.AllocateFor("second")
		require.NoError(t, err)
		o.oom.resetErr = errors.New("cannot reset")
		require.Error(t, c.RecycleLease(a, first))
		o.oom.resetErr = nil
		require.NoError(t, c.RecycleLease(b, second))
		synctest.Wait()
		require.Equal(t, []string{b}, c.idleID.List())
		require.Empty(t, c.retiring)
		require.EqualValues(t, 1, o.deleted.Load())
		checkPool(t, c, 0)
	})
}
