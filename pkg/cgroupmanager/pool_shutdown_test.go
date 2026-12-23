// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package cgroupmanager

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/containerd/cgroups/v3"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
)

func TestPoolShutdownDuringAdd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		blocked := make(chan struct{})
		w := &gatedWatcher{newFakeOOMWatcher(), func(string) error { <-blocked; return nil }}
		c := testPool(t, &poolBackend{watch: w}, 2, 1, 1, 0, 0, store.NewMockStore())
		out := make(chan error, 2)
		for range 2 {
			go func() { _, _, err := c.AllocateFor("x"); out <- err }()
		}
		synctest.Wait()
		checkPool(t, c, 1)
		require.NoError(t, c.SaveState())
		stopped := make(chan error, 2)
		for range 2 {
			go func() { stopped <- c.ShutDown() }()
		}
		<-c.stopCh
		require.False(t, w.closed)
		require.ErrorIs(t, <-out, errCgroupManagerStopped)
		require.ErrorIs(t, c.SaveState(), errCgroupManagerStopped)
		close(blocked)
		require.ErrorIs(t, <-out, errCgroupManagerStopped)
		for range 2 {
			require.NoError(t, <-stopped)
		}
		checkPool(t, c, 0)
		require.True(t, w.closed)
		require.Zero(t, c.generator.Len())
	})
}

func TestPoolShutdownGCBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var order []string
		o := &poolBackend{deleteFn: func(id string) error {
			order = append(order, id)
			if len(order) == 1 {
				return errors.New("retry")
			}
			return nil
		}}
		c := testPool(t, o, 2, 0, 1, 0, 0, store.NewMockStore())
		a, l, err := c.AllocateFor("a")
		require.NoError(t, err)
		b, k, err := c.AllocateFor("b")
		require.NoError(t, err)
		require.NoError(t, c.RecycleLease(a, l))
		synctest.Wait()
		require.False(t, c.generator.Reserve(a))
		require.NoError(t, c.RecycleLease(b, k))
		synctest.Wait()
		require.Equal(t, []string{a, b}, order)
		checkPool(t, c, 0)
		require.NoError(t, c.ShutDown())
		require.Equal(t, []string{a, b, a}, order)
		require.Zero(t, c.gcPending)
	})
}

func TestPoolConcurrentPrewarmAndRefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		o := &poolBackend{createFn: func(string) (bool, error) { <-gate; return true, nil }}
		c := testPool(t, o, 1, 1, 1, 1, 0, store.NewMockStore())
		synctest.Wait()
		done := make(chan error)
		go func() { _, _, err := c.AllocateFor("live"); done <- err }()
		synctest.Wait()
		checkPool(t, c, 1)
		close(gate)
		require.NoError(t, <-done)
		require.EqualValues(t, 1, o.created.Load())
	})
	synctest.Test(t, func(t *testing.T) {
		c := testPool(t, &poolBackend{}, 3, 2, 1, 0, 1, store.NewMockStore())
		synctest.Wait()
		require.Empty(t, c.idleID.List())
		time.Sleep(250 * time.Millisecond) // advance virtual time to the configured quiet period
		synctest.Wait()
		require.Len(t, c.idleID.List(), 2)
		checkPool(t, c, 0)
	})
}

// The same real inotify instance and shared event loop survive every wave.
func TestPoolWatchLeak(t *testing.T) {
	if os.Getenv("CGROUP_LEAK_WAVES") != "1000" {
		t.Skip("explicit long leak check")
	}
	count := func() int { fds, err := os.ReadDir("/proc/self/fd"); require.NoError(t, err); return len(fds) }
	before, g := count(), runtime.NumGoroutine()
	w := watchFixture(t, "/sandbox/unused")
	o := &poolBackend{watch: w, createFn: func(id string) (bool, error) {
		path := filepath.Join(w.mountpoint, id)
		if err := os.Mkdir(path, 0755); err != nil {
			return false, err
		}
		for file, value := range map[string]string{"memory.events": "oom_kill 0\n", "cgroup.events": "populated 0\n"} {
			if err := os.WriteFile(filepath.Join(path, file), []byte(value), 0600); err != nil {
				return true, err
			}
		}
		return true, nil
	}, deleteFn: func(id string) error { return os.RemoveAll(filepath.Join(w.mountpoint, id)) }}
	c := testPool(t, o, 1, 0, 1, 0, 0, store.NewMockStore())
	for i := range 1000 {
		id, l, err := c.AllocateFor("a")
		require.NoError(t, err)
		require.Equal(t, 2, watchCount(t, w))
		require.NoError(t, c.RecycleLease(id, l))
		require.Zero(t, watchCount(t, w))
		if i%100 == 0 {
			t.Logf("wave=%d fd=%d watch=0 goroutines=%d", i, count(), runtime.NumGoroutine())
		}
	}
	require.NoError(t, c.ShutDown())
	require.Zero(t, c.gcPending)
	require.EqualValues(t, 1000, o.deleted.Load())
	require.Equal(t, before, count())
	// Sample on the test goroutine. Eventually would count its own worker.
	for deadline := time.Now().Add(time.Second); runtime.NumGoroutine() > g && time.Now().Before(deadline); {
		runtime.Gosched()
	}
	require.Equal(t, g, runtime.NumGoroutine())
	t.Logf("1000 waves fd=%d/%d goroutines=%d/%d watches=0 gc=0", before, count(), g, runtime.NumGoroutine())
}

func TestPoolRealV2Integration(t *testing.T) {
	if os.Getenv("SANDBOXD_RUN_CGROUP_INTEGRATION") != "1" || detectCgroupMode() != cgroups.Unified {
		t.Skip("needs delegated v2")
	}
	for _, pids := range []int64{0, 4096} {
		t.Run(strconv.FormatInt(pids, 10), func(t *testing.T) {
			root := fmt.Sprintf("/pool-%d-%d", os.Getpid(), pids)
			zero := 0
			cfg := config.ResourceConfig{CgroupCacheSize: 100, CgroupPrewarmSize: &zero, CgroupRootName: root, PidsMax: pids}
			db := store.NewMockStore()
			c, err := NewCgroupManager(db, cfg, 128)
			require.NoError(t, err)
			var wg sync.WaitGroup
			checked := make(chan PublishedLease, 100)
			for range 100 {
				wg.Go(func() {
					id, l, err := c.AllocateFor("owner")
					if err != nil {
						t.Error(err)
						return
					}
					value, err := os.ReadFile(filepath.Join(cgroupMountpoint, id, "pids.max"))
					if pids > 0 && (err != nil || string(value) != "4096\n") || pids == 0 && !os.IsNotExist(err) && string(value) != "max\n" {
						t.Errorf("pids %q %v", value, err)
					}
					checked <- PublishedLease{id, l}
				})
			}
			wg.Wait()
			require.Len(t, checked, 100)
			for range 100 {
				r := <-checked
				wg.Go(func() {
					if err := c.RecycleLease(r.Path, r.Lease); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			require.NoError(t, c.ShutDown())
			cfg.CgroupCacheSize = 0
			c, err = NewCgroupManager(db, cfg, 128)
			require.NoError(t, err)
			require.NoError(t, c.ShutDown())
			require.NoError(t, os.Remove(filepath.Join(cgroupMountpoint, root)))
		})
	}
}
