// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package cgroupmanager

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func watchFixture(t *testing.T, names ...string) *v2OOMWatcher {
	t.Helper()
	mount := t.TempDir()
	for _, name := range names {
		dir := filepath.Join(mount, name)
		require.NoError(t, os.MkdirAll(dir, 0755))
		writeTestFile(t, filepath.Join(dir, "memory.events"), "oom_kill 0\n")
		writeTestFile(t, filepath.Join(dir, "cgroup.events"), "populated 0\n")
	}
	w, err := newV2OOMWatcher(mount)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, w.Close()) })
	return w
}

func watchCount(t *testing.T, w *v2OOMWatcher) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", w.inotifyFD))
	require.NoError(t, err)
	return strings.Count(string(data), "inotify wd:")
}

func pauseAfterMapping(t *testing.T, w *v2OOMWatcher, done <-chan error) (wait func() string, release func()) {
	t.Helper()
	entered, resume := make(chan string, 2), make(chan struct{})
	// Release paused installers before fixture cleanup takes the lifetime lock.
	release = sync.OnceFunc(func() { close(resume) })
	t.Cleanup(release)
	w.step = func(name, step string) {
		if step == "mapped" {
			entered <- name
			<-resume
		}
	}
	wait = func() string {
		t.Helper()
		select {
		case name := <-entered:
			return name
		case err := <-done:
			t.Fatalf("AddFresh returned before mapping both watches: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for AddFresh to map both watches")
		}
		return ""
	}
	return wait, release
}

func TestOOMConcurrentPublish(t *testing.T) {
	w := watchFixture(t, "/a", "/b")
	done := make(chan error, 3)
	wait, release := pauseAfterMapping(t, w, done)
	for _, name := range []string{"/a", "/b"} {
		go func() { done <- w.AddFresh(name) }()
	}
	require.NotEqual(t, wait(), wait())
	require.Equal(t, 4, watchCount(t, w))
	_, err := w.entry("/a")
	require.Error(t, err)
	go func() { done <- w.Reset("/a") }()
	release()
	for range 3 {
		require.NoError(t, <-done)
	}
	require.ErrorIs(t, w.AddFresh("/a"), errOwnership)
	w.Remove("/a")
	w.Remove("/b")
	require.Zero(t, watchCount(t, w))
}

func TestOOMConcurrentInstallGaps(t *testing.T) {
	for _, at := range []string{"baseline", "memory.events", "cgroup.events", "mapped", "verified"} {
		t.Run(at, func(t *testing.T) {
			w := watchFixture(t, "/a")
			w.step = func(name, stage string) {
				if stage != at {
					return
				}
				writeTestFile(t, filepath.Join(w.mountpoint, name, "memory.events"), "oom_kill 1\n")
				require.NoError(t, w.drainEvents())
			}
			require.Error(t, w.AddFresh("/a"))
			require.Zero(t, watchCount(t, w))
			require.Empty(t, w.byName)
			require.Empty(t, w.byWD)
		})
	}
}

func TestOOMConcurrentFailures(t *testing.T) {
	for _, failure := range []error{unix.ENOSPC, unix.EMFILE} {
		w := watchFixture(t, "/a")
		w.addWatch = func(fd int, path string, mask uint32) (int, error) {
			if filepath.Base(path) == "cgroup.events" {
				return -1, failure
			}
			return unix.InotifyAddWatch(fd, path, mask)
		}
		require.ErrorIs(t, w.AddFresh("/a"), failure)
		require.Zero(t, watchCount(t, w))
		w.rmWatch = func(int, uint32) (int, error) { return -1, unix.EIO }
		require.Error(t, w.AddFresh("/a"))
		require.False(t, w.healthy())
	}
	calls := 0
	require.NoError(t, writeWake(-1, func(int, []byte) (int, error) {
		calls++
		if calls == 1 {
			return -1, unix.EINTR
		}
		return -1, unix.EAGAIN
	}))
	require.Equal(t, 2, calls)
}

func TestOOMConcurrentOverflowAndKill(t *testing.T) {
	w := watchFixture(t, "/a")
	require.NoError(t, w.AddFresh("/a"))
	event, err := w.OOMEvent("/a")
	require.NoError(t, err)
	w.eventsMu.Lock()
	writeTestFile(t, filepath.Join(w.mountpoint, "a/memory.events"), "oom_kill 1\n")
	w.rescan()
	w.eventsMu.Unlock()
	select {
	case <-event:
	case <-time.After(time.Second):
		t.Fatal("lost OOM")
	}
	idle, err := w.entry("/a")
	require.NoError(t, err)
	select {
	case <-idle.ready:
		t.Fatal("idle overflow must only notify the OOM channel")
	default:
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	killed, reset := make(chan error), make(chan error)
	go func() { killed <- w.killOnOOM("/a", event, func() error { close(entered); <-resume; return nil }) }()
	<-entered
	go func() { reset <- w.Reset("/a") }()
	e, err := w.entry("/a")
	require.NoError(t, err)
	require.False(t, e.mu.TryLock())
	close(resume)
	require.NoError(t, <-killed)
	require.NoError(t, <-reset)
	require.ErrorIs(t, w.killOnOOM("/a", event, func() error { return errors.New("wrong generation") }), ErrStaleOOMLease)
	w.eventsMu.Lock()
	writeTestFile(t, filepath.Join(w.mountpoint, "a/memory.events"), "invalid\n")
	w.rescan()
	w.eventsMu.Unlock()
	require.False(t, w.healthy())
}

func TestOOMConcurrentClose(t *testing.T) {
	w := watchFixture(t, "/a")
	add := make(chan error, 1)
	wait, release := pauseAfterMapping(t, w, add)
	go func() { add <- w.AddFresh("/a") }()
	wait()
	require.False(t, w.life.TryLock())
	closed := make(chan error, 2)
	for range 2 {
		go func() { closed <- w.Close() }()
	}
	release()
	require.NoError(t, <-add)
	for range 2 {
		require.NoError(t, <-closed)
	}
	require.ErrorIs(t, w.AddFresh("/a"), errWatchUnavailable)
}

func TestOOMConcurrentAlias(t *testing.T) {
	w := watchFixture(t, "/a", "/b")
	a := filepath.Join(w.mountpoint, "a/memory.events")
	b := filepath.Join(w.mountpoint, "b/memory.events")
	require.NoError(t, os.Remove(b))
	require.NoError(t, os.Link(a, b))
	require.NoError(t, w.AddFresh("/a"))
	require.Error(t, w.AddFresh("/b"))
	require.Equal(t, 2, watchCount(t, w))
	event, err := w.OOMEvent("/a")
	require.NoError(t, err)
	writeTestFile(t, a, "oom_kill 1\n")
	require.NoError(t, w.drainEvents())
	select {
	case <-event:
	case <-time.After(time.Second):
		t.Fatal("alias removed the first watch")
	}
}

func TestOOMIdleOverflowBeforeCheckout(t *testing.T) {
	w := watchFixture(t, "/sandbox/unused")
	waiting := make(chan struct{}, 1)
	w.step = func(_, phase string) {
		if phase == "waiting" {
			waiting <- struct{}{}
		}
	}
	o := watchedPoolBackend(w)
	c := testPool(t, o, 1, 1, 1, 1, 0, store.NewMockStore())
	require.Eventually(t, func() bool { return c.idleID.Length() == 1 }, time.Second, time.Millisecond)
	name := c.idleID.Top()
	e, err := w.entry(name)
	require.NoError(t, err)
	var old <-chan struct{}
	for generation := 1; generation <= 2; generation++ {
		// Exercise the actual overflow decoder for both fresh and reset idle groups.
		var overflow [unix.SizeofInotifyEvent]byte
		binary.NativeEndian.PutUint32(overflow[4:], unix.IN_Q_OVERFLOW)
		w.eventsMu.Lock()
		w.handleEvents(overflow[:])
		w.eventsMu.Unlock()
		e.mu.Lock()
		ready := e.ready
		e.mu.Unlock()
		select {
		case <-ready:
			t.Fatal("overflow closed idle ready")
		default:
		}
		id, lease, err := c.AllocateFor("owner")
		require.NoError(t, err)
		require.Equal(t, name, id)
		event, err := c.OOMEventFor(id, lease)
		require.NoError(t, err)
		require.NotEqual(t, old, event)
		if old != nil {
			_, err := c.OOMKilledFor(id, old)
			require.ErrorIs(t, err, ErrStaleOOMLease)
		}
		select {
		case <-event:
			t.Fatal("previous OOM leaked")
		default:
		}
		writeTestFile(t, e.cgroupPath, "populated 1\n")
		done := make(chan error, 1)
		go func() {
			killed, err := c.OOMKilledFor(id, event)
			if err == nil && !killed {
				err = errors.New("missed final OOM")
			}
			done <- err
		}()
		select {
		case <-waiting:
		case err := <-done:
			t.Fatalf("Wait returned before notification: %v", err)
		case <-time.After(time.Second):
			t.Fatal("exit check did not start")
		}
		select {
		case <-ready:
			t.Fatal("premature exit")
		default:
		}
		writeTestFile(t, e.memoryPath, fmt.Sprintf("oom_kill %d\n", generation))
		require.NoError(t, <-done)
		select {
		case <-event:
		default:
			t.Fatal("missing OOM notification")
		}
		writeTestFile(t, e.cgroupPath, "populated 0\n")
		require.NoError(t, c.RecycleLease(id, lease))
		old = event
	}
}

func TestOOMReadFailureDoesNotSignalEmpty(t *testing.T) {
	w := watchFixture(t, "/a")
	require.NoError(t, w.AddFresh("/a"))
	e, err := w.entry("/a")
	require.NoError(t, err)
	writeTestFile(t, e.cgroupPath, "populated 1\n")
	waiting := make(chan struct{})
	w.step = func(_, phase string) {
		if phase == "waiting" {
			close(waiting)
		}
	}
	done := make(chan error, 1)
	go func() {
		killed, err := w.OOMKilled("/a")
		if err == nil && !killed {
			err = errors.New("read failure classified as normal exit")
		}
		done <- err
	}()
	<-waiting
	func() {
		w.eventsMu.Lock()
		defer w.eventsMu.Unlock()
		writeTestFile(t, e.memoryPath, "unreadable\n")
		writeTestFile(t, e.cgroupPath, "populated 0\n")
		w.observe(e, unix.IN_MODIFY, false)
		select {
		case <-e.ready:
			t.Fatal("bad counter signaled empty")
		default:
		}
		writeTestFile(t, e.memoryPath, "oom_kill 1\n")
	}()
	require.NoError(t, <-done)
}

func TestOOMLegacyRemoveSerializesAlias(t *testing.T) {
	w := watchFixture(t, "/a", "/b")
	a := filepath.Join(w.mountpoint, "a/memory.events")
	b := filepath.Join(w.mountpoint, "b/memory.events")
	require.NoError(t, os.Remove(b))
	require.NoError(t, os.Link(a, b))
	fallback := make(chan struct{})
	w.addWatch = func(fd int, path string, mask uint32) (int, error) {
		if mask&unix.IN_MASK_CREATE != 0 {
			if path == b {
				close(fallback)
			}
			return -1, unix.EINVAL
		}
		return unix.InotifyAddWatch(fd, path, mask)
	}
	require.NoError(t, w.AddFresh("/a"))
	e, err := w.entry("/a")
	require.NoError(t, err)
	paused, resume := make(chan struct{}), make(chan struct{})
	w.rmWatch = func(fd int, wd uint32) (int, error) {
		if int(wd) == e.memoryWD {
			close(paused)
			<-resume
		}
		return unix.InotifyRmWatch(fd, wd)
	}
	removed := make(chan struct{})
	go func() { w.Remove("/a"); close(removed) }()
	<-paused
	added := make(chan error, 1)
	go func() { added <- w.AddFresh("/b") }()
	<-fallback
	unlocked := w.legacy.TryLock()
	if unlocked {
		w.legacy.Unlock()
	}
	close(resume)
	<-removed
	require.False(t, unlocked, "fallback unprotected during rm_watch")
	require.NoError(t, <-added)
	require.Equal(t, 2, watchCount(t, w))
	event, err := w.OOMEvent("/b")
	require.NoError(t, err)
	writeTestFile(t, a, "oom_kill 1\n")
	require.NoError(t, w.drainEvents())
	select {
	case <-event:
	default:
		t.Fatal("old Remove revoked the new watch")
	}
	require.True(t, w.healthy())
}

func watchedPoolBackend(w *v2OOMWatcher) *poolBackend {
	return &poolBackend{watch: w, createFn: func(id string) (bool, error) {
		dir := filepath.Join(w.mountpoint, id)
		if err := os.Mkdir(dir, 0755); err != nil {
			return false, err
		}
		if err := os.WriteFile(filepath.Join(dir, "memory.events"), []byte("oom_kill 0\n"), 0600); err != nil {
			return true, err
		}
		return true, os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 0\n"), 0600)
	}}
}

func TestOOMOverflowKeepsPoolAvailable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := watchFixture(t, "/sandbox/unused")
		// Drive the decoder synchronously in this bubble. Keep the real
		// inotify FD for installation and Reset, without a blocking epoll.
		require.NoError(t, wakeEventFD(w.wakeFD))
		w.wg.Wait()
		entered, resume := make(chan struct{}), make(chan struct{})
		w.step = func(_, phase string) {
			if phase == "rescan" {
				close(entered)
				<-resume
			}
		}
		o := watchedPoolBackend(w)
		c := testPool(t, o, 4, 2, 1, 0, 1, store.NewMockStore())
		id, lease, err := c.AllocateFor("first")
		require.NoError(t, err)
		// Reset completes before the retirement batch timer fires. Hold
		// the rescan across the durable commit and the return to idle.
		recycled := make(chan error, 1)
		go func() { recycled <- c.RecycleLease(id, lease) }()
		synctest.Wait()
		done := make(chan struct{})
		go func() {
			var overflow [unix.SizeofInotifyEvent]byte
			binary.NativeEndian.PutUint32(overflow[4:], unix.IN_Q_OVERFLOW)
			w.eventsMu.Lock()
			w.handleEvents(overflow[:])
			w.eventsMu.Unlock()
			close(done)
		}()
		<-entered
		defer func() {
			close(resume)
			<-done
		}()
		require.NoError(t, <-recycled)
		reused, _, stats, err := c.AllocateWithStats(t.Context(), "second")
		require.NoError(t, err)
		require.True(t, stats.Hit)
		require.Equal(t, id, reused)
		_, _, err = c.AllocateFor("fresh")
		require.NoError(t, err)
		// Let fill observe activity and then a quiet low-watermark tick.
		time.Sleep(time.Second)
		synctest.Wait()
		require.Equal(t, 2, c.idleID.Length())
		require.Zero(t, o.deleted.Load())
		checkPool(t, c, 0)
	})
}
