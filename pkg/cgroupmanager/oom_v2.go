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
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/inclusionAI/sandboxd/internal/keyedlock"
	"github.com/sirupsen/logrus"
)

const v2OOMEventSettleTimeout = time.Second

type v2OOMEntry struct {
	name        string
	memoryPath  string
	cgroupPath  string
	memoryWD    int
	cgroupWD    int
	mu          sync.Mutex
	removed     bool
	waiting     bool
	ready       chan struct{}
	readyClosed bool
	baseline    uint64
	triggered   atomic.Bool
	oomEvent    chan struct{}
	oomClosed   bool
}

type v2OOMWatcher struct {
	mountpoint string
	inotifyFD  int
	epollFD    int
	wakeFD     int

	// eventsMu serializes reads from the shared inotify fd. OOMKilled drains
	// already-queued notifications and waits for either an OOM increment or
	// an empty cgroup, so runtime Wait cannot outrun the kernel notifications.
	eventsMu    sync.Mutex
	eventBuffer []byte

	mu     sync.RWMutex
	byName map[string]*v2OOMEntry
	byWD   map[int]*v2OOMEntry

	watchLifetime
	names keyedlock.Locks
	// Old kernels without IN_MASK_CREATE require serialization until
	// the two descriptors are visible in byWD. Revocation holds the
	// read side until rm_watch completes to exclude alias installation.
	legacy   sync.RWMutex
	step     func(string, string)
	addWatch func(int, string, uint32) (int, error)
	rmWatch  func(int, uint32) (int, error)
	wg       sync.WaitGroup
}

func newV2OOMWatcher(mountpoint string) (*v2OOMWatcher, error) {
	inotifyFD, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("create cgroup v2 OOM inotify: %w", err)
	}
	epollFD, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		_ = unix.Close(inotifyFD)
		return nil, fmt.Errorf("create cgroup v2 OOM epoll: %w", err)
	}
	wakeFD, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		_ = unix.Close(epollFD)
		_ = unix.Close(inotifyFD)
		return nil, fmt.Errorf("create cgroup v2 OOM wake eventfd: %w", err)
	}
	for fd, label := range map[int]string{
		inotifyFD: "inotify",
		wakeFD:    "wake eventfd",
	} {
		if err := unix.EpollCtl(epollFD, unix.EPOLL_CTL_ADD, fd, &unix.EpollEvent{
			Events: unix.EPOLLIN,
			Fd:     int32(fd),
		}); err != nil {
			_ = unix.Close(wakeFD)
			_ = unix.Close(epollFD)
			_ = unix.Close(inotifyFD)
			return nil, fmt.Errorf("register cgroup v2 OOM %s: %w", label, err)
		}
	}

	watcher := &v2OOMWatcher{
		mountpoint: mountpoint,
		addWatch:   unix.InotifyAddWatch, rmWatch: unix.InotifyRmWatch,
		inotifyFD:   inotifyFD,
		epollFD:     epollFD,
		wakeFD:      wakeFD,
		eventBuffer: make([]byte, 64*1024),
		byName:      make(map[string]*v2OOMEntry),
		byWD:        make(map[int]*v2OOMEntry),
	}
	watcher.wg.Add(1)
	go watcher.run()
	return watcher, nil
}

func (w *v2OOMWatcher) Add(name string) error      { return w.install(name, false) }
func (w *v2OOMWatcher) AddFresh(name string) error { return w.install(name, true) }

func (w *v2OOMWatcher) phase(name, step string) {
	if w.step != nil {
		w.step(name, step)
	}
}

func (w *v2OOMWatcher) unwatch(wd int) {
	if _, err := w.rmWatch(w.inotifyFD, uint32(wd)); err != nil {
		w.fail(fmt.Errorf("remove OOM watch %d: %w", wd, err))
	}
}

// Publish both WD mappings before the verification read. An event
// consumed before publication is covered by that read. Later events
// operate on the same entry under its own lock, even before byName.
func (w *v2OOMWatcher) install(name string, fresh bool) error {
	w.life.RLock()
	defer w.life.RUnlock()
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return errOwnership
	}
	unlock, _ := w.names.Acquire(context.Background(), name)
	defer unlock()
	if !w.healthy() {
		return errWatchUnavailable
	}
	w.mu.RLock()
	existing := w.byName[name]
	w.mu.RUnlock()
	if existing != nil {
		if fresh {
			return errOwnership
		}
		return nil
	}
	e := &v2OOMEntry{name: name, memoryPath: filepath.Join(w.mountpoint, name, "memory.events"),
		cgroupPath: filepath.Join(w.mountpoint, name, "cgroup.events"), ready: make(chan struct{}),
		oomEvent: make(chan struct{})}
	baseline, err := readOOMKillCount(e.memoryPath)
	if err != nil {
		return fmt.Errorf("read OOM baseline for %s: %w", name, err)
	}
	e.baseline = baseline
	w.phase(name, "baseline")
	const mask = unix.IN_MODIFY | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
	owned := make([]int, 0, 2)
	committed := false
	legacy := false
	defer func() {
		if !committed {
			if !legacy {
				w.legacy.RLock()
				defer w.legacy.RUnlock()
			}
			w.mu.Lock()
			for _, wd := range owned {
				if w.byWD[wd] == e {
					delete(w.byWD, wd)
				}
			}
			w.mu.Unlock()
			e.mu.Lock()
			e.removed = true
			e.signalReady()
			e.mu.Unlock()
			for i := len(owned) - 1; i >= 0; i-- {
				w.unwatch(owned[i])
			}
		}
		if legacy {
			w.legacy.Unlock()
		}
	}()
	for i, path := range []string{e.memoryPath, e.cgroupPath} {
		wd, err := w.addWatch(w.inotifyFD, path, mask|unix.IN_MASK_CREATE)
		if errors.Is(err, unix.EINVAL) {
			if !legacy {
				w.legacy.Lock()
				legacy = true
			}
			wd, err = w.addWatch(w.inotifyFD, path, mask)
		}
		if err != nil {
			if errors.Is(err, unix.EEXIST) {
				w.fail(err)
			}
			return fmt.Errorf("watch %s: %w", path, err)
		}
		w.mu.RLock()
		conflict := w.byWD[wd] != nil
		w.mu.RUnlock()
		if conflict || i == 1 && wd == owned[0] {
			w.fail(errOwnership)
			return errOwnership
		}
		owned = append(owned, wd)
		w.phase(name, filepath.Base(path))
	}
	e.memoryWD, e.cgroupWD = owned[0], owned[1]
	w.mu.Lock()
	if w.byName[name] != nil || w.byWD[e.memoryWD] != nil || w.byWD[e.cgroupWD] != nil {
		w.mu.Unlock()
		owned = nil // ambiguous ownership, only Close may release these
		w.fail(errOwnership)
		return errOwnership
	}
	if !w.healthy() {
		w.mu.Unlock()
		return errWatchUnavailable
	}
	w.byWD[e.memoryWD], w.byWD[e.cgroupWD] = e, e
	w.mu.Unlock()
	w.phase(name, "mapped")
	e.mu.Lock()
	current, err := readOOMKillCount(e.memoryPath)
	if err == nil && current > baseline {
		e.markOOM()
	}
	if err == nil && fresh {
		var populated bool
		populated, err = readCgroupPopulated(e.cgroupPath)
		if err == nil && (populated || current != 0 || baseline != 0 || e.triggered.Load()) {
			err = fmt.Errorf("unexpected activity in fresh cgroup %s", name)
		}
	}
	e.mu.Unlock()
	if err != nil {
		return fmt.Errorf("verify OOM subscription for %s: %w", name, err)
	}
	w.phase(name, "verified")
	w.mu.Lock()
	if !w.healthy() || w.byName[name] != nil || fresh && e.triggered.Load() {
		w.mu.Unlock()
		return errWatchUnavailable
	}
	w.byName[name] = e
	committed = true
	w.mu.Unlock()
	return nil
}

func (w *v2OOMWatcher) Remove(name string) {
	w.life.RLock()
	defer w.life.RUnlock()
	unlock, _ := w.names.Acquire(context.Background(), filepath.Clean(name))
	defer unlock()
	w.legacy.RLock()
	defer w.legacy.RUnlock()
	w.mu.Lock()
	entry, exists := w.byName[name]
	if exists {
		delete(w.byName, name)
		delete(w.byWD, entry.memoryWD)
		delete(w.byWD, entry.cgroupWD)
	}
	w.mu.Unlock()
	if !exists {
		return
	}

	entry.mu.Lock()
	entry.removed = true
	entry.signalReady()
	entry.mu.Unlock()
	w.unwatch(entry.cgroupWD)
	w.unwatch(entry.memoryWD)
}

func (w *v2OOMWatcher) Reset(name string) error {
	w.life.RLock()
	defer w.life.RUnlock()
	unlock, _ := w.names.Acquire(context.Background(), filepath.Clean(name))
	defer unlock()
	entry, err := w.entry(name)
	if err != nil {
		return err
	}
	if err := w.drainEvents(); err != nil {
		return fmt.Errorf("drain cgroup v2 OOM events before reset: %w", err)
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.removed {
		return fmt.Errorf("OOM watcher for cgroup %s was removed", name)
	}
	current, err := readOOMKillCount(entry.memoryPath)
	if err != nil {
		return fmt.Errorf("reset OOM baseline for %s: %w", name, err)
	}
	entry.baseline = current
	entry.triggered.Store(false)
	entry.oomEvent = make(chan struct{})
	entry.oomClosed = false
	entry.waiting = false
	entry.ready = make(chan struct{})
	entry.readyClosed = false
	return nil
}

func (w *v2OOMWatcher) OOMKilled(name string) (bool, error) {
	w.life.RLock()
	defer w.life.RUnlock()
	entry, err := w.entry(name)
	if err != nil {
		return false, err
	}
	if err := w.drainEvents(); err != nil {
		return false, fmt.Errorf("drain cgroup v2 OOM events: %w", err)
	}

	entry.mu.Lock()
	if entry.removed {
		entry.mu.Unlock()
		return false, fmt.Errorf("OOM watcher for cgroup %s was removed", name)
	}
	// Only the runtime's exit check can arm empty-group completion.
	// Retry failed reads on the next notification or once at the deadline.
	entry.waiting = true
	if !entry.triggered.Load() {
		_ = entry.sample()
	}
	if entry.triggered.Load() {
		entry.mu.Unlock()
		return true, nil
	}
	ready := entry.ready
	entry.mu.Unlock()

	w.phase(name, "waiting")
	timer := time.NewTimer(v2OOMEventSettleTimeout)
	defer timer.Stop()
	select {
	case <-ready:
	case <-timer.C:
	}

	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.removed {
		return false, fmt.Errorf("OOM watcher for cgroup %s was removed", name)
	}
	if entry.ready != ready {
		return false, ErrStaleOOMLease
	}
	if !entry.triggered.Load() {
		if err := entry.sample(); err != nil && !entry.triggered.Load() {
			return false, fmt.Errorf("verify final OOM state for %s: %w", name, err)
		}
	}
	return entry.triggered.Load(), nil
}

func (w *v2OOMWatcher) entry(name string) (*v2OOMEntry, error) {
	w.mu.RLock()
	entry, exists := w.byName[name]
	w.mu.RUnlock()
	if !exists {
		return nil, fmt.Errorf("OOM watcher for cgroup %s is not registered", name)
	}
	return entry, nil
}

func (w *v2OOMWatcher) run() {
	defer w.wg.Done()
	events := make([]unix.EpollEvent, 2)
	for !w.closed.Load() {
		count, err := unix.EpollWait(w.epollFD, events, 1000)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			w.fail(err)
			return
		}
		for _, event := range events[:count] {
			fd := int(event.Fd)
			if fd == w.wakeFD {
				return
			}
			if fd != w.inotifyFD {
				continue
			}
			if err := w.drainEvents(); err != nil {
				w.fail(err)
				return
			}
		}
	}
}

func (w *v2OOMWatcher) drainEvents() error {
	w.eventsMu.Lock()
	defer w.eventsMu.Unlock()

	for {
		bytesRead, err := unix.Read(w.inotifyFD, w.eventBuffer)
		switch {
		case errors.Is(err, unix.EAGAIN):
			return nil
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			return err
		case bytesRead == 0:
			return nil
		default:
			w.handleEvents(w.eventBuffer[:bytesRead])
		}
	}
}

func (w *v2OOMWatcher) handleEvents(buffer []byte) {
	for offset := 0; offset+unix.SizeofInotifyEvent <= len(buffer); {
		raw := (*unix.InotifyEvent)(unsafe.Pointer(&buffer[offset]))
		offset += unix.SizeofInotifyEvent + int(raw.Len)

		if raw.Mask&unix.IN_Q_OVERFLOW != 0 {
			w.rescan()
			continue
		}
		w.mu.RLock()
		e := w.byWD[int(raw.Wd)]
		w.mu.RUnlock()
		if e != nil {
			w.observe(e, raw.Mask, false)
		}
	}
}

// eventsMu serializes rescans with Reset and OOMKilled. New installs
// verify their counters after publishing the watch descriptors, so only
// a failed rescan needs to block checkouts.
func (w *v2OOMWatcher) rescan() {
	logrus.Warn("cgroup OOM inotify queue overflow, rescanning subscriptions")
	w.mu.RLock()
	entries := make([]*v2OOMEntry, 0, len(w.byName))
	for wd, e := range w.byWD {
		if wd == e.memoryWD {
			entries = append(entries, e)
		}
	}
	w.mu.RUnlock()
	w.phase("", "rescan")
	for _, e := range entries {
		w.observe(e, 0, true)
	}
}
func (w *v2OOMWatcher) observe(e *v2OOMEntry, mask uint32, strict bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.removed {
		return
	}
	if mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_IGNORED) != 0 {
		w.fail(fmt.Errorf("lost OOM watch for %s", e.name))
		return
	}
	if err := e.sample(); err != nil {
		if strict {
			w.fail(fmt.Errorf("unreliable OOM rescan for %s: %w", e.name, err))
			return
		}
		// Retry a transient event read once, including before Wait. If
		// still unreadable, leave ready open for the final deadline check.
		_ = e.sample()
	}
}

// Called with e.mu held. Read the counter after populated so an exit
// between the two reads cannot hide an OOM behind a stale counter.
func (e *v2OOMEntry) sample() error {
	populated, popErr := readCgroupPopulated(e.cgroupPath)
	count, err := readOOMKillCount(e.memoryPath)
	if err != nil {
		return err
	}
	if count < e.baseline {
		return fmt.Errorf("oom_kill regressed from %d to %d", e.baseline, count)
	}
	if count > e.baseline {
		e.markOOM()
	}
	if e.waiting && (e.triggered.Load() || popErr == nil && !populated) {
		e.signalReady()
	}
	return popErr
}

func (e *v2OOMEntry) signalReady() {
	if e.readyClosed {
		return
	}
	close(e.ready)
	e.readyClosed = true
}

func (w *v2OOMWatcher) Close() error {
	w.life.Lock()
	defer w.life.Unlock()
	if w.closed.Swap(true) {
		return w.closeErr
	}
	wakeErr := wakeEventFD(w.wakeFD)
	w.wg.Wait()

	w.mu.Lock()
	entries := make([]*v2OOMEntry, 0, len(w.byName))
	for _, entry := range w.byName {
		entries = append(entries, entry)
	}
	w.byName = make(map[string]*v2OOMEntry)
	w.byWD = make(map[int]*v2OOMEntry)
	w.mu.Unlock()
	for _, entry := range entries {
		entry.mu.Lock()
		entry.removed = true
		entry.signalReady()
		_, _ = unix.InotifyRmWatch(w.inotifyFD, uint32(entry.memoryWD))
		_, _ = unix.InotifyRmWatch(w.inotifyFD, uint32(entry.cgroupWD))
		entry.mu.Unlock()
	}
	w.closeErr = errors.Join(wakeErr, unix.Close(w.wakeFD), unix.Close(w.inotifyFD), unix.Close(w.epollFD))
	return w.closeErr
}

func (e *v2OOMEntry) markOOM() {
	e.triggered.Store(true)
	if !e.oomClosed && e.oomEvent != nil {
		close(e.oomEvent)
		e.oomClosed = true
	}
}

func (w *v2OOMWatcher) OOMEvent(name string) (<-chan struct{}, error) {
	w.life.RLock()
	defer w.life.RUnlock()
	e, err := w.entry(name)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.removed {
		return nil, fmt.Errorf("OOM watcher for %s was removed", name)
	}
	return e.oomEvent, nil
}

func (w *v2OOMWatcher) killOnOOM(name string, event <-chan struct{}, kill func() error) error {
	w.life.RLock()
	defer w.life.RUnlock()
	e, err := w.entry(name)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	// Reset takes this lock before returning a cgroup to the pool. An old
	// monitor must never kill processes belonging to a later lease.
	if e.removed || e.oomEvent != event || !e.triggered.Load() {
		return fmt.Errorf("%s: %w", name, ErrStaleOOMLease)
	}
	return kill()
}

func readOOMKillCount(path string) (uint64, error) {
	return readEventValue(path, "oom_kill")
}

func readCgroupPopulated(path string) (bool, error) {
	populated, err := readEventValue(path, "populated")
	if err != nil {
		return false, err
	}
	return populated != 0, nil
}

func readEventValue(path, key string) (uint64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var fields [2]string
		count := 0
		for field := range strings.FieldsSeq(scanner.Text()) {
			if count < len(fields) {
				fields[count] = field
			}
			count++
		}
		if count == 0 || fields[0] != key {
			continue
		}
		if count != len(fields) {
			return 0, fmt.Errorf("invalid %s entry %q", key, scanner.Text())
		}
		return strconv.ParseUint(fields[1], 10, 64)
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("%s does not contain %s", filepath.Base(path), key)
}
