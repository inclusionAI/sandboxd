// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package cgroupmanager

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/metrics"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/sirupsen/logrus"
)

func (c *CgroupManager) begin() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped.Load() {
		return false
	}
	c.opWG.Add(1)
	return true
}

func (c *CgroupManager) high() int { return min(c.cacheSize, c.max) }

// Notifications convey no ownership. Only the head may take a child or
// reserve a permit, and every departure passes the baton.
func (c *CgroupManager) notifyLocked() {
	if head := c.waiters.Front(); head != nil {
		select {
		case head.Value.(chan struct{}) <- struct{}{}:
		default:
		}
	}
}

func (c *CgroupManager) canCreateLocked() bool {
	return !c.frozen && c.creating < c.workers && c.total+c.gcPending < c.max
}

// U + D + R includes quarantined paths and both kinds of in-flight
// checkout. Derive it from the pool invariant without scanning map shards.
func (c *CgroupManager) claimedLocked() int {
	return c.total - c.idleID.Length() - len(c.retiring)
}

func (c *CgroupManager) checkLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.stopped.Load() {
		return errCgroupManagerStopped
	}
	if !c.oom.healthy() {
		return errWatchUnavailable
	}
	if c.nextLease.Load() >= math.MaxUint64-1 {
		return errors.New("cgroup lease sequence exhausted")
	}
	return nil
}

// An empty ID on success represents one reserved physical slot and permit.
func (c *CgroupManager) reserve(ctx context.Context) (string, error) {
	var waiter *list.Element
	var timer *time.Timer
	var timeout <-chan time.Time
	c.mu.Lock()
	c.activity++
	defer func() {
		if waiter != nil {
			c.waiters.Remove(waiter)
		}
		c.notifyLocked()
		c.mu.Unlock()
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		if err := c.checkLocked(ctx); err != nil {
			return "", err
		}
		if c.waiters.Front() == waiter {
			claimed := c.claimedLocked()
			if claimed < c.max {
				if id := c.idleID.Pop(); id != "" {
					c.checking++
					return id, nil
				}
			}
			if c.frozen {
				return "", errOwnership
			}
			if c.canCreateLocked() {
				c.total++
				c.creating++
				return "", nil
			}
			if claimed-c.creating-c.checking >= c.max {
				return "", errord.ErrResourceExhausted
			}
			if waiter != nil && c.creating+c.checking == 0 && timer == nil {
				c.mu.Unlock()
				timer = time.NewTimer(2 * time.Second)
				timeout = timer.C
				c.mu.Lock()
				continue
			}
		}
		if waiter == nil {
			if c.waiters.Len() >= c.max {
				return "", errord.ErrResourceExhausted
			}
			waiter = c.waiters.PushBack(make(chan struct{}, 1))
			continue
		}
		wake := waiter.Value.(chan struct{})
		c.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-c.stopCh:
		case <-wake:
		case <-timeout:
			c.mu.Lock()
			if (c.idleID.Length() == 0 || c.claimedLocked() >= c.max) && !c.canCreateLocked() {
				return "", errord.ErrResourceExhausted
			}
			timeout = nil
			continue
		}
		c.mu.Lock()
	}
}

// AllocationStats measures the manager stages before the caller logs them.
type AllocationStats struct {
	Wait, Create, Watch, Elapsed time.Duration
	Hit                          bool
}

func (c *CgroupManager) AllocateFor(owner string) (string, Lease, error) {
	return c.AllocateForContext(context.Background(), owner)
}

func (c *CgroupManager) AllocateForContext(ctx context.Context, owner string) (string, Lease, error) {
	id, lease, _, err := c.AllocateWithStats(ctx, owner)
	return id, lease, err
}

func (c *CgroupManager) AllocateWithStats(ctx context.Context, owner string) (string, Lease, AllocationStats, error) {
	var stats AllocationStats
	if owner == "" {
		return "", Lease{}, stats, errors.New("empty cgroup owner")
	}
	if !c.begin() {
		return "", Lease{}, stats, errCgroupManagerStopped
	}
	defer c.opWG.Done()
	start := time.Now()
	id, err := c.reserve(ctx)
	stats.Wait = time.Since(start)
	stats.Elapsed = stats.Wait
	if err != nil {
		return "", Lease{}, stats, err
	}
	stats.Hit = id != ""
	if !stats.Hit {
		id, err = c.build(ctx, &stats)
		stats.Elapsed = time.Since(start)
		if err != nil {
			return "", Lease{}, stats, err
		}
	}
	unlock, err := c.leaseLocks.Acquire(ctx, id)
	c.mu.Lock()
	// D/R is already included until this checkout settles under mu.
	if err == nil && c.claimedLocked() > c.max {
		err = errord.ErrResourceExhausted
	}
	if stats.Hit {
		c.checking--
	} else {
		c.creating--
		c.cgroups.Set(id, struct{}{})
	}
	if err == nil {
		err = c.checkLocked(ctx)
	}
	var lease Lease
	discard := false
	if err == nil {
		lease = Lease{OwnerID: owner, Serial: c.nextLease.Add(1)}
		c.usingID.Set(id, lease)
		c.storeDirty.Store(true)
	} else {
		discard = c.returnLocked(id, true)
	}
	c.notifyLocked()
	c.mu.Unlock()
	if unlock != nil {
		unlock()
	}
	if discard {
		c.enqueueGC(id, true, true)
	}
	stats.Elapsed = time.Since(start)
	if err != nil {
		return "", Lease{}, stats, err
	}
	return id, lease, stats, nil
}

// build owns the reservation until it either settles a failure or hands a
// fully watched but unpublished group back to its sole caller.
func (c *CgroupManager) build(ctx context.Context, s *AllocationStats) (string, error) {
	start := time.Now()
	id, err := c.generator.Next()
	owned := false
	if err == nil {
		owned, err = c.ops.createFresh(c.rootName, id, c.pidsMax)
		s.Create = time.Since(start)
		if err == nil {
			err = ctx.Err()
		}
		if err == nil {
			start = time.Now()
			err = c.oom.AddFresh(id)
			s.Watch = time.Since(start)
			if err != nil {
				err = fmt.Errorf("watch fresh cgroup %s: %w", id, err)
			}
		}
	}
	if err == nil {
		return id, nil
	}
	conflict := errors.Is(err, errOwnership)
	if !owned && !conflict && id != "" {
		c.generator.Release(id)
	}
	c.mu.Lock()
	c.creating--
	c.total--
	if conflict {
		c.frozen = true
	}
	if owned {
		c.gcPending++
	}
	c.notifyLocked()
	c.mu.Unlock()
	if owned {
		c.enqueueGC(id, true, false)
	}
	return "", err
}

func (c *CgroupManager) discardLocked(id string) {
	c.cgroups.Remove(id)
	c.total--
	c.gcPending++
}

func (c *CgroupManager) returnLocked(id string, clean bool) bool {
	if clean && c.total <= c.max && !c.stopped.Load() && c.oom.healthy() && c.idleID.Length() < c.high() {
		c.idleID.Push(id)
		return false
	}
	c.discardLocked(id)
	return true
}

// StopRefill pauses optional production during partial service shutdown.
// Deletes and saves can still finish while active leases remain.
func (c *CgroupManager) StopRefill() { c.backgroundOff.Store(true) }

func (c *CgroupManager) fill() {
	defer c.opWG.Done()
	target := c.prewarm
	var last uint64
	delay := 250 * time.Millisecond
	for {
		c.mu.Lock()
		quiet := last == c.activity && c.waiters.Len() == 0 && c.creating+c.checking == 0
		last = c.activity
		if !quiet {
			target = 0
		}
		if c.stopped.Load() || c.backgroundOff.Load() || !c.oom.healthy() || c.frozen {
			c.mu.Unlock()
			return
		}
		if c.idleID.Length() >= target || !c.canCreateLocked() {
			target = 0
			c.mu.Unlock()
			if c.low == 0 {
				return
			}
			select {
			case <-c.stopCh:
				return
			case <-time.After(delay):
			}
			c.mu.Lock()
			if c.activity == last && c.idleID.Length() < c.low {
				target = c.high()
			}
			c.mu.Unlock()
			continue
		}
		c.total++
		c.creating++
		c.mu.Unlock()
		id, err := c.build(context.Background(), &AllocationStats{})
		if err != nil {
			logrus.WithError(err).Warn("cgroup prewarm failed")
			target = 0
			delay = min(delay*2, gcMaxBackoff)
			continue
		}
		delay = 250 * time.Millisecond
		c.mu.Lock()
		c.creating--
		c.cgroups.Set(id, struct{}{})
		discard := c.returnLocked(id, true)
		c.notifyLocked()
		c.mu.Unlock()
		if discard {
			c.enqueueGC(id, true, true)
		}
	}
}

func (c *CgroupManager) enqueueGC(id string, rollback, watched bool) {
	if watched {
		c.oom.Remove(id)
	}
	if rollback {
		c.mu.Lock()
		if c.gcRollback == nil {
			c.gcRollback = make(map[string]bool)
		}
		c.gcRollback[id] = true
		c.mu.Unlock()
	}
	c.gcQueue.Push(id)
	metrics.RecordGcQueueLength(config.ResourceNameCgroup, float64(c.gcQueue.Length()))
	select {
	case c.gcWake <- struct{}{}:
	default:
	}
}

type retry struct {
	attempt int
	due     time.Time
}

// Keep delayed entries off the ready queue. A failed rollback never
// authorizes a kill, even if the directory unexpectedly becomes populated.
func (c *CgroupManager) gc() {
	defer c.wg.Done()
	retries := map[string]retry{}
	preferRetry := false
	stop := c.gcStop
	var deadline time.Time
	for {
		select {
		case <-stop:
			stop = nil
			deadline = time.Now().Add(2 * time.Second)
		default:
		}
		// Alternate the oldest due retry and fresh work while both are
		// available. Neither queue has to drain to service the other.
		var id, oldest string
		var next time.Time
		if !preferRetry {
			id = c.gcQueue.Pop()
		}
		if id == "" {
			for name, r := range retries {
				if next.IsZero() || r.due.Before(next) {
					next, oldest = r.due, name
				}
			}
			if oldest != "" && !time.Now().Before(next) {
				id = oldest
			} else if preferRetry {
				id = c.gcQueue.Pop()
			}
		}
		metrics.RecordGcQueueLength(config.ResourceNameCgroup, float64(c.gcQueue.Length()))
		if id == "" {
			if stop == nil && len(retries) == 0 {
				return
			}
			var timer *time.Timer
			var wake <-chan time.Time
			if !next.IsZero() {
				if stop == nil && deadline.Before(next) {
					next = deadline
				}
				timer = time.NewTimer(time.Until(next))
				wake = timer.C
			}
			select {
			case <-stop:
				stop = nil
				deadline = time.Now().Add(2 * time.Second)
			case <-c.gcWake:
			case <-wake:
			}
			if timer != nil {
				timer.Stop()
			}
			if stop == nil && time.Now().After(deadline) {
				for name := range retries {
					c.gcErr = errors.Join(c.gcErr, fmt.Errorf("unresolved cgroup deletion %s", name))
				}
				return
			}
			continue
		}
		preferRetry = id != oldest
		c.mu.Lock()
		rollback := c.gcRollback[id]
		c.mu.Unlock()
		err := c.removeCgroupFromSystem(id, rollback)
		if err == nil {
			delete(retries, id)
			c.mu.Lock()
			delete(c.gcRollback, id)
			c.mu.Unlock()
			c.generator.Release(id)
			c.mu.Lock()
			c.gcPending--
			c.notifyLocked()
			c.mu.Unlock()
			continue
		}
		if rollback && errors.Is(err, errOwnership) {
			// Never revisit an ambiguous name, even if the original inode
			// number is later recycled. Keep its reservation and GC debt.
			delete(retries, id)
			c.gcErr = errors.Join(c.gcErr, fmt.Errorf("quarantined rollback %s: %w", id, err))
			logrus.WithError(err).Errorf("quarantined cgroup rollback %s", id)
			continue
		}
		if !rollback {
			err = errors.Join(err, c.ops.kill(id))
		}
		r := retries[id]
		r.attempt++
		logrus.WithError(err).Warnf("delete cgroup %s attempt %d", id, r.attempt)
		if stop == nil && time.Now().After(deadline) {
			c.gcErr = errors.Join(c.gcErr, fmt.Errorf("delete %s: %w", id, err))
			delete(retries, id)
			continue
		}
		r.due = time.Now().Add(gcBackoff(r.attempt))
		retries[id] = r
	}
}
