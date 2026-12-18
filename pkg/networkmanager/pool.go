// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkmanager

import (
	"container/list"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/sirupsen/logrus"
)

const refillQuiet = 250 * time.Millisecond

// All fields except the channel itself are guarded by mu.
type poolState struct {
	waiters                         list.List
	creating, returning, foreground int
	background                      bool
	maintain                        chan struct{}
	refillAfter                     time.Time
}

type reservation struct {
	ip   string
	idle *NetResource
	cold bool
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (m *InterfaceManager) wakeHead() {
	if head := m.waiters.Front(); head != nil {
		signal(head.Value.(chan struct{}))
	}
}

func (m *InterfaceManager) end() {
	m.mu.Lock()
	m.foreground--
	if m.foreground == 0 {
		signal(m.maintain)
	}
	m.mu.Unlock()
	m.opWG.Done()
}

// A waiter holds neither an IP nor a slot. Only the head can turn inventory
// into a reservation. Hot TAPs bypass the creation limit.
func (m *InterfaceManager) admit(ctx context.Context, ephemeral bool) (reservation, error) {
	var waiter *list.Element
	var wake chan struct{}
	m.mu.Lock()
	defer func() {
		if waiter != nil {
			m.waiters.Remove(waiter)
		}
		m.wakeHead()
		m.mu.Unlock()
	}()
	for {
		if err := ctx.Err(); err != nil {
			return reservation{}, err
		}
		if m.closed || m.frozen != nil {
			return reservation{}, errord.ErrUnavailable
		}
		if m.waiters.Front() == waiter {
			if m.total <= m.size && !ephemeral {
				if idle := m.interfaces.Pop(); idle != nil {
					return reservation{ip: idle.Ip.String(), idle: idle}, nil
				}
			}
			canGrow := m.total < m.size && m.idleIp.Length() > 0
			evict := ephemeral && !canGrow && m.total <= m.size && m.interfaces.Length() > 0
			if canGrow || evict {
				if m.creating < max(1, m.options.Workers) {
					m.creating++
					if evict {
						idle := m.interfaces.Pop()
						return reservation{ip: idle.Ip.String(), idle: idle, cold: true}, nil
					}
					m.total++
					return reservation{ip: m.idleIp.Pop(), cold: true}, nil
				}
			} else if !m.background && m.returning == 0 {
				return reservation{}, errord.ErrResourceExhausted
			}
		}
		if waiter == nil {
			if m.waiters.Len() >= m.size {
				return reservation{}, errord.ErrResourceExhausted
			}
			wake = make(chan struct{}, 1)
			waiter = m.waiters.PushBack(wake)
		}
		m.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
		case <-m.stopCh:
		}
		m.mu.Lock()
	}
}

func (m *InterfaceManager) created() {
	m.mu.Lock()
	m.creating--
	m.wakeHead()
	m.mu.Unlock()
}

// Return the exact object on cancellation before mutation. Unknown cleanup
// outcomes retain a counted slot outside the durable active set.
func (m *InterfaceManager) putBack(r reservation, err error) {
	if errors.Is(err, errStranded) {
		logrus.WithError(err).WithField("ip", r.ip).Error("quarantined uncommitted endpoint")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settle(r, err)
}

func (m *InterfaceManager) settle(r reservation, err error) {
	switch {
	case errors.Is(err, errStranded) || m.frozen != nil:
		m.stranded = append(m.stranded, r.ip)
	case r.idle != nil:
		m.interfaces.Push(r.idle)
	default:
		m.idleIp.Push(r.ip)
		m.total--
	}
	m.wakeHead()
}

func (m *InterfaceManager) Allocate() (string, error) { return m.AllocateFor("") }
func (m *InterfaceManager) AllocateFor(id string) (string, error) {
	return m.AllocateForContext(context.Background(), id)
}
func (m *InterfaceManager) AllocateEphemeral(id string) (string, error) {
	return m.AllocateEphemeralContext(context.Background(), id)
}
func (m *InterfaceManager) AllocateForContext(ctx context.Context, id string) (string, error) {
	return m.allocate(ctx, id, false)
}
func (m *InterfaceManager) AllocateEphemeralContext(ctx context.Context, id string) (string, error) {
	return m.allocate(ctx, id, true)
}

type allocationTiming struct {
	start, last                    time.Time
	wait, create, activate, commit int64
	source                         string
}

func (t *allocationTiming) mark(dest *int64) {
	if !t.start.IsZero() {
		now := time.Now()
		*dest = now.Sub(t.last).Microseconds()
		t.last = now
	}
}

func (m *InterfaceManager) allocate(ctx context.Context, id string, ephemeral bool) (string, error) {
	var timing allocationTiming
	if logrus.IsLevelEnabled(logrus.DebugLevel) {
		timing.start = time.Now()
		timing.last = timing.start
		timing.source = "cold"
		if ephemeral {
			timing.source = "ephemeral"
		}
		defer func() {
			logrus.WithFields(logrus.Fields{"sandbox_id": id, "source": timing.source,
				"wait_us": timing.wait, "create_us": timing.create, "activate_us": timing.activate,
				"commit_us": timing.commit, "total_us": time.Since(timing.start).Microseconds()}).Debug("network allocation")
		}()
	}
	if err := m.begin(); err != nil {
		return "", err
	}
	defer m.end()
	if ephemeral && !config.IsValidSandboxID(id) {
		return "", fmt.Errorf("invalid sandbox ID %q", id)
	}
	r, err := m.admit(ctx, ephemeral)
	timing.mark(&timing.wait)
	if err != nil {
		return "", err
	}
	if r.idle != nil {
		timing.source = "idle"
		if ephemeral {
			timing.source = "evict"
		}
	}
	if m.options.Low > 0 {
		m.mu.Lock()
		m.refillAfter = time.Now().Add(refillQuiet)
		m.mu.Unlock()
	}
	return m.handoff(ctx, id, r, ephemeral, &timing)
}

func (m *InterfaceManager) handoff(ctx context.Context, id string, r reservation, ephemeral bool, t *allocationTiming) (string, error) {
	var key string
	var err error
	var v *vethCreation
	if ephemeral {
		key, v, err = m.prepareVeth(ctx, id, r, t)
	} else {
		key, err = m.prepareTap(ctx, id, r, t)
	}
	if err != nil {
		return "", err
	}
	// After Add the exact key owns the slot. Never abandon a committed
	// allocation or recurse through a held lease/path lock on cancellation.
	if m.isFrozen() {
		return "", errord.ErrUnavailable
	}
	if err = ctx.Err(); err != nil {
		if cleanup := m.releaseKey(key, false, false, v); cleanup != nil {
			m.mu.Lock()
			if m.compensations == nil {
				m.compensations = make(map[string]*vethCreation)
			}
			if m.usingInterfaces.has(key) {
				m.compensations[key] = v
			}
			m.mu.Unlock()
			return "", errors.Join(err, cleanup)
		}
		return "", err
	}
	return key, nil
}

func (m *InterfaceManager) add(ctx context.Context, r *NetResource, t *allocationTiming) (string, error) {
	key := r.ToString()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !t.start.IsZero() {
		t.last = time.Now()
	}
	err := m.commit(leaseTicket{op: addLease, key: key})
	t.mark(&t.commit)
	if err != nil {
		return "", err
	}
	return key, nil
}

func (m *InterfaceManager) prepareTap(ctx context.Context, id string, r reservation, t *allocationTiming) (string, error) {
	err := ctx.Err()
	if r.cold {
		if err == nil {
			r.idle, err = m.buildTap(r.ip)
		}
		m.created()
		t.mark(&t.create)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		m.putBack(r, err)
		return "", err
	}
	tap := r.idle
	err = m.setTapState(tap, true)
	t.mark(&t.activate)
	if errors.Is(err, errOpenLinks) {
		m.putBack(r, err)
		return "", err
	}
	if err == nil {
		tap.OwnerID, tap.LeaseID = id, rand.Text()
		var key string
		key, err = m.add(ctx, tap, t)
		if err == nil {
			return key, nil
		}
	}
	if m.isFrozen() {
		m.putBack(r, err)
		return "", err
	}
	err = rollbackError(err, m.setTapState(tap, false))
	tap.OwnerID, tap.LeaseID = "", ""
	m.putBack(r, err)
	return "", err
}

func (m *InterfaceManager) prepareVeth(ctx context.Context, id string, r reservation, t *allocationTiming) (string, *vethCreation, error) {
	var v *vethCreation
	err := ctx.Err()
	if err == nil && r.idle != nil {
		err = m.destroyDevice(*r.idle.Interface)
		if err == nil {
			r.idle = nil
			err = ctx.Err()
		}
	}
	if err == nil {
		v, err = m.buildVeth(r.ip)
	}
	t.mark(&t.create)
	if err == nil {
		var unlock func()
		unlock, err = m.pathLocks.Acquire(ctx, ephemeralNetNSPath(id))
		if err == nil {
			defer unlock()
			dev := v.resource
			dev.Lifecycle, dev.OwnerID, dev.LeaseID = InterfaceLifecycleEphemeral, id, rand.Text()
			var path string
			path, err = m.setupEphemeral(id, dev)
			if err == nil {
				dev.NetNSPath = path
			}
			t.mark(&t.activate)
		}
	}
	m.created()
	if err == nil {
		var key string
		key, err = m.add(ctx, v.resource, t)
		if err == nil {
			return key, v, nil
		}
	}
	if m.isFrozen() {
		m.putBack(r, err)
		return "", nil, err
	}
	if v != nil {
		err = rollbackError(err, m.rollbackVeth(v))
	}
	m.putBack(r, err)
	return "", nil, err
}

// Maintenance shares permits with callers but starts at most one device at
// a time. Foreground arrivals pause work at the next reservation boundary.
func (m *InterfaceManager) run() {
	defer close(m.runDoneCh)
	tick := time.NewTicker(shrinkInterval)
	defer tick.Stop()
	retry := time.NewTicker(5 * time.Second)
	defer retry.Stop()
	timer := time.NewTimer(0)
	defer timer.Stop()
	target := m.options.Prewarm
	for {
		periodic := false
		select {
		case <-m.stopCh:
			return
		case <-tick.C:
			periodic = true
		case <-retry.C:
			m.maintainLeases()
		case <-m.maintain:
		case <-timer.C:
		}
		m.mu.Lock()
		overLimit := m.total > m.size
		m.mu.Unlock()
		if periodic || overLimit {
			m.shrink()
		}
		target = m.fill(target, timer)
	}
}

// A paused startup fill remembers its original target. A new borrow
// supersedes an interrupted refill and starts another quiet interval.
func (m *InterfaceManager) fill(target int, timer *time.Timer) int {
	for {
		m.mu.Lock()
		if m.closed || m.frozen != nil || m.stopRefill {
			m.mu.Unlock()
			return 0
		}
		if m.foreground != 0 || m.waiters.Len() != 0 || m.creating >= max(1, m.options.Workers) {
			m.mu.Unlock()
			return target
		}
		if !m.refillAfter.IsZero() {
			if wait := time.Until(m.refillAfter); wait > 0 {
				timer.Reset(wait)
				m.mu.Unlock()
				return min(target, m.options.Prewarm)
			}
			if m.interfaces.Length() < m.options.Low {
				target = m.cacheSize
			}
			m.refillAfter = time.Time{}
		}
		if m.interfaces.Length() >= target || m.total >= m.size || m.idleIp.Length() == 0 {
			m.mu.Unlock()
			return 0
		}
		m.total++
		m.creating++
		m.background = true
		r := reservation{ip: m.idleIp.Pop()}
		m.mu.Unlock()

		tap, err := m.buildTap(r.ip)
		r.idle = tap
		m.mu.Lock()
		m.creating--
		m.background = false
		m.settle(r, err)
		m.mu.Unlock()
		if err != nil {
			logrus.WithError(err).Warn("fill interface pool")
			return 0
		}
	}
}

func (m *InterfaceManager) shrink() {
	for {
		m.mu.Lock()
		if m.closed || m.stopRefill || m.frozen != nil || m.foreground > 0 || m.waiters.Len() > 0 || m.interfaces.Length() == 0 ||
			(m.interfaces.Length() <= m.cacheSize && m.total <= m.size) {
			m.mu.Unlock()
			return
		}
		tap := m.interfaces.Pop()
		m.background = true
		m.mu.Unlock()
		err := m.destroyDevice(*tap.Interface)
		m.mu.Lock()
		m.background = false
		r := reservation{ip: tap.Ip.String()}
		if err != nil {
			r.idle = tap
		}
		m.settle(r, err)
		m.mu.Unlock()
		if err != nil {
			logrus.WithError(err).Warn("shrink interface pool")
			return
		}
		select {
		case <-m.stopCh:
			return
		case <-time.After(interfaceDestroyPacing):
		}
	}
}
