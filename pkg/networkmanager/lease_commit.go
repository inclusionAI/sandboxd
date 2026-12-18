// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkmanager

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/sirupsen/logrus"
)

type leaseOp uint8

const (
	barrier leaseOp = iota // optional key records durable discard intent
	addLease
	dropLease
)

type leaseTicket struct {
	op   leaseOp
	key  string
	idle *NetResource
	ip   string
}

type leaseBatch struct {
	first   [1]leaseTicket
	tickets []leaseTicket
	done    chan struct{} // allocated only when a follower arrives
	err     error
}

type commitStats struct {
	tickets, writes, failures int
	elapsed                   time.Duration
}

func (m *InterfaceManager) store() error { return m.commit(leaseTicket{}) }

// Only recovery computes inventory itself.
func (m *InterfaceManager) retireLease(key string) error {
	return m.commit(leaseTicket{op: dropLease, key: key})
}

// Callers enqueue before contending for storeMu. Only the first caller of
// each open batch competes for the writer, and runs it inline.
func (m *InterfaceManager) commit(ticket leaseTicket) error {
	m.mu.Lock()
	if m.frozen != nil {
		err := m.frozen
		m.mu.Unlock()
		return err
	}
	if b := m.pending; b != nil {
		b.tickets = append(b.tickets, ticket)
		if b.done == nil {
			b.done = make(chan struct{})
		}
		done := b.done
		m.mu.Unlock()
		<-done
		return b.err
	}
	b := &leaseBatch{}
	b.first[0] = ticket
	b.tickets = b.first[:]
	m.pending = b
	m.mu.Unlock()

	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	debug := logrus.IsLevelEnabled(logrus.DebugLevel)
	var start time.Time
	if debug {
		start = time.Now()
	}
	m.mu.Lock()
	m.pending = nil
	b.err = m.frozen
	items := m.usingInterfaces.snapshot()
	retiring := maps.Clone(m.retiring)
	count := len(b.tickets)
	// Capture the exact set eligible for healing at this cut. A Drop may
	// already cover the key, so publish only on successful active removal.
	for key, ip := range m.tornDown {
		if retiring[key] {
			b.tickets = append(b.tickets, leaseTicket{op: dropLease, key: key, ip: ip})
		}
	}
	m.mu.Unlock()

	var freeze error
	if b.err == nil {
		b.err = m.writeBatch(items, retiring, b.tickets)
		if b.err != nil && !m.previousViewIntact() {
			freeze = errors.Join(errord.ErrUnavailable, fmt.Errorf("network lease commit outcome uncertain: %w", b.err))
		}
	}
	m.mu.Lock()
	if freeze != nil {
		m.frozen = freeze
		m.wakeHead()
		b.err = freeze
	}
	if b.err == nil {
		for _, t := range b.tickets {
			m.publish(t)
		}
	}
	if debug && m.db != nil {
		m.stats.tickets += count
		m.stats.writes++
		m.stats.elapsed += time.Since(start)
		if b.err != nil {
			m.stats.failures++
		}
	}
	m.mu.Unlock()
	if b.done != nil {
		close(b.done)
	}
	return b.err
}

func (m *InterfaceManager) writeBatch(items []string, retiring map[string]bool, tickets []leaseTicket) error {
	var drops map[string]bool
	for _, t := range tickets {
		switch t.op {
		case addLease:
			items = append(items, t.key)
		case dropLease:
			delete(retiring, t.key)
			if len(tickets) == 1 {
				if i := slices.Index(items, t.key); i >= 0 {
					items = slices.Delete(items, i, i+1)
				}
			} else {
				if drops == nil {
					drops = make(map[string]bool)
				}
				drops[t.key] = true
			}
		case barrier:
			if t.key != "" {
				if !m.usingInterfaces.has(t.key) {
					return errors.New("discard intent requires active lease")
				}
				if retiring == nil {
					retiring = make(map[string]bool)
				}
				retiring[t.key] = true
			}
		}
	}
	if drops != nil {
		items = slices.DeleteFunc(items, func(key string) bool { return drops[key] })
	}
	if m.db == nil {
		return nil
	}
	state := storedInterfaceIDs{Items: items}
	for key := range retiring {
		state.Retiring = append(state.Retiring, key)
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return m.db.StoreRaw(config.BridgeIpBucket, data)
}

// On write error the previous committed view is still immutable under
// storeMu. An unreadable or different value forbids even a rollback to idle.
func (m *InterfaceManager) previousViewIntact() bool {
	if m.db == nil {
		return true
	}
	data, err := m.db.LoadRaw(config.BridgeIpBucket)
	var disk storedInterfaceIDs
	if !errord.IsNotFound(err) && (err != nil || json.Unmarshal(data, &disk) != nil || disk.Items == nil) {
		return false
	}
	m.mu.Lock()
	items := m.usingInterfaces.snapshot()
	retiring := slices.Collect(maps.Keys(m.retiring))
	m.mu.Unlock()
	slices.Sort(items)
	slices.Sort(retiring)
	slices.Sort(disk.Items)
	slices.Sort(disk.Retiring)
	return slices.Equal(items, disk.Items) && slices.Equal(retiring, disk.Retiring)
}

// Caller holds mu. Settlement and publication share one linearization point.
func (m *InterfaceManager) publish(t leaseTicket) {
	switch t.op {
	case addLease:
		m.usingInterfaces.add(t.key)
	case barrier:
		if t.key != "" {
			if m.retiring == nil {
				m.retiring = make(map[string]bool)
			}
			m.retiring[t.key] = true
		}
	case dropLease:
		if !m.usingInterfaces.remove(t.key) {
			return
		}
		delete(m.retiring, t.key)
		delete(m.poisoned, t.key)
		delete(m.down, t.key)
		delete(m.compensations, t.key)
		delete(m.tornDown, t.key)
		delete(m.quarantined, t.key)
		if t.idle != nil {
			m.interfaces.Push(t.idle)
		}
		if t.ip != "" {
			m.idleIp.Push(t.ip)
			m.total--
		}
		m.wakeHead()
	}
}

func (m *InterfaceManager) maintainLeases() {
	m.mu.Lock()
	retry := false
	for key := range m.tornDown {
		if m.retiring[key] {
			retry = true
			break
		}
	}
	pending := maps.Clone(m.compensations)
	held := maps.Clone(m.heldBundles)
	frozen := m.frozen != nil
	stats := m.stats
	m.stats = commitStats{}
	m.mu.Unlock()
	if frozen {
		return
	}
	for key, r := range held {
		m.recheckBundle(key, r, false)
	}
	for key, v := range pending {
		if err := m.releaseKey(key, false, false, v); err != nil {
			logrus.WithError(err).Warn("retry cancelled network allocation")
		}
	}
	if retry {
		if err := m.store(); err != nil {
			logrus.WithError(err).Warn("retry network retirement")
		}
	}
	if stats.writes > 0 {
		logrus.Debugf("network lease tickets=%d writes=%d failures=%d elapsed_us=%d", stats.tickets, stats.writes, stats.failures, stats.elapsed.Microseconds())
	}
}
