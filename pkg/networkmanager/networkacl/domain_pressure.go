// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/cilium/ebpf"
)

// Only a failed insert into DOMAIN_V3_MAP can trigger history reclamation.
// Capacity errors from other maps and failed rollbacks must propagate.
type domainMapFull struct {
	cause      error
	missing    int
	rolledBack bool // peers restored and active barrier cleared
}

func (e *domainMapFull) Error() string { return e.cause.Error() }
func (e *domainMapFull) Unwrap() error { return e.cause }

func (m *Manager) publishGrants(old, next persistedEntry) error {
	if err := m.applyDomainGrantsLocked(old, next); err != nil {
		var full *domainMapFull
		if errors.As(err, &full) && full.rolledBack {
			return err
		}
		if rollback := m.applyDomainGrantsLocked(next, old); rollback != nil {
			return fmt.Errorf("restore grants after %v: %w", err, rollback)
		}
		return err
	}
	return nil
}

// A single map key may contain multiple names and rules. Never remove a
// peer with a live rule. A daemon can stop between expiry and the sweep.
// LearnedAt is a per-endpoint revision and cannot order different sandboxes.
func trimHistory(entry *persistedEntry, limit int, now int64) int {
	newest := make(map[string]uint64)
	for _, g := range entry.DomainGrants {
		if g.ExpiresAt > now {
			newest[g.IP] = ^uint64(0)
		} else {
			newest[g.IP] = max(newest[g.IP], g.LearnedAt)
		}
	}
	var peers []string
	for ip, rev := range newest {
		if rev != ^uint64(0) {
			peers = append(peers, ip)
		}
	}
	if len(peers) == 0 {
		return 0
	}
	sort.Slice(peers, func(i, j int) bool {
		a, b := peers[i], peers[j]
		if newest[a] == newest[b] {
			return a < b
		}
		return newest[a] < newest[b]
	})
	n := min(len(peers), limit)
	for _, ip := range peers[:n] {
		delete(newest, ip)
	}
	kept := make([]persistedDomainGrant, 0, len(entry.DomainGrants)-n)
	for _, g := range entry.DomainGrants {
		if _, ok := newest[g.IP]; ok {
			kept = append(kept, g)
		}
	}
	entry.DomainGrants = kept
	return n
}

// A policy handoff needs room for the entire new generation while the old
// ACL still enforces live rules. Retry once after the failed stage is undone.
func (m *Manager) applyPolicyWithRoom(id string, old persistedEntry, next *persistedEntry, restoring map[string]persistedEntry) (int64, error) {
	mode := replacePolicy
	if restoring != nil {
		mode = reconcileEndpoint
	}
	err := m.applyLocked(old, *next, mode)
	if err == nil {
		return 0, nil
	}
	return m.retryWithDomainRoom(id, old, next, err, restoring)
}

// Only hold the operation guards of owners that can actually contribute.
// Registration, removal and DNS writes use those same guards. Restore has
// exclusive lifecycle access and must leave unverified bindings alone.
func (m *Manager) tryDomainOwner(id string) (persistedEntry, *entryOperation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.entries[id]
	if !ok || v.Orphaned || m.removals[id] != nil {
		return persistedEntry{}, nil
	}
	op := m.operationLocked(id)
	if !op.mu.TryLock() {
		return persistedEntry{}, nil
	}
	op.users++
	return v, op
}

type domainEviction struct {
	id        string
	old, next persistedEntry
}

// Only the old generation of a policy handoff may contribute additional
// keys. A DNS retry has already counted its own same-generation deletes.
func (m *Manager) domainOwners(id string, handoff bool, restoring map[string]persistedEntry) []string {
	var ids []string
	if handoff {
		ids = append(ids, id)
	}
	if restoring == nil {
		m.mu.RLock()
		defer m.mu.RUnlock()
	}
	for owner, v := range m.entries {
		if owner == id || v.Orphaned || len(v.DomainGrants) == 0 {
			continue
		}
		if _, ok := restoring[owner]; restoring == nil || ok {
			ids = append(ids, owner)
		}
	}
	return ids
}

func (m *Manager) planDomainEviction(v *domainEviction, need int, now int64) (int, error) {
	v.next = v.old
	n := trimHistory(&v.next, need, now)
	if n == 0 {
		return 0, nil
	}
	var active policyV3Value
	if err := m.objects.Policies.Lookup(uint32(v.old.IfIndex), &active); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return 0, nil
		}
		return 0, err
	}
	if active.UpdateBarrier != 0 || active.Generation != v.old.Generation {
		return 0, nil
	}
	v.next.Revision++
	return n, nil
}

// Plan the entire shortfall before deleting a single key. A failed request
// must not silently change another sandbox's cached PROXY path. Other writers
// can still take a freed slot, so compensate a failed retry in reverse order.
func (m *Manager) retryWithDomainRoom(id string, old persistedEntry, next *persistedEntry, cause error, restoring map[string]persistedEntry) (int64, error) {
	var full *domainMapFull
	if !errors.As(cause, &full) || full.missing == 0 {
		return 0, cause
	}
	now := time.Now().UnixNano()
	if restoring != nil {
		next.DomainGrants = next.retainDomainGrants(now, nil)
	}
	released := trimHistory(next, full.missing, now)
	need := full.missing - released
	var plan []domainEviction
	if need > 0 {
		for _, owner := range m.domainOwners(id, old.Generation != next.Generation, restoring) {
			v := domainEviction{id: owner}
			var op *entryOperation
			switch {
			case restoring != nil:
				v.old = m.entries[owner]
			case owner == id:
				v.old = old
			default:
				v.old, op = m.tryDomainOwner(owner)
				if op == nil {
					continue
				}
			}
			n, err := m.planDomainEviction(&v, need, now)
			if op != nil {
				if n == 0 {
					m.releaseOperation(owner, op)
				} else {
					defer m.releaseOperation(owner, op)
				}
			}
			if err != nil {
				return 0, errors.Join(cause, err)
			}
			if n == 0 {
				continue
			}
			plan = append(plan, v)
			if owner != id {
				released += n
			}
			need -= n
			if need == 0 {
				break
			}
		}
		if need != 0 {
			return 0, cause
		}
	}
	if err := m.commitDomainRetry(id, old, *next, plan, restoring); err != nil {
		return 0, errors.Join(cause, err)
	}
	return int64(released), nil
}

func (m *Manager) commitDomainRetry(id string, old, next persistedEntry, plan []domainEviction, restoring map[string]persistedEntry) error {
	updates := map[string]persistedEntry{id: next}
	undo := map[string]persistedEntry{id: old}
	rollback := func(applied int, err error) error {
		for i := applied - 1; i >= 0; i-- {
			v := plan[i]
			err = errors.Join(err, m.publishGrants(v.next, v.old))
		}
		return err
	}
	for i, v := range plan {
		if err := m.publishGrants(v.old, v.next); err != nil {
			return rollback(i, err)
		}
		if v.id != id {
			updates[v.id], undo[v.id] = v.next, v.old
		}
	}
	if old.Generation == next.Generation {
		if err := m.publishGrants(old, next); err != nil {
			return rollback(len(plan), err)
		}
		if err := m.persistDomainUpdates(updates); err != nil {
			return rollback(len(plan), errors.Join(err, m.applyDomainGrantsLocked(next, old)))
		}
	} else {
		// Keep the policy's write-ahead contract. A failed stage leaves
		// the old generation active, including on startup.
		if err := m.persistDomainUpdates(updates); err != nil {
			return rollback(len(plan), err)
		}
		mode := replacePolicy
		if restoring != nil {
			mode = reconcileEndpoint
		}
		if err := m.applyLocked(old, next, mode); err != nil {
			return rollback(len(plan), errors.Join(err, m.persistDomainUpdates(undo)))
		}
	}
	for _, v := range plan {
		if v.id != id {
			if restoring != nil {
				m.entries[v.id] = v.next
			} else {
				m.publishEntry(v.id, v.next)
			}
		}
	}
	return nil
}
