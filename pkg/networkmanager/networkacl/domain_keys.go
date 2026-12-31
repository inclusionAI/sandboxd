// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"context"
	"errors"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// TC only reads DOMAIN_V3_MAP. Index its keys once on startup, including
// any peers left by interrupted staging that durable grants cannot describe.
// After startup all mutations run under the owning endpoint operation or
// exclusive restore. Different endpoints never share a mutable key set.
type domainKeySet map[domainPolicyKey]struct{}

func (m *Manager) indexPinnedDomains() error {
	_, err := walkDomainKeys(context.Background(), m.objects.DomainPolicies, m.rememberDomainKey)
	return err
}

func walkDomainKeys(ctx context.Context, table *ebpf.Map, visit func(domainPolicyKey)) (int64, error) {
	var first, prev, key domainPolicyKey
	var cursor any
	limit := int64(table.MaxEntries())
	for n := int64(0); ; n++ {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		err := table.NextKey(cursor, &key)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return n, nil
		}
		if err != nil {
			return 0, err
		}
		// A concurrent deletion of the cursor can restart a metrics walk.
		if n >= limit || n > 0 && key == first {
			return 0, errors.New("interrupted domain map iteration")
		}
		if n == 0 {
			first = key
		}
		if visit != nil {
			visit(key)
		}
		prev = key
		cursor = &prev
	}
}

func (m *Manager) keysForEndpoint(index uint32) domainKeySet {
	keys, _ := m.domainKeys.Load(index)
	set, _ := keys.(domainKeySet)
	return set
}

func (m *Manager) rememberDomainKey(key domainPolicyKey) {
	keys := m.keysForEndpoint(key.IfIndex)
	if keys == nil {
		keys = make(domainKeySet)
		m.domainKeys.Store(key.IfIndex, keys)
	}
	keys[key] = struct{}{}
}

func (m *Manager) writeDomain(key domainPolicyKey, value *domainPolicyValue, flags ebpf.MapUpdateFlags) error {
	err := m.objects.DomainPolicies.Update(&key, value, flags)
	switch {
	case errors.Is(err, unix.E2BIG):
		m.domainStats.capacityFailures.Add(1)
	case err != nil:
		m.domainStats.otherFailures.Add(1)
	case flags != ebpf.UpdateExist:
		m.rememberDomainKey(key)
	}
	return err
}

func (m *Manager) deleteDomainKey(key domainPolicyKey) error {
	if err := deletePeerKey(m.objects.DomainPolicies, key); err != nil {
		return err // Keep failed deletes indexed for retry.
	}
	keys := m.keysForEndpoint(key.IfIndex)
	delete(keys, key)
	if len(keys) == 0 {
		m.domainKeys.Delete(key.IfIndex)
	}
	return nil
}

func (m *Manager) deleteDomainGeneration(index uint32, generation uint64) error {
	var err error
	for key := range m.keysForEndpoint(index) {
		if generation == 0 || key.Generation == generation {
			err = errors.Join(err, m.deleteDomainKey(key))
		}
	}
	return err
}
