// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"context"
	"sync/atomic"
)

type domainMapStats struct {
	evictions, capacityFailures, otherFailures atomic.Int64
}

// DomainMapMetrics describes the shared kernel map, including pinned keys
// not currently represented by an in-memory sandbox record.
type DomainMapMetrics struct {
	Entries, MaxEntries                               int64
	HistoryEvictions, CapacityFailures, OtherFailures int64
}

// DomainMapSnapshot is called only by the periodic node collector. Duplicate
// the fd under the lifecycle guard so a walk never delays Close or Restore.
// NextKey avoids copying the 256-rule value for each peer.
func (m *Manager) DomainMapSnapshot(ctx context.Context) (DomainMapMetrics, bool) {
	if !m.lifecycleMu.TryRLock() {
		return DomainMapMetrics{}, false
	}
	if m.closed || m.objects.DomainPolicies == nil {
		m.lifecycleMu.RUnlock()
		return DomainMapMetrics{}, false
	}
	table, err := m.objects.DomainPolicies.Clone()
	m.lifecycleMu.RUnlock()
	if err != nil {
		return DomainMapMetrics{}, false
	}
	defer table.Close()
	entries, err := walkDomainKeys(ctx, table, nil)
	if err != nil {
		return DomainMapMetrics{}, false
	}
	return DomainMapMetrics{
		Entries: entries, MaxEntries: int64(table.MaxEntries()),
		HistoryEvictions: m.domainStats.evictions.Load(),
		CapacityFailures: m.domainStats.capacityFailures.Load(),
		OtherFailures:    m.domainStats.otherFailures.Load(),
	}, true
}
