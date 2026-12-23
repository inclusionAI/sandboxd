// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"fmt"
	"net"
	"reflect"
	"time"

	"github.com/inclusionAI/sandboxd/pkg/errord"
)

func (m *Manager) SelectiveReady() bool {
	return m != nil && m.steering != nil && m.steering.healthy.Load()
}

// Only skip a repeated PROXY update when its policy is still active.
// Ordinary ACL replacements always follow the original update path.
func (m *Manager) unchangedProxyPolicy(old persistedEntry, next Policy) (bool, error) {
	if !next.RequiresProxy() {
		return false, nil
	}
	if !m.SelectiveReady() {
		return false, fmt.Errorf("selective egress is unavailable: %w", errord.ErrFailedPrecondition)
	}
	if !reflect.DeepEqual(old.Policy, next) {
		return false, nil
	}
	if m.iptables != nil {
		se, si, ge, gi := iptablesChainNames(net.ParseIP(old.IP), old.Generation)
		for chain, target := range map[string]string{se: ge, si: gi} {
			ok, err := m.iptables.stableIsCanonical(chain, target)
			if err != nil {
				return false, err
			}
			if !ok {
				return false, errord.ErrUnavailable
			}
		}
		// Replay the idempotent selector batch so a lost or stale mangle
		// chain cannot survive an otherwise successful identical update.
		return true, m.iptables.syncDelivery(net.ParseIP(old.IP), old, old)
	}
	key := uint32(old.IfIndex)
	var active policyV3Value
	if err := m.objects.Policies.Lookup(&key, &active); err != nil {
		return false, err
	}
	if active.DNSEpoch == 0 || active.UpdateBarrier != 0 || active.Generation != old.Generation {
		return false, errord.ErrUnavailable
	}
	return true, m.syncDeliveryPort(old, true)
}

// A revision can reorder or change the endpoint rules while clients still
// cache DNS answers. Re-project only unexpired observations in this same
// instance. Never extend their original deadlines or reuse old rule indices.
func projectGrants(grants []persistedDomainGrant, p Policy) ([]persistedDomainGrant, error) {
	if !policyHasDomainRules(p) {
		return nil, nil
	}
	now := time.Now().UnixNano()
	type observation struct{ question, ip string }
	valid := make(map[observation]int64)
	for _, g := range grants {
		k := observation{g.Question, g.IP}
		if g.ExpiresAt > now && g.ExpiresAt > valid[k] {
			valid[k] = g.ExpiresAt
		}
	}
	var out []persistedDomainGrant
	for k, deadline := range valid {
		if !p.AllowDNS(k.question) {
			continue
		}
		for i, r := range p.Traffic.Rules {
			if r.PeerDomain != "" && domainMatches(k.question, r.PeerDomain, r.PeerWildcard) {
				if len(out) >= maxDerivedDomainGrants {
					return nil, fmt.Errorf("delivery update exceeds derived domain grant limit")
				}
				out = append(out, persistedDomainGrant{Question: k.question, IP: k.ip, ExpiresAt: deadline, RuleIndex: uint16(i)})
			}
		}
	}
	return deduplicateDomainGrants(out), nil
}
