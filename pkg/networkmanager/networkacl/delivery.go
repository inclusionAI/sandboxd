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

// Re-project live observations under the new policy without changing TTLs.
// Delivery-only history follows an existing domain and port selector across
// reordering, never a newly added rule or an old numeric rule index.
func projectGrants(old persistedEntry, p Policy) ([]persistedDomainGrant, error) {
	if !policyHasDomainRules(p) {
		return nil, nil
	}
	now := time.Now().UnixNano()
	type observation struct{ question, ip string }
	valid := make(map[observation]persistedDomainGrant)
	type proxyTarget struct {
		domain      string
		wildcard    bool
		first, last uint16
	}
	target := func(r TrafficRule) proxyTarget {
		first, last := r.PeerPorts()
		return proxyTarget{r.PeerDomain, r.PeerWildcard, first, last}
	}
	proxies := make(map[proxyTarget]uint16)
	for i, r := range p.Traffic.Rules {
		if r.Proxy && r.PeerDomain != "" {
			proxies[target(r)] = uint16(i)
		}
	}
	var history []persistedDomainGrant
	for _, g := range old.DomainGrants {
		k := observation{g.Question, g.IP}
		if g.ExpiresAt > now {
			if g.ExpiresAt > valid[k].ExpiresAt {
				valid[k] = g
			}
			continue
		}
		if old.Policy.Traffic == nil || int(g.RuleIndex) >= len(old.Policy.Traffic.Rules) {
			continue
		}
		r := old.Policy.Traffic.Rules[g.RuleIndex]
		if index, ok := proxies[target(r)]; ok && r.Proxy && p.AllowDNS(g.Question) {
			g.RuleIndex, g.ExpiresAt = index, 0
			history = append(history, g)
		}
	}
	var out []persistedDomainGrant
	for k, g := range valid {
		if !p.AllowDNS(k.question) {
			continue
		}
		for i, r := range p.Traffic.Rules {
			if r.PeerDomain != "" && domainMatches(k.question, r.PeerDomain, r.PeerWildcard) {
				if len(out) >= maxDerivedDomainGrants {
					return nil, fmt.Errorf("delivery update exceeds derived domain grant limit")
				}
				g.RuleIndex = uint16(i)
				out = append(out, g)
			}
		}
	}
	return deduplicateDomainGrants(append(out, history...)), nil
}
