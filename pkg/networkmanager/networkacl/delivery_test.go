// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"net"
	"strings"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestGatewayDNSGuard(t *testing.T) {
	p := Policy{Traffic: &TrafficPolicy{Rules: []TrafficRule{
		{PeerDomain: "a.test", Protocol: 6, PeerPort: 443},
		{PeerDomain: "b.test", Protocol: 6, PeerPortFirst: 80, PeerPortLast: 90},
		{PeerDomain: "c.test", Protocol: 17},
	}}}
	require.Zero(t, gatewayGuard(p))
	p.Traffic.Rules[0].Proxy = true
	require.Equal(t, peerGuard{First: 80, Last: 443}, gatewayGuard(p))
	p.Traffic.Rules[2].Protocol = 0
	require.Zero(t, gatewayGuard(p))
}

func TestDeliverySchema(t *testing.T) {
	deny := runtime.NetworkPolicyAction_NETWORK_POLICY_ACTION_DENY
	in := &runtime.NetworkPolicy{SchemaVersion: 2,
		Traffic: &runtime.TrafficPolicy{IngressDefaultAction: deny, EgressDefaultAction: deny, Rules: []*runtime.TrafficRule{{
			Action:    runtime.NetworkPolicyAction_NETWORK_POLICY_ACTION_ALLOW,
			Direction: runtime.NetworkDirection_NETWORK_DIRECTION_EGRESS,
			Protocol:  runtime.NetworkProtocol_NETWORK_PROTOCOL_TCP,
			Peer:      &runtime.NetworkEndpoint{Cidr: "192.0.2.1", PortRange: &runtime.PortRange{First: 443, Last: 443}}, Delivery: runtime.TrafficDelivery_PROXY.Enum(),
		}}}}
	p, err := NormalizePolicy(in)
	require.NoError(t, err)
	b, err := compileBPFPolicy(persistedEntry{IP: "10.88.0.2", Policy: p})
	require.NoError(t, err)
	require.Equal(t, uint8(1), b.Rules[0].Proxy)
	require.NotZero(t, b.DNSEpoch)
	for name, change := range map[string]func(*runtime.NetworkPolicy){
		"unsupported schema": func(i *runtime.NetworkPolicy) { i.SchemaVersion = 3 },
		"v1 delivery": func(i *runtime.NetworkPolicy) {
			i.SchemaVersion = 0
			i.Traffic = &runtime.TrafficPolicy{DefaultAction: deny, Rules: i.Traffic.Rules}
			i.Traffic.Rules[0].Peer = nil
			i.Traffic.Rules[0].Delivery = runtime.TrafficDelivery_DIRECT.Enum()
		},
		"stateless": func(i *runtime.NetworkPolicy) {
			i.Traffic.Mode = runtime.TrafficPolicyMode_TRAFFIC_POLICY_MODE_STATELESS
		},
		"deny": func(i *runtime.NetworkPolicy) { i.Traffic.Rules[0].Action = deny },
		"udp": func(i *runtime.NetworkPolicy) {
			i.Traffic.Rules[0].Protocol = runtime.NetworkProtocol_NETWORK_PROTOCOL_UDP
		},
		"ingress": func(i *runtime.NetworkPolicy) {
			i.Traffic.Rules[0].Direction = runtime.NetworkDirection_NETWORK_DIRECTION_INGRESS
		},
		"unknown": func(i *runtime.NetworkPolicy) { i.Traffic.Rules[0].Delivery = runtime.TrafficDelivery(9).Enum() },
		"no peer": func(i *runtime.NetworkPolicy) { i.Traffic.Rules[0].Peer = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := proto.Clone(in).(*runtime.NetworkPolicy)
			change(c)
			_, e := NormalizePolicy(c)
			require.Error(t, e)
		})
	}
	// Delivery is independent of the default action.
	open := proto.Clone(in).(*runtime.NetworkPolicy)
	open.Traffic.EgressDefaultAction = runtime.NetworkPolicyAction_NETWORK_POLICY_ACTION_ALLOW
	open.Traffic.Rules[0].Priority = 1
	openPolicy, err := NormalizePolicy(open)
	require.NoError(t, err)
	openBPF, err := compileBPFPolicy(persistedEntry{IP: "10.88.0.2", Policy: openPolicy})
	require.NoError(t, err)
	require.Equal(t, actionAllow, openBPF.EgressDefaultAction)
	require.Equal(t, actionDeny, openBPF.IngressDefaultAction)
	require.Equal(t, uint32(1), openBPF.Rules[0].Priority)
	require.Equal(t, uint8(1), openBPF.Rules[0].Proxy)

	// Ordinary V2 policies need neither a listener nor the restrictions on PROXY.
	m := &Manager{}
	_, err = m.unchangedProxyPolicy(persistedEntry{}, p)
	require.ErrorIs(t, err, errord.ErrFailedPrecondition)
	legacy := proto.Clone(in).(*runtime.NetworkPolicy)
	legacy.Traffic.EgressDefaultAction = runtime.NetworkPolicyAction_NETWORK_POLICY_ACTION_ALLOW
	legacy.Traffic.Mode = runtime.TrafficPolicyMode_TRAFFIC_POLICY_MODE_STATELESS
	legacy.Traffic.Rules[0].Delivery = nil
	plain, err := NormalizePolicy(legacy)
	require.NoError(t, err)
	legacy.Traffic.Rules[0].Delivery = runtime.TrafficDelivery_DIRECT.Enum()
	direct, err := NormalizePolicy(legacy)
	require.NoError(t, err)
	require.Equal(t, plain, direct)
	require.False(t, plain.RequiresProxy())
	b, err = compileBPFPolicy(persistedEntry{IP: "10.88.0.2", Policy: plain})
	require.NoError(t, err)
	require.Zero(t, b.DNSEpoch)
	same, err := m.unchangedProxyPolicy(persistedEntry{Policy: plain}, direct)
	require.NoError(t, err)
	require.False(t, same, "legacy replacements must still advance generation")

	// Removing all rules still retains the V2 default-deny policy.
	in.Traffic.Rules = nil
	empty, err := NormalizePolicy(in)
	require.NoError(t, err)
	require.False(t, empty.RequiresProxy())
	require.False(t, empty.Empty())
	_, err = New(Config{Backend: aclBackendIPTables, DisableProxy: true, BridgeIP: net.IPv4(10, 0, 0, 1), SelectiveEgressPort: 18080})
	require.ErrorContains(t, err, "DNS proxy")
}

func TestSelectiveTCPPolicyDelta(t *testing.T) {
	ip := net.IPv4(192, 0, 2, 2)
	rule := TrafficRule{Directions: []uint8{directionEgress}, Protocol: 6, PeerDomain: "api.test", PeerPort: 443, Priority: 100, Action: actionAllow, Proxy: true}
	other := rule
	other.PeerDomain = "other.test"
	entry := func(rules ...TrafficRule) persistedEntry {
		return persistedEntry{Policy: Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{EgressDefaultAction: actionDeny, Rules: rules}}}
	}
	old := entry(rule, other)
	old.tcpNames = &tcpNames{}
	old.tcpNames.observe([]persistedDomainGrant{{Question: "api.test", IP: ip.String()}, {Question: "other.test", IP: "192.0.2.3"}})
	check := func(next persistedEntry, want bool) {
		t.Helper()
		u, err := newTCPUpdate(old, next)
		require.NoError(t, err)
		require.Equal(t, want, u.retain(directionEgress, ip, 443, 31000, true))
	}
	check(entry(other, rule), true)
	check(entry(rule), true)
	check(entry(other), false)
	change := rule
	change.Proxy = false
	check(entry(change, other), false)
	change = rule
	change.Proxy = false
	change.Action = actionDeny
	check(entry(change, other), false)
	denied := entry(rule, other)
	denied.Policy.DNS = &DNSPolicy{DefaultAction: actionAllow, Rules: []DNSRule{{Name: "api.test", Action: actionDeny}}}
	check(denied, false)
	// An endpoint shared by both names can be affected by either rule.
	old.tcpNames.observe([]persistedDomainGrant{{Question: "other.test", IP: ip.String()}})
	check(entry(rule), false)
	// Exhausting the observation bound cannot make a changed rule irrelevant.
	old.tcpNames = &tcpNames{count: maxDerivedDomainGrants}
	old.tcpNames.observe([]persistedDomainGrant{{Question: "last.test", IP: ip.String()}})
	check(entry(other), false)
}

func TestProxyHistoryBound(t *testing.T) {
	rule := TrafficRule{PeerDomain: "api.test", Proxy: true, Action: actionAllow, Protocol: 6, PeerPort: 443}
	e := persistedEntry{Policy: Policy{Traffic: &TrafficPolicy{Rules: []TrafficRule{rule}}}}
	for i := range maxDerivedDomainGrants {
		e.DomainGrants = append(e.DomainGrants, persistedDomainGrant{
			Question: "api.test", IP: net.IPv4(192, 0, byte(i>>8), byte(i)).String(), LearnedAt: uint64(i + 1),
		})
	}
	// Refresh the oldest record with a short TTL. Another active grant,
	// even with an older revision, must take precedence over all history.
	renewed := e.DomainGrants[0]
	renewed.ExpiresAt, renewed.LearnedAt = 5, maxDerivedDomainGrants+1
	e.DomainGrants = deduplicateDomainGrants(append(e.DomainGrants, renewed))
	require.Len(t, e.DomainGrants, maxDerivedDomainGrants)
	require.Contains(t, e.DomainGrants, renewed)
	newIP := persistedDomainGrant{Question: "api.test", IP: "198.51.100.1", ExpiresAt: 15}
	grants := deduplicateDomainGrants(append(e.retainDomainGrants(10, nil), newIP))
	require.Len(t, grants, maxDerivedDomainGrants)
	require.Contains(t, grants, newIP)
	renewed.ExpiresAt = 0
	require.Contains(t, grants, renewed)
	for _, g := range grants {
		require.NotEqual(t, "192.0.0.1", g.IP)
	}
	// A live-only overflow is still reported to the caller.
	for i := range grants {
		grants[i].ExpiresAt = 15
	}
	require.Len(t, deduplicateDomainGrants(append(grants, persistedDomainGrant{IP: "203.0.113.1", ExpiresAt: 15})), maxDerivedDomainGrants+1)
}

func TestProxyHistoryPolicyChange(t *testing.T) {
	rule := TrafficRule{Directions: []uint8{directionEgress}, PeerDomain: "example.com", PeerWildcard: true, Proxy: true, Action: actionAllow, Protocol: 6, PeerPort: 443}
	plain := rule
	plain.Proxy = false
	policy := func(rules ...TrafficRule) Policy {
		return Policy{Traffic: &TrafficPolicy{EgressDefaultAction: actionAllow, Rules: rules}}
	}
	g := persistedDomainGrant{Question: "api.example.com", IP: "192.0.2.10", ExpiresAt: time.Now().Add(-time.Second).UnixNano()}
	old := persistedEntry{Policy: policy(rule), DomainGrants: []persistedDomainGrant{g}}
	changed := rule
	changed.PeerPort = 80
	blocked := policy(rule)
	blocked.DNS = &DNSPolicy{DefaultAction: actionDeny}
	for _, p := range []Policy{policy(plain), policy(changed), blocked} {
		got, err := projectGrants(old, p)
		require.NoError(t, err)
		require.Empty(t, got)
	}
	next := persistedEntry{Policy: policy(changed, rule)}
	grants, err := projectGrants(old, next.Policy)
	require.NoError(t, err)
	g.RuleIndex, g.ExpiresAt = 1, 0
	require.Equal(t, []persistedDomainGrant{g}, grants)
	next.DomainGrants = grants
	u, err := newTCPUpdate(persistedEntry{Incarnation: "previous"}, next)
	require.NoError(t, err)
	ip := net.ParseIP(g.IP)
	require.True(t, u.retain(directionEgress, ip, 443, 12345, true))
	require.False(t, u.retain(directionEgress, ip, 80, 12345, true))
	next.Policy.Traffic.EgressDefaultAction = actionDeny
	require.False(t, u.retain(directionEgress, ip, 443, 12345, true))
}

func TestDeliveryClassifiesOnlyNewSYN(t *testing.T) {
	rules := deliveryRules(net.ParseIP("10.88.0.2"), persistedEntry{Policy: Policy{Traffic: &TrafficPolicy{}}})
	var read, syn, fresh, writes int
	for i, rule := range rules {
		line := strings.Join(rule, " ")
		switch {
		case strings.Contains(line, "-m connmark"):
			read = i
		case strings.Contains(line, "! --syn -j RETURN"):
			syn = i
		case strings.Contains(line, "! --ctstate NEW -j RETURN"):
			fresh = i
		case strings.Contains(line, "-j CONNMARK"):
			require.Positive(t, read)
			require.Less(t, read, syn)
			require.Less(t, syn, fresh)
			require.Less(t, fresh, i)
			writes++
		}
	}
	require.Equal(t, 2, writes)
}
