// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"errors"
	"net"
	"net/netip"
	"reflect"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// An address can serve multiple domains, and an old connection may outlive
// its DNS grant. Remember which names could have selected that address, never
// their permissions. At the bound, treat any domain as potentially relevant.
type tcpNames struct {
	byIP  map[netip.Addr]map[string]struct{}
	count int
	// Only derived keys actually installed, including a staged replacement.
	staged map[uint64][]uint32
}

func (n *tcpNames) observe(grants []persistedDomainGrant) {
	if n == nil || n.count > maxDerivedDomainGrants {
		return
	}
	for _, g := range grants {
		addr, err := netip.ParseAddr(g.IP)
		if err != nil {
			continue
		}
		if _, known := n.byIP[addr][g.Question]; known {
			continue
		}
		n.count++
		if n.count > maxDerivedDomainGrants {
			n.byIP = nil
			return
		}
		if n.byIP == nil {
			n.byIP = make(map[netip.Addr]map[string]struct{})
		}
		if n.byIP[addr] == nil {
			n.byIP[addr] = make(map[string]struct{})
		}
		n.byIP[addr][g.Question] = struct{}{}
	}
}

func (n *tcpNames) relevant(peer netip.Addr, s tcpSelector) bool {
	if n == nil || n.count > maxDerivedDomainGrants || s.domain == "" {
		return true
	}
	names := n.byIP[peer]
	if !s.wildcard {
		_, ok := names[s.domain]
		return ok
	}
	for name := range names {
		if domainMatches(name, s.domain, true) {
			return true
		}
	}
	return false
}

// A TCP decision depends only on the applicable direction, address and ports.
// Compare selectors before consulting transient DNS answers. An expired answer
// cannot authorize a SYN, but losing it is not a policy change for a live flow.
type tcpSelector struct {
	network                                    netip.Prefix
	domain                                     string
	wildcard, proxy                            bool
	direction, action                          uint8
	priority                                   uint32
	peerFirst, peerLast, localFirst, localLast uint16
}

func (s tcpSelector) matches(direction uint8, peer netip.Addr, port, local uint16) bool {
	return s.direction == direction && (!s.network.IsValid() || s.network.Contains(peer)) &&
		(s.peerFirst == 0 || s.peerFirst <= port && port <= s.peerLast) &&
		(s.localFirst == 0 || s.localFirst <= local && local <= s.localLast)
}

func (s tcpSelector) sameDNS(old, next Policy) bool {
	if s.wildcard {
		return reflect.DeepEqual(old.DNS, next.DNS)
	}
	return old.AllowDNS(s.domain) == next.AllowDNS(s.domain)
}

func selectorForTCP(r TrafficRule) tcpSelector {
	s := tcpSelector{domain: r.PeerDomain, wildcard: r.PeerWildcard, proxy: r.Proxy, action: r.Action, priority: r.Priority}
	s.peerFirst, s.peerLast = r.PeerPorts()
	s.localFirst, s.localLast = r.SandboxPorts()
	if !r.PeerAny && r.PeerDomain == "" {
		s.network = netip.PrefixFrom(netip.AddrFrom4(r.PeerIP), int(r.PeerPrefix)).Masked()
	}
	return s
}

func tcpSelectors(p *TrafficPolicy) map[tcpSelector]struct{} {
	out := make(map[tcpSelector]struct{})
	for _, r := range p.Rules {
		if r.Protocol != 0 && r.Protocol != unix.IPPROTO_TCP {
			continue
		}
		s := selectorForTCP(r)
		for _, direction := range r.Directions {
			s.direction = direction
			out[s] = struct{}{}
		}
	}
	return out
}

type tcpUpdate struct {
	names          *tcpNames
	previous, next *TrafficPolicy
	changed        []tcpSelector
	grants         map[int]map[string]int64
}

func newTCPUpdate(old, next persistedEntry) (tcpUpdate, error) {
	grants, err := compileIPSetGrants(next)
	if err != nil {
		return tcpUpdate{}, err
	}
	u := tcpUpdate{next: next.Policy.Traffic, grants: grants}
	if old.Incarnation != next.Incarnation || !next.Policy.RequiresProxy() {
		return u, nil
	}
	u.names = old.tcpNames
	u.previous = old.Policy.Traffic
	before, after := tcpSelectors(u.previous), tcpSelectors(u.next)
	for s := range before {
		_, same := after[s]
		if !same || s.domain != "" && !s.sameDNS(old.Policy, next.Policy) {
			u.changed = append(u.changed, s)
		}
		delete(after, s)
	}
	for s := range after {
		u.changed = append(u.changed, s)
	}
	return u, nil
}

func (u tcpUpdate) unchanged(direction uint8, addr netip.Addr, port, local uint16) bool {
	if u.previous == nil || u.previous.ActionFor(direction) != u.next.ActionFor(direction) {
		return false
	}
	for _, s := range u.changed {
		if s.matches(direction, addr, port, local) && u.names.relevant(addr, s) {
			return false
		}
	}
	return true
}

func (u tcpUpdate) retain(direction uint8, peer net.IP, peerPort, localPort uint16, wasProxy bool) bool {
	addr, ok := netip.AddrFromSlice(peer)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if u.unchanged(direction, addr, peerPort, localPort) {
		return true
	}
	action := u.next.ActionFor(direction)
	var priority uint32
	var proxy, matched bool
	peerIP := peer.String()
	for i, r := range u.next.Rules {
		if (r.Protocol != 0 && r.Protocol != unix.IPPROTO_TCP) || !containsDirection(r.Directions, direction) {
			continue
		}
		s := selectorForTCP(r)
		s.direction = direction
		if !s.matches(direction, addr, peerPort, localPort) {
			continue
		}
		if s.domain != "" {
			_, steer := u.grants[proxySetIndex(i)][peerIP]
			proxy = proxy || steer
			if u.grants[i][peerIP] == 0 {
				continue
			}
		}
		proxy = proxy || r.Proxy
		if !matched || r.Priority > priority || (r.Priority == priority && r.Action == actionDeny) {
			action, priority, matched = r.Action, r.Priority, true
		}
	}
	return action == actionAllow && proxy == wasProxy
}

// Each of the old and new policies has at most maxTrafficRules rules.
// Direction is a bitmask so a bidirectional rule still occupies one slot.
const maxTCPChanges = 2 * maxTrafficRules

type tcpChange struct {
	Network                                    uint32
	PeerFirst, PeerLast, LocalFirst, LocalLast uint16
	Prefix, Directions, Domain, Reserved       uint8
}

type tcpDelta struct {
	Count    uint32
	Defaults uint8
	Reserved [3]byte
	Rules    [maxTCPChanges]tcpChange
}

type tcpDomains [maxTCPChanges / 64]uint64

type tcpCarry struct {
	From, Through  uint64
	Path, Reserved uint32
}

// A change is a reason to consult rule_action, not a grant. Retain the
// existing name/IP relevance test even for answers past their DNS TTL.
func (u tcpUpdate) delta() (*tcpDelta, map[uint32]tcpDomains) {
	d := new(tcpDelta)
	for _, dir := range []uint8{directionIngress, directionEgress} {
		if u.previous.ActionFor(dir) != u.next.ActionFor(dir) {
			d.Defaults |= dir
		}
	}
	peers := make(map[uint32]tcpDomains)
	scopes := make(map[tcpSelector]uint8)
	for _, s := range u.changed {
		dir := s.direction
		s.direction = 0
		scopes[s] |= dir
	}
	for s, dir := range scopes {
		i := d.Count
		r := tcpChange{Directions: dir, PeerFirst: s.peerFirst, PeerLast: s.peerLast, LocalFirst: s.localFirst, LocalLast: s.localLast}
		if s.network.IsValid() {
			r.Network = ipv4Value(s.network.Addr().AsSlice())
			r.Prefix = uint8(s.network.Bits())
		}
		if s.domain != "" && u.names != nil && u.names.count <= maxDerivedDomainGrants {
			r.Domain = 1
			for addr := range u.names.byIP {
				if u.names.relevant(addr, s) {
					ip := ipv4Value(addr.AsSlice())
					bits := peers[ip]
					bits[i/64] |= 1 << (i % 64)
					peers[ip] = bits
				}
			}
		}
		d.Rules[i] = r
		d.Count++
	}
	return d, peers
}

func (m *Manager) stageTCPUpdate(old, next persistedEntry) (*tcpUpdate, error) {
	u, err := newTCPUpdate(old, next)
	if err != nil {
		return nil, err
	}
	d, peers := u.delta()
	k := domainPolicyKey{Generation: next.Generation, IfIndex: uint32(next.IfIndex)}
	if next.tcpNames.staged == nil {
		next.tcpNames.staged = make(map[uint64][]uint32)
	}
	next.tcpNames.staged[k.Generation] = make([]uint32, 0, len(peers))
	for ip, bits := range peers {
		k.PeerIP = ip
		if err = m.objects.TCPDomains.Update(&k, &bits, ebpf.UpdateAny); err != nil {
			m.clearTCPUpdate(next)
			if !errors.Is(err, unix.E2BIG) {
				return nil, err
			}
			// The peer mask only narrows revalidation. At capacity use
			// the same conservative selectors in TC and carryTCP as when
			// the name history overflows. Keep the active generation intact.
			u.names = nil
			d, _ = u.delta()
			next.tcpNames.staged[k.Generation] = nil
			break
		}
		next.tcpNames.staged[k.Generation] = append(next.tcpNames.staged[k.Generation], ip)
	}
	k.PeerIP = 0
	if err = m.objects.TCPChanges.Update(&k, d, ebpf.UpdateAny); err != nil {
		m.clearTCPUpdate(next)
		return nil, err
	}
	return &u, nil
}

func (m *Manager) clearTCPUpdate(entry persistedEntry) {
	if entry.tcpNames == nil {
		return
	}
	peers, ok := entry.tcpNames.staged[entry.Generation]
	if !ok {
		return
	}
	k := domainPolicyKey{Generation: entry.Generation, IfIndex: uint32(entry.IfIndex)}
	_ = m.objects.TCPChanges.Delete(&k)
	for _, ip := range peers {
		k.PeerIP = ip
		_ = m.objects.TCPDomains.Delete(&k)
	}
	delete(entry.tcpNames.staged, entry.Generation)
}

// During the existing post-publication GC, fold this delta for idle flows.
// TC can already process generation N-1 without this hint. A missing link
// for an older generation is terminal: a later allow must not undo a revoke.
func (m *Manager) carryTCP(u *tcpUpdate, k connectionKey, v connectionValue, prev uint64) error {
	const (
		direct = 0x01000000
		proxy  = 0x02000000
		reply  = 0x03000000
	)
	if v.PolicyGeneration > prev || (v.Path != direct && v.Path != proxy && v.Path != reply) {
		return nil
	}
	if v.PolicyGeneration != prev {
		var c tcpCarry
		if err := m.objects.TCPCarry.Lookup(&k, &c); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				return nil
			}
			return err
		}
		if c.From != v.PolicyGeneration || c.Path != v.Path || c.Through != prev {
			return nil
		}
	}
	direction := directionEgress
	if v.Path == reply {
		direction = directionIngress
	}
	if !u.retain(direction, uint32IPv4(k.PeerIP), networkPort(k.PeerPort), networkPort(k.SandboxPort), v.Path == proxy) {
		return nil
	}
	c := tcpCarry{From: v.PolicyGeneration, Through: prev + 1, Path: v.Path}
	return m.objects.TCPCarry.Update(&k, &c, ebpf.UpdateAny)
}
