// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	mangleTable = "mangle"
	// Bits 0 and 1 belong to the ACL endpoint roles. Never copy the packet
	// mark into the connmark owner prefix.
	proxyBit  = uint32(1 << 2)
	proxyMark = "0x02000000/0x07000000"
)

// Both filter dispatchers are on the drop barrier during the switch. Replace
// the path selector as one transaction before releasing either dispatcher.
// No generation-specific ipset may be retired while referenced here.
func (b *iptablesBackend) syncDelivery(ip net.IP, old, entry persistedEntry) error {
	if b.steering == nil {
		return nil
	}
	se, _, _, _ := iptablesChainNames(ip, 0)
	chain := strings.TrimSuffix(se, "-E") + "-P"
	exists, err := b.client.ChainExists(mangleTable, chain)
	if err != nil {
		return err
	}
	enable := entry.Policy.RequiresProxy()
	if !exists && !enable && !old.Policy.RequiresProxy() {
		return nil
	}
	if !enable && old.IfIndex != 0 {
		entry = old
	}
	if !linkName.MatchString(entry.HostVeth) {
		return fmt.Errorf("invalid delivery port %q", entry.HostVeth)
	}
	var batch rulesBatch
	hook := []string{"PREROUTING", "-i", b.steering.bridge, "-s", ip.String(), "-j", chain}
	if exists {
		batch.add("-F", chain)
		// Remove the former port-based hook too on in-place upgrades.
		legacy := []string{"PREROUTING", "-i", entry.HostVeth, "-s", ip.String(), "-j", chain}
		for _, rule := range [][]string{hook, legacy} {
			ok, err := b.client.Exists(mangleTable, rule[0], rule[1:]...)
			if err != nil {
				return err
			}
			if ok {
				batch.add(append([]string{"-D"}, rule...)...)
			}
		}
	}
	if enable {
		if !exists {
			batch.add("-N", chain)
		}
		// A packet arriving through br_netfilter missed the TC redirect.
		// Stop it before mangle can select a path through the bridge.
		batch.add("-A", chain, "-m", "physdev", "--physdev-is-in", "-j", "DROP")
		for _, rule := range deliveryRules(ip, entry) {
			batch.add(append([]string{"-A", chain}, rule...)...)
		}
		batch.add(append([]string{"-I"}, hook...)...)
	} else if exists {
		batch.add("-X", chain)
	}
	if !enable {
		if err := b.syncPort(entry, false); err != nil || !exists {
			return err
		}
	}
	if err := b.batch.v4.commitTable(mangleTable, batch); err != nil || !enable {
		return err
	}
	return b.syncPort(entry, true)
}

// Mangle chooses a route only. INPUT/FORWARD still authorize the original
// destination and OUTPUT checks the corresponding reply. An unconfirmed
// connection dropped by filter never commits its tentative path.
func deliveryRules(ip net.IP, entry persistedEntry) rulesBatch {
	var r rulesBatch
	proxyConnmark := fmt.Sprintf("0x%x/0x%x", proxyBit, proxyBit)
	r.add("-j", "MARK", "--set-xmark", "0x01000000/0x07000000")
	r.add("-m", "conntrack", "--ctdir", "REPLY", "-j", "MARK", "--set-xmark", "0x03000000/0x07000000")
	r.add("-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN")
	r.add("!", "-p", "tcp", "-j", "RETURN")
	if entry.Policy.NeedsDNSProxy() {
		r.add("-p", "tcp", "--dport", "53", "-j", "RETURN")
	}
	// Never reclassify an established tuple, even on a late SYN.
	r.add("-m", "connmark", "--mark", proxyConnmark, "-j", "MARK", "--set-xmark", proxyMark)
	r.add("-p", "tcp", "!", "--syn", "-j", "RETURN")
	r.add("-m", "conntrack", "!", "--ctstate", "NEW", "-j", "RETURN")
	r.add("-j", "MARK", "--set-xmark", "0x01000000/0x07000000")
	for i, rule := range entry.Policy.Traffic.Rules {
		if rule.Proxy {
			match := iptablesMatch(entry.Policy.SchemaVersion, rule, proxySetIndex(i), directionEgress, entry.Generation, ip)
			r.add(append(match, "-j", "MARK", "--set-xmark", proxyMark)...)
		}
	}
	r.add("-j", "CONNMARK", "--set-xmark", fmt.Sprintf("0/0x%x", proxyBit))
	r.add("-m", "mark", "--mark", proxyMark, "-j", "CONNMARK", "--set-xmark", proxyConnmark)
	return r
}

// A live policy change rechecks both directions before opening the barrier.
// The conntrack original tuple identifies the initiator even after SNAT.
// Rollback and endpoint reuse always use the full endpoint purge.
func (b *iptablesBackend) replaceConnections(ip net.IP, old, next persistedEntry) error {
	if !old.Policy.RequiresProxy() || old.IfIndex != next.IfIndex || old.Orphaned {
		return b.deleteConntrack(ip)
	}
	update, err := newTCPUpdate(old, next)
	if err != nil {
		return err
	}
	filter := deliveryConntrackFilter{
		endpointConntrackFilter: endpointConntrackFilter{ip: ip},
		tcpUpdate:               update,
		selective:               next.Policy.RequiresProxy(),
		managedDNS:              next.Policy.NeedsDNSProxy(),
	}
	if old.Incarnation != next.Incarnation {
		// Restore of the same live binding. Retire application connections,
		// but recheck the node control stream so Execd can keep serving.
		filter.restoring = true
		filter.trusted = b.steering.local
	}
	_, err = netlink.ConntrackDeleteFilter(netlink.ConntrackTable, netlink.InetFamily(unix.AF_INET), filter)
	return err
}

type deliveryConntrackFilter struct {
	endpointConntrackFilter
	restoring bool
	trusted   []netip.AddrPort
	tcpUpdate
	managedDNS bool
	selective  bool
}

func (f deliveryConntrackFilter) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	if !f.endpointConntrackFilter.MatchConntrackFlow(flow) {
		return false
	}
	orig := flow.Forward
	if orig.Protocol != unix.IPPROTO_TCP || flow.Mark&aclConnectionMarkMask != aclConnectionMark {
		return true
	}
	direction, role := directionEgress, aclConnectionSourceBit
	peer, peerPort, localPort := orig.DstIP, orig.DstPort, orig.SrcPort
	if !orig.SrcIP.Equal(f.ip) {
		direction, role = directionIngress, aclConnectionDestinationBit
		peer, peerPort, localPort = flow.Reverse.DstIP, flow.Reverse.DstPort, flow.Reverse.SrcPort
		if !flow.Reverse.SrcIP.Equal(f.ip) {
			return true
		}
	}
	if flow.Mark&role == 0 {
		return true
	}
	wasProxy := direction == directionEgress && flow.Mark&proxyBit != 0
	if f.restoring {
		addr, ok := netip.AddrFromSlice(peer)
		if !ok || direction != directionEgress || wasProxy || !slices.Contains(f.trusted, netip.AddrPortFrom(addr.Unmap(), peerPort)) {
			return true
		}
	}
	if !f.selective {
		// Retain only a tombstone. Ordinary chains reject this mark in both
		// directions until the old proxy tuple expires or a new SYN arrives.
		return !wasProxy
	}
	if f.managedDNS && peerPort == 53 {
		return true
	}
	return !f.retain(direction, peer, peerPort, localPort, wasProxy)
}
