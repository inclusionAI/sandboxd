// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package networkacl

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
)

func TestConntrackBatchBoundsCoalescesAndPropagatesFailure(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	injected := errors.New("dump interrupted")
	var mu sync.Mutex
	sizes := []int{}
	b := newConntrackBatcher(func(ips []net.IP) error {
		mu.Lock()
		sizes = append(sizes, len(ips))
		first := len(sizes) == 1
		mu.Unlock()
		if first {
			close(entered)
			<-release
			return nil
		}
		return injected
	})
	first := make(chan error, 1)
	go func() { first <- b.Delete(net.ParseIP("10.0.0.1")) }()
	<-entered
	// Fill a complete pending batch deterministically while the first dump waits.
	replies := make([]chan error, conntrackBatchLimit)
	for i := range replies {
		replies[i] = make(chan error, 1)
		b.queue <- conntrackRequest{ip: net.IPv4(10, 0, 1, byte(i+1)), done: replies[i]}
	}
	closed := make(chan struct{})
	go func() { b.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("close dropped pending cleanup")
	case <-time.After(10 * time.Millisecond):
	}
	close(release)
	require.NoError(t, <-first)
	for _, reply := range replies {
		require.ErrorIs(t, <-reply, injected)
	}
	<-closed
	require.Error(t, b.Delete(net.ParseIP("10.0.0.2")))
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []int{1, conntrackBatchLimit}, sizes)
}

func TestEndpointSetMatchesEveryNATTuplePosition(t *testing.T) {
	ip := net.IPv4(10, 88, 0, 2).To4()
	f := endpointSetFilter{[4]byte(ip): {}}
	for pos := 0; pos < 4; pos++ {
		flow := &netlink.ConntrackFlow{}
		switch pos {
		case 0:
			flow.Forward.SrcIP = ip
		case 1:
			flow.Forward.DstIP = ip
		case 2:
			flow.Reverse.SrcIP = ip
		case 3:
			flow.Reverse.DstIP = ip
		}
		require.True(t, f.MatchConntrackFlow(flow))
	}
	require.False(t, f.MatchConntrackFlow(&netlink.ConntrackFlow{}))
	require.False(t, f.MatchConntrackFlow(nil))
}

func TestEmptyPolicyFastPathRequiresDurableNeverInstalledProof(t *testing.T) {
	calls := 0
	b := &iptablesBackend{deleteConntrackForIP: func(net.IP) error { calls++; return nil }}
	entry := persistedEntry{IP: "10.88.0.2", IfIndex: 12, HostVeth: "tap", KernelPolicyAbsent: true}
	// Nil iptables clients make any unnecessary rule operation fail immediately.
	require.NoError(t, b.cleanup(entry))
	require.Equal(t, 1, calls)
	legacy := entry
	legacy.KernelPolicyAbsent = false
	client := &countingIPTables{iptablesClient: newMemoryIPTables()}
	b.client = client
	b.ipv6Client = newMemoryIPTables()
	require.NoError(t, b.cleanup(legacy))
	require.Equal(t, 2, calls)
	require.Greater(t, client.checks, 0, "legacy state must inspect kernel rules")

}

type countingIPTables struct {
	iptablesClient
	checks int
}

func (c *countingIPTables) ChainExists(table, chain string) (bool, error) {
	c.checks++
	return c.iptablesClient.ChainExists(table, chain)
}

func TestDeliveryRevalidationUsesOriginalRoleAndPath(t *testing.T) {
	ip, peer := net.IPv4(10, 88, 0, 2), net.IPv4(192, 0, 2, 3)
	flow := &netlink.ConntrackFlow{Mark: aclConnectionMark | aclConnectionSourceBit}
	flow.Forward.Protocol = 6
	flow.Forward.SrcIP, flow.Forward.DstIP = ip, peer
	flow.Forward.SrcPort, flow.Forward.DstPort = 31000, 443
	target := TrafficRule{
		Directions: []uint8{directionEgress}, Protocol: 6, Action: actionAllow, Priority: 1,
		PeerDomain: "api.test", PeerPortFirst: 443, PeerPortLast: 443, Proxy: true,
	}
	direct := TrafficRule{
		Directions: []uint8{directionEgress}, Action: actionAllow, Priority: 200,
		PeerIP: [4]byte{192, 0, 2, 0}, PeerPrefix: 24,
	}
	f := deliveryConntrackFilter{
		endpointConntrackFilter: endpointConntrackFilter{ip: ip},
		selective:               true,
		tcpUpdate:               tcpUpdate{next: &TrafficPolicy{DefaultAction: actionDeny, Rules: []TrafficRule{target, direct}}},
	}
	require.False(t, f.MatchConntrackFlow(flow), "CIDR still allows DIRECT")
	f.restoring = true
	require.True(t, f.MatchConntrackFlow(flow), "retire application tuples on restart")
	f.trusted = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.3:443")}
	require.False(t, f.MatchConntrackFlow(flow), "revalidate a trusted control stream")
	f.next.Rules = nil
	require.True(t, f.MatchConntrackFlow(flow), "trust cannot override the ACL")
	f.next.Rules = []TrafficRule{target, direct}
	f.restoring = false
	f.grants = map[int]map[string]int64{0: {peer.String(): time.Now().Add(time.Minute).UnixNano()}}
	require.True(t, f.MatchConntrackFlow(flow), "DIRECT cannot migrate to PROXY")
	flow.Mark |= proxyBit
	require.False(t, f.MatchConntrackFlow(flow), "shared endpoint keeps the proxy path")
	deny := direct
	deny.Action = actionDeny
	f.next.Rules = append(f.next.Rules, deny)
	require.True(t, f.MatchConntrackFlow(flow), "explicit DENY wins the tie")

	// For inbound DNAT the peer is the reply destination and the sandbox
	// receives traffic at the translated port, not the published host port.
	flow.Forward.SrcIP, flow.Forward.DstIP = peer, net.IPv4(192, 0, 2, 1)
	flow.Reverse.SrcIP, flow.Reverse.DstIP = ip, peer
	flow.Reverse.SrcPort, flow.Reverse.DstPort = 8443, 31000
	direct.Directions = []uint8{directionIngress}
	direct.Protocol = 6
	direct.SandboxPortFirst, direct.SandboxPortLast = 8443, 8443
	f.next.Rules = []TrafficRule{target, direct}
	require.True(t, f.MatchConntrackFlow(flow), "source cannot lend its ACL role")
	flow.Mark = aclConnectionMark | aclConnectionDestinationBit
	require.False(t, f.MatchConntrackFlow(flow))
	flow.Reverse.SrcPort++
	require.True(t, f.MatchConntrackFlow(flow))
}

func TestDNSCleanupPreservesOnlySelectiveTCP(t *testing.T) {
	ip, peer := net.IPv4(10, 88, 0, 2), net.IPv4(192, 0, 2, 4)
	f := domainPeerConntrackFilter{sandboxIP: ip, peers: map[string]struct{}{peer.String(): {}}}
	flow := &netlink.ConntrackFlow{}
	flow.Forward.SrcIP, flow.Forward.DstIP = ip, peer
	flow.Forward.Protocol = 6
	require.True(t, f.MatchConntrackFlow(flow))
	f.keepTCP = true
	require.False(t, f.MatchConntrackFlow(flow))
	flow.Forward.Protocol = 17
	require.True(t, f.MatchConntrackFlow(flow))
}
