//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"context"
	"fmt"
	"io"
	"math/bits"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

func transparentEcho(t *testing.T) (net.Listener, <-chan string) {
	return transparentEchoAt(t, "0.0.0.0:0")
}

func transparentEchoAt(t *testing.T, address string) (net.Listener, <-chan string) {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) { sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1) }); err != nil {
			return err
		}
		return sockErr
	}}
	ln, err := lc.Listen(context.Background(), "tcp4", address)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	hits := make(chan string, 8)
	go func() {
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			hits <- conn.LocalAddr().String()
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return ln, hits
}

func TestSelectiveSteeringRecovery(t *testing.T) {
	testSteeringRecovery(t, false)
}

func TestIPTablesSelectiveSteeringRecovery(t *testing.T) {
	testSteeringRecovery(t, true)
}

func testSteeringRecovery(t *testing.T, useIPTables bool) {
	topo := newACLConformanceTopology(t)
	db := store.NewMockStore()
	loop, _ := transparentEchoAt(t, "127.0.0.1:0")
	s := &steering{useIPTables: useIPTables, db: db, bridge: topo.sandboxBridge, gateway: topo.gatewayIP.String(), port: uint16(loop.Addr().(*net.TCPAddr).Port)}
	require.NoError(t, s.install())
	t.Cleanup(func() { _ = s.close() })
	require.False(t, s.probe(), "loopback-only listener")
	require.NoError(t, loop.Close())
	ln, _ := transparentEcho(t)
	s.port = uint16(ln.Addr().(*net.TCPAddr).Port)

	// Simulate loss of the daemon between route setup and the nft commit.
	require.NoError(t, nft("delete table ip sd_delivery\n"))
	foreign := &steering{useIPTables: useIPTables, db: store.NewMockStore(), bridge: s.bridge, gateway: s.gateway, port: s.port}
	require.ErrorContains(t, foreign.install(), "already in use")
	require.NoError(t, s.install())
	tables, err := runNetworkTool("", "nft", "list", "tables")
	require.NoError(t, err)
	require.NotContains(t, tables, "table bridge sd_delivery")
	require.True(t, s.probe())
	require.NoError(t, nft("create table ip sd_unrelated\n"))
	t.Cleanup(func() { _ = nft("delete table ip sd_unrelated\n") })
	// Restart after a drain with port zero, without calling the old Close.
	m, err := New(Config{BridgeName: s.bridge, BridgeIP: topo.gatewayIP, Store: db, DisableProxy: true})
	require.NoError(t, err)
	require.NoError(t, m.Close())
	route, err := deliveryRoute()
	require.NoError(t, err)
	state, err := s.routing(route)
	require.NoError(t, err)
	require.Empty(t, state)
	batch, err := ownedTables()
	require.NoError(t, err)
	require.Empty(t, batch)
	_, err = runNetworkTool("", "nft", "list", "table", "ip", "sd_unrelated")
	require.NoError(t, err)
	owned, err := s.owned()
	require.NoError(t, err)
	require.False(t, owned)
}

func TestSelectiveLocalAndRestore(t *testing.T) {
	testSelectiveLocalAndRestore(t, aclBackendBPFNAT)
}

func TestIPTablesSelectiveLocalAndRestore(t *testing.T) {
	testSelectiveLocalAndRestore(t, aclBackendIPTables)
}

func testSelectiveLocalAndRestore(t *testing.T, backend string) {
	topo := newACLConformanceTopology(t)
	startACLHelperServer(t, topo.remoteNamespace, "tcp-server", ":18081")
	startACLHelperServer(t, topo.peerSandboxNamespace, "tcp-server", ":19003")
	for _, port := range []string{"15272", "19003", "19004"} {
		startACLHelperServer(t, "", "tcp-server", topo.gatewayIP.String()+":"+port)
	}
	listener, hits := transparentEcho(t)
	cfg := Config{Backend: backend, BridgeName: topo.sandboxBridge, BridgeIP: topo.gatewayIP, Store: store.NewMockStore(), SelectiveEgressPort: uint16(listener.Addr().(*net.TCPAddr).Port)}
	for _, invalid := range []string{"0.0.0.0:80", "[::1]:80", topo.remoteIP.String() + ":80", topo.gatewayIP.String() + ":0", listener.Addr().String()} {
		_, err := localEndpoints([]string{invalid}, cfg.SelectiveEgressPort)
		require.Error(t, err)
	}
	cfg.TrustedLocalEndpoints = []string{topo.gatewayIP.String() + ":15272", topo.gatewayIP.String() + ":19003"}
	m, err := New(cfg)
	require.NoError(t, err)
	mac := net.HardwareAddr{2, 0, 0, 0, 1, 2}
	runACLCommand(t, "ip", "-n", topo.sandboxNamespace, "link", "set", "asp"+strings.TrimPrefix(topo.sandboxHostVeth, "ash"), "address", mac.String())
	binding := Binding{SandboxID: "local", IP: topo.sandboxIP, HostVeth: topo.sandboxHostVeth, GuestMAC: mac}
	f := &aclConformanceFixture{topology: topo, binding: binding, manager: m, config: cfg}
	f.peerBinding = Binding{SandboxID: "legacy", IP: topo.peerSandboxIP, HostVeth: topo.peerSandboxHostVeth}
	require.NoError(t, m.Register(f.peerBinding, Policy{}))
	t.Cleanup(func() {
		if f.manager != nil {
			_ = f.manager.Remove(f.peerBinding.SandboxID)
			_ = f.manager.Remove(binding.SandboxID)
			require.NoError(t, f.manager.Close())
		}
	})
	target := peerRule(actionAllow, directionEgress, 6, topo.remoteIP, 0, 0)
	target.PeerPrefix, target.PeerPortFirst, target.PeerPortLast, target.Proxy = 32, 18080, 18080, true
	local := peerRule(actionAllow, directionEgress, 6, topo.gatewayIP, 0, 0)
	local.PeerPrefix, local.PeerPortFirst, local.PeerPortLast = 32, 15272, 15272
	policy := func(action uint8, rules ...TrafficRule) Policy {
		return Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: action, IngressDefaultAction: actionDeny, Rules: rules}}
	}
	t.Run("bridge forwarding follows selective policy", func(t *testing.T) {
		require.NoError(t, m.Register(binding, policy(actionAllow, target)))
		defer m.Remove(binding.SandboxID)
		require.True(t, bridgePinned(t, binding, topo.sandboxBridge))
		require.NoError(t, m.SetPolicy(binding.SandboxID, policy(actionAllow, local)))
		require.False(t, bridgePinned(t, binding, topo.sandboxBridge))
		require.NoError(t, m.SetPolicy(binding.SandboxID, policy(actionAllow, target)))
		require.True(t, bridgePinned(t, binding, topo.sandboxBridge))
		require.NoError(t, m.Remove(binding.SandboxID))
		require.False(t, bridgePinned(t, binding, topo.sandboxBridge))
	})
	t.Run("gateway DNS update", func(t *testing.T) {
		p := policy(actionAllow, TrafficRule{PeerDomain: "api.test", Protocol: 6, Directions: []uint8{directionEgress},
			PeerPortFirst: 15271, PeerPortLast: 15272, Action: actionAllow, Priority: 1, Proxy: true})
		require.NoError(t, m.Register(binding, p))
		defer m.Remove(binding.SandboxID)
		f.assertTCP(t, topo.gatewayIP, 15272, true)
		if b := m.iptables; b != nil {
			se, si, _, _ := iptablesChainNames(binding.IP, 0)
			guards := b.domainPeerGuards(binding.IP, se, si, map[string]struct{}{topo.gatewayIP.String(): {}}, p)
			require.NoError(t, b.changePeerGuards(guards, true))
			defer func() { require.NoError(t, b.changePeerGuards(guards, false)) }()
			for _, chain := range []string{se, si} {
				rules, err := b.client.List(filterTable, chain)
				require.NoError(t, err)
				require.GreaterOrEqual(t, len(rules), 5)
				for _, rule := range rules[1:5] {
					require.True(t, b.isDomainPeerGuard(chain, strings.Fields(rule)[2:]), rule)
				}
			}
		} else {
			m.mu.RLock()
			e := m.entries[binding.SandboxID]
			m.mu.RUnlock()
			k := domainPolicyKey{IfIndex: uint32(e.IfIndex), Generation: e.Generation, PeerIP: ipv4Value(topo.gatewayIP)}
			var active policyV3Value
			require.NoError(t, m.objects.Policies.Lookup(k.IfIndex, &active))
			require.NoError(t, m.objects.UpdatingPeers.Put(k, gatewayGuard(p)))
			defer m.objects.UpdatingPeers.Delete(k)
			active.UpdateBarrier = barrierPeers
			require.NoError(t, m.objects.Policies.Put(k.IfIndex, active))
		}
		f.assertTCP(t, topo.gatewayIP, 15272, false)
		f.assertTCP(t, topo.gatewayIP, 19003, true)
		f.assertTCP(t, topo.gatewayIP, 19004, false)
	})
	t.Run("local services", func(t *testing.T) {
		require.NoError(t, m.Register(binding, policy(actionAllow, local)))
		defer m.Remove(binding.SandboxID)
		f.assertTCP(t, topo.gatewayIP, 15272, true)
		f.assertTCP(t, topo.peerSandboxIP, 19003, true)
		require.NoError(t, m.SetPolicy(binding.SandboxID, policy(actionAllow, local, target)))
		f.assertTCP(t, topo.gatewayIP, 15272, true)
		f.assertTCP(t, topo.gatewayIP, 19003, true)
		f.assertTCP(t, topo.gatewayIP, 19004, false)
		f.assertTCP(t, topo.peerSandboxIP, 19003, false)
		denied := local
		denied.Action = actionDeny
		require.NoError(t, m.SetPolicy(binding.SandboxID, policy(actionAllow, denied, target)))
		f.assertTCP(t, topo.gatewayIP, 15272, false)
		conflict := local
		conflict.Proxy = true
		require.NoError(t, m.SetPolicy(binding.SandboxID, policy(actionAllow, conflict, target)))
		f.assertTCP(t, topo.gatewayIP, 15272, false)
		f.assertTCP(t, topo.remoteIP, 18080, true)
		require.Len(t, hits, 1)
		require.Equal(t, topo.remoteIP.String()+":18080", <-hits)
		require.NoError(t, m.SetPolicy(binding.SandboxID, policy(actionDeny, target)))
		f.assertTCP(t, topo.gatewayIP, 15272, false)
		f.assertTCP(t, topo.gatewayIP, 19003, false)
		require.NoError(t, m.SetPolicy(binding.SandboxID, policy(actionAllow, local)))
		f.assertTCP(t, topo.gatewayIP, 15272, true)
		f.assertTCP(t, topo.peerSandboxIP, 19003, true)
	})
	if backend == aclBackendIPTables {
		t.Run("port mappings preserve proxy destination", func(t *testing.T) {
			require.NoError(t, m.Register(binding, policy(actionAllow, target)))
			defer m.Remove(binding.SandboxID)
			rule := []string{"PREROUTING", "-p", "tcp", "--dport", "18080", "-j", "DNAT", "--to-destination", topo.peerSandboxIP.String() + ":19003"}
			runACLCommand(t, "iptables", append([]string{"-t", "nat", "-A"}, rule...)...)
			defer runACLCommand(t, "iptables", append([]string{"-t", "nat", "-D"}, rule...)...)
			f.assertTCP(t, topo.remoteIP, 18080, true)
			require.Len(t, hits, 1)
			require.Equal(t, topo.remoteIP.String()+":18080", <-hits)
		})
		t.Run("new SYN with a retired path", func(t *testing.T) {
			require.NoError(t, m.Register(binding, policy(actionAllow, target)))
			defer m.Remove(binding.SandboxID)
			require.NoError(t, m.SetPolicy(binding.SandboxID, policy(actionAllow, local)))
			// Seed just the first SYN with the mark left by a retired proxy flow.
			rule := []string{"PREROUTING", "-s", binding.IP.String(), "-p", "tcp", "--syn", "--dport", "18081", "-j", "CONNMARK", "--set-mark", "0xa5c10005"}
			runACLCommand(t, "iptables", append([]string{"-t", "mangle", "-A"}, rule...)...)
			defer runACLCommand(t, "iptables", append([]string{"-t", "mangle", "-D"}, rule...)...)
			f.assertTCP(t, topo.remoteIP, 18081, true)
		})
		t.Run("restore missing selector on identical policy", func(t *testing.T) {
			active := policy(actionAllow, target)
			require.NoError(t, m.Register(binding, active))
			defer m.Remove(binding.SandboxID)
			se, _, _, _ := iptablesChainNames(binding.IP, 0)
			chain := strings.TrimSuffix(se, "-E") + "-P"
			runACLCommand(t, "iptables", "-t", "mangle", "-D", "PREROUTING", "-i", topo.sandboxBridge, "-s", binding.IP.String(), "-j", chain)
			runACLCommand(t, "iptables", "-t", "mangle", "-F", chain)
			runACLCommand(t, "iptables", "-t", "mangle", "-X", chain)
			require.NoError(t, m.SetPolicy(binding.SandboxID, active))
			f.assertTCP(t, topo.remoteIP, 18080, true)
			require.Len(t, hits, 1)
			<-hits
		})
		t.Run("routing scoped to bridge", func(t *testing.T) {
			for _, priority := range []string{"10901", "10902"} {
				out, err := runNetworkTool("", "ip", "-4", "rule", "show", "priority", priority)
				require.NoError(t, err)
				require.Contains(t, out, "iif "+topo.sandboxBridge)
			}
		})
	}
	t.Run("recover lost TC attachments", func(t *testing.T) {
		active := policy(actionAllow, target)
		require.NoError(t, m.Register(binding, active))
		defer m.Remove(binding.SandboxID)
		link, err := netlink.LinkByName(binding.HostVeth)
		require.NoError(t, err)
		filters := func() []netlink.Filter {
			t.Helper()
			list, err := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
			require.NoError(t, err)
			return list
		}
		require.Len(t, filters(), 1)
		if backend == aclBackendIPTables {
			// A cold daemon has only the filter handle to recover ownership.
			m.qdiscMu.Lock()
			delete(m.ownedQdiscs, link.Attrs().Index)
			m.qdiscMu.Unlock()
			require.NoError(t, m.SetPolicy(binding.SandboxID, active))
			m.qdiscMu.Lock()
			_, owned := m.ownedQdiscs[link.Attrs().Index]
			m.qdiscMu.Unlock()
			require.True(t, owned)
			foreign := deliveryFlower(link.Attrs().Index, link.Attrs().MasterIndex, topo.peerSandboxIP, false)
			require.NoError(t, netlink.FilterAdd(foreign))
			err := m.SetPolicy(binding.SandboxID, active)
			require.NoError(t, netlink.FilterDel(foreign))
			require.ErrorContains(t, err, "in use")
		}
		// Hold the endpoint operation to make the fault window deterministic.
		func() {
			op, _, err := m.acquireOperation(binding.SandboxID, false)
			require.NoError(t, err)
			defer m.releaseOperation(binding.SandboxID, op)
			require.NoError(t, netlink.FilterDel(filters()[0]))
			if backend == aclBackendIPTables {
				f.assertTCP(t, topo.remoteIP, 18080, false)
				require.Empty(t, hits)
			}
		}()
		require.Eventually(t, func() bool {
			list, err := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
			return err == nil && len(list) == 1
		}, 12*time.Second, 100*time.Millisecond)
		f.assertTCP(t, topo.remoteIP, 18080, true)
		require.Len(t, hits, 1)
		<-hits
		runACLCommand(t, "tc", "qdisc", "del", "dev", binding.HostVeth, "clsact")
		require.NoError(t, m.SetPolicy(binding.SandboxID, active))
		require.Len(t, filters(), 1)
		f.assertTCP(t, topo.remoteIP, 18080, true)
		require.Len(t, hits, 1)
		<-hits
		f.assertTCP(t, topo.remoteIP, 18081, true)
		require.Empty(t, hits)
	})
	if backend == aclBackendIPTables {
		t.Run("preserve foreign filters and borrowed clsact", func(t *testing.T) {
			link, err := netlink.LinkByName(binding.HostVeth)
			require.NoError(t, err)
			created, err := ensureClsact(link)
			require.NoError(t, err)
			require.True(t, created)
			defer runACLCommand(t, "tc", "qdisc", "del", "dev", binding.HostVeth, "clsact")
			foreign := deliveryFlower(link.Attrs().Index, link.Attrs().MasterIndex, topo.peerSandboxIP, false)
			require.NoError(t, netlink.FilterAdd(foreign))
			active := policy(actionAllow, target)
			require.ErrorContains(t, m.Register(binding, active), "in use")
			require.NoError(t, netlink.FilterDel(foreign))
			require.NoError(t, m.Register(binding, active))
			require.NoError(t, m.SetPolicy(binding.SandboxID, policy(actionAllow, local)))
			f.assertTCP(t, topo.peerSandboxIP, 19003, true)
			require.NoError(t, m.Remove(binding.SandboxID))
			list, err := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
			require.NoError(t, err)
			require.Empty(t, list)
		})
	}
	t.Run("restore retires TCP incarnation", func(t *testing.T) {
		require.NoError(t, m.Register(binding, policy(actionAllow, target)))
		if backend == aclBackendIPTables {
			f.assertTCP(t, topo.remoteIP, 18080, true)
			require.Len(t, hits, 1)
			<-hits
			f.assertActiveTCPTo(t, topo.gatewayIP.String()+":19003", func() {
				f.assertActiveTCPInvalidated(t, func() {
					require.Len(t, hits, 1)
					<-hits
					f.restart(t)
				})
			}, true)
			f.assertTCP(t, topo.remoteIP, 18080, true)
			require.Len(t, hits, 1)
			require.NoError(t, f.manager.Remove(binding.SandboxID))
			qdisc, err := runNetworkTool("", "tc", "qdisc", "show", "dev", binding.HostVeth)
			require.NoError(t, err)
			require.NotContains(t, qdisc, "clsact")
			return
		}
		link, err := net.InterfaceByName(binding.HostVeth)
		require.NoError(t, err)
		index := uint32(link.Index)
		check := func(want int) {
			t.Helper()
			var active policyV3Value
			require.NoError(t, f.manager.objects.Policies.Lookup(&index, &active))
			var k connectionKey
			var v connectionValue
			it := f.manager.objects.Connections.Iterate()
			count := 0
			for it.Next(&k, &v) {
				if k.IfIndex == index && v.Path != 0 {
					require.Equal(t, active.TCPIncarnation, k.Generation, "stale TCP incarnation")
					count++
				}
			}
			require.NoError(t, it.Err())
			require.Equal(t, want, count)
		}
		for range 2 {
			f.assertTCP(t, topo.remoteIP, 18080, true)
			f.assertTCP(t, topo.remoteIP, 18081, true)
			check(2)
			target.Priority++
			require.NoError(t, f.manager.SetPolicy(binding.SandboxID, policy(actionAllow, target)))
			check(2)
			f.restart(t)
			check(0)
		}
	})
}

func TestSelectiveDelivery(t *testing.T) {
	testSelectiveDelivery(t, aclBackendBPFNAT)
}

func TestIPTablesSelectiveDelivery(t *testing.T) {
	testSelectiveDelivery(t, aclBackendIPTables)
}

func testSelectiveDelivery(t *testing.T, backend string) {
	topo := newACLConformanceTopology(t)
	startACLHelperServer(t, topo.remoteNamespace, "tcp-server", ":18080")
	startACLHelperServer(t, topo.remoteNamespace, "tcp-server", ":18081")
	listener, hits := transparentEcho(t)
	resolver := t.TempDir() + "/resolv.conf"
	require.NoError(t, os.WriteFile(resolver, []byte("nameserver 127.0.0.1\n"), 0600))
	cfg := Config{Backend: backend, BridgeName: topo.sandboxBridge, BridgeIP: topo.gatewayIP, ResolverPath: resolver, Store: store.NewMockStore(), SelectiveEgressPort: uint16(listener.Addr().(*net.TCPAddr).Port)}
	m, err := New(cfg)
	require.NoError(t, err)
	binding := Binding{SandboxID: "delivery", IP: topo.sandboxIP, HostVeth: topo.sandboxHostVeth}
	f := &aclConformanceFixture{topology: topo, binding: binding, manager: m, config: cfg}
	f.peerBinding = Binding{SandboxID: "legacy", IP: topo.peerSandboxIP, HostVeth: topo.peerSandboxHostVeth}
	t.Cleanup(func() {
		if f.manager != nil {
			require.NoError(t, f.manager.Remove(f.peerBinding.SandboxID))
			_ = f.manager.Remove(binding.SandboxID)
			require.NoError(t, f.manager.Close())
		}
	})
	require.True(t, m.SelectiveReady())
	require.NoError(t, m.Register(f.peerBinding, Policy{}))
	direct := peerRule(actionAllow, directionEgress, 6, topo.remoteIP, 0, 0)
	direct.Priority = 200
	direct.PeerPrefix = 32
	proxy := TrafficRule{Action: actionAllow, Directions: []uint8{directionEgress}, Protocol: 6, PeerDomain: "api.test", PeerPortFirst: 18080, PeerPortLast: 18080, Proxy: true, Priority: 100}
	p := Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionDeny, IngressDefaultAction: actionDeny, Rules: []TrafficRule{direct, proxy}}}
	if backend == aclBackendBPFNAT {
		t.Run("loaded map", func(t *testing.T) {
			checkLoadedUpdate(t, f, direct, hits)
		})
		t.Run("no node tools on sandbox lifecycle", func(t *testing.T) {
			t.Setenv("PATH", t.TempDir())
			require.NoError(t, m.Register(binding, p))
			updated := Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionDeny, IngressDefaultAction: actionDeny}}
			require.NoError(t, m.SetPolicy(binding.SandboxID, updated))
			require.NoError(t, m.Remove(binding.SandboxID))
		})
	}
	if backend == aclBackendIPTables {
		t.Run("rollback and IP reuse", func(t *testing.T) {
			require.Nil(t, m.objects.Policies)
			require.NoError(t, m.Register(binding, p))
			grant := persistedDomainGrant{RuleIndex: 1, Question: "api.test", IP: topo.remoteIP.String(), ExpiresAt: time.Now().Add(time.Minute).UnixNano()}
			f.setDomainGrants(t, []persistedDomainGrant{grant})
			// Fail after removing the selector and the TC filter.
			m.iptables.deleteConntrackForIP = func(net.IP) error {
				m.iptables.deleteConntrackForIP = nil
				return unix.EIO
			}
			require.ErrorIs(t, m.SetPolicy(binding.SandboxID, Policy{}), unix.EIO)
			f.assertTCP(t, topo.remoteIP, 18080, true)
			require.Len(t, hits, 1)
			<-hits
			require.NoError(t, m.Remove(binding.SandboxID))
			qdiscs, err := runNetworkTool("", "tc", "qdisc", "show", "dev", binding.HostVeth)
			require.NoError(t, err)
			require.NotContains(t, qdiscs, "clsact")
			pre, err := m.iptables.client.List(mangleTable, "PREROUTING")
			require.NoError(t, err)
			for _, line := range pre {
				require.NotContains(t, line, binding.IP.String()+"/32")
			}
			reused := binding
			reused.SandboxID = "reused"
			require.NoError(t, m.Register(reused, p))
			f.assertTCP(t, topo.remoteIP, 18080, true)
			require.Empty(t, hits)
			require.NoError(t, m.Remove(reused.SandboxID))
		})
	}
	t.Run("default allow preserves direct and deny while steering one endpoint", func(t *testing.T) {
		target := direct
		target.Priority, target.Proxy = 1, true
		target.PeerPortFirst, target.PeerPortLast = 18080, 18080
		open := Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful,
			EgressDefaultAction: actionAllow, IngressDefaultAction: actionDeny, Rules: []TrafficRule{target}}}
		require.NoError(t, m.Register(binding, open))
		f.assertTCP(t, topo.remoteIP, 18081, true)
		require.Empty(t, hits)
		f.assertTCP(t, topo.remoteIP, 18080, true)
		require.Len(t, hits, 1)
		require.Equal(t, topo.remoteIP.String()+":18080", <-hits)
		denied := target
		denied.Action, denied.Proxy = actionDeny, false
		for _, priority := range []uint32{1, 10} {
			denied.Priority = priority
			blocked := *open.Traffic
			blocked.Rules = []TrafficRule{target, denied}
			require.NoError(t, m.SetPolicy(binding.SandboxID, Policy{SchemaVersion: 2, Traffic: &blocked}))
			f.assertTCP(t, topo.remoteIP, 18080, false)
			require.Empty(t, hits)
		}
		require.NoError(t, m.Remove(binding.SandboxID))
	})

	learn := func(t *testing.T, ip net.IP, ttl uint32) {
		t.Helper()
		names := []string{"api.test"}
		auth, ok := m.authorizeDNS(topo.sandboxIP, names)
		require.True(t, ok)
		name := dnsmessage.MustNewName("api.test.")
		msg := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
			Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.AResource{A: [4]byte(ip.To4())}}}}
		raw, err := msg.Pack()
		require.NoError(t, err)
		_, err = m.observeDNS(auth, topo.sandboxIP, names, names, raw)
		require.NoError(t, err)
	}
	t.Run("history eviction preserves UDP", func(t *testing.T) {
		startACLHelperServer(t, topo.remoteNamespace, "udp-server", ":19090")
		open := *p.Traffic
		open.EgressDefaultAction, open.Rules = actionAllow, []TrafficRule{proxy}
		require.NoError(t, m.Register(binding, Policy{SchemaVersion: 2, Traffic: &open}))
		defer func() { require.NoError(t, m.Remove(binding.SandboxID)) }()
		f.setDomainGrants(t, []persistedDomainGrant{{Question: "api.test", IP: topo.remoteIP.String()}})
		f.assertTCP(t, topo.remoteIP, 18080, true)
		require.Len(t, hits, 1)
		<-hits
		f.assertUDP(t, topo.remoteIP, 19090, 64, true)
		udpState := func() uint64 {
			t.Helper()
			if m.iptables == nil {
				m.mu.RLock()
				entry := m.entries[binding.SandboxID]
				m.mu.RUnlock()
				key := domainPolicyKey{Generation: entry.Generation, IfIndex: uint32(entry.IfIndex), PeerIP: ipv4Value(topo.remoteIP)}
				var epoch uint64
				require.NoError(t, m.objects.PeerEpochs.Lookup(key, &epoch))
				return epoch
			}
			flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.InetFamily(unix.AF_INET))
			require.NoError(t, err)
			for _, flow := range flows {
				tuple := flow.Forward
				if tuple.Protocol == unix.IPPROTO_UDP && tuple.SrcIP.Equal(topo.sandboxIP) && tuple.DstIP.Equal(topo.remoteIP) && tuple.DstPort == 19090 {
					return uint64(tuple.SrcPort)
				}
			}
			return 0
		}
		before := udpState()
		require.NotZero(t, before)
		f.setDomainGrants(t, nil)
		require.Equal(t, before, udpState())
		f.assertTCP(t, topo.remoteIP, 18080, true)
		require.Empty(t, hits)
	})

	t.Run("cached IP after DNS expiry", func(t *testing.T) {
		open := *p.Traffic
		open.EgressDefaultAction = actionAllow
		open.Rules = []TrafficRule{proxy}
		policy := Policy{SchemaVersion: 2, Traffic: &open}
		require.NoError(t, m.Register(binding, policy))
		defer func() { require.NoError(t, m.Remove(binding.SandboxID)) }()
		checkProxy := func() {
			t.Helper()
			f.assertTCP(t, topo.remoteIP, 18080, true)
			require.Len(t, hits, 1)
			require.Equal(t, topo.remoteIP.String()+":18080", <-hits)
		}
		learn(t, topo.remoteIP, 1)
		checkProxy()
		time.Sleep(1100 * time.Millisecond)
		require.NoError(t, m.expireEntryGrants(binding.SandboxID))
		checkProxy()
		f.assertTCP(t, topo.remoteIP, 18081, true)
		require.Empty(t, hits)

		closed := open
		closed.EgressDefaultAction = actionDeny
		f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &closed})
		f.assertTCP(t, topo.remoteIP, 18080, false)
		require.Empty(t, hits)
		learn(t, topo.remoteIP, 60)
		checkProxy()
		learn(t, topo.remoteAliasIP, 60)
		f.assertTCP(t, topo.remoteIP, 18080, false)
		f.setPolicy(t, p) // An independent permit restores access to the old IP.
		checkProxy()
		f.restart(t)
		m = f.manager
		checkProxy()
		blocked := open
		deny := direct
		deny.Action = actionDeny
		blocked.Rules = []TrafficRule{deny, proxy}
		f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &blocked})
		f.assertTCP(t, topo.remoteIP, 18080, false)
		require.Empty(t, hits)
		removed := open
		removed.Rules = []TrafficRule{direct}
		f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &removed})
		f.setPolicy(t, policy)
		f.assertTCP(t, topo.remoteIP, 18080, true)
		require.Empty(t, hits)
		learn(t, topo.remoteIP, 60)
		learn(t, topo.remoteAliasIP, 60)
		checkProxy()
		require.NoError(t, m.Remove(binding.SandboxID))
		require.NoError(t, m.Register(binding, policy))
		f.assertTCP(t, topo.remoteIP, 18080, true)
		require.Empty(t, hits)
	})
	t.Run("selective TCP lifetime", func(t *testing.T) {
		require.NoError(t, m.Register(binding, p))
		defer m.Remove(binding.SandboxID)
		grant := persistedDomainGrant{RuleIndex: 1, Question: "api.test", IP: topo.remoteIP.String(), ExpiresAt: time.Now().Add(time.Minute).UnixNano()}
		f.assertActiveTCP(t, func() { f.setDomainGrants(t, []persistedDomainGrant{grant}) }, true)
		require.Empty(t, hits)
		f.assertActiveTCP(t, func() {
			require.Len(t, hits, 1)
			<-hits
			rotated := grant
			rotated.IP = topo.remoteAliasIP.String()
			f.setDomainGrants(t, []persistedDomainGrant{rotated})
			f.setDomainGrants(t, nil)
		}, true)
		f.assertTCP(t, topo.remoteIP, 18080, true)
		require.Empty(t, hits)
		f.setDomainGrants(t, []persistedDomainGrant{grant})
		f.assertActiveTCP(t, func() {
			require.Len(t, hits, 1)
			<-hits
			revised := *p.Traffic
			revised.Rules = []TrafficRule{proxy, direct}
			f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &revised})
		}, true)
		f.assertActiveTCPInvalidated(t, func() {
			require.Len(t, hits, 1)
			<-hits
			denied := direct
			denied.Action = actionDeny
			revised := *p.Traffic
			revised.Rules = []TrafficRule{proxy, direct, denied}
			f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &revised})
		})
	})
	t.Run("unrelated ACL change across DNS expiry", func(t *testing.T) {
		for _, viaProxy := range []bool{true, false} {
			for _, expireFirst := range []bool{true, false} {
				name := fmt.Sprintf("proxy=%t/expireFirst=%t", viaProxy, expireFirst)
				t.Run(name, func(t *testing.T) {
					target, other := proxy, proxy
					target.Proxy = viaProxy
					other.PeerPortFirst, other.PeerPortLast = 18081, 18081
					before := *p.Traffic
					before.Rules = []TrafficRule{target, other}
					require.NoError(t, m.Register(binding, Policy{SchemaVersion: 2, Traffic: &before}))
					defer m.Remove(binding.SandboxID)
					f.setDomainGrants(t, []persistedDomainGrant{{Question: "api.test", IP: topo.remoteIP.String(), ExpiresAt: time.Now().Add(time.Minute).UnixNano()}})
					f.assertActiveTCP(t, func() {
						if viaProxy {
							require.Len(t, hits, 1)
							<-hits
						}
						require.Empty(t, hits)
						if expireFirst {
							f.setDomainGrants(t, nil)
						}
						allow := peerRule(actionAllow, directionEgress, 6, topo.remoteAliasIP, 18080, 0)
						allow.PeerPrefix = 32
						after := before
						differentDomain := proxy
						differentDomain.PeerDomain = "different.test"
						after.Rules = []TrafficRule{allow, other, differentDomain, target}
						f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &after})
						if !expireFirst {
							f.setDomainGrants(t, nil)
						}
						// The idle socket skips two more publications, without
						// live DNS grants or intervening traffic to refresh it.
						for i := 0; i < 2; i++ {
							allow.Priority++
							changed := after
							changed.Rules = []TrafficRule{allow, other, differentDomain, target}
							f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &changed})
						}
						f.assertTCP(t, topo.remoteAliasIP, 18080, true)
						f.assertTCP(t, topo.remoteIP, 18080, false)
					}, true)
				})
			}
		}
	})
	t.Run("idle TCP outlives DNS after priority change", func(t *testing.T) {
		require.NoError(t, m.Register(binding, p))
		defer m.Remove(binding.SandboxID)
		f.setDomainGrants(t, []persistedDomainGrant{{RuleIndex: 1, Question: "api.test", IP: topo.remoteIP.String(), ExpiresAt: time.Now().Add(time.Minute).UnixNano()}})
		f.assertActiveTCP(t, func() {
			require.Len(t, hits, 1)
			<-hits
			changed := proxy
			changed.Priority++
			next := *p.Traffic
			next.Rules = []TrafficRule{direct, changed}
			f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &next})
			f.setDomainGrants(t, nil)
		}, true)
	})
	t.Run("regrant does not restore idle TCP", func(t *testing.T) {
		open := *p.Traffic
		open.Rules = []TrafficRule{direct, proxy}
		closed := open
		closed.Rules = []TrafficRule{proxy}
		before := Policy{SchemaVersion: 2, Traffic: &open}
		require.NoError(t, m.Register(binding, before))
		defer m.Remove(binding.SandboxID)
		f.assertActiveTCPInvalidated(t, func() {
			f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &closed})
			f.setPolicy(t, before)
		})
		f.assertTCP(t, topo.remoteIP, 18080, true)
	})
	t.Run("revoke or switch paths after DNS expiry", func(t *testing.T) {
		for _, change := range []string{"deny", "direct-to-proxy", "proxy-to-direct"} {
			t.Run(change, func(t *testing.T) {
				target, other := proxy, proxy
				target.Proxy = change != "direct-to-proxy"
				other.PeerPortFirst, other.PeerPortLast = 18081, 18081
				before := *p.Traffic
				before.Rules = []TrafficRule{target, other}
				require.NoError(t, m.Register(binding, Policy{SchemaVersion: 2, Traffic: &before}))
				defer m.Remove(binding.SandboxID)
				f.setDomainGrants(t, []persistedDomainGrant{{Question: "api.test", IP: topo.remoteIP.String(), ExpiresAt: time.Now().Add(time.Minute).UnixNano()}})
				f.assertActiveTCPInvalidated(t, func() {
					if target.Proxy {
						require.Len(t, hits, 1)
						<-hits
					}
					f.setDomainGrants(t, nil)
					replacement := direct
					replacement.PeerPortFirst, replacement.PeerPortLast = 18080, 18080
					replacement.Proxy = !target.Proxy
					if change == "deny" {
						replacement.Action = actionDeny
					}
					after := before
					after.Rules = []TrafficRule{replacement, other}
					f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &after})
				})
				f.assertTCP(t, topo.remoteIP, 18080, change != "deny")
				if change == "direct-to-proxy" {
					require.Len(t, hits, 1)
					<-hits
				}
				require.Empty(t, hits)
			})
		}
	})
	t.Run("existing proxy connection needs fresh SYN", func(t *testing.T) {
		for _, keepOther := range []bool{false, true} {
			target := direct
			target.Priority, target.Proxy = 1, true
			target.PeerPortFirst, target.PeerPortLast = 18080, 18080
			before := *p.Traffic
			before.Rules = []TrafficRule{direct, target}
			after := *p.Traffic
			after.Rules = []TrafficRule{direct}
			if keepOther {
				other := target
				other.PeerPortFirst, other.PeerPortLast = 18081, 18081
				before.Rules = append(before.Rules, other)
				after.Rules = append(after.Rules, other)
			}
			require.NoError(t, m.Register(binding, Policy{SchemaVersion: 2, Traffic: &before}))
			f.assertActiveTCPInvalidated(t, func() {
				require.Len(t, hits, 1)
				<-hits
				require.NoError(t, m.SetPolicy(binding.SandboxID, Policy{SchemaVersion: 2, Traffic: &after}))
			})
			f.assertTCP(t, topo.remoteIP, 18080, true)
			require.Empty(t, hits)
			require.NoError(t, m.Remove(binding.SandboxID))
		}
	})
	if backend == aclBackendBPFNAT {
		t.Run("partial detach restores ordinary ACL and permits retry", func(t *testing.T) {
			ordinary := *p.Traffic
			allow := direct
			allow.PeerPortFirst, allow.PeerPortLast = 18081, 18081
			ordinary.Rules = []TrafficRule{allow}
			require.NoError(t, m.Register(binding, Policy{SchemaVersion: 2, Traffic: &ordinary}))
			m.deleteFilter = func(filter netlink.Filter) error {
				if filter.Attrs().Parent == netlink.HANDLE_MIN_EGRESS {
					return unix.EBUSY
				}
				return netlink.FilterDel(filter)
			}
			err := m.SetPolicy(binding.SandboxID, Policy{})
			m.deleteFilter = netlink.FilterDel
			require.ErrorIs(t, err, unix.EBUSY)
			f.assertTCP(t, topo.remoteIP, 18080, false)
			f.assertTCP(t, topo.remoteIP, 18081, true)
			require.NoError(t, m.SetPolicy(binding.SandboxID, Policy{}))
			f.assertTCP(t, topo.remoteIP, 18080, true)
			require.NoError(t, m.Remove(binding.SandboxID))
		})
	}
	noProxy := proxy
	noProxy.Proxy = false
	directOnly := p
	directOnly.Traffic = &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionDeny, IngressDefaultAction: actionDeny, Rules: []TrafficRule{noProxy, direct}}
	require.NoError(t, m.Register(binding, directOnly))
	// TC retains both programs. Close the FDs before the first PROXY rule:
	// any attempt to replace either filter during an update must now fail.
	if backend == aclBackendBPFNAT {
		for _, prog := range []*ebpf.Program{m.objects.ManagedOut, m.objects.ManagedIn, m.objects.EgressProgram, m.objects.IngressProgram} {
			require.NoError(t, prog.Close())
		}
	}
	f.assertTCP(t, topo.remoteIP, 18080, true)
	require.Empty(t, hits)

	learn(t, topo.remoteIP, 60)
	f.assertTCP(t, topo.remoteIP, 18080, true)
	require.Empty(t, hits)
	// The first PROXY gets the existing DNS observation without a new query.
	require.NoError(t, m.SetPolicy(binding.SandboxID, p))
	f.assertTCP(t, topo.remoteIP, 18080, true)
	select {
	case dst := <-hits:
		require.Equal(t, topo.remoteIP.String()+":18080", dst)
	case <-time.After(time.Second):
		t.Fatal("proxy did not receive connection")
	}
	f.assertTCP(t, topo.remoteIP, 18081, true)
	require.Empty(t, hits)
	// Reordering rules must not open a direct window before the next DNS query.
	p.Traffic = &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionDeny, IngressDefaultAction: actionDeny, Rules: []TrafficRule{proxy, direct}}
	endpoint, err := net.InterfaceByName(binding.HostVeth)
	require.NoError(t, err)
	checkGeneration := func(want uint64) {
		t.Helper()
		if backend == aclBackendIPTables {
			se, si, ge, gi := iptablesChainNames(binding.IP, want)
			for chain, target := range map[string]string{se: ge, si: gi} {
				ok, err := m.iptables.stableIsCanonical(chain, target)
				require.NoError(t, err)
				require.True(t, ok)
			}
			return
		}
		var active policyV3Value
		require.NoError(t, m.objects.Policies.Lookup(uint32(endpoint.Index), &active))
		require.Equal(t, want, active.Generation)
	}
	checkGeneration(2)
	require.NoError(t, m.SetPolicy(binding.SandboxID, p))
	checkGeneration(3)
	require.NoError(t, m.SetPolicy(binding.SandboxID, p))
	checkGeneration(3)
	require.NoError(t, m.SetPolicy(binding.SandboxID, directOnly))
	f.assertTCP(t, topo.remoteIP, 18080, true)
	require.Empty(t, hits)
	require.NoError(t, m.SetPolicy(binding.SandboxID, p))
	f.assertTCP(t, topo.remoteIP, 18080, true)
	require.Len(t, hits, 1)
	<-hits
	// Missing steering rules must not turn the proxy endpoint into a direct path.
	require.NoError(t, nft("flush chain ip sd_delivery pre\n"))
	f.assertTCP(t, topo.remoteIP, 18080, false)
	f.assertTCP(t, topo.remoteIP, 18081, true)
	require.Eventually(t, func() bool { return !m.SelectiveReady() }, 10*time.Second, 50*time.Millisecond)
	// Recovery reinstalls the owned tables with a fresh generation.
	f.restart(t)
	m = f.manager
	f.assertTCP(t, topo.remoteIP, 18080, true)
	require.Len(t, hits, 1)
	<-hits
	f.assertProbe(t, topo.peerSandboxNamespace, "tcp-probe", topo.remoteIP, 18080, 64, true)
	require.Empty(t, hits)
	require.True(t, m.SelectiveReady())
	require.NoError(t, listener.Close())
	f.assertTCP(t, topo.remoteIP, 18080, false)
	f.assertTCP(t, topo.remoteIP, 18081, true)
	require.Eventually(t, func() bool { return !m.SelectiveReady() }, 10*time.Second, 50*time.Millisecond)
	denyAll := Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionDeny, IngressDefaultAction: actionDeny}}
	checkGeneration(6)
	require.NoError(t, m.SetPolicy(binding.SandboxID, denyAll))
	checkGeneration(7)
	f.assertTCP(t, topo.remoteIP, 18081, false)
	require.NoError(t, m.SetPolicy(binding.SandboxID, directOnly))
	f.assertTCP(t, topo.remoteIP, 18081, true)
	err = m.SetPolicy(binding.SandboxID, p)
	require.ErrorIs(t, err, errord.ErrFailedPrecondition)
	f.assertTCP(t, topo.remoteIP, 18081, true)
	require.NoError(t, m.SetPolicy(binding.SandboxID, Policy{}))
}

// Use the second sandbox namespace as a client behind a forwarding hop.
// Lock the client MTU to clear DF and make the router fragment before TC.
func fragmentClient(t *testing.T, topo *aclConformanceTopology) (string, net.IP) {
	t.Helper()
	client, router := topo.peerSandboxNamespace, topo.sandboxNamespace
	ip := net.IPv4(192, 0, 2, 2).To4()
	runACLCommand(t, "ip", "-n", client, "link", "add", "client0", "type", "veth", "peer", "name", "router0", "netns", router)
	runACLCommand(t, "ip", "-n", client, "addr", "add", ip.String()+"/30", "dev", "client0")
	runACLCommand(t, "ip", "-n", client, "link", "set", "client0", "up")
	runACLCommand(t, "ip", "-n", router, "addr", "add", "192.0.2.1/30", "dev", "router0")
	runACLCommand(t, "ip", "-n", router, "link", "set", "router0", "up")
	runACLCommand(t, "ip", "-n", client, "route", "add", topo.remoteIP.String(), "via", "192.0.2.1", "mtu", "lock", "1500")
	runACLCommand(t, "ip", "netns", "exec", router, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	runACLCommand(t, "ip", "-n", router, "route", "add", topo.remoteIP.String(), "via", topo.gatewayIP.String(), "mtu", "lock", "600")
	runACLCommand(t, "ip", "route", "add", ip.String(), "via", topo.sandboxIP.String())
	return client, ip
}

// Send one TCP segment across a smaller router MTU before it reaches TC.
// A byte-for-byte echo and a matching fragment entry prove both reassembly
// and the selected path (a normal MSS-limited TCP exchange is insufficient).
func TestSelectiveFragments(t *testing.T) {
	testSelectiveFragments(t, aclBackendBPFNAT)
}

func TestIPTablesSelectiveFragments(t *testing.T) {
	testSelectiveFragments(t, aclBackendIPTables)
}

func testSelectiveFragments(t *testing.T, backend string) {
	topo := newACLConformanceTopology(t)
	client, ip := fragmentClient(t, topo)
	startACLHelperServer(t, topo.remoteNamespace, "tcp-server", ":18081")
	listener, hits := transparentEcho(t)
	m, err := New(Config{Backend: backend, BridgeName: topo.sandboxBridge, BridgeIP: topo.gatewayIP, Store: store.NewMockStore(), SelectiveEgressPort: uint16(listener.Addr().(*net.TCPAddr).Port)})
	require.NoError(t, err)
	defer m.Close()
	binding := Binding{SandboxID: "fragments", IP: ip, HostVeth: topo.sandboxHostVeth}
	direct := peerRule(actionAllow, directionEgress, 6, topo.remoteIP, 0, 0)
	direct.PeerPrefix, direct.Priority = 32, 200
	proxy := direct
	proxy.PeerPortFirst, proxy.PeerPortLast, proxy.Priority, proxy.Proxy = 18080, 18080, 100, true
	p := Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionDeny, IngressDefaultAction: actionDeny, Rules: []TrafficRule{proxy, direct}}}
	require.NoError(t, m.Register(binding, p))
	defer m.Remove(binding.SandboxID)
	f := aclConformanceFixture{topology: topo}
	f.assertProbe(t, client, "tcp-probe", topo.remoteIP, 18081, 1100, true)
	require.Empty(t, hits)
	f.assertProbe(t, client, "tcp-probe", topo.remoteIP, 18080, 1100, true)
	require.Len(t, hits, 1)
	require.Equal(t, topo.remoteIP.String()+":18080", <-hits)
	if backend == aclBackendIPTables {
		return
	}
	paths := map[uint32]bool{}
	var k fragmentKey
	var v fragmentValue
	it := m.objects.Fragments.Iterate()
	for it.Next(&k, &v) {
		if k.Protocol == 6 && k.Direction == directionEgress && k.SourceIP == ipv4Value(ip) && k.DestinationIP == ipv4Value(topo.remoteIP) {
			paths[v.Path] = true
		}
	}
	require.NoError(t, it.Err())
	require.Equal(t, map[uint32]bool{0x01000000: true, 0x02000000: true}, paths)
}

// Exercise the actual classifier with a deterministic monotonic grant deadline.
// Test-run uses ifindex 1, and returns the TC redirect action without delivery.
func TestSelectiveCache(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	m := &Manager{bridgeIP: net.IPv4(10, 88, 0, 1)}
	require.NoError(t, m.loadBPF())
	defer m.objects.close()
	ip, peer := net.IPv4(10, 88, 0, 2), net.IPv4(192, 0, 2, 10)
	index := uint32(1)
	p := policyV3Value{Generation: 15, TCPIncarnation: 15, SandboxIP: ipv4Value(ip), BridgeIfIndex: 1, DNSEpoch: 1, TrafficEnabled: 1, Mode: policyModeStateful, IngressDefaultAction: actionDeny, EgressDefaultAction: actionDeny, RuleCount: 2}
	p.Rules[0] = policyV3Rule{PeerIP: ipv4Value(peer), PeerPrefix: 32, Directions: directionEgress, Protocol: 6, Priority: 200, Action: actionAllow}
	p.Rules[1] = policyV3Rule{PeerIP: ipv4Value(peer), PeerPrefix: 32, Directions: directionIngress, Protocol: 6, Priority: 100, Action: actionAllow}
	update := func() { require.NoError(t, m.objects.Policies.Update(&index, &p, ebpf.UpdateAny)) }
	update()
	defer m.objects.Policies.Delete(&index)
	defer m.deleteDynamicStateLocked(1, 15, 15)
	const direct, drop, redirect = uint32(0), uint32(2), uint32(7)
	out := func(port uint16, flags byte, want uint32) {
		t.Helper()
		ret, _, err := m.objects.ManagedOut.Test(makeTCPPacketWithFlags(ip, peer, 31000, port, flags))
		require.NoError(t, err)
		if p.DNSEpoch != 0 && want != drop {
			// DIRECT, PROXY and replies all enter L3 on the master. Check the
			// selected path independently of the common redirect verdict.
			require.Equal(t, redirect, ret)
			key := connectionKey{Generation: p.TCPIncarnation, IfIndex: index, PeerIP: ipv4Value(peer), PeerPort: bits.ReverseBytes16(port), SandboxPort: bits.ReverseBytes16(31000), Protocol: 6}
			var flow connectionValue
			require.NoError(t, m.objects.Connections.Lookup(&key, &flow))
			path := uint32(0x01000000)
			if want == redirect {
				path = 0x02000000
			} else if flags == 18 {
				path = 0x03000000
			}
			require.Equal(t, path, flow.Path)
			return
		}
		require.Equal(t, want, ret)
	}
	out(443, 2, direct)
	out(444, 2, direct)
	k := domainPolicyKey{Generation: 15, IfIndex: 1, PeerIP: ipv4Value(peer)}
	d := domainPolicyValue{RuleCount: 1}
	d.Rules[0] = domainPolicyRule{PeerPortFirst: 443, PeerPortLast: 443, Protocol: 6, Priority: 50, Action: actionAllow, Proxy: 1}
	grant := func(expiry uint64) {
		d.Rules[0].ExpiresAt = expiry
		require.NoError(t, m.objects.DomainPolicies.Update(&k, &d, ebpf.UpdateAny))
		p.DNSEpoch++
		update()
	}
	grant(^uint64(0))
	out(443, 16, direct) // DNS learning only affects the next SYN
	out(444, 16, direct)
	out(443, 2, redirect)
	out(443, 16, redirect)
	// Renewal leaves the active proxy flow on its original path.
	grant(^uint64(0) - 1)
	out(443, 16, redirect)
	// The real session can fail at the upstream even if TC incorrectly
	// forwards an old ACK. Check the exact classifier verdict as well.
	p.DNSEpoch = 0
	p.Generation++
	update()
	out(443, 16, drop)
	out(443, 16, drop)
	out(444, 16, direct)
	out(443, 2, direct)
	out(443, 16, direct)
	p.Generation--
	grant(^uint64(0) - 1)
	out(443, 2, redirect)
	now, err := monotonicNanoseconds()
	require.NoError(t, err)
	check := func(prog *ebpf.Program, packet []byte, want uint32) {
		t.Helper()
		got, _, err := prog.Test(packet)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	first, tail := tcpFragments(makeTCPPacketWithFlags(ip, peer, 31000, 443, 16))
	check(m.objects.ManagedOut, tail, drop)
	deadline := now + uint64(5*time.Second)
	grant(deadline)
	check(m.objects.ManagedOut, first, redirect)
	check(m.objects.ManagedOut, tail, redirect)
	key := fragmentKey{Generation: p.Generation, IfIndex: index, SourceIP: ipv4Value(ip), DestinationIP: ipv4Value(peer), Protocol: 6, Direction: directionEgress}
	var saved fragmentValue
	require.NoError(t, m.objects.Fragments.Lookup(&key, &saved))
	require.Greater(t, saved.ExpiresAt, deadline)
	grant(deadline + 1)
	check(m.objects.ManagedOut, tail, redirect) // DNS changed between fragments
	check(m.objects.ManagedOut, first, redirect)
	// A denied first fragment reusing the same IP ID must not retain the last path.
	denied, _ := tcpFragments(makeTCPPacketWithFlags(ip, peer, 32000, 443, 16))
	check(m.objects.ManagedOut, denied, drop)
	check(m.objects.ManagedOut, tail, drop)
	now, err = monotonicNanoseconds()
	require.NoError(t, err)
	grant(now - 1)
	check(m.objects.ManagedOut, first, redirect)
	out(443, 16, redirect)
	check(m.objects.ManagedOut, tail, redirect)
	out(443, 2, redirect) // The static permit still allows the cached address.
	p.RuleCount = 0
	update()
	out(443, 2, drop) // Expired delivery cannot supply an ALLOW.
	p.RuleCount = 2
	update()
	require.NoError(t, m.objects.DomainPolicies.Delete(&k))
	out(443, 2, direct)
	// An incoming SYN and its response must not use the proxy path.
	grant(^uint64(0))
	ret, _, err := m.objects.ManagedIn.Test(makeTCPPacketWithFlags(peer, ip, 443, 31000, 2))
	require.NoError(t, err)
	require.Equal(t, direct, ret)
	out(443, 18, direct)
	inFirst, inTail := tcpFragments(makeTCPPacketWithFlags(peer, ip, 443, 31000, 16))
	check(m.objects.ManagedIn, inFirst, direct)
	check(m.objects.ManagedIn, inTail, direct)
	check(m.objects.ManagedOut, first, redirect)
	check(m.objects.ManagedOut, tail, redirect)
	require.NoError(t, m.objects.Fragments.Lookup(&key, &saved))
	require.Equal(t, uint32(0x03000000), saved.Path, "reply to an inbound flow")
	p.Generation++
	p.RuleCount++
	p.Rules[2] = p.Rules[0]
	p.Rules[2].Action = actionDeny
	update()
	check(m.objects.ManagedOut, tail, drop) // new generation
	out(444, 16, drop)
	out(443, 2, drop)
	require.NoError(t, m.objects.Policies.Delete(&index))
	out(443, 2, drop)
}

func TestBridgeControl(t *testing.T) {
	for _, backend := range []string{aclBackendBPFNAT, aclBackendIPTables} {
		t.Run(backend, func(t *testing.T) {
			topo := newACLConformanceTopology(t)
			startACLHelperServer(t, "", "tcp-server", topo.gatewayIP.String()+":19003")
			startACLHelperServer(t, topo.remoteNamespace, "tcp-server", ":19003")
			listener, hits := transparentEchoAt(t, topo.gatewayIP.String()+":19004")
			cfg := Config{Backend: backend, BridgeName: topo.sandboxBridge, BridgeIP: topo.gatewayIP, Store: store.NewMockStore(), BridgeControlPort: 19003}
			binding := Binding{SandboxID: "control", IP: topo.sandboxIP, HostVeth: topo.sandboxHostVeth}
			f := &aclConformanceFixture{topology: topo, binding: binding, config: cfg}
			for _, port := range []uint16{0, 19004} {
				cfg.SelectiveEgressPort = port
				m, err := New(cfg)
				require.NoError(t, err)
				f.manager = m
				f.assertTCP(t, topo.gatewayIP, 19003, false)
				require.NoError(t, m.Register(binding, Policy{}))
				f.assertTCP(t, topo.gatewayIP, 19003, true)
				require.NoError(t, m.Close())
				m, err = New(cfg)
				require.NoError(t, err)
				f.manager = m
				f.assertTCP(t, topo.gatewayIP, 19003, true)
				require.NoError(t, m.RestoreRetaining(nil, map[string]bool{binding.SandboxID: true}))
				f.assertTCP(t, topo.gatewayIP, 19003, true)
				require.NoError(t, m.Restore(map[string]Binding{binding.SandboxID: binding}))
				f.assertTCPFromRemote(t, topo.gatewayIP, 19003, false)
				f.assertTCP(t, topo.remoteIP, 19003, true)
				if port != 0 {
					require.True(t, m.steering.probe())
					f.assertTCP(t, topo.gatewayIP, 19004, false)
					target := peerRule(actionAllow, directionEgress, 6, topo.remoteIP, 0, 0)
					target.PeerPrefix, target.PeerPortFirst, target.PeerPortLast, target.Proxy = 32, 19004, 19004, true
					require.NoError(t, m.SetPolicy(binding.SandboxID, Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionAllow, IngressDefaultAction: actionDeny, Rules: []TrafficRule{target}}}))
					f.assertTCP(t, topo.gatewayIP, 19003, true)
					f.assertTCP(t, topo.gatewayIP, 19004, false)
					f.assertTCP(t, topo.remoteIP, 19004, true)
					require.Len(t, hits, 1)
					require.Equal(t, topo.remoteIP.String()+":19004", <-hits)
					require.NoError(t, listener.Close())
					wildcard, _ := transparentEchoAt(t, "0.0.0.0:19004")
					require.False(t, m.steering.probe())
					require.NoError(t, wildcard.Close())
					runACLCommand(t, "nft", "delete", "table", "ip", "sd_control")
					require.False(t, controlReady(cfg.BridgeName, cfg.BridgeIP.String(), cfg.BridgeControlPort, port))
					require.ErrorContains(t, m.Remove(binding.SandboxID), "remove bridge control source")
					list, err := runNetworkTool("", "tc", "filter", "show", "dev", binding.HostVeth, "ingress")
					require.NoError(t, err)
					require.Empty(t, strings.TrimSpace(list))
					require.NoError(t, m.configureControl(cfg.BridgeName, cfg.BridgeControlPort, port))
				}
				require.NoError(t, m.Remove(binding.SandboxID))
				f.assertTCP(t, topo.gatewayIP, 19003, false)
				require.NoError(t, m.Close())
			}
			require.NoError(t, CleanupDisabled(cfg.Store, cfg.BridgeName))
			f.assertTCP(t, topo.gatewayIP, 19003, true)
		})
	}
}

func bridgePinned(t *testing.T, binding Binding, bridge string) bool {
	t.Helper()
	out, err := runNetworkTool("", "bridge", "fdb", "show", "dev", binding.HostVeth)
	require.NoError(t, err)
	return strings.Contains(out, binding.GuestMAC.String()+" master "+bridge+" static")
}

// Stop at the durable commit, before SetPolicy can change kernel state.
type interruptedFDBStore struct {
	*store.BboltStoreImp
	interrupt bool
}

func (s *interruptedFDBStore) StoreRecords(bucket string, records map[string][]byte) error {
	if err := s.BboltStoreImp.StoreRecords(bucket, records); err != nil {
		return err
	}
	if bucket == entryStoreKey && s.interrupt {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func TestSelectiveFDBRecovery(t *testing.T) {
	for _, backend := range []string{aclBackendBPFNAT, aclBackendIPTables} {
		for _, empty := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/empty=%t", backend, empty), func(t *testing.T) {
				topo := newACLConformanceTopology(t)
				listener, _ := transparentEcho(t)
				path := t.TempDir() + "/acl.db"
				db, err := store.Open(path)
				require.NoError(t, err)
				records := &interruptedFDBStore{BboltStoreImp: db}
				cfg := Config{Backend: backend, BridgeName: topo.sandboxBridge, BridgeIP: topo.gatewayIP, Store: records, SelectiveEgressPort: uint16(listener.Addr().(*net.TCPAddr).Port)}
				m, err := New(cfg)
				require.NoError(t, err)
				const id = "fdb"
				defer func() {
					if m != nil {
						_ = m.Remove(id)
						_ = m.Close()
					}
					if db != nil {
						_ = db.Close()
					}
				}()
				mac := net.HardwareAddr{2, 0, 0, 0, 1, 2}
				b := Binding{SandboxID: id, IP: topo.sandboxIP, HostVeth: topo.sandboxHostVeth, GuestMAC: mac}
				target := peerRule(actionAllow, directionEgress, 6, topo.remoteIP, 0, 0)
				target.PeerPrefix, target.PeerPortFirst, target.PeerPortLast, target.Proxy = 32, 18080, 18080, true
				proxy := Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionAllow, IngressDefaultAction: actionDeny, Rules: []TrafficRule{target}}}
				require.NoError(t, m.Register(b, proxy))
				next := Policy{}
				if !empty {
					next.Traffic = &TrafficPolicy{DefaultAction: actionDeny}
				}
				records.interrupt = true
				require.ErrorIs(t, m.SetPolicy(id, next), io.ErrUnexpectedEOF)
				require.NoError(t, m.Close())
				require.NoError(t, db.Close())
				db, err = store.Open(path)
				require.NoError(t, err)
				cfg.Store = db
				m, err = New(cfg)
				require.NoError(t, err)
				require.True(t, bridgePinned(t, b, topo.sandboxBridge))
				require.NoError(t, m.Restore(map[string]Binding{id: b}))
				require.True(t, m.reconcileDeliveryPorts())
				require.Equal(t, !empty, m.HasPolicy(id))
				require.False(t, bridgePinned(t, b, topo.sandboxBridge))
				// Replaying recovery must leave a subsequently added external pin alone.
				runACLCommand(t, "bridge", "fdb", "replace", mac.String(), "dev", b.HostVeth, "master", "static")
				require.NoError(t, m.Restore(map[string]Binding{id: b}))
				require.True(t, bridgePinned(t, b, topo.sandboxBridge))
			})
		}
	}
}
