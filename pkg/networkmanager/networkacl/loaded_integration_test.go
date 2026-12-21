//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

func runTCPLatency(t *testing.T, address string, samples int) {
	conn, err := net.DialTimeout("tcp4", address, time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, aclTCPRoundTrip(conn, 64))
	fmt.Println(aclHelperConnected)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	var worst time.Duration
	for i := 0; i < samples; i++ {
		<-tick.C
		start := time.Now()
		require.NoError(t, aclTCPRoundTrip(conn, 64))
		worst = max(worst, time.Since(start))
	}
	fmt.Println(worst)
}

// Sample the actual published policy, not the duration of the post-publish GC.
func measureUpdate(t *testing.T, f *aclConformanceFixture, update func() error) time.Duration {
	t.Helper()
	if f.manager.iptables != nil {
		start := time.Now()
		require.NoError(t, update())
		t.Logf("iptables update=%v", time.Since(start))
		return 0
	}
	link, err := net.InterfaceByName(f.binding.HostVeth)
	require.NoError(t, err)
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- update() }()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	var blocked, scoped time.Duration
	for {
		select {
		case err := <-done:
			require.NoError(t, err)
			t.Logf("update=%v sampled barrier=%v peer-only=%v", time.Since(start), blocked, scoped)
			assert.Zero(t, blocked, "update must not block unrelated traffic")
			return scoped
		case <-tick.C:
			var active policyV3Value
			require.NoError(t, f.manager.objects.Policies.Lookup(uint32(link.Index), &active))
			if active.UpdateBarrier == peerBarrier {
				scoped += time.Millisecond
			} else if active.UpdateBarrier != 0 {
				blocked += time.Millisecond
			}
		}
	}
}

func checkLoadedUpdate(t *testing.T, f *aclConformanceFixture, target TrafficRule, hits <-chan string) {
	topo := f.topology
	target.Proxy = true
	target.PeerPortFirst, target.PeerPortLast = 18080, 18080
	alias := peerRule(actionAllow, directionEgress, 6, topo.remoteAliasIP, 18081, 0)
	alias.PeerPrefix = 32
	policy := func() Policy {
		alias.Priority++
		return Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionAllow, IngressDefaultAction: actionDeny, Rules: []TrafficRule{target, alias}}}
	}
	m := f.manager
	require.NoError(t, m.Register(f.binding, policy()))
	defer m.Remove(f.binding.SandboxID)
	flows := m.objects.Connections
	key := func(i int) connectionKey {
		return connectionKey{IfIndex: uint32(1000000 + i%32), Generation: 1, PeerIP: uint32(i + 1), Protocol: unix.IPPROTO_TCP}
	}
	n := 0
	defer func() {
		for i := 0; i < n; i++ {
			_ = flows.Delete(key(i))
		}
	}()
	for _, count := range []int{0, 10000, 50000, 100000} {
		for ; n < count; n++ {
			require.NoError(t, flows.Update(key(n), connectionValue{ExpiresAt: ^uint64(0)}, ebpf.UpdateNoExist))
		}
		f.setPolicy(t, policy())
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			next := policy()
			assert.Zero(t, runLoadedTraffic(t, f, 120, func() error { return m.SetPolicy(f.binding.SandboxID, next) }))
		})
		t.Run(fmt.Sprintf("grant-%d", count), func(t *testing.T) {
			for _, selective := range []bool{false, true} {
				t.Run(fmt.Sprintf("proxy=%t", selective), func(t *testing.T) {
					checkLoadedDNS(t, f, selective, true)
				})
			}
		})
	}
	for _, selective := range []bool{true, false} {
		t.Run(fmt.Sprintf("DNS selective=%t", selective), func(t *testing.T) {
			checkLoadedDNS(t, f, selective, false)
		})
	}
	// Publish a different path while the shared map is still populated.
	// The fresh SYN after publication must use the new rule even during GC.
	t.Run("SYN during cleanup", func(t *testing.T) {
		link, err := net.InterfaceByName(f.binding.HostVeth)
		require.NoError(t, err)
		index := uint32(link.Index)
		var before, active policyV3Value
		require.NoError(t, m.objects.Policies.Lookup(index, &before))
		target.PeerPortFirst, target.PeerPortLast = 18081, 18081
		next := policy()
		done := make(chan error, 1)
		go func() { done <- m.SetPolicy(f.binding.SandboxID, next) }()
		defer func() { require.NoError(t, <-done) }()
		require.Eventually(t, func() bool {
			return m.objects.Policies.Lookup(index, &active) == nil && active.Generation != before.Generation
		}, 3*time.Second, time.Millisecond)
		f.assertTCP(t, topo.remoteIP, 18081, true)
		require.Len(t, hits, 1)
		require.Equal(t, topo.remoteIP.String()+":18081", <-hits)
		t.Logf("SYN completed before SetPolicy returned: %t", len(done) == 0)
	})
	t.Run("retire old keys without restarting the walk", func(t *testing.T) {
		const retired = 2000000
		var keys [16]connectionKey
		for i := range keys {
			keys[i] = connectionKey{IfIndex: retired, Generation: 42, PeerIP: uint32(i + 1), Protocol: unix.IPPROTO_UDP}
			require.NoError(t, flows.Update(keys[i], connectionValue{}, ebpf.UpdateNoExist))
		}
		require.NoError(t, m.deleteDynamicStateLocked(retired, 42, 0))
		var v connectionValue
		for _, k := range keys {
			require.ErrorIs(t, flows.Lookup(k, &v), ebpf.ErrKeyNotExist)
		}
		require.NoError(t, flows.Lookup(key(n-1), &v))
	})
}

func runACLQuery(t *testing.T, address string) {
	conn, err := net.DialTimeout("udp4", address, time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = conn.Write(makeDNSQuery(t, "api.test."))
	require.NoError(t, err)
	var buf [512]byte
	n, err := conn.Read(buf[:])
	require.NoError(t, err)
	var reply dnsmessage.Message
	require.NoError(t, reply.Unpack(buf[:n]))
	require.Equal(t, dnsmessage.RCodeSuccess, reply.RCode)
	require.Len(t, reply.Answers, 1)
	fmt.Println(net.IP(reply.Answers[0].Body.(*dnsmessage.AResource).A[:]))
}

// Run in an isolated namespace: populate real conntrack entries on loopback
// without sending any of the load through the measured sandbox.
func TestIPTablesLoadedDNS(t *testing.T) {
	cmd := aclHelperCommand(t.Context(), "", "iptables-loaded", "", 0)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	cmd.Args = append(cmd.Args, "-test.v")
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	require.NoError(t, err)
}

func runIPTablesLoadedDNS(t *testing.T) {
	runACLCommand(t, "ip", "link", "set", "lo", "up")
	require.NoError(t, os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0))
	topo := newACLConformanceTopology(t)
	startACLHelperServer(t, topo.remoteNamespace, "tcp-server", ":18081")
	resolver := t.TempDir() + "/resolv.conf"
	require.NoError(t, os.WriteFile(resolver, []byte("nameserver 127.0.0.1\n"), 0600))
	cfg := Config{Backend: aclBackendIPTables, BridgeName: topo.sandboxBridge, BridgeIP: topo.gatewayIP, ResolverPath: resolver, Store: store.NewMockStore()}
	m, err := New(cfg)
	require.NoError(t, err)
	defer m.Close()
	binding := Binding{SandboxID: "loaded-iptables", IP: topo.sandboxIP, HostVeth: topo.sandboxHostVeth}
	require.NoError(t, m.Register(binding, Policy{}))
	defer m.Remove(binding.SandboxID)
	f := &aclConformanceFixture{topology: topo, binding: binding, manager: m, config: cfg}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer sock.Close()
	count := func() int {
		data, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
		require.NoError(t, err)
		n, err := strconv.Atoi(strings.TrimSpace(string(data)))
		require.NoError(t, err)
		return n
	}
	seeded := 0
	for _, n := range []int{0, 10000, 50000, 100000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			for ; seeded < n; seeded++ {
				dst := net.UDPAddr{IP: net.IPv4(127, 100+byte(seeded>>16), byte(seeded>>8), byte(seeded)), Port: 18083}
				if _, err := sock.WriteToUDP([]byte{1}, &dst); err != nil {
					t.Fatal(err)
				}
			}
			rows, err := listDNSFlows(topo.sandboxIP)
			require.NoError(t, err)
			t.Logf("conntrack count=%d returned=%d", count(), len(rows))
			require.GreaterOrEqual(t, count(), n)
			checkLoadedDNS(t, f, false, true)
			require.GreaterOrEqual(t, count(), n)
		})
	}
}

func checkLoadedDNS(t *testing.T, f *aclConformanceFixture, selective, changes bool) {
	topo := f.topology
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
	require.NoError(t, err)
	defer upstream.Close()
	startACLHelperServer(t, topo.remoteNamespace, "udp-server", topo.remoteAliasIP.String()+":18080")
	rule := TrafficRule{Action: actionAllow, Directions: []uint8{directionEgress}, Protocol: unix.IPPROTO_TCP, PeerDomain: "api.test", PeerPortFirst: 18080, PeerPortLast: 18080, Proxy: selective}
	f.setPolicy(t, Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionAllow, IngressDefaultAction: actionDeny, Rules: []TrafficRule{rule}}})
	link, err := net.InterfaceByName(f.binding.HostVeth)
	require.NoError(t, err)
	index := uint32(link.Index)
	// Serve a real A record via the manager's configured DNS upstream. The
	// helper runs inside the sandbox namespace, so both hops traverse UDP.
	type record struct {
		ip  [4]byte
		ttl uint32
	}
	var answer atomic.Value
	go func() {
		var buf [512]byte
		for {
			n, addr, err := upstream.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 {
				continue
			}
			r := answer.Load().(record)
			msg.Response = true
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: r.ttl},
				Body:   &dnsmessage.AResource{A: r.ip},
			}}
			raw, err := msg.Pack()
			if err == nil {
				_, _ = upstream.WriteToUDP(raw, addr)
			}
		}
	}()
	ttl := uint32(60)
	query := func(ip net.IP) error {
		answer.Store(record{[4]byte(ip), ttl})
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cmd := aclHelperCommand(ctx, topo.sandboxNamespace, "dns-query", topo.gatewayIP.String()+":53", 0)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), ip.String()+"\n") {
			return fmt.Errorf("DNS query: %v: %s", err, out)
		}
		return nil
	}
	peer := topo.remoteAliasIP
	renew := func() error { return query(peer) }
	active := func() policyV3Value {
		var v policyV3Value
		require.NoError(t, f.manager.objects.Policies.Lookup(index, &v))
		require.Zero(t, v.UpdateBarrier)
		return v
	}
	key := domainPolicyKey{IfIndex: index, PeerIP: ipv4Value(peer)}
	if f.manager.iptables == nil {
		key.Generation = active().Generation
	}
	if changes {
		// Neither answer is the destination of the ongoing TCP/ICMP probes.
		other := net.IPv4(192, 0, 2, 88).To4()
		lookup := func() error {
			if f.manager.iptables != nil {
				f.manager.mu.RLock()
				defer f.manager.mu.RUnlock()
				for _, grant := range f.manager.entries[f.binding.SandboxID].DomainGrants {
					if grant.IP == peer.String() {
						return nil
					}
				}
				return ebpf.ErrKeyNotExist
			}
			var value domainPolicyValue
			return f.manager.objects.DomainPolicies.Lookup(key, &value)
		}
		require.ErrorIs(t, lookup(), ebpf.ErrKeyNotExist)
		t.Run("first", func(t *testing.T) { runLoadedTraffic(t, f, 120, renew) })
		if f.manager.iptables != nil {
			t.Run("renew", func(t *testing.T) { runLoadedTraffic(t, f, 120, renew) })
		}
		t.Run("rotate", func(t *testing.T) {
			// Exercise retirement of a live peer as well as a cold lookup.
			f.assertUDP(t, peer, 18080, 4096, true)
			runLoadedTraffic(t, f, 120, func() error { return query(other) })
			require.ErrorIs(t, lookup(), ebpf.ErrKeyNotExist)
		})
		t.Run("shorten", func(t *testing.T) {
			ttl = 30
			runLoadedTraffic(t, f, 120, func() error { return query(other) })
		})
		t.Run("expire", func(t *testing.T) {
			ttl = 1
			require.NoError(t, renew())
			f.assertUDP(t, peer, 18080, 4096, true)
			require.NoError(t, lookup())
			runLoadedTraffic(t, f, 450, func() error {
				// Wait for the real sweeper without sending another DNS request.
				until := time.Now().Add(3 * time.Second)
				for time.Now().Before(until) {
					if errors.Is(lookup(), ebpf.ErrKeyNotExist) {
						if f.manager.iptables != nil {
							return nil
						}
						var policy policyV3Value
						if err := f.manager.objects.Policies.Lookup(index, &policy); err != nil {
							return err
						}
						if policy.UpdateBarrier == 0 {
							return nil
						}
					}
					time.Sleep(5 * time.Millisecond)
				}
				return fmt.Errorf("expired grant still present")
			})
		})
		return
	}
	require.NoError(t, renew())
	expiry := func() uint64 {
		var v domainPolicyValue
		require.NoError(t, f.manager.objects.DomainPolicies.Lookup(key, &v))
		return v.Rules[0].ExpiresAt
	}
	before := expiry()
	assert.Zero(t, runLoadedTraffic(t, f, 120, renew))
	require.Greater(t, expiry(), before)
	for range 16 {
		f.assertUDP(t, peer, 18080, 4096, true)
	}
	state := func() (int, int) {
		var k connectionKey
		var v connectionValue
		it := f.manager.objects.Connections.Iterate()
		count := 0
		for it.Next(&k, &v) {
			if k.IfIndex == index && k.PeerIP == key.PeerIP && k.Protocol == unix.IPPROTO_UDP {
				count++
			}
		}
		require.NoError(t, it.Err())
		t.Logf("UDP entries for prior address: %d", count)
		var fk fragmentKey
		var fv fragmentValue
		it = f.manager.objects.Fragments.Iterate()
		fragments := 0
		for it.Next(&fk, &fv) {
			if fk.IfIndex == index && fk.DestinationIP == key.PeerIP && fk.Protocol == unix.IPPROTO_UDP {
				fragments++
			}
		}
		require.NoError(t, it.Err())
		return count, fragments
	}
	conns, frags := state()
	require.Positive(t, conns)
	require.Positive(t, frags)
	for _, ip := range []net.IP{peer, topo.remoteIP} {
		err := query(ip)
		active()
		require.NoError(t, err)
		if !ip.Equal(peer) {
			conns, frags = 0, 0
		}
		gotConns, gotFrags := state()
		for deadline := time.Now().Add(3 * time.Second); (gotConns != conns || gotFrags != frags) && time.Now().Before(deadline); {
			time.Sleep(25 * time.Millisecond)
			gotConns, gotFrags = state()
		}
		require.Equal(t, conns, gotConns)
		require.Equal(t, frags, gotFrags)
		out, err := exec.Command("ip", "netns", "exec", topo.sandboxNamespace, "ping", "-n", "-c", "2", "-i", "0.05", "-W", "1", topo.remoteIP.String()).CombinedOutput()
		require.NoError(t, err, "%s", out)
		require.Contains(t, string(out), "2 received")
		t.Logf("answer=%s barrier=0 UDP=%d fragments=%d ping=2/2", ip, gotConns, gotFrags)
	}
}

func runLoadedTraffic(t *testing.T, f *aclConformanceFixture, samples int, update func() error) time.Duration {
	topo := f.topology
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	tcp := aclHelperCommand(ctx, topo.sandboxNamespace, "tcp-latency", topo.remoteIP.String()+":18081", samples)
	out, err := tcp.StdoutPipe()
	require.NoError(t, err)
	tcp.Stderr = os.Stderr
	require.NoError(t, tcp.Start())
	lines := scanACLHelperLines(out)
	require.NoError(t, waitForACLHelperMarker(lines, aclHelperConnected, 3*time.Second))
	ping := exec.CommandContext(ctx, "ip", "netns", "exec", topo.sandboxNamespace, "ping", "-n", "-q", "-c", strconv.Itoa(samples), "-i", "0.005", "-W", "1", topo.remoteIP.String())
	var result strings.Builder
	ping.Stdout = &result
	require.NoError(t, ping.Start())
	time.Sleep(180 * time.Millisecond)
	blocked := measureUpdate(t, f, update)
	worst, err := time.ParseDuration(<-lines)
	require.NoError(t, err)
	require.NoError(t, tcp.Wait())
	require.NoError(t, ping.Wait())
	t.Logf("max TCP RTT=%v, ICMP: %s", worst, result.String())
	assert.Contains(t, result.String(), strconv.Itoa(samples)+" received")
	assert.Less(t, worst, 150*time.Millisecond)
	return blocked
}
