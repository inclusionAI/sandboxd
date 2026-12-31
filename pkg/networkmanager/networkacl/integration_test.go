//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package networkacl

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

func TestIntegrationV3IgnoresLegacyConnectionMapABI(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	require.NoError(t, rlimit.RemoveMemlock())
	require.NoError(t, os.RemoveAll(pinRoot))
	require.NoError(t, os.MkdirAll(pinRoot, 0700))
	t.Cleanup(func() { _ = os.RemoveAll(pinRoot) })

	legacy, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "CONNECTION_MAP",
		Type:       ebpf.LRUHash,
		KeySize:    uint32(binary.Size(connectionKey{})),
		ValueSize:  uint32(binary.Size(uint64(0))),
		MaxEntries: 131072,
	})
	require.NoError(t, err)
	defer legacy.Close()
	require.NoError(t, legacy.Pin(pinRoot+"/CONNECTION_MAP"))

	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), DisableProxy: true, DisableAttach: true,
	})
	require.NoError(t, err)
	require.NoError(t, manager.Close())
	_, err = os.Stat(pinRoot + "/CONNECTION_MAP")
	require.ErrorIs(t, err, os.ErrNotExist)
}

// A pre-delivery daemon may leave these pinned maps behind. Freeze the V2
// ABI here instead of deriving it from the structs being tested.
func TestIntegrationUpgradeV2PinsToV3(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	require.NoError(t, rlimit.RemoveMemlock())
	require.NoError(t, os.RemoveAll(pinRoot))
	require.NoError(t, os.MkdirAll(pinRoot, 0700))
	t.Cleanup(func() { _ = os.RemoveAll(pinRoot) })

	for _, spec := range []ebpf.MapSpec{
		{Name: "POLICY_V2_MAP", Type: ebpf.Hash, KeySize: 4, ValueSize: 6168, MaxEntries: 4096},
		{Name: "DOMAIN_V2_MAP", Type: ebpf.Hash, KeySize: 16, ValueSize: 6152, MaxEntries: 262144, Flags: unix.BPF_F_NO_PREALLOC},
		{Name: "CONN_V2_MAP", Type: ebpf.LRUHash, KeySize: 24, ValueSize: 16, MaxEntries: 131072},
		{Name: "FRAGMENT_MAP", Type: ebpf.LRUHash, KeySize: 24, ValueSize: 8, MaxEntries: 65536},
	} {
		old, err := ebpf.NewMap(&spec)
		require.NoError(t, err)
		if spec.Name == "FRAGMENT_MAP" {
			require.NoError(t, old.Put(fragmentKey{Generation: 1, Protocol: 6}, ^uint64(0)))
		}
		require.NoError(t, old.Pin(pinRoot+"/"+spec.Name))
		require.NoError(t, old.Close())
	}

	topo := newACLConformanceTopology(t)
	startACLHelperServer(t, topo.remoteNamespace, "tcp-server", ":18080")
	startACLHelperServer(t, topo.remoteNamespace, "tcp-server", ":18081")
	binding := Binding{SandboxID: "upgrade", IP: topo.sandboxIP, HostVeth: topo.sandboxHostVeth}
	host, err := netlink.LinkByName(binding.HostVeth)
	require.NoError(t, err)
	// Restore an existing domain grant without a new DNS lookup or a delivery field.
	raw := fmt.Sprintf(`{"entries":{"upgrade":{
		"ip":%q,"host_veth":%q,"ifindex":%d,"generation":1,
		"policy":{"schema_version":2,"traffic":{"ingress_default_action":2,"egress_default_action":2,"mode":2,
			"rules":[{"action":1,"directions":"Ag==","protocol":6,"peer_domain":"service.example","peer_port_first":18080,"peer_port_last":18080,"priority":100}]}},
		"domain_grants":[{"question":"service.example","ip":%q,"expires_at_unix_nano":%d,"rule_index":0}]
	}}}`, binding.IP.String(), binding.HostVeth, host.Attrs().Index, topo.remoteIP.String(), time.Now().Add(time.Minute).UnixNano())
	db := store.NewMockStore()
	require.NoError(t, db.StoreRaw(stateStoreKey, []byte(raw)))
	m, err := New(Config{BridgeIP: topo.gatewayIP, Store: db, DisableProxy: true})
	require.NoError(t, err)
	defer m.Close()
	require.NoError(t, m.Restore(map[string]Binding{binding.SandboxID: binding}))
	var active policyV3Value
	require.NoError(t, m.objects.Policies.Lookup(uint32(host.Attrs().Index), &active))
	require.Equal(t, uint64(2), active.Generation)
	f := aclConformanceFixture{topology: topo}
	f.assertTCP(t, topo.remoteIP, 18080, true)
	f.assertTCP(t, topo.remoteIP, 18081, false)
	require.FileExists(t, pinRoot+"/FRAGMENT_MAP")
	require.FileExists(t, pinRoot+"/FRAGMENT_V3_MAP")
	require.Equal(t, uint32(16), m.objects.Fragments.ValueSize())
	var fragment fragmentValue
	require.ErrorIs(t, m.objects.Fragments.Lookup(fragmentKey{Generation: 1, Protocol: 6}, &fragment), ebpf.ErrKeyNotExist)
	for _, name := range []string{"POLICY", "DOMAIN", "CONN"} {
		require.FileExists(t, pinRoot+"/"+name+"_V2_MAP")
		require.FileExists(t, pinRoot+"/"+name+"_V3_MAP")
	}
	require.NoError(t, m.Remove(binding.SandboxID))
	require.NoError(t, m.Close())
	require.NoDirExists(t, pinRoot)
}

func TestIntegrationDataplane(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	require.NoError(t, rlimit.RemoveMemlock())
	spec, err := loadNetworkacl()
	require.NoError(t, err)
	pinPath, err := os.MkdirTemp("/sys/fs/bpf", "networkacl-test-")
	require.NoError(t, err)
	defer os.RemoveAll(pinPath)
	var objects bpfObjects
	require.NoError(t, spec.LoadAndAssign(&objects, &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{PinPath: pinPath},
	}))
	defer objects.close()

	sandboxIP := net.ParseIP("10.88.0.2").To4()
	proxyIP := net.ParseIP("10.88.0.1").To4()
	remoteIP := net.ParseIP("192.0.2.10").To4()
	configKey := uint32(0)
	configValue := ipv4Value(proxyIP)
	require.NoError(t, objects.Config.Update(&configKey, &configValue, ebpf.UpdateAny))

	ifindex := uint32(1) // SCHED_CLS test-run uses the initial netns loopback.
	policy := policyV3Value{
		Generation: 1, SandboxIP: ipv4Value(sandboxIP),
		TrafficEnabled: 1, IngressDefaultAction: actionDeny, EgressDefaultAction: actionDeny,
	}
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	policy.RuleCount = 1
	policy.Rules[0] = policyV3Rule{
		PeerIP: ipv4Value(proxyIP), PeerPrefix: 32, Priority: defaultRulePriority,
		PeerPortFirst: 8080, PeerPortLast: 8080, Directions: directionEgress,
		Protocol: 6, Action: actionAllow,
	}
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))

	ret, _, err := objects.EgressProgram.Test(makeTCPPacket(sandboxIP, proxyIP, 32000, 8080))
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret)
	ret, _, err = objects.EgressProgram.Test(makeTCPPacket(sandboxIP, remoteIP, 32000, 443))
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret)

	// A broader deny wins over the exact allow.
	policy.RuleCount = 2
	policy.Rules[1] = policyV3Rule{
		PeerIP: ipv4Value(proxyIP), PeerPrefix: 32, Priority: defaultRulePriority,
		Directions: directionEgress, Protocol: 6, Action: actionDeny,
	}
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	ret, _, err = objects.EgressProgram.Test(makeTCPPacket(sandboxIP, proxyIP, 32000, 8080))
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret)

	// DNS policy reserves only the sandbox0 proxy endpoint.
	policy.DNSEnabled = 1
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	ret, _, err = objects.EgressProgram.Test(makeUDPPacket(sandboxIP, proxyIP, 32000, 53))
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret)
	ret, _, err = objects.EgressProgram.Test(makeUDPPacket(sandboxIP, remoteIP, 32000, 53))
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret)
	policy.UpdateBarrier = 1
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	ret, _, err = objects.EgressProgram.Test(makeUDPPacket(sandboxIP, proxyIP, 32000, 53))
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret, "the derived-domain update barrier fails closed")
	policy.UpdateBarrier = 0

	// CIDR and port ranges honor explicit priority. A higher-priority allow
	// beats a narrower deny; DENY wins after the priorities are tied.
	policy.DNSEnabled = 0
	policy.RuleCount = 2
	policy.Rules[0] = policyV3Rule{
		PeerIP: ipv4Value(net.ParseIP("192.0.2.0")), PeerPrefix: 24,
		PeerPortFirst: 440, PeerPortLast: 450, Priority: 200,
		Directions: directionEgress, Protocol: 6, Action: actionAllow,
	}
	policy.Rules[1] = policyV3Rule{
		PeerIP: ipv4Value(remoteIP), PeerPrefix: 32,
		PeerPortFirst: 443, PeerPortLast: 443, Priority: 100,
		Directions: directionEgress, Protocol: 6, Action: actionDeny,
	}
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	ret, _, err = objects.EgressProgram.Test(makeTCPPacket(sandboxIP, remoteIP, 32000, 443))
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret)
	policy.Rules[1].Priority = 200
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	ret, _, err = objects.EgressProgram.Test(makeTCPPacket(sandboxIP, remoteIP, 32000, 443))
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret)

	// DNS-derived grants expire in the dataplane even when userspace has not
	// yet swept the persisted record.
	policy.RuleCount = 0
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	now, err := monotonicNanoseconds()
	require.NoError(t, err)
	domainKey := domainPolicyKey{Generation: policy.Generation, IfIndex: ifindex, PeerIP: ipv4Value(remoteIP)}
	domainValue := domainPolicyValue{RuleCount: 1}
	domainValue.Rules[0] = domainPolicyRule{
		ExpiresAt: now + uint64(time.Second), Priority: 300,
		PeerPortFirst: 443, PeerPortLast: 443, Protocol: 6, Action: actionAllow,
	}
	require.NoError(t, objects.DomainPolicies.Update(&domainKey, &domainValue, ebpf.UpdateAny))
	ret, _, err = objects.EgressProgram.Test(makeTCPPacket(sandboxIP, remoteIP, 32000, 443))
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret)
	domainValue.Rules[0].ExpiresAt = now - 1
	require.NoError(t, objects.DomainPolicies.Update(&domainKey, &domainValue, ebpf.UpdateAny))
	ret, _, err = objects.EgressProgram.Test(makeTCPPacket(sandboxIP, remoteIP, 32000, 443))
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret)

	// A stateful connection created by a domain grant remains capped by that
	// grant. Refreshing traffic cannot extend it past DNS expiry, including
	// while userspace is unavailable to run the grant sweeper.
	policy.Mode = policyModeStateful
	policy.Generation++
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	now, err = monotonicNanoseconds()
	require.NoError(t, err)
	domainKey.Generation = policy.Generation
	domainValue.Rules[0].ExpiresAt = now + uint64(50*time.Millisecond)
	require.NoError(t, objects.DomainPolicies.Update(&domainKey, &domainValue, ebpf.UpdateAny))
	ret, _, err = objects.EgressProgram.Test(makeTCPPacket(sandboxIP, remoteIP, 32001, 443))
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret)
	time.Sleep(75 * time.Millisecond)
	ret, _, err = objects.EgressProgram.Test(makeTCPPacket(sandboxIP, remoteIP, 32001, 443))
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret)

	// DNS-only policy must fail closed for IPv6 rather than allowing a direct
	// query to an IPv6 resolver that bypasses sandbox0:53.
	policy.TrafficEnabled = 0
	policy.DNSEnabled = 1
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	ret, _, err = objects.EgressProgram.Test(makeIPv6Packet(17))
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret)
}

func TestIntegrationStatefulConnectionsAndFragments(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	require.NoError(t, rlimit.RemoveMemlock())
	spec, err := loadNetworkacl()
	require.NoError(t, err)
	pinPath, err := os.MkdirTemp("/sys/fs/bpf", "networkacl-stateful-test-")
	require.NoError(t, err)
	defer os.RemoveAll(pinPath)
	var objects bpfObjects
	require.NoError(t, spec.LoadAndAssign(&objects, &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{PinPath: pinPath},
	}))
	defer objects.close()

	sandboxIP := net.ParseIP("10.88.0.2").To4()
	remoteIP := net.ParseIP("192.0.2.10").To4()
	ifindex := uint32(1)
	policy := policyV3Value{
		Generation: 1, SandboxIP: ipv4Value(sandboxIP), TrafficEnabled: 1,
		IngressDefaultAction: actionDeny, EgressDefaultAction: actionDeny,
		Mode: policyModeStateful,
	}
	policy.RuleCount = 2
	policy.Rules[0] = policyV3Rule{
		Priority: defaultRulePriority, Directions: directionIngress, Protocol: 6,
		SandboxPortFirst: 50090, SandboxPortLast: 50090,
		MatchFlags: ruleMatchPeerAny, Action: actionAllow,
	}
	policy.Rules[1] = policyV3Rule{
		PeerIP: ipv4Value(remoteIP), PeerPrefix: 32, Priority: defaultRulePriority,
		PeerPortFirst: 443, PeerPortLast: 443, Directions: directionEgress,
		Protocol: 6, Action: actionAllow,
	}
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))

	syn := makeTCPPacketWithFlags(remoteIP, sandboxIP, 32000, 50090, 0x02)
	ret, _, err := objects.IngressProgram.Test(syn)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret)
	synACK := makeTCPPacketWithFlags(sandboxIP, remoteIP, 50090, 32000, 0x12)
	ret, _, err = objects.EgressProgram.Test(synACK)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret, "state permits the reverse leg")

	unrelated := makeTCPPacketWithFlags(sandboxIP, remoteIP, 50091, 32000, 0x12)
	ret, _, err = objects.EgressProgram.Test(unrelated)
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret)

	outboundSYN := makeTCPPacketWithFlags(sandboxIP, remoteIP, 50091, 443, 0x02)
	ret, _, err = objects.EgressProgram.Test(outboundSYN)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret)
	firstTCP, tailTCP := tcpFragments(outboundSYN)
	for _, fragment := range [][]byte{firstTCP, tailTCP} {
		ret, _, err = objects.EgressProgram.Test(fragment)
		require.NoError(t, err)
		require.Zero(t, ret, "ordinary stateful ACL accepts TCP fragments")
	}
	pathMTU := makeICMPError(remoteIP, sandboxIP, 3, 4, outboundSYN)
	ret, _, err = objects.IngressProgram.Test(pathMTU)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret, "related ICMP accepts the minimum quoted TCP header")

	policy.Generation = 2
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	ret, _, err = objects.EgressProgram.Test(synACK)
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret, "a policy generation change invalidates old state")

	policy.Generation = 3
	policy.RuleCount = 1
	policy.Rules[0] = policyV3Rule{
		PeerIP: ipv4Value(remoteIP), PeerPrefix: 32, Priority: defaultRulePriority,
		PeerPortFirst: 9000, PeerPortLast: 9000, Directions: directionEgress,
		Protocol: 17, Action: actionAllow,
	}
	require.NoError(t, objects.Policies.Update(&ifindex, &policy, ebpf.UpdateAny))
	first := makeUDPFragment(sandboxIP, remoteIP, 32000, 9000, 77, 0, true)
	ret, _, err = objects.EgressProgram.Test(first)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret)
	second := makeUDPFragment(sandboxIP, remoteIP, 0, 0, 77, 1, false)
	ret, _, err = objects.EgressProgram.Test(second)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), ret, "a later fragment follows its allowed first fragment")
	unknown := makeUDPFragment(sandboxIP, remoteIP, 0, 0, 78, 1, false)
	ret, _, err = objects.EgressProgram.Test(unknown)
	require.NoError(t, err)
	assert.Equal(t, uint32(2), ret, "an out-of-order fragment fails closed")
}

func TestIntegrationStagesV3PolicyBeforePartialAttach(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	_ = os.RemoveAll(pinRoot)
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "aclstage0"},
		PeerName:  "aclstage1",
	}
	require.NoError(t, netlink.LinkAdd(veth))
	t.Cleanup(func() {
		if link, err := netlink.LinkByName("aclstage0"); err == nil {
			_ = netlink.LinkDel(link)
		}
	})
	host, err := netlink.LinkByName("aclstage0")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(host))

	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), DisableProxy: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })

	entry := persistedEntry{
		IP:         "10.88.0.2",
		HostVeth:   "aclstage0",
		IfIndex:    host.Attrs().Index,
		Generation: 1,
		Policy: Policy{SchemaVersion: networkPolicySchemaV2, Traffic: &TrafficPolicy{
			IngressDefaultAction: actionDeny,
			EgressDefaultAction:  actionDeny,
			Mode:                 policyModeStateful,
		}},
	}
	// Force the second FilterReplace to fail after the egress program has
	// attached. The partially attached V3 program must still find a staged
	// policy rather than taking the unrestricted no-policy path.
	require.NoError(t, manager.objects.IngressProgram.Close())
	require.Error(t, manager.applyLocked(persistedEntry{}, entry, reconcileEndpoint))
	var active policyV3Value
	require.NoError(t, manager.objects.Policies.Lookup(uint32(entry.IfIndex), &active))
	assert.Equal(t, actionDeny, active.EgressDefaultAction)

	require.NoError(t, manager.removePolicyMapLocked(entry.IfIndex))
	require.NoError(t, manager.detachLocked(entry))
	require.NoError(t, manager.deleteDynamicStateLocked(entry.IfIndex, 0, 0))
}

func TestIntegrationFailedV3StagingPreservesLegacyPolicy(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	_ = os.RemoveAll(pinRoot)
	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), DisableProxy: true, DisableAttach: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })

	ifindex := uint32(4242)
	legacy := policyValue{
		Generation: 1, SandboxIP: ipv4Value(net.ParseIP("10.88.0.2")),
		TrafficEnabled: 1, TrafficDefault: actionDeny,
	}
	require.NoError(t, manager.objects.LegacyPolicies.Update(&ifindex, &legacy, ebpf.UpdateAny))
	require.NoError(t, manager.objects.DomainPolicies.Close())

	now := time.Now()
	next := persistedEntry{
		IP: "10.88.0.2", IfIndex: int(ifindex), Generation: 1,
		Policy: Policy{SchemaVersion: networkPolicySchemaV2, Traffic: &TrafficPolicy{
			IngressDefaultAction: actionAllow,
			EgressDefaultAction:  actionDeny,
			Mode:                 policyModeStateful,
			Rules: []TrafficRule{{
				Action: actionAllow, Directions: []uint8{directionEgress},
				Protocol: 6, PeerDomain: "example.com", Priority: defaultRulePriority,
			}},
		}},
		DomainGrants: []persistedDomainGrant{{
			Question: "example.com", IP: "192.0.2.10",
			ExpiresAt: now.Add(time.Minute).UnixNano(), RuleIndex: 0,
		}},
	}
	require.Error(t, manager.applyLocked(persistedEntry{}, next, reconcileEndpoint))

	var activeV3 policyV3Value
	err = manager.objects.Policies.Lookup(&ifindex, &activeV3)
	require.ErrorIs(t, err, ebpf.ErrKeyNotExist)
	var activeLegacy policyValue
	require.NoError(t, manager.objects.LegacyPolicies.Lookup(&ifindex, &activeLegacy))
	assert.Equal(t, actionDeny, activeLegacy.TrafficDefault)
	require.NoError(t, manager.removeLegacyPolicyMapLocked(int(ifindex)))
}

func TestIntegrationStagesDomainDeniesBeforePolicyActivation(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	_ = os.RemoveAll(pinRoot)
	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), DisableProxy: true, DisableAttach: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })

	ifindex := uint32(4343)
	active := policyV3Value{
		Generation: 1, SandboxIP: ipv4Value(net.ParseIP("10.88.0.2")),
		TrafficEnabled: 1, IngressDefaultAction: actionDeny, EgressDefaultAction: actionDeny,
	}
	require.NoError(t, manager.objects.Policies.Update(&ifindex, &active, ebpf.UpdateAny))

	// Make derived-state staging fail. The active policy map must remain on the
	// old fail-closed generation; activating generation 2 first would expose a
	// default-allow window for the domain DENY below.
	require.NoError(t, manager.objects.DomainPolicies.Close())
	now := time.Now()
	next := persistedEntry{
		IP: "10.88.0.2", IfIndex: int(ifindex), Generation: 2,
		Policy: Policy{SchemaVersion: networkPolicySchemaV2, Traffic: &TrafficPolicy{
			IngressDefaultAction: actionAllow,
			EgressDefaultAction:  actionAllow,
			Mode:                 policyModeStateful,
			Rules: []TrafficRule{{
				Action: actionDeny, Directions: []uint8{directionEgress},
				Protocol: 6, PeerDomain: "blocked.example", Priority: defaultRulePriority,
			}},
		}},
		DomainGrants: []persistedDomainGrant{{
			Question: "blocked.example", IP: "192.0.2.20",
			ExpiresAt: now.Add(time.Minute).UnixNano(), RuleIndex: 0,
		}},
	}
	require.Error(t, manager.applyLocked(persistedEntry{Generation: 1}, next, reconcileEndpoint))

	var retained policyV3Value
	require.NoError(t, manager.objects.Policies.Lookup(&ifindex, &retained))
	assert.Equal(t, uint64(1), retained.Generation)
	assert.Equal(t, actionDeny, retained.EgressDefaultAction)
	require.NoError(t, manager.removeV3PolicyMapLocked(int(ifindex)))
}

func TestIntegrationDomainUpdateFailureKeepsBarrier(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	_ = os.RemoveAll(pinRoot)
	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), DisableProxy: true, DisableAttach: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })

	ifindex := uint32(4393)
	active := policyV3Value{
		Generation: 1, SandboxIP: ipv4Value(net.ParseIP("10.88.0.2")),
		TrafficEnabled: 1, IngressDefaultAction: actionAllow, EgressDefaultAction: actionAllow,
	}
	require.NoError(t, manager.objects.Policies.Update(&ifindex, &active, ebpf.UpdateAny))
	entry := persistedEntry{
		IP: "10.88.0.2", IfIndex: int(ifindex), Generation: 1,
		Policy: Policy{SchemaVersion: networkPolicySchemaV2, Traffic: &TrafficPolicy{
			IngressDefaultAction: actionAllow,
			EgressDefaultAction:  actionAllow,
			Rules: []TrafficRule{{
				Action: actionDeny, Directions: []uint8{directionEgress},
				Protocol: 6, PeerDomain: "blocked.example", Priority: defaultRulePriority,
			}},
		}},
		DomainGrants: []persistedDomainGrant{{
			Question: "blocked.example", IP: "192.0.2.21",
			ExpiresAt: time.Now().Add(time.Minute).UnixNano(), RuleIndex: 0,
		}},
	}
	empty := entry
	empty.DomainGrants = nil
	require.NoError(t, manager.applyDomainGrantsLocked(empty, entry))
	require.NoError(t, manager.applyDomainGrantsLocked(entry, empty))

	// Fail the rollback that should restore a still-valid DENY.
	domains, err := manager.objects.DomainPolicies.Clone()
	require.NoError(t, err)
	require.NoError(t, manager.objects.DomainPolicies.Close())
	require.Error(t, manager.applyDomainGrantsLocked(empty, entry))
	manager.objects.DomainPolicies = domains

	var retained policyV3Value
	require.NoError(t, manager.objects.Policies.Lookup(&ifindex, &retained))
	assert.Equal(t, uint8(1), retained.UpdateBarrier)
	assert.Equal(t, uint64(1), retained.Generation)

	// A successful update for another peer must repair the missing DENY.
	next := entry
	other := entry.DomainGrants[0]
	other.IP = "192.0.2.22"
	next.DomainGrants = append(next.DomainGrants, other)
	require.NoError(t, manager.applyDomainGrantsLocked(entry, next))
	require.NoError(t, manager.objects.Policies.Lookup(ifindex, &retained))
	require.Zero(t, retained.UpdateBarrier)
	key := domainPolicyKey{Generation: entry.Generation, IfIndex: ifindex, PeerIP: ipv4Value(net.ParseIP(entry.DomainGrants[0].IP))}
	var restored domainPolicyValue
	require.NoError(t, domains.Lookup(key, &restored))
	require.Equal(t, uint8(actionDeny), restored.Rules[0].Action)
	require.NoError(t, manager.removeV3PolicyMapLocked(int(ifindex)))
}

func TestIntegrationDomainKeyRetirement(t *testing.T) {
	m := &Manager{bridgeIP: net.IPv4(10, 88, 0, 1)}
	require.NoError(t, m.loadBPF())
	old := domainPolicyKey{IfIndex: 4405, Generation: 1, PeerIP: 1}
	current := domainPolicyKey{IfIndex: old.IfIndex, Generation: 2, PeerIP: old.PeerIP}
	other := domainPolicyKey{IfIndex: 4406, Generation: 1, PeerIP: old.PeerIP}
	// Simulate a previous daemon that left pinned keys without records.
	for _, key := range []domainPolicyKey{old, current, other} {
		require.NoError(t, m.objects.DomainPolicies.Put(key, domainPolicyValue{}))
	}
	require.NoError(t, m.objects.close())
	m = &Manager{bridgeIP: m.bridgeIP}
	require.NoError(t, m.loadBPF())
	defer m.objects.close()
	added := domainPolicyKey{IfIndex: old.IfIndex, Generation: 1, PeerIP: 2}
	require.NoError(t, m.writeDomain(added, &domainPolicyValue{}, ebpf.UpdateAny))
	// A failed delete must still be reachable on the next cleanup.
	table, err := m.objects.DomainPolicies.Clone()
	require.NoError(t, err)
	require.NoError(t, m.objects.DomainPolicies.Close())
	require.Error(t, m.deleteDomainGeneration(old.IfIndex, old.Generation))
	m.objects.DomainPolicies = table
	require.NoError(t, m.deleteDynamicStateLocked(int(old.IfIndex), old.Generation, 0))
	var value domainPolicyValue
	for _, key := range []domainPolicyKey{old, added} {
		require.ErrorIs(t, table.Lookup(key, &value), ebpf.ErrKeyNotExist)
	}
	require.NoError(t, table.Lookup(current, &value))
	require.NoError(t, m.deleteDynamicStateLocked(int(old.IfIndex), 0, 0))
	require.ErrorIs(t, table.Lookup(current, &value), ebpf.ErrKeyNotExist)
	require.Nil(t, m.keysForEndpoint(old.IfIndex))
	require.NoError(t, table.Lookup(other, &value))
	require.NoError(t, table.Delete(other))
	require.NoError(t, m.deleteDomainGeneration(other.IfIndex, 0))
	require.Nil(t, m.keysForEndpoint(other.IfIndex))
}

func TestIntegrationRestorePendingPeerBarrier(t *testing.T) {
	host := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "aclrestore0"}}
	require.NoError(t, netlink.LinkAdd(host))
	defer netlink.LinkDel(host)
	old := persistedEntry{
		IfIndex: host.Index, HostVeth: host.Name, Generation: 1, IP: "10.88.0.2",
		Policy: Policy{SchemaVersion: networkPolicySchemaV2, Traffic: &TrafficPolicy{
			EgressDefaultAction: actionAllow, Rules: []TrafficRule{{PeerDomain: "blocked.example", Action: actionDeny}},
		}},
	}
	m := &Manager{bridgeIP: net.IPv4(10, 88, 0, 1), ownedQdiscs: make(map[int]struct{})}
	require.NoError(t, m.loadBPF())
	active, err := compileBPFPolicy(old)
	require.NoError(t, err)
	active.UpdateBarrier = barrierPeers
	index := uint32(host.Index)
	peer := domainPolicyKey{Generation: old.Generation, IfIndex: index, PeerIP: ipv4Value(net.ParseIP("192.0.2.21"))}
	require.NoError(t, m.objects.UpdatingPeers.Put(peer, peerGuard{}))
	require.NoError(t, m.objects.Policies.Put(index, active))
	require.NoError(t, m.attachLocked(old))
	initial := assertACLFilterCount(t, host, 2)
	require.NoError(t, m.objects.close())

	// The new classifiers have an empty UPDATING_PEERS map. Fail staging
	// after replacing the filters so the pinned generation stays active.
	m = &Manager{bridgeIP: m.bridgeIP}
	require.NoError(t, m.loadBPF())
	defer m.objects.close()
	defer m.objects.Policies.Delete(index)
	var flag peerGuard
	require.ErrorIs(t, m.objects.UpdatingPeers.Lookup(peer, &flag), ebpf.ErrKeyNotExist)
	next := old
	next.Generation++
	next.DomainGrants = []persistedDomainGrant{{IP: "invalid", ExpiresAt: time.Now().Add(time.Minute).UnixNano()}}
	require.ErrorContains(t, m.applyLocked(old, next, reconcileEndpoint), "stage derived domain grants")
	require.NotEqual(t, initial, assertACLFilterCount(t, host, 2))
	require.NoError(t, m.objects.Policies.Lookup(index, &active))
	require.Equal(t, old.Generation, active.Generation)
	require.Equal(t, uint8(barrierAll), active.UpdateBarrier)
	next.DomainGrants = nil
	require.NoError(t, m.applyLocked(old, next, reconcileEndpoint))
	require.NoError(t, m.objects.Policies.Lookup(index, &active))
	require.Equal(t, next.Generation, active.Generation)
	require.Zero(t, active.UpdateBarrier)
}

func TestIntegrationSuccessfulRecoveryClearsExistingDomainBarrier(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	_ = os.RemoveAll(pinRoot)
	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), DisableProxy: true, DisableAttach: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })

	ifindex := uint32(4394)
	active := policyV3Value{
		Generation: 1, SandboxIP: ipv4Value(net.ParseIP("10.88.0.2")),
		TrafficEnabled: 1, IngressDefaultAction: actionDeny, EgressDefaultAction: actionDeny,
		UpdateBarrier: 1,
	}
	require.NoError(t, manager.objects.Policies.Update(&ifindex, &active, ebpf.UpdateAny))
	entry := persistedEntry{
		IP: "10.88.0.2", IfIndex: int(ifindex), Generation: 1,
		Policy: Policy{SchemaVersion: networkPolicySchemaV2, Traffic: &TrafficPolicy{
			IngressDefaultAction: actionDeny,
			EgressDefaultAction:  actionDeny,
		}},
	}
	require.NoError(t, manager.applyDomainGrantsLocked(entry, entry))

	var recovered policyV3Value
	require.NoError(t, manager.objects.Policies.Lookup(&ifindex, &recovered))
	assert.Zero(t, recovered.UpdateBarrier)
	assert.Equal(t, uint64(1), recovered.Generation)
	require.NoError(t, manager.removeV3PolicyMapLocked(int(ifindex)))
}

func TestIntegrationExpiredDomainGrantDeletesDataplaneKey(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	_ = os.RemoveAll(pinRoot)
	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), DisableProxy: true, DisableAttach: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })

	ifindex := uint32(4401)
	const generation = uint64(3)
	active := policyV3Value{
		Generation: generation, SandboxIP: ipv4Value(net.ParseIP("10.88.0.2")),
		TrafficEnabled: 1, IngressDefaultAction: actionDeny, EgressDefaultAction: actionDeny,
	}
	require.NoError(t, manager.objects.Policies.Update(&ifindex, &active, ebpf.UpdateAny))
	previous := persistedEntry{
		IP: "10.88.0.2", IfIndex: int(ifindex), Generation: generation,
		Policy: Policy{SchemaVersion: networkPolicySchemaV2, Traffic: &TrafficPolicy{
			IngressDefaultAction: actionDeny,
			EgressDefaultAction:  actionDeny,
			Rules: []TrafficRule{{
				Action: actionAllow, Directions: []uint8{directionEgress},
				Protocol: 6, PeerDomain: "service.example", Priority: defaultRulePriority,
			}},
		}},
		DomainGrants: []persistedDomainGrant{{
			Question: "service.example", IP: "192.0.2.40",
			ExpiresAt: time.Now().Add(-time.Second).UnixNano(), RuleIndex: 0,
		}},
	}
	key := domainPolicyKey{
		Generation: generation, IfIndex: ifindex,
		PeerIP: ipv4Value(net.ParseIP("192.0.2.40")),
	}
	stale := domainPolicyValue{RuleCount: 1}
	stale.Rules[0] = domainPolicyRule{
		ExpiresAt: 1, Priority: defaultRulePriority, Protocol: 6, Action: actionAllow,
	}
	require.NoError(t, manager.objects.DomainPolicies.Update(&key, &stale, ebpf.UpdateAny))

	next := previous
	next.DomainGrants = nil
	require.NoError(t, manager.applyDomainGrantsLocked(previous, next))

	var retained domainPolicyValue
	err = manager.objects.DomainPolicies.Lookup(&key, &retained)
	require.ErrorIs(t, err, ebpf.ErrKeyNotExist)
	require.NoError(t, manager.removeV3PolicyMapLocked(int(ifindex)))
}

func TestIntegrationProxyHistoryMap(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	spec, err := loadNetworkacl()
	require.NoError(t, err)
	// Exercise the real hash map limit without filling the node-wide map.
	spec.Maps["DOMAIN_V3_MAP"].MaxEntries = 1
	m := &Manager{}
	defer m.objects.close()
	for name, dst := range map[string]**ebpf.Map{
		"POLICY_V3_MAP": &m.objects.Policies, "DOMAIN_V3_MAP": &m.objects.DomainPolicies,
		"UPDATING_PEERS": &m.objects.UpdatingPeers, "PEER_EPOCHS": &m.objects.PeerEpochs,
	} {
		spec.Maps[name].Pinning = ebpf.PinNone
		*dst, err = ebpf.NewMap(spec.Maps[name])
		require.NoError(t, err)
	}
	require.NoError(t, m.objects.Policies.Put(uint32(1), policyV3Value{Generation: 1, DNSEpoch: 1}))
	entry := persistedEntry{Generation: 1, IfIndex: 1, Policy: Policy{Traffic: &TrafficPolicy{
		Rules: []TrafficRule{{PeerDomain: "api.test", Protocol: 6, Action: actionAllow, Proxy: true, PeerPortFirst: 443, PeerPortLast: 443}},
	}}}
	old := persistedDomainGrant{Question: "api.test", IP: "192.0.2.1"}
	key := domainPolicyKey{Generation: 1, IfIndex: 1, PeerIP: ipv4Value(net.ParseIP(old.IP))}
	history := entry
	history.DomainGrants = []persistedDomainGrant{old}

	t.Run("expiry despite clock gap", func(t *testing.T) {
		defer m.objects.DomainPolicies.Delete(key)
		live := entry
		grant := old
		grant.ExpiresAt = time.Now().Add(time.Minute).UnixNano()
		live.DomainGrants = []persistedDomainGrant{grant}
		require.NoError(t, m.applyDomainGrantsLocked(entry, live))
		// Wall time has passed the deadline but the kernel clock has not.
		live.DomainGrants[0].ExpiresAt = time.Now().Add(-time.Minute).UnixNano()
		require.NoError(t, m.applyDomainGrantsLocked(live, history))
		var v domainPolicyValue
		require.NoError(t, m.objects.DomainPolicies.Lookup(key, &v))
		require.Equal(t, uint8(1), v.Rules[0].Proxy)
		require.Zero(t, v.Rules[0].ExpiresAt)
	})

	t.Run("replace and rollback at capacity", func(t *testing.T) {
		require.NoError(t, m.applyDomainGrantsLocked(entry, history))
		next := entry
		next.DomainGrants = []persistedDomainGrant{{Question: old.Question, IP: "192.0.2.2", ExpiresAt: time.Now().Add(time.Minute).UnixNano()}}
		require.NoError(t, m.applyDomainGrantsLocked(history, next))
		installed := key
		installed.PeerIP = ipv4Value(net.ParseIP(next.DomainGrants[0].IP))
		var v domainPolicyValue
		require.NoError(t, m.objects.DomainPolicies.Lookup(installed, &v))
		require.NotZero(t, v.Rules[0].ExpiresAt)
		require.NoError(t, m.applyDomainGrantsLocked(next, history))

		// A real overflow fails after one insertion. Restore the original key.
		next.DomainGrants = append(next.DomainGrants, persistedDomainGrant{Question: old.Question, IP: "192.0.2.3"})
		require.ErrorIs(t, m.applyDomainGrantsLocked(history, next), unix.E2BIG)
		require.NoError(t, m.objects.DomainPolicies.Lookup(key, &v))
		require.Equal(t, uint8(1), v.Rules[0].Proxy)
		require.NoError(t, m.applyDomainGrantsLocked(next, history))
	})
}

func TestIntegrationDNSQueryFilterKeepsOrdinaryState(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	m := &Manager{bridgeIP: net.IPv4(10, 88, 0, 1)}
	require.NoError(t, m.loadBPF())
	defer m.objects.close()
	ip, peer := net.IPv4(10, 88, 0, 2), net.IPv4(192, 0, 2, 40)
	active, err := compileBPFPolicy(persistedEntry{
		IP: ip.String(), Generation: 5, Policy: Policy{
			SchemaVersion: networkPolicySchemaV2, DNS: &DNSPolicy{DefaultAction: actionAllow},
			Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionAllow, IngressDefaultAction: actionDeny},
		},
	})
	require.NoError(t, err)
	require.Equal(t, uint8(1), active.DNSEnabled)
	require.NoError(t, m.objects.Policies.Put(uint32(1), active))
	defer m.objects.Policies.Delete(uint32(1))
	defer m.deleteDynamicStateLocked(1, active.Generation, 0)

	syn := makeTCPPacketWithFlags(ip, peer, 32212, 8080, 2)
	reply := makeTCPPacketWithFlags(peer, ip, 8080, 32212, 16)
	ret, _, err := m.objects.EgressProgram.Test(syn)
	require.NoError(t, err)
	require.Zero(t, ret)
	ret, _, err = m.objects.IngressProgram.Test(reply)
	require.NoError(t, err)
	require.Zero(t, ret)
	key := domainPolicyKey{Generation: active.Generation, IfIndex: 1, PeerIP: ipv4Value(peer)}
	var epoch uint64
	require.ErrorIs(t, m.objects.PeerEpochs.Lookup(key, &epoch), ebpf.ErrKeyNotExist)
}

func TestIntegrationDomainGrantChangeInvalidatesPeerState(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	_ = os.RemoveAll(pinRoot)
	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), DisableProxy: true, DisableAttach: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })

	sandbox, peer := net.ParseIP("10.88.0.2").To4(), net.ParseIP("192.0.2.40").To4()
	router := net.ParseIP("192.0.2.1").To4()
	active := policyV3Value{
		Generation: 5, SandboxIP: ipv4Value(sandbox), Mode: policyModeStateful,
		TrafficEnabled: 1, DNSEnabled: 1, HasDomainRules: 1, EgressDefaultAction: actionAllow, IngressDefaultAction: actionDeny,
	}
	require.NoError(t, manager.objects.Policies.Put(uint32(1), active))
	before := persistedEntry{IfIndex: 1, Generation: active.Generation, Policy: Policy{
		SchemaVersion: networkPolicySchemaV2, Traffic: &TrafficPolicy{Rules: []TrafficRule{{
			Action: actionDeny, Directions: []uint8{directionEgress}, Protocol: 17,
			PeerDomain: "api.test", Priority: defaultRulePriority,
		}}},
	}}
	denied := before
	denied.DomainGrants = []persistedDomainGrant{{
		Question: "api.test", IP: peer.String(), ExpiresAt: time.Now().Add(time.Minute).UnixNano(),
	}}
	check := func(program *ebpf.Program, packet []byte, want uint32) {
		t.Helper()
		got, _, err := program.Test(packet)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	const pass, drop = 0, 2
	out, in := manager.objects.EgressProgram, manager.objects.IngressProgram
	first := makeUDPFragment(sandbox, peer, 32000, 9000, 77, 0, true)
	tail := makeUDPFragment(sandbox, peer, 0, 0, 77, 1, false)
	reply := makeUDPPacket(peer, sandbox, 9000, 32000)
	related := makeICMPError(router, sandbox, 3, 4, first)
	check(out, first, pass)
	check(out, tail, pass)
	check(in, reply, pass)
	check(in, related, pass)
	check(out, makeUDPPacket(sandbox, router, 32000, 9000), pass)

	// While the batch is in flight, only its peers are blocked. Related
	// ICMP must check the quoted peer even if the router is unaffected.
	key := domainPolicyKey{Generation: active.Generation, IfIndex: 1, PeerIP: ipv4Value(peer)}
	require.NoError(t, manager.objects.UpdatingPeers.Put(key, peerGuard{}))
	active.UpdateBarrier = barrierPeers
	require.NoError(t, manager.objects.Policies.Put(uint32(1), active))
	check(out, first, drop)
	check(in, related, drop)
	check(in, makeUDPPacket(router, sandbox, 9000, 32000), pass)
	active.UpdateBarrier = 0
	require.NoError(t, manager.objects.Policies.Put(uint32(1), active))
	require.NoError(t, manager.objects.UpdatingPeers.Delete(key))

	require.NoError(t, manager.applyDomainGrantsLocked(before, denied))
	check(in, reply, drop)
	check(in, related, drop)
	check(out, tail, drop)
	check(out, first, drop)
	check(in, makeUDPPacket(router, sandbox, 9000, 32000), pass)

	// Removing the deny must not resurrect the old reply or fragment.
	require.NoError(t, manager.applyDomainGrantsLocked(denied, before))
	check(in, reply, drop)
	check(out, tail, drop)
	check(out, first, pass)
	check(in, reply, pass)

	// Simulate a failed publish, then retire and reuse this exact generation.
	require.NoError(t, manager.objects.UpdatingPeers.Put(key, peerGuard{}))
	manager.stagedPeers.Store(uint32(1), []domainPolicyKey{key})
	require.NoError(t, manager.deleteDynamicStateLocked(1, active.Generation, 0))
	var pending peerGuard
	require.ErrorIs(t, manager.objects.UpdatingPeers.Lookup(key, &pending), ebpf.ErrKeyNotExist)
	// The cookie may remain, but it carries no authorization by itself.
	check(in, reply, drop)
	check(out, tail, drop)
}

func TestIntegrationManagerLifecycle(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	_ = os.RemoveAll(pinRoot)
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "acltest0"},
		PeerName:  "acltest1",
	}
	require.NoError(t, netlink.LinkAdd(veth))
	defer func() {
		if link, err := netlink.LinkByName("acltest0"); err == nil {
			_ = netlink.LinkDel(link)
		}
	}()
	host, err := netlink.LinkByName("acltest0")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(host))

	stateStore := &failNthStore{MockStore: store.NewMockStore()}
	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), Store: stateStore,
		DisableProxy: true,
	})
	require.NoError(t, err)
	policy := Policy{Traffic: &TrafficPolicy{DefaultAction: actionDeny}}
	require.NoError(t, manager.Register(Binding{
		SandboxID: "sandbox-1", IP: net.ParseIP("10.88.0.2"), HostVeth: "acltest0",
	}, policy))
	initialIDs := assertACLFilterCount(t, host, 2)

	// Closing with an active sandbox must preserve TC and pinned maps. This is
	// also the state left by a killed daemon: the replacement manager reopens
	// and reconciles it rather than creating a fail-open window.
	require.NoError(t, manager.Close())
	assertACLFilterCount(t, host, 2)
	restarted, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), Store: stateStore,
		DisableProxy: true,
	})
	require.NoError(t, err)
	manager = restarted
	defer manager.Close()
	require.NoError(t, manager.Restore(map[string]Binding{
		"sandbox-1": {
			SandboxID: "sandbox-1", IP: net.ParseIP("10.88.0.2"), HostVeth: "acltest0",
		},
	}))
	// A pinned policy must not suppress installation of the new programs.
	recoveredIDs := assertACLFilterCount(t, host, 2)
	for i, id := range initialIDs {
		require.NotEqual(t, id, recoveredIDs[i])
	}
	assert.Equal(t, uint64(2), manager.entries["sandbox-1"].Generation)
	var restoredPolicy policyV3Value
	require.NoError(t, manager.objects.Policies.Lookup(uint32(host.Attrs().Index), &restoredPolicy))
	assert.Equal(t, uint64(2), restoredPolicy.Generation)

	// A failed Start rollback keeps an orphan entry. Reusing the same link is
	// allowed only after that orphan's kernel state has been cleaned and its
	// metadata has been removed durably.
	manager.mu.Lock()
	orphan := manager.entries["sandbox-1"]
	orphan.Orphaned = true
	manager.entries["sandbox-1"] = orphan
	delete(manager.sourceIndex, orphan.IP)
	persistErr := manager.persistLocked()
	manager.mu.Unlock()
	require.NoError(t, persistErr)

	// Fail the metadata-removal write after kernel cleanup. The cleanup intent
	// remains both durable and in memory for a safe retry.
	stateStore.failAt = stateStore.writes + 1
	err = manager.Register(Binding{
		SandboxID: "sandbox-2", IP: net.ParseIP("10.88.0.2"), HostVeth: "acltest0",
	}, policy)
	require.Error(t, err)
	assertACLFilterCount(t, host, 0)
	orphan = manager.entries["sandbox-1"]
	assert.True(t, orphan.Orphaned)
	raw, err := stateStore.LoadRaw(stateStoreKey)
	require.NoError(t, err)
	var state persistedState
	require.NoError(t, json.Unmarshal(raw, &state))
	assert.True(t, state.Entries["sandbox-1"].Orphaned)

	// Retry the idempotent cleanup, then fail persistence of the replacement
	// entry. The old orphan has already been removed durably and must not be
	// resurrected by the registration rollback.
	stateStore.failAt = stateStore.writes + 2
	err = manager.Register(Binding{
		SandboxID: "sandbox-2", IP: net.ParseIP("10.88.0.2"), HostVeth: "acltest0",
	}, policy)
	require.Error(t, err)
	_, oldExists := manager.entries["sandbox-1"]
	_, newExists := manager.entries["sandbox-2"]
	assert.False(t, oldExists)
	assert.False(t, newExists)
	raw, err = stateStore.LoadRaw(stateStoreKey)
	require.NoError(t, err)
	state = persistedState{}
	require.NoError(t, json.Unmarshal(raw, &state))
	assert.Empty(t, state.Entries)

	stateStore.failAt = 0
	require.NoError(t, manager.Register(Binding{
		SandboxID: "sandbox-2", IP: net.ParseIP("10.88.0.2"), HostVeth: "acltest0",
	}, policy))
	assertACLFilterCount(t, host, 2)

	// A legacy policy can be cleared and re-enabled on the same endpoint.
	require.NoError(t, manager.SetPolicy("sandbox-2", Policy{}))
	assertACLFilterCount(t, host, 0)
	require.NoError(t, manager.SetPolicy("sandbox-2", policy))
	attached := assertACLFilterCount(t, host, 2)

	// A nonempty replacement must work with only the kernel's TC references.
	require.NoError(t, manager.objects.EgressProgram.Close())
	require.NoError(t, manager.objects.IngressProgram.Close())
	v2 := Policy{SchemaVersion: networkPolicySchemaV2, Traffic: &TrafficPolicy{
		IngressDefaultAction: actionDeny, EgressDefaultAction: actionAllow, Mode: policyModeStateful,
	}}
	require.NoError(t, manager.SetPolicy("sandbox-2", v2))
	require.Equal(t, attached, assertACLFilterCount(t, host, 2))
	require.NoError(t, manager.objects.Policies.Lookup(uint32(host.Attrs().Index), &restoredPolicy))
	require.Equal(t, uint8(actionAllow), restoredPolicy.EgressDefaultAction)

	// A compilation error rolls back the previous generation without TC access.
	invalid := Policy{Traffic: &TrafficPolicy{Rules: make([]TrafficRule, maxCompiledRules+1)}}
	err = manager.SetPolicy("sandbox-2", invalid)
	require.ErrorContains(t, err, "compiled traffic policy exceeds")
	require.NotContains(t, err.Error(), "roll back network ACL update")
	var retained policyV3Value
	require.NoError(t, manager.objects.Policies.Lookup(uint32(host.Attrs().Index), &retained))
	require.Equal(t, restoredPolicy, retained)
	require.Equal(t, attached, assertACLFilterCount(t, host, 2))

	// An empty replacement returns the sandbox to the zero-overhead path.
	require.NoError(t, manager.SetPolicy("sandbox-2", Policy{}))
	assertACLFilterCount(t, host, 0)
	var value policyV3Value
	err = manager.objects.Policies.Lookup(uint32(host.Attrs().Index), &value)
	require.ErrorIs(t, err, ebpf.ErrKeyNotExist)
	require.NoError(t, manager.Remove("sandbox-2"))
}

func TestIntegrationCleanupIntentRetriesAfterLinkReuse(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	_ = os.RemoveAll(pinRoot)
	t.Cleanup(func() { _ = os.RemoveAll(pinRoot) })
	t.Cleanup(func() {
		if link, err := netlink.LinkByName("aclreuse0"); err == nil {
			_ = netlink.LinkDel(link)
		}
	})

	addVeth := func() netlink.Link {
		t.Helper()
		veth := &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "aclreuse0"},
			PeerName:  "aclreuse1",
		}
		require.NoError(t, netlink.LinkAdd(veth))
		link, err := netlink.LinkByName("aclreuse0")
		require.NoError(t, err)
		return link
	}

	original := addVeth()
	require.NoError(t, netlink.LinkSetUp(original))
	stateStore := &failNthStore{MockStore: store.NewMockStore()}
	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), Store: stateStore,
		DisableProxy: true,
	})
	require.NoError(t, err)
	managerOpen := true
	t.Cleanup(func() {
		if managerOpen {
			_ = manager.Close()
		}
	})

	policy := Policy{Traffic: &TrafficPolicy{DefaultAction: actionDeny}}
	require.NoError(t, manager.Register(Binding{
		SandboxID: "sandbox-old", IP: net.ParseIP("10.88.0.2"), HostVeth: "aclreuse0",
	}, policy))
	assertACLFilterCount(t, original, 2)

	// The cleanup intent write succeeds and kernel cleanup completes, but
	// removing the entry from durable state fails.
	stateStore.failAt = stateStore.writes + 2
	err = manager.Remove("sandbox-old")
	require.ErrorContains(t, err, "removal of cleaned network ACL state")
	assertACLFilterCount(t, original, 0)
	raw, err := stateStore.LoadRaw(stateStoreKey)
	require.NoError(t, err)
	var state persistedState
	require.NoError(t, json.Unmarshal(raw, &state))
	stored := state.Entries["sandbox-old"]
	assert.True(t, stored.Orphaned)

	require.NoError(t, manager.Close())
	managerOpen = false
	stateStore.failAt = 0
	require.NoError(t, netlink.LinkDel(original))

	replacement := addVeth()
	require.NoError(t, netlink.LinkSetUp(replacement))
	replacement, err = netlink.LinkByName("aclreuse0")
	require.NoError(t, err)

	// Model kernel ifindex reuse in durable ACL state.
	stored.IfIndex = replacement.Attrs().Index
	state.Entries["sandbox-old"] = stored
	raw, err = json.Marshal(state)
	require.NoError(t, err)
	require.NoError(t, stateStore.StoreRaw(stateStoreKey, raw))

	manager, err = New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), Store: stateStore,
		DisableProxy: true,
	})
	require.NoError(t, err)
	managerOpen = true

	// A replacement veth may already carry unrelated TC state. Reconciliation
	// must remove only sandboxd's reserved filters, leaving foreign filters
	// untouched while it idempotently retries map and rule cleanup.
	_, err = ensureClsact(replacement)
	require.NoError(t, err)
	foreign := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: replacement.Attrs().Index,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    netlink.MakeHandle(0, 0xd1),
			Protocol:  unix.ETH_P_ALL,
			Priority:  filterPriority + 1,
		},
		Fd:           manager.objects.EgressProgram.FD(),
		Name:         "foreign_filter",
		DirectAction: true,
	}
	require.NoError(t, netlink.FilterReplace(foreign))
	assertNamedFilterCount(t, replacement, netlink.HANDLE_MIN_INGRESS, "foreign_filter", 1)

	require.NoError(t, manager.Restore(map[string]Binding{}))
	assertNamedFilterCount(t, replacement, netlink.HANDLE_MIN_INGRESS, "foreign_filter", 1)
	raw, err = stateStore.LoadRaw(stateStoreKey)
	require.NoError(t, err)
	state = persistedState{}
	require.NoError(t, json.Unmarshal(raw, &state))
	assert.Empty(t, state.Entries)
}

func TestIntegrationRestorePreservesOrphanWhenKernelCleanupFails(t *testing.T) {
	require.NoError(t, ensureBPFFS())
	_ = os.RemoveAll(pinRoot)
	stateStore := store.NewMockStore()
	manager, err := New(Config{
		BridgeIP: net.ParseIP("10.88.0.1"), Store: stateStore,
		DisableProxy: true, DisableAttach: true,
	})
	require.NoError(t, err)
	defer func() {
		_ = manager.Close()
		_ = os.RemoveAll(pinRoot)
	}()

	manager.mu.Lock()
	manager.entries["orphan"] = persistedEntry{
		IP: "10.88.0.2", HostVeth: "acl-orphan", IfIndex: 123456,
		Orphaned: true,
	}
	require.NoError(t, manager.persistLocked())
	manager.mu.Unlock()

	// A closed rule map deterministically makes cleanup fail without relying on
	// a particular netlink error. Restore must keep the orphan both in memory
	// and in the store so a later startup can retry.
	require.NoError(t, manager.objects.LegacyRules.Close())
	require.Error(t, manager.Restore(map[string]Binding{}))

	manager.mu.RLock()
	orphan, exists := manager.entries["orphan"]
	manager.mu.RUnlock()
	require.True(t, exists)
	assert.True(t, orphan.Orphaned)

	raw, err := stateStore.LoadRaw(stateStoreKey)
	require.NoError(t, err)
	var state persistedState
	require.NoError(t, json.Unmarshal(raw, &state))
	stored, exists := state.Entries["orphan"]
	require.True(t, exists)
	assert.True(t, stored.Orphaned)
}

func assertACLFilterCount(t *testing.T, link netlink.Link, expected int) []int {
	t.Helper()
	var ids []int
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		filters, err := netlink.FilterList(link, parent)
		require.NoError(t, err)
		for _, candidate := range filters {
			if filter, ok := candidate.(*netlink.BpfFilter); ok &&
				(filter.Name == "sd_acl_out" || filter.Name == "sd_acl_in") {
				ids = append(ids, filter.Id)
			}
		}
	}
	require.Len(t, ids, expected)
	return ids
}

func assertNamedFilterCount(t *testing.T, link netlink.Link, parent uint32, name string, expected int) {
	t.Helper()
	filters, err := netlink.FilterList(link, parent)
	require.NoError(t, err)
	count := 0
	for _, candidate := range filters {
		if filter, ok := candidate.(*netlink.BpfFilter); ok && filter.Name == name {
			count++
		}
	}
	assert.Equal(t, expected, count)
}

func TestIntegrationDNSProxy(t *testing.T) {
	upstreamUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53})
	require.NoError(t, err)
	defer upstreamUDP.Close()
	upstreamTCP, err := net.Listen("tcp4", "127.0.0.1:53")
	require.NoError(t, err)
	defer upstreamTCP.Close()
	var upstreamCalls atomic.Int32
	go serveTestDNSUDP(upstreamUDP, &upstreamCalls)
	go serveTestDNSTCP(upstreamTCP, &upstreamCalls)

	resolver, err := os.CreateTemp("", "networkacl-resolv-")
	require.NoError(t, err)
	defer os.Remove(resolver.Name())
	_, err = resolver.WriteString("nameserver 127.0.0.1\n")
	require.NoError(t, err)
	require.NoError(t, resolver.Close())
	proxy, err := newDNSProxy(
		net.ParseIP("127.0.0.2"),
		resolver.Name(),
		1,
		1,
		func(source net.IP, names []string) (dnsAuthorization, bool) {
			if !source.Equal(net.ParseIP("127.0.0.1")) {
				return dnsAuthorization{}, false
			}
			for _, name := range names {
				if name == "blocked.example." {
					return dnsAuthorization{}, false
				}
			}
			return dnsAuthorization{}, true
		},
		nil,
	)
	require.NoError(t, err)
	defer proxy.close()

	allowed := makeDNSQuery(t, "allowed.example.")
	for range 2 {
		response := exchangeTestDNSUDP(t, allowed)
		header, _, _, err := parseDNSQuestions(response)
		require.NoError(t, err)
		assert.True(t, header.Response)
		assert.Equal(t, dnsmessage.RCodeSuccess, header.RCode)
	}
	assert.Equal(t, int32(2), upstreamCalls.Load(), "proxy must not cache DNS answers")

	blocked := exchangeTestDNSUDP(t, makeDNSQuery(t, "blocked.example."))
	header, _, _, err := parseDNSQuestions(blocked)
	require.NoError(t, err)
	assert.Equal(t, dnsmessage.RCodeRefused, header.RCode)
	assert.Equal(t, int32(2), upstreamCalls.Load(), "blocked query must not reach upstream")

	connection, err := net.DialTimeout("tcp4", "127.0.0.2:53", time.Second)
	require.NoError(t, err)
	defer connection.Close()
	require.NoError(t, writeDNSFrame(connection, allowed))
	_, err = readDNSFrame(connection)
	require.NoError(t, err)
	assert.Equal(t, int32(3), upstreamCalls.Load())

	// The open TCP session owns the single concurrency slot, so UDP overload
	// is rejected without allocating an upstream socket.
	overloaded := exchangeTestDNSUDP(t, allowed)
	header, _, _, err = parseDNSQuestions(overloaded)
	require.NoError(t, err)
	assert.Equal(t, dnsmessage.RCodeServerFailure, header.RCode)
	assert.Equal(t, int32(3), upstreamCalls.Load())
}

func makeDNSQuery(t *testing.T, name string) []byte {
	t.Helper()
	dnsName, err := dnsmessage.NewName(name)
	require.NoError(t, err)
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	payload, err := message.Pack()
	require.NoError(t, err)
	return payload
}

func exchangeTestDNSUDP(t *testing.T, payload []byte) []byte {
	t.Helper()
	connection, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")},
		&net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 53})
	require.NoError(t, err)
	defer connection.Close()
	require.NoError(t, connection.SetDeadline(time.Now().Add(time.Second)))
	_, err = connection.Write(payload)
	require.NoError(t, err)
	response := make([]byte, 65535)
	n, err := connection.Read(response)
	require.NoError(t, err)
	return response[:n]
}

func serveTestDNSUDP(connection *net.UDPConn, calls *atomic.Int32) {
	buffer := make([]byte, 65535)
	for {
		n, source, err := connection.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		calls.Add(1)
		response := append([]byte(nil), buffer[:n]...)
		response[2] |= 0x80
		_, _ = connection.WriteToUDP(response, source)
	}
}

func serveTestDNSTCP(listener net.Listener, calls *atomic.Int32) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			reader := bufio.NewReader(connection)
			request, err := readDNSFrame(reader)
			if err != nil {
				return
			}
			calls.Add(1)
			request[2] |= 0x80
			_ = writeDNSFrame(connection, request)
		}()
	}
}

func makeTCPPacket(source, destination net.IP, sourcePort, destinationPort uint16) []byte {
	return makeTCPPacketWithFlags(source, destination, sourcePort, destinationPort, 0)
}

func makeTCPPacketWithFlags(source, destination net.IP, sourcePort, destinationPort uint16, flags byte) []byte {
	packet := makeIPv4Packet(source, destination, 6, 20)
	binary.BigEndian.PutUint16(packet[34:36], sourcePort)
	binary.BigEndian.PutUint16(packet[36:38], destinationPort)
	packet[46] = 0x50 // TCP data offset.
	packet[47] = flags
	return packet
}

// The first fragment carries 20 bytes of TCP header and four data bytes.
// The next fragment starts at offset 3 (in units of eight bytes), with no ports.
func tcpFragments(packet []byte) ([]byte, []byte) {
	first := append(packet, 0, 0, 0, 0)
	binary.BigEndian.PutUint16(first[16:18], 44)
	binary.BigEndian.PutUint16(first[20:22], 0x2000)
	tail := makeIPv4Packet(net.IP(packet[26:30]), net.IP(packet[30:34]), 6, 8)
	binary.BigEndian.PutUint16(tail[20:22], 3)
	return first, tail
}

func makeUDPFragment(source, destination net.IP, sourcePort, destinationPort, id, offset uint16, more bool) []byte {
	packet := makeUDPPacket(source, destination, sourcePort, destinationPort)
	binary.BigEndian.PutUint16(packet[18:20], id)
	fragment := offset & 0x1fff
	if more {
		fragment |= 0x2000
	}
	binary.BigEndian.PutUint16(packet[20:22], fragment)
	return packet
}

func makeUDPPacket(source, destination net.IP, sourcePort, destinationPort uint16) []byte {
	packet := makeIPv4Packet(source, destination, 17, 8)
	binary.BigEndian.PutUint16(packet[34:36], sourcePort)
	binary.BigEndian.PutUint16(packet[36:38], destinationPort)
	binary.BigEndian.PutUint16(packet[38:40], 8)
	return packet
}

func makeIPv4Packet(source, destination net.IP, protocol uint8, transportSize int) []byte {
	packet := make([]byte, 14+20+transportSize)
	binary.BigEndian.PutUint16(packet[12:14], 0x0800)
	packet[14] = 0x45
	binary.BigEndian.PutUint16(packet[16:18], uint16(20+transportSize))
	packet[22] = 64
	packet[23] = protocol
	copy(packet[26:30], source.To4())
	copy(packet[30:34], destination.To4())
	return packet
}

func makeIPv6Packet(nextHeader uint8) []byte {
	packet := make([]byte, 14+40)
	binary.BigEndian.PutUint16(packet[12:14], 0x86dd)
	packet[14] = 0x60
	packet[20] = nextHeader
	packet[21] = 64
	return packet
}

func makeICMPError(source, destination net.IP, kind, code byte, quoted []byte) []byte {
	const quotedSize = 20 + 8
	packet := makeIPv4Packet(source, destination, 1, 8+quotedSize)
	packet[34] = kind
	packet[35] = code
	copy(packet[42:], quoted[14:14+quotedSize])
	return packet
}
