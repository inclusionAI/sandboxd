//go:build linux && networkacl_integration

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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
)

// A rejected final activation transaction must leave both dispatchers blocked,
// the IPv6 drops installed and the kernel unaware of either generation chain.
func TestIntegrationIPTablesBatchActivationFailure(t *testing.T) {
	b, err := newIPTablesBackend(net.ParseIP("10.88.0.1"))
	require.NoError(t, err)
	require.NotNil(t, b.batch)
	entry := persistedEntry{IP: "10.88.0.213", HostVeth: "aclbatch213", Generation: 1, Policy: Policy{Traffic: &TrafficPolicy{DefaultAction: actionDeny}}}
	ip := net.ParseIP(entry.IP).To4()
	se, si, ge, gi := iptablesChainNames(ip, 1)
	restore := b.batch.v4.restore
	t.Setenv("ACL_TEST_REAL_RESTORE", restore)
	// Append an invalid command to the transaction immediately before COMMIT.
	tmp := t.TempDir()
	b.batch.v4.restore = filepath.Join(tmp, "restore")
	require.NoError(t, os.WriteFile(b.batch.v4.restore, []byte(`#!/bin/sh
awk '/^-N SD-G-/{fault=1} fault && /^COMMIT$/{print "-A missing-acl-chain -j DROP"} {print}' | "$ACL_TEST_REAL_RESTORE" "$@"
`), 0700))
	require.Error(t, b.apply(persistedEntry{}, entry))
	b.batch.v4.restore = restore
	for _, chain := range []string{se, si} {
		ok, err := b.stableIsCanonical(chain, dropBarrierChain)
		require.NoError(t, err)
		require.True(t, ok)
	}
	for _, h := range aclIP6TablesHooks(entry.HostVeth) {
		ok, err := b.ipv6Client.Exists(filterTable, h.chain, h.rule...)
		require.NoError(t, err)
		require.True(t, ok)
	}
	for _, chain := range []string{ge, gi} {
		ok, err := b.client.ChainExists(filterTable, chain)
		require.NoError(t, err)
		require.False(t, ok)
	}
	require.NoError(t, b.cleanup(entry))
	require.NoError(t, b.apply(persistedEntry{}, entry))
	ok, err := b.stableIsCanonical(se, ge)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = b.stableIsCanonical(si, gi)
	require.NoError(t, err)
	require.True(t, ok)
	// Loss of one IPv6 hook between cleanup attempts must remain idempotent.
	h := aclIP6TablesHooks(entry.HostVeth)[0]
	require.NoError(t, b.ipv6Client.Delete(filterTable, h.chain, h.rule...))
	require.NoError(t, b.cleanup(entry))
	require.NoError(t, b.cleanup(entry))
	for _, chain := range []string{se, si, ge, gi} {
		ok, err := b.client.ChainExists(filterTable, chain)
		require.NoError(t, err)
		require.False(t, ok)
	}
}

// Keep the IPv6 fault active when orphan recovery falls back from batch
// teardown to individual rule deletion after the generation has been removed.
type batchIPv6DetachFailure struct {
	iptablesClient
	beforeExists func()
}

func (c batchIPv6DetachFailure) Exists(table, chain string, rulespec ...string) (bool, error) {
	c.beforeExists()
	return c.iptablesClient.Exists(table, chain, rulespec...)
}

func (c batchIPv6DetachFailure) Delete(string, string, ...string) error {
	return errors.New("injected IPv6 detach failure")
}

func TestIntegrationIPTablesBatchCleanupRollback(t *testing.T) {
	for _, name := range []string{"aclbatch214", "aclbatch215"} {
		link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		require.NoError(t, netlink.LinkAdd(link))
		t.Cleanup(func() { _ = netlink.LinkDel(link) })
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	m, err := New(Config{BridgeIP: net.ParseIP("10.88.0.1"), Store: db, Backend: aclBackendIPTables, DisableProxy: true})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	b := m.iptables
	require.NotNil(t, b.batch)
	binding := Binding{SandboxID: "batch-cleanup", IP: net.ParseIP("10.88.0.214"), HostVeth: "aclbatch214"}
	policy := Policy{Traffic: &TrafficPolicy{DefaultAction: actionDeny}}
	require.NoError(t, m.Register(binding, policy))
	entry := m.entries[binding.SandboxID]
	se, si, ge, gi := iptablesChainNames(binding.IP.To4(), entry.Generation)
	v4Hooks := aclIPTablesHooks(binding.IP.To4(), binding.HostVeth, se, si)
	v6Hooks := aclIP6TablesHooks(binding.HostVeth)
	v6Client, restore := b.ipv6Client, b.batch.v6.restore

	assertHooks := func(client iptablesClient, hooks []iptablesHook, want bool) {
		t.Helper()
		for _, hook := range hooks {
			exists, err := client.Exists(filterTable, hook.chain, hook.rule...)
			require.NoError(t, err)
			require.Equal(t, want, exists, "%s %v", hook.chain, hook.rule)
		}
	}
	assertDrop := func() {
		t.Helper()
		for _, chain := range []string{se, si} {
			ok, err := b.stableIsCanonical(chain, dropBarrierChain)
			require.NoError(t, err)
			require.True(t, ok, "%s must remain on DROP", chain)
		}
	}

	// Reject the IPv6 transaction before COMMIT, then pause detach's existence
	// checks so the test can observe the already committed IPv4 removal.
	t.Setenv("ACL_TEST_REAL_IP6_RESTORE", restore)
	b.batch.v6.restore = filepath.Join(t.TempDir(), "ip6tables-restore")
	require.NoError(t, os.WriteFile(b.batch.v6.restore, []byte(`#!/bin/sh
echo 'injected IPv6 batch detach failure' >&2
awk '/^COMMIT$/{print "-A missing-acl-chain -j DROP"} {print}' | "$ACL_TEST_REAL_IP6_RESTORE" "$@"
`), 0700))
	entered, release := make(chan struct{}), make(chan struct{})
	var pauseOnce, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	b.ipv6Client = batchIPv6DetachFailure{iptablesClient: v6Client, beforeExists: func() {
		pauseOnce.Do(func() { close(entered); <-release })
	}}
	removed, finished := make(chan error, 1), make(chan struct{})
	go func() {
		removed <- m.Remove(binding.SandboxID)
		close(finished)
	}()
	replacement := binding
	replacement.SandboxID = "replacement"
	conflicts := []Binding{
		{SandboxID: "same-ip", IP: binding.IP, HostVeth: "aclbatch215"},
		{SandboxID: "same-link", IP: net.ParseIP("10.88.0.215"), HostVeth: binding.HostVeth},
	}
	t.Cleanup(func() {
		unblock()
		<-finished
		b.ipv6Client, b.batch.v6.restore = v6Client, restore
		for _, id := range m.OwnerIDs() {
			require.NoError(t, m.Remove(id))
		}
	})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup did not reach the rejected IPv6 detach")
	}
	assertHooks(b.client, v4Hooks, false)
	assertHooks(v6Client, v6Hooks, true)
	assertDrop()
	for _, conflict := range conflicts {
		require.ErrorIs(t, m.Register(conflict, policy), errord.ErrUnavailable)
	}
	unblock()
	require.ErrorContains(t, <-removed, "injected IPv6 batch detach failure")
	<-finished
	assertHooks(b.client, v4Hooks, true)
	assertHooks(v6Client, v6Hooks, true)
	assertDrop()
	for _, chain := range []string{ge, gi} {
		exists, err := b.client.ChainExists(filterTable, chain)
		require.NoError(t, err)
		require.False(t, exists)
	}

	// Register retries the orphan cleanup. The per-rule fault keeps that retry
	// failing, so neither the IP nor the host link can be reused prematurely.
	for _, conflict := range conflicts {
		require.ErrorContains(t, m.Register(conflict, policy), "injected IPv6 detach failure")
		assertHooks(b.client, v4Hooks, true)
		assertHooks(v6Client, v6Hooks, true)
		assertDrop()
	}
	require.Equal(t, []string{binding.SandboxID}, m.OwnerIDs())
	recovered := &Manager{store: db, entries: make(map[string]persistedEntry)}
	require.NoError(t, recovered.loadState())
	require.Equal(t, []string{binding.SandboxID}, recovered.OwnerIDs())
	require.True(t, recovered.entries[binding.SandboxID].Orphaned)

	b.ipv6Client, b.batch.v6.restore = v6Client, restore
	require.NoError(t, m.Remove(binding.SandboxID))
	require.NoError(t, b.cleanup(entry), "repeated kernel cleanup must be idempotent")
	require.Empty(t, m.OwnerIDs())
	records, err := db.LoadRecords(entryStoreKey)
	require.NoError(t, err)
	require.Empty(t, records)
	for _, chain := range []string{se, si, ge, gi} {
		exists, err := b.client.ChainExists(filterTable, chain)
		require.NoError(t, err)
		require.False(t, exists)
	}
	// Inspect saved rules: iptables-nft cannot test a jump to a deleted chain.
	for _, commands := range []filterCommands{b.batch.v4, b.batch.v6} {
		rules, err := commands.snapshot()
		require.NoError(t, err)
		require.NotContains(t, rules, binding.HostVeth)
		for _, chain := range []string{se, si, ge, gi} {
			require.NotContains(t, rules, chain)
		}
	}
	require.NoError(t, m.Register(replacement, policy), "cleaned endpoint must be reusable")
	require.Equal(t, []string{replacement.SandboxID}, m.OwnerIDs())
}

// Reject guard removal, then exercise both batch and individual repair.
func TestIntegrationIPTablesDNSBatchRecovery(t *testing.T) {
	b, err := newIPTablesBackend(net.ParseIP("10.88.0.1"))
	require.NoError(t, err)
	defer b.close()
	require.NotNil(t, b.batch)
	entry := persistedEntry{
		IP: "10.88.0.214", HostVeth: "aclbatch214", Generation: 1,
		Policy: Policy{SchemaVersion: networkPolicySchemaV2, Traffic: &TrafficPolicy{
			IngressDefaultAction: actionAllow, EgressDefaultAction: actionAllow,
			Rules: []TrafficRule{{
				Action: actionDeny, Directions: []uint8{directionEgress},
				Protocol: 6, PeerDomain: "blocked.example", Priority: 200,
			}},
		}},
	}
	require.NoError(t, b.apply(persistedEntry{}, entry))
	defer b.cleanup(entry)
	ip := net.ParseIP(entry.IP)
	se, si, ge, gi := iptablesChainNames(ip, entry.Generation)
	next := entry
	next.DomainGrants = []persistedDomainGrant{{
		Question: "blocked.example", IP: "192.0.2.10", ExpiresAt: time.Now().Add(time.Minute).UnixNano(),
	}}
	check := func(t *testing.T, chain, target string) {
		t.Helper()
		ok, err := b.stableIsCanonical(chain, target)
		require.NoError(t, err)
		require.True(t, ok, "%s -> %s", chain, target)
	}
	for _, repair := range []string{"batch", "individual"} {
		t.Run(repair, func(t *testing.T) {
			tmp := t.TempDir()
			restore := b.batch.v4.restore
			t.Setenv("ACL_TEST_REAL_RESTORE", restore)
			t.Setenv("ACL_TEST_TRACE", filepath.Join(tmp, "trace"))
			t.Setenv("ACL_TEST_REPAIR", repair)
			b.batch.v4.restore = filepath.Join(tmp, "restore")
			defer func() { b.batch.v4.restore = restore }()
			require.NoError(t, os.WriteFile(b.batch.v4.restore, []byte(`#!/bin/sh
tee -a "$ACL_TEST_TRACE" | awk '
/^-D SD-A-/ || (ENVIRON["ACL_TEST_REPAIR"] == "individual" && /^-A SD-A-.* -j SD-ACL-DROP$/) {
    print "-A missing-acl-chain -j DROP"
}
{print}' | "$ACL_TEST_REAL_RESTORE" "$@"
`), 0700))
			require.Error(t, b.applyDomainGrants(entry, next))
			check(t, se, dropBarrierChain)
			check(t, si, dropBarrierChain)
			require.NoError(t, b.applyDomainGrants(next, entry))
			check(t, se, ge)
			check(t, si, gi)
			trace, err := os.ReadFile(os.Getenv("ACL_TEST_TRACE"))
			require.NoError(t, err)
			// Insert, rejected removal, barrier, repair barrier and activation.
			require.Equal(t, 5, strings.Count(string(trace), "COMMIT\n"))
			require.Equal(t, 6, strings.Count(string(trace), "-I SD-A-"))
			require.Equal(t, 6, strings.Count(string(trace), "-D SD-A-"))
			require.Equal(t, 2, strings.Count(string(trace), "-A "+se+" -j "+dropBarrierChain))
			require.Equal(t, 2, strings.Count(string(trace), "-A "+si+" -j "+dropBarrierChain))
		})
	}
}

func TestIntegrationIPTablesDNSGuardScope(t *testing.T) {
	f := newACLConformanceFixture(t, aclBackendIPTables)
	f.setPolicy(t, trafficPolicy(actionAllow, policyModeStateful))
	topo, b := f.topology, f.manager.iptables
	se, si, _, _ := iptablesChainNames(topo.sandboxIP, 0)
	guard := func(t *testing.T, peer net.IP, field string) {
		t.Helper()
		guards := b.domainPeerGuards(topo.sandboxIP, se, si, map[string]struct{}{peer.String(): {}}, Policy{})
		if field != "" {
			// Isolate the tuple match so a packet address cannot mask a regression.
			guards = slices.DeleteFunc(guards, func(h iptablesHook) bool { return !slices.Contains(h.rule, field) })
			require.Len(t, guards, 2)
		}
		require.NoError(t, b.changePeerGuards(guards, true))
		t.Cleanup(func() { require.NoError(t, b.changePeerGuards(guards, false)) })
	}
	t.Run("self address", func(t *testing.T) {
		guard(t, topo.sandboxIP, "")
		f.assertTCPFromNode(t, topo.sandboxIP, 50090, true)
	})

	// Only the translated endpoint listens on this path.
	rule := []string{"PREROUTING", "-s", topo.sandboxIP.String(), "-d", topo.remoteIP.String(),
		"-p", "tcp", "--dport", "18082", "-j", "DNAT", "--to-destination", topo.remoteAliasIP.String() + ":18080"}
	runACLCommand(t, "iptables", append([]string{"-t", "nat", "-A"}, rule...)...)
	defer runACLCommand(t, "iptables", append([]string{"-t", "nat", "-D"}, rule...)...)
	f.assertTCP(t, topo.remoteIP, 18082, true)
	for field, peer := range map[string]net.IP{"--ctorigdst": topo.remoteIP, "--ctreplsrc": topo.remoteAliasIP} {
		t.Run(field, func(t *testing.T) {
			guard(t, peer, field)
			f.assertTCP(t, topo.remoteIP, 18082, false)
		})
	}
	f.assertTCP(t, topo.remoteIP, 18082, true)
}

type rejectEmergencyDrop struct{ iptablesClient }

func (c rejectEmergencyDrop) Insert(table, chain string, pos int, rule ...string) error {
	if equalStringSlice(rule, []string{"-j", "DROP"}) {
		return errors.New("injected emergency drop failure")
	}
	return c.iptablesClient.Insert(table, chain, pos, rule...)
}

// Exercise the individual command path. Reversing the update uses a real
// conntrack dump, so this regression belongs in the private network suite.
func TestIntegrationIPTablesIndividualGuardRecovery(t *testing.T) {
	for _, fault := range []string{"guard deletion", "both emergency drops"} {
		t.Run(fault, func(t *testing.T) {
			b, client, previous, next := failingDomainUpdate(t, actionAllow)
			se, si, ge, gi := iptablesChainNames(net.ParseIP(previous.IP), previous.Generation)
			out, in := cloneRules(client.chains[ge]), cloneRules(client.chains[gi])
			if fault == "guard deletion" {
				client.failOne = func(op, chain string, rule []string) bool {
					return op == "delete" && chain == ge &&
						equalStringSlice(rule, []string{"-d", previous.DomainGrants[0].IP, "-j", dropBarrierChain})
				}
				require.ErrorContains(t, b.applyDomainGrants(previous, next), "injected iptables failure")
				require.Equal(t, dropBarrierChain, client.target(t, se))
				require.Equal(t, dropBarrierChain, client.target(t, si))
			} else {
				b.client = rejectEmergencyDrop{client}
				require.ErrorContains(t, b.applyDomainGrants(previous, next), "injected emergency drop failure")
				require.Equal(t, ge, client.target(t, se))
				require.Equal(t, gi, client.target(t, si))
				require.NotEqual(t, in, client.chains[gi])
				b.client = client
			}
			require.NotEqual(t, out, client.chains[ge])
			check := func() {
				t.Helper()
				require.Equal(t, ge, client.target(t, se))
				require.Equal(t, gi, client.target(t, si))
				require.Equal(t, out, client.chains[ge])
				require.Equal(t, in, client.chains[gi])
			}
			require.NoError(t, b.applyDomainGrants(next, previous))
			check()
			renewed := previous
			renewed.DomainGrants = append([]persistedDomainGrant(nil), previous.DomainGrants...)
			renewed.DomainGrants[0].ExpiresAt += int64(time.Minute)
			require.NoError(t, b.applyDomainGrants(previous, renewed))
			check()
		})
	}
}
