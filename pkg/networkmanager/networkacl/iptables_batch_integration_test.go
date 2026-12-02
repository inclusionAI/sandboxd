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
