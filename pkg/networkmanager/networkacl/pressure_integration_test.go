//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestIntegrationDomainPressure(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	for _, tc := range []struct {
		name string
		free uint32
	}{
		{"answer", 0}, {"policy", 0}, {"policy", 3}, {"restore", 0}, {"restore", 3}, {"restore", 4},
		{"other endpoint", 0}, {"live only", 0}, {"clean rollback", 0},
		{"mixed policy", 0}, {"mixed restore", 0}, {"busy owner", 0}, {"write failure", 0}, {"unswept restore", 0},
		{"mixed unswept restore", 0}, {"mixed unswept policy", 0},
		{"short on restore", 0}, {"short across owners", 0}, {"requester write failure", 0},
		{"TCP partial", 4}, {"TCP restore", 4}, {"TCP changes full", 4},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.name, tc.free), func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "acl.db"))
			require.NoError(t, err)
			defer db.Close()
			spec, err := loadNetworkacl()
			require.NoError(t, err)
			spec.Maps["DOMAIN_V3_MAP"].MaxEntries = 4 + tc.free
			if strings.HasPrefix(tc.name, "TCP ") {
				// One spare slot forces a partial write on the second switch.
				spec.Maps["TCP_DOMAINS"].MaxEntries = 5
				if tc.name == "TCP changes full" {
					spec.Maps["TCP_CHANGES"].MaxEntries = 1
				}
			}
			for _, s := range spec.Maps {
				s.Pinning = ebpf.PinNone
			}
			m := &Manager{
				store: db, entries: make(map[string]persistedEntry), sourceIndex: make(map[string]string),
				steering: &steering{}, disableAttach: true,
			}
			m.steering.healthy.Store(true)
			defer m.objects.close()
			require.NoError(t, spec.LoadAndAssign(&m.objects, nil))
			require.NoError(t, m.loadState())
			policy := func(priority uint32) Policy {
				return Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionAllow, Rules: []TrafficRule{
					{PeerDomain: "api.test", Directions: []uint8{directionEgress}, Protocol: 6, PeerPort: 443, Priority: priority, Action: actionAllow, Proxy: true},
				}}}
			}
			bindings := map[string]Binding{}
			register := func(id, host, ip string) {
				link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: host}}
				require.NoError(t, netlink.LinkAdd(link))
				t.Cleanup(func() { require.NoError(t, netlink.LinkDel(link)) })
				b := Binding{SandboxID: id, HostVeth: host, IP: net.ParseIP(ip)}
				require.NoError(t, m.Register(b, policy(1)))
				bindings[id] = b
			}
			register("a", "pressure0", "10.88.0.2")
			learn := func(id string, ips ...byte) error {
				names := []string{"api.test"}
				auth, ok := m.authorizeDNS(bindings[id].IP, names)
				require.True(t, ok)
				raw := dnsHistoryAnswer(t, names[0], ips...)
				_, err := m.observeDNS(auth, bindings[id].IP, names, names, raw)
				return err
			}
			require.NoError(t, learn("a", 1, 2, 3, 4))
			if strings.HasPrefix(tc.name, "TCP ") {
				count := func(table *ebpf.Map, want int64) {
					t.Helper()
					n, err := walkDomainKeys(t.Context(), table, nil)
					require.NoError(t, err)
					require.Equal(t, want, n)
				}
				require.NoError(t, m.SetPolicy("a", policy(2)))
				count(m.objects.TCPDomains, 4)
				switch tc.name {
				case "TCP changes full":
					// The delta itself is mandatory. A failed switch must
					// leave the previous generation and its masks intact.
					generation := m.entries["a"].Generation
					require.ErrorIs(t, m.SetPolicy("a", policy(3)), unix.E2BIG)
					require.Equal(t, generation, m.entries["a"].Generation)
					count(m.objects.TCPDomains, 4)
					count(m.objects.TCPChanges, 1)
				case "TCP partial":
					require.NoError(t, m.SetPolicy("a", policy(3)))
					count(m.objects.TCPDomains, 0)
					count(m.objects.TCPChanges, 1)
					e := m.entries["a"]
					k := domainPolicyKey{Generation: e.Generation, IfIndex: uint32(e.IfIndex)}
					var d tcpDelta
					require.NoError(t, m.objects.TCPChanges.Lookup(k, &d))
					require.Equal(t, uint32(2), d.Count)
					for _, r := range d.Rules[:d.Count] {
						require.Zero(t, r.Domain)
						require.Equal(t, uint16(443), r.PeerFirst)
						require.Equal(t, uint16(443), r.PeerLast)
					}
					// The fallback applies to one generation only.
					require.NoError(t, m.SetPolicy("a", policy(4)))
					count(m.objects.TCPDomains, 4)
				}
				require.NoError(t, m.Restore(bindings))
				require.NoError(t, m.Remove("a"))
				count(m.objects.TCPDomains, 0)
				count(m.objects.TCPChanges, 0)
				return
			}
			mixed := strings.HasPrefix(tc.name, "mixed ")
			short := strings.HasPrefix(tc.name, "short ")
			writeFailure := strings.HasSuffix(tc.name, "write failure")
			switch {
			case short:
				require.NoError(t, learn("a", 1, 2, 3))
			case strings.Contains(tc.name, "unswept"):
				entry := m.entries["a"]
				for i := range entry.DomainGrants {
					if mixed && entry.DomainGrants[i].IP == "192.0.2.1" {
						continue
					}
					entry.DomainGrants[i].ExpiresAt = 1
				}
				require.NoError(t, m.persistEntry("a", &entry))
			case mixed:
				require.NoError(t, learn("a", 1))
			case tc.name != "live only":
				require.NoError(t, learn("a"))
				require.Len(t, m.entries["a"].DomainGrants, 4)
				for _, g := range m.entries["a"].DomainGrants {
					require.Zero(t, g.ExpiresAt)
				}
			}
			switch tc.name {
			case "clean rollback":
				// Inspect the first failed insert before an outer retry can
				// hide an unnecessary endpoint-wide barrier.
				old := m.entries["a"]
				pending := old
				pending.DomainGrants = append(slices.Clone(old.DomainGrants), persistedDomainGrant{
					Question: "api.test", IP: "192.0.2.5", ExpiresAt: time.Now().Add(time.Minute).UnixNano(),
				})
				require.ErrorIs(t, m.applyDomainGrantsLocked(old, pending), unix.E2BIG)
				var policy policyV3Value
				require.NoError(t, m.objects.Policies.Lookup(uint32(old.IfIndex), &policy))
				require.Zero(t, policy.UpdateBarrier)
				_, staged := m.stagedPeers.Load(uint32(old.IfIndex))
				require.False(t, staged)
			case "answer":
				err = learn("a", 5)
			case "policy", "mixed policy", "mixed unswept policy":
				err = m.SetPolicy("a", policy(2))
			case "restore", "mixed restore", "unswept restore", "mixed unswept restore", "short on restore":
				m.entries = make(map[string]persistedEntry)
				require.NoError(t, m.loadState())
				err = m.Restore(bindings)
			case "other endpoint", "live only", "busy owner", "write failure", "short across owners", "requester write failure":
				register("b", "pressure1", "10.88.0.3")
				if tc.name == "busy owner" {
					op, _, err := m.acquireOperation("a", false)
					require.NoError(t, err)
					defer m.releaseOperation("a", op)
				}
				if writeFailure {
					m.store = rejectPressureStore{db, tc.name == "requester write failure"}
				}
				if short {
					err = learn("b", 5, 6)
				} else {
					err = learn("b", 5)
				}
			}
			var wantEvicted int64
			if short || tc.name == "live only" || tc.name == "busy owner" || writeFailure {
				require.ErrorIs(t, err, unix.E2BIG)
				if writeFailure {
					require.ErrorIs(t, err, unix.EIO)
				}
				require.Empty(t, m.entries["b"].DomainGrants)
				require.Len(t, m.entries["a"].DomainGrants, 4)
			} else {
				require.NoError(t, err)
				switch tc.name {
				case "clean rollback":
					require.Len(t, m.entries["a"].DomainGrants, 4)
				case "mixed policy", "mixed restore", "mixed unswept restore", "mixed unswept policy":
					wantEvicted = 3
					require.Len(t, m.entries["a"].DomainGrants, 1)
					require.Equal(t, "192.0.2.1", m.entries["a"].DomainGrants[0].IP)
				case "answer":
					wantEvicted = 1
					require.Len(t, m.entries["a"].DomainGrants, 4)
					require.Equal(t, "192.0.2.5", m.entries["a"].DomainGrants[0].IP)
				case "other endpoint":
					wantEvicted = 1
					require.Len(t, m.entries["a"].DomainGrants, 3)
					require.Len(t, m.entries["b"].DomainGrants, 1)
				default:
					wantEvicted = int64(4 - tc.free)
					require.Len(t, m.entries["a"].DomainGrants, int(tc.free))
				}
			}
			stats, ok := m.DomainMapSnapshot(context.Background())
			require.True(t, ok)
			require.Equal(t, int64(4+tc.free), stats.MaxEntries)
			require.Equal(t, int64(len(m.entries["a"].DomainGrants)+len(m.entries["b"].DomainGrants)), stats.Entries)
			require.Equal(t, wantEvicted, stats.HistoryEvictions)
			require.Equal(t, tc.free < 4, stats.CapacityFailures > 0)
			require.Zero(t, stats.OtherFailures)
			durable := Manager{store: db, entries: make(map[string]persistedEntry)}
			require.NoError(t, durable.loadState())
			for id, e := range m.entries {
				require.ElementsMatch(t, e.DomainGrants, durable.entries[id].DomainGrants)
				require.Equal(t, e.Generation, durable.entries[id].Generation)
				var active policyV3Value
				require.NoError(t, m.objects.Policies.Lookup(uint32(e.IfIndex), &active))
				require.Equal(t, e.Generation, active.Generation)
				require.Zero(t, active.UpdateBarrier)
				for i := byte(1); i <= 6; i++ {
					ip := net.IPv4(192, 0, 2, i)
					key := domainPolicyKey{Generation: e.Generation, IfIndex: uint32(e.IfIndex), PeerIP: ipv4Value(ip)}
					var v domainPolicyValue
					err := m.objects.DomainPolicies.Lookup(&key, &v)
					found := false
					for _, g := range e.DomainGrants {
						if g.IP == ip.String() {
							found = true
						}
					}
					if !found {
						require.ErrorIs(t, err, ebpf.ErrKeyNotExist)
						continue
					}
					require.NoError(t, err)
					require.Equal(t, uint8(1), v.Rules[0].Proxy)
					require.Equal(t, i == 5 || tc.name == "live only" || mixed || short && i <= 3, v.Rules[0].ExpiresAt > 0)
				}
			}
		})
	}
}

type rejectPressureStore struct {
	*store.BboltStoreImp
	requesterOnly bool
}

func (s rejectPressureStore) StoreRecords(bucket string, records map[string][]byte) error {
	if _, ok := records["b"]; ok || !s.requesterOnly {
		return unix.EIO
	}
	return s.BboltStoreImp.StoreRecords(bucket, records)
}
