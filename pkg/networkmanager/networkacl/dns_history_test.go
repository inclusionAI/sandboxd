// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

type countedDNSStore struct {
	*store.BboltStoreImp
	writes int
}

func (s *countedDNSStore) StoreRecords(name string, records map[string][]byte) error {
	s.writes++
	return s.BboltStoreImp.StoreRecords(name, records)
}

func dnsHistoryAnswer(t *testing.T, question string, ips ...byte) []byte {
	t.Helper()
	name := testDNSName(t, question+".")
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	for _, i := range ips {
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, i}},
		})
	}
	raw, err := msg.Pack()
	require.NoError(t, err)
	return raw
}

func TestUnrelatedDNSKeepsHistory(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "dns.db"))
	require.NoError(t, err)
	defer db.Close()
	records := &countedDNSStore{BboltStoreImp: db}
	ip := net.IPv4(10, 88, 0, 2)
	e := persistedEntry{
		IP: ip.String(), Generation: 1, Revision: 1,
		Policy:       Policy{Traffic: &TrafficPolicy{Rules: []TrafficRule{{PeerDomain: "api.test", Proxy: true}}}},
		DomainGrants: []persistedDomainGrant{{IP: "192.0.2.1", Question: "api.test", ExpiresAt: time.Now().Add(time.Minute).UnixNano()}},
	}
	m := &Manager{
		store: records, entries: map[string]persistedEntry{},
		sourceIndex: map[string]string{e.IP: "a"}, iptables: &iptablesBackend{},
	}
	require.NoError(t, m.loadState())
	m.entries["a"] = e
	raw := dnsHistoryAnswer(t, "other.test", 3)
	names := []string{"other.test"}
	auth, ok := m.authorizeDNS(ip, names)
	require.True(t, ok)
	_, err = m.observeDNS(auth, ip, names, names, []byte{1})
	require.Error(t, err)
	response, err := m.observeDNS(auth, ip, names, names, raw)
	require.NoError(t, err)
	require.NotEmpty(t, response)
	require.Equal(t, e.DomainGrants, m.entries["a"].DomainGrants)
	require.Zero(t, records.writes)
	require.Equal(t, e.Revision, m.entries["a"].Revision)
}

func TestTrimHistoryProtectsSharedPeers(t *testing.T) {
	// .1 has a timed rule, .2 has been refreshed via a second name.
	e := persistedEntry{DomainGrants: []persistedDomainGrant{
		{IP: "192.0.2.1"}, {IP: "192.0.2.1", RuleIndex: 1, ExpiresAt: 12},
		{IP: "192.0.2.2", Question: "a", LearnedAt: 1}, {IP: "192.0.2.2", Question: "b", LearnedAt: 8},
		{IP: "192.0.2.3", Question: "c", LearnedAt: 3}, {IP: "192.0.2.3", Question: "d", LearnedAt: 4},
	}}
	original := e
	require.Equal(t, 1, trimHistory(&e, 1, 11))
	require.Equal(t, original.DomainGrants[:4], e.DomainGrants)
	require.Equal(t, 1, trimHistory(&e, 3, 11))
	require.Equal(t, original.DomainGrants[:2], e.DomainGrants)
}
