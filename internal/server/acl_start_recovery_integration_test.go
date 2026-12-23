//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager/networkacl"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/dns/dnsmessage"
	"google.golang.org/protobuf/proto"
)

type aclStartCall struct {
	config svc.StartConfig
	finish chan error
}

func TestIntegrationACLRecoveryAfterInterfaceStartupAbort(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "leases.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	open := func() *networkmanager.InterfaceManager {
		m, err := networkmanager.NewInterfaceManager(db, "10.251.0.1/16", 1, 1, config.NatBackendIptables)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, m.ShutDown()) })
		return m
	}
	index := func(name string) int {
		iface, err := net.InterfaceByName(name)
		require.NoError(t, err)
		return iface.Index
	}
	first := open()
	lease, err := first.Allocate()
	require.NoError(t, err)
	resource, err := networkmanager.NewNetResource(lease)
	require.NoError(t, err)
	tap, bridge := index(resource.Interface.Name), index(networkmanager.BridgeName)
	require.NoError(t, first.AbortStartup())
	// Recover the active lease, then fail after interface initialization.
	failed := open()
	require.NoError(t, failed.AbortStartup())
	retry := open()
	require.Equal(t, tap, index(resource.Interface.Name))
	require.Equal(t, bridge, index(networkmanager.BridgeName))
	_, err = retry.Allocate()
	require.Error(t, err, "the only TAP must still be leased")
	require.NoError(t, retry.Recycle(lease))
	_, err = retry.Allocate()
	require.NoError(t, err)
}

type aclStartHandler struct {
	*svc.FakeRuntimeHandler
	root          string
	started       chan aclStartCall
	deleteEntered chan struct{}
	deleteRelease chan struct{}
}

// These sandboxes stay live throughout policy updates. Forced deletion or
// fixture shutdown cancels the monitor's wait.
func (h *aclStartHandler) Wait(ctx context.Context, _ string) (svc.Exit, error) {
	<-ctx.Done()
	return svc.Exit{}, ctx.Err()
}

func (h *aclStartHandler) Delete(ctx context.Context, id string) error {
	if h.deleteEntered != nil {
		close(h.deleteEntered)
		select {
		case <-h.deleteRelease:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return h.FakeRuntimeHandler.Delete(ctx, id)
}

func (h *aclStartHandler) Start(ctx context.Context, cfg svc.StartConfig) error {
	root := filepath.Join(h.root, "containers", cfg.ID)
	if err := os.MkdirAll(root, 0755); err != nil {
		return err
	}
	spec, err := json.Marshal(map[string]any{"linux": map[string]any{"cgroupsPath": ""}, "annotations": cfg.Annotations})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, config.SandboxSpecFile), spec, 0600); err != nil {
		return err
	}
	call := aclStartCall{config: cfg, finish: make(chan error, 1)}
	h.started <- call
	select {
	case err := <-call.finish:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

type aclStartFixture struct {
	service  *sandboxService
	handler  *aclStartHandler
	db       *store.BboltStoreImp
	ctx      context.Context
	wg       sync.WaitGroup
	restored chan map[string]bool
}

func newACLStartFixture(t *testing.T, backend string) *aclStartFixture {
	t.Helper()
	return newACLStartFixtureWithStore(t, backend, func(db *store.BboltStoreImp) store.DbStore { return db })
}

func newACLStartFixtureWithStore(t *testing.T, backend string, wrap func(*store.BboltStoreImp) store.DbStore) *aclStartFixture {
	t.Helper()
	// The runtime handlers are controlled test doubles. Keep real interface,
	// ACL and metadata operations, without creating host cgroups for fake VMs.
	for _, name := range []string{config.RuntimeNameKata, config.RuntimeNameFirecracker} {
		original := config.RuntimeResources[name]
		config.RuntimeResources[name] = []string{config.ResourceNameInterface}
		t.Cleanup(func() { config.RuntimeResources[name] = original })
	}
	runsc := &aclRecoveryHandler{FakeRuntimeHandler: svc.NewFakeRuntimeHandler(), err: errors.New("inventory unavailable")}
	handler := &aclStartHandler{FakeRuntimeHandler: svc.NewFakeRuntimeHandler(), started: make(chan aclStartCall, 16)}
	s := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunsc: runsc, config.RuntimeNameKata: handler, config.RuntimeNameFirecracker: handler})
	t.Cleanup(s.sandboxManager.Stop)
	handler.root = s.config.RootDir
	s.config.EnableNetworkACL = true
	db, err := store.Open(filepath.Join(t.TempDir(), "acl.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	iface, err := networkmanager.NewInterfaceManager(db, "10.251.0.1/16", 16, 0, config.NatBackendIptables)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, iface.ShutDown()) })
	s.interfaceMgr = iface
	s.networkMgr = newNetworkManager(iface, config.NatBackendIptables, false)
	s.aclMgr, err = networkacl.New(networkacl.Config{Backend: backend, BridgeIP: iface.BridgeIp, Store: wrap(db), DisableProxy: true})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.aclMgr.Close()) })
	ctx, cancel := context.WithCancel(context.Background())
	f := &aclStartFixture{service: s, handler: handler, db: db, ctx: ctx, restored: make(chan map[string]bool, 16)}
	t.Cleanup(func() {
		cancel()
		f.wg.Wait()
		for _, current := range s.sandboxManager.List() {
			require.NoError(t, s.deleteSandbox(context.Background(), current.Metadata.ID))
		}
	})
	_, err = s.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, time.Second)
	require.Error(t, err)
	require.NoError(t, s.restoreACLState(func(ctx context.Context, active map[string]networkacl.Binding, retained map[string]bool) error {
		if err := s.aclMgr.RestoreRetainingContext(ctx, active, retained); err != nil {
			return err
		}
		f.restored <- retained
		return nil
	}, s.aclMgr.OwnerIDs()))
	<-f.restored // Initial quarantine; subsequent calls are recovery attempts.
	require.True(t, s.runscACLRecoveryPending.Load())
	runsc.err = nil
	return f
}

func (f *aclStartFixture) launch(t *testing.T, id, runtimeName string) <-chan error {
	t.Helper()
	request := &runtime.StartRequest{
		SandboxID: id, Runtime: runtimeName,
		Rootfs:        &runtime.RootfsConfig{Type: runtime.RootfsSrcType_LOCAL, Source: &runtime.RootfsConfig_Path{Path: t.TempDir()}},
		NetworkPolicy: &runtime.NetworkPolicy{Traffic: &runtime.TrafficPolicy{DefaultAction: runtime.NetworkPolicyAction_NETWORK_POLICY_ACTION_DENY}},
	}
	done := make(chan error, 1)
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		_, err := f.service.Start(f.ctx, request)
		done <- err
	}()
	return done
}

func (f *aclStartFixture) start(t *testing.T, id, runtimeName string) (aclStartCall, <-chan error) {
	t.Helper()
	done := f.launch(t, id, runtimeName)
	select {
	case call := <-f.handler.started:
		require.Equal(t, id, call.config.ID)
		return call, done
	case err := <-done:
		t.Fatalf("Start failed before reaching runtime: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("Start did not reach runtime")
	}
	return aclStartCall{}, nil
}

func TestIntegrationACLRecoveryDuringOverlappingStarts(t *testing.T) {
	for _, backend := range []string{config.NatBackendIptables, config.NatBackendBpfnat} {
		t.Run(backend, func(t *testing.T) {
			f := newACLStartFixture(t, backend)
			call, done := f.start(t, "sbox-start-0", config.RuntimeNameKata)
			before, err := f.db.LoadRecords("networkACLEntries.v1")
			require.NoError(t, err)
			recovered := make(chan error, 1)
			go func() {
				_, err := f.service.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, 3*time.Second)
				recovered <- err
			}()
			// Each next start reaches its runtime before its predecessor finishes.
			// There is no interval without an in-flight startup during recovery.
			for i := 1; i <= 4; i++ {
				name := config.RuntimeNameKata
				if i%2 != 0 {
					name = config.RuntimeNameFirecracker
				}
				next, nextDone := f.start(t, fmt.Sprintf("sbox-start-%d", i), name)
				call.finish <- nil
				require.NoError(t, <-done)
				call, done = next, nextDone
			}
			require.NoError(t, <-recovered, "recovery must complete while healthy runtime startup is still in flight")
			require.False(t, f.service.runscACLRecoveryPending.Load())
			require.NoError(t, f.service.checkRuntimeAdmission(config.RuntimeNameRunsc))
			after, err := f.db.LoadRecords("networkACLEntries.v1")
			require.NoError(t, err)
			require.Len(t, after, 5, "recovery must preserve unpublished owners")
			require.Equal(t, before["sbox-start-0"], after["sbox-start-0"], "healthy policy incarnation and generation must be preserved")
			require.Len(t, f.service.aclMgr.OwnerIDs(), 5)
			_, err = f.service.sandboxManager.Get(call.config.ID)
			require.Error(t, err, "last runtime has not published metadata yet")
			call.finish <- nil
			require.NoError(t, <-done)
			for _, current := range f.service.sandboxManager.List() {
				require.NoError(t, f.service.deleteSandbox(context.Background(), current.Metadata.ID))
			}
			<-f.restored
			f.service.runscACLRecoveryPending.Store(true)
			_, err = f.service.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, time.Second)
			require.NoError(t, err)
			require.Empty(t, <-f.restored, "published and deleted starts must not leave retained owners")
		})
	}
}

func TestIntegrationACLRecoveryAfterFailedStart(t *testing.T) {
	for _, stage := range []string{"runtime", "metadata"} {
		t.Run(stage, func(t *testing.T) {
			f := newACLStartFixture(t, config.NatBackendIptables)
			const id = "sbox-start-failed"
			call, done := f.start(t, id, config.RuntimeNameKata)
			_, err := f.service.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, time.Second)
			require.NoError(t, err)
			require.True(t, (<-f.restored)[id], "recovery must retain the unpublished owner")
			if stage == "metadata" {
				// Force metadata publication to fail after the runtime has started.
				require.NoError(t, os.Mkdir(filepath.Join(f.service.config.RootDir, "containers", id, config.SandboxMetaFile), 0700))
				f.handler.deleteEntered = make(chan struct{})
				f.handler.deleteRelease = make(chan struct{})
				var releaseOnce sync.Once
				release := func() { releaseOnce.Do(func() { close(f.handler.deleteRelease) }) }
				t.Cleanup(release)
				call.finish <- nil
				select {
				case <-f.handler.deleteEntered:
				case <-time.After(time.Second):
					t.Fatal("failed publication did not roll back the runtime")
				}
				f.service.runscACLRecoveryPending.Store(true)
				_, err = f.service.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, time.Second)
				require.NoError(t, err, "slow rollback must not block recovery")
				require.True(t, (<-f.restored)[id], "rollback must retain its owner until cleanup finishes")
				release()
			} else {
				call.finish <- errors.New("injected runtime startup failure")
			}
			require.Error(t, <-done)
			f.handler.deleteEntered = nil
			require.Empty(t, f.service.aclMgr.OwnerIDs())
			f.service.runscACLRecoveryPending.Store(true)
			_, err = f.service.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, time.Second)
			require.NoError(t, err)
			require.Empty(t, <-f.restored, "rollback must release its retained owner")
			// The same ID can be used again once the failed attempt has retired.
			call, done = f.start(t, id, config.RuntimeNameKata)
			call.finish <- nil
			require.NoError(t, <-done)
		})
	}
}

func startTestDNSUpstream(t *testing.T, addr string) {
	t.Helper()
	udpAddr, err := net.ResolveUDPAddr("udp4", addr)
	require.NoError(t, err)
	conn, err := net.ListenUDP("udp4", udpAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var parser dnsmessage.Parser
			hdr, err := parser.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := parser.Question()
			if err != nil {
				continue
			}
			reply := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 hdr.ID,
					Response:           true,
					Authoritative:      true,
					RecursionDesired:   hdr.RecursionDesired,
					RecursionAvailable: true,
					RCode:              dnsmessage.RCodeSuccess,
				},
				Questions: []dnsmessage.Question{q},
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
				}},
			}
			packed, err := reply.Pack()
			if err == nil {
				_, _ = conn.WriteToUDP(packed, remote)
			}
		}
	}()
}

func queryManagedDNS(t *testing.T, sourceIP, bridgeIP net.IP, domain string) dnsmessage.RCode {
	t.Helper()
	conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: sourceIP.To4(), Port: 0}, &net.UDPAddr{IP: bridgeIP.To4(), Port: 53})
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	name, err := dnsmessage.NewName(domain)
	require.NoError(t, err)
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	raw, err := msg.Pack()
	require.NoError(t, err)
	_, err = conn.Write(raw)
	require.NoError(t, err)
	resp := make([]byte, 2048)
	n, err := conn.Read(resp)
	require.NoError(t, err)
	var parser dnsmessage.Parser
	hdr, err := parser.Start(resp[:n])
	require.NoError(t, err)
	return hdr.RCode
}

func TestIntegrationLegacyConflictDNSRecoveryAndReuse(t *testing.T) {
	// Ensure lo is up and run a local upstream DNS server inside the test netns.
	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(lo))
	startTestDNSUpstream(t, "127.0.0.53:53")
	resolvPath := filepath.Join(t.TempDir(), "resolv.conf")
	require.NoError(t, os.WriteFile(resolvPath, []byte("nameserver 127.0.0.53\n"), 0600))

	rootDir := t.TempDir()
	containersDir := filepath.Join(rootDir, "containers")
	require.NoError(t, os.MkdirAll(containersDir, 0755))
	dbPath := filepath.Join(t.TempDir(), "state.db")

	db, err := store.Open(dbPath)
	require.NoError(t, err)
	ifaceMgr, err := networkmanager.NewInterfaceManager(db, "10.252.0.1/16", 2, 1, config.NatBackendIptables, containersDir)
	require.NoError(t, err)
	leaseB, err := ifaceMgr.AllocateFor("sbox-b")
	require.NoError(t, err)
	nrB, err := networkmanager.NewNetResource(leaseB)
	require.NoError(t, err)
	tapB, err := net.InterfaceByName(nrB.Interface.Name)
	require.NoError(t, err)

	// Persist ACL policy ONLY for live instance B.
	aclMgr1, err := networkacl.New(networkacl.Config{
		Backend:      config.NatBackendIptables,
		BridgeIP:     ifaceMgr.BridgeIp,
		ResolverPath: resolvPath,
		Store:        db,
	})
	require.NoError(t, err)
	policy, err := networkacl.NormalizePolicy(&runtime.NetworkPolicy{
		Dns: &runtime.DNSPolicy{DefaultAction: runtime.NetworkPolicyAction_NETWORK_POLICY_ACTION_ALLOW},
	})
	require.NoError(t, err)
	require.NoError(t, aclMgr1.Register(networkacl.Binding{
		SandboxID: "sbox-b",
		IP:        nrB.Ip,
		HostVeth:  nrB.Interface.Name,
	}, policy))
	require.NoError(t, aclMgr1.Close())
	require.NoError(t, ifaceMgr.AbortStartup())

	// Convert B's endpoint lease into a legacy (tokenless) duplicate shared by A and B.
	nrLegacy := *nrB
	nrLegacy.OwnerID = ""
	nrLegacy.LeaseID = ""
	legacyKey := nrLegacy.ToString()
	rawItems, err := json.Marshal(map[string][]string{"items": {legacyKey}})
	require.NoError(t, err)
	require.NoError(t, db.StoreRaw(config.BridgeIpBucket, rawItems))
	require.NoError(t, db.Close())

	writeBundle := func(id, resKey string) {
		dir := filepath.Join(containersDir, id)
		require.NoError(t, os.MkdirAll(dir, 0755))
		spec, e := json.Marshal(map[string]any{
			"linux":       map[string]any{"cgroupsPath": ""},
			"annotations": map[string]string{config.ResourceAnnotationKeyPrefix + config.ResourceNameInterface: resKey},
		})
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxSpecFile), spec, 0600))
		metaBytes, e := proto.Marshal(&runtime.SandboxMetadata{ID: id, RuntimeHandler: config.RuntimeNameRunsc})
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxMetaFile), metaBytes, 0600))
	}
	writeBundle("sbox-a", legacyKey)
	writeBundle("sbox-b", legacyKey)

	// Add B's IP on lo so we can send real UDP DNS queries from B's IP to bridgeIP:53.
	bAddr := &netlink.Addr{IPNet: &net.IPNet{IP: nrB.Ip.To4(), Mask: net.CIDRMask(32, 32)}}
	require.NoError(t, netlink.AddrAdd(lo, bAddr))
	t.Cleanup(func() { _ = netlink.AddrDel(lo, bAddr) })

	startService := func(states []*svc.State) (*sandboxService, *store.BboltStoreImp, *networkmanager.InterfaceManager, *aclRecoveryHandler) {
		db, err := store.Open(dbPath)
		require.NoError(t, err)
		im, err := networkmanager.NewInterfaceManager(db, "10.252.0.1/16", 2, 1, config.NatBackendIptables, containersDir)
		require.NoError(t, err)
		am, err := networkacl.New(networkacl.Config{
			Backend:      config.NatBackendIptables,
			BridgeIP:     im.BridgeIp,
			ResolverPath: resolvPath,
			Store:        db,
		})
		require.NoError(t, err)
		rh := &aclRecoveryHandler{FakeRuntimeHandler: svc.NewFakeRuntimeHandler(), states: states}
		s := newTestService(t, map[string]svc.Handler{config.RuntimeNameRunsc: rh})
		s.sandboxManager.Stop()
		s.config.RootDir = rootDir
		s.config.EnableNetworkACL = true
		s.interfaceMgr = im
		s.networkMgr = newNetworkManager(im, config.NatBackendIptables, false)
		s.aclMgr = am
		mgr, err := sandbox.NewManager(rootDir, s.serviceHandler, make(chan bool, 1), nil, 10)
		require.NoError(t, err)
		s.sandboxManager = mgr
		for _, id := range []string{"sbox-a", "sbox-b"} {
			if _, getErr := mgr.Get(id); getErr != nil {
				require.NoError(t, mgr.StoreMetadata(id, &runtime.SandboxMetadata{ID: id, RuntimeHandler: config.RuntimeNameRunsc}))
			}
		}
		_, legacy, err := sandbox.PublishedLeases(containersDir)
		require.NoError(t, err)
		s.networkMgr.legacyOwners = legacy.Owners
		s.bindLegacyConflicts(legacy.Conflicts)
		require.NoError(t, s.restoreACLState(am.RestoreRetainingContext, am.OwnerIDs()))
		return s, db, im, rh
	}

	// 1. Ambiguous case (both A and B live): must keep strict isolation (DNS refused).
	sAmb, dbAmb, imAmb, _ := startService([]*svc.State{
		{ID: "sbox-a", Status: svc.SandboxStatusRunning, InitProcessPid: 101},
		{ID: "sbox-b", Status: svc.SandboxStatusRunning, InitProcessPid: 102},
	})
	require.Equal(t, dnsmessage.RCodeRefused, queryManagedDNS(t, nrB.Ip, imAmb.BridgeIp, "example.com."))
	sAmb.sandboxManager.Stop()
	require.NoError(t, sAmb.aclMgr.Close())
	require.NoError(t, imAmb.AbortStartup())
	require.NoError(t, dbAmb.Close())

	// 2. Provably unique live B (A stopped, B running, only B has persisted ACL):
	// B's managed DNS must work before AND after Delete(A), and TAP remains intact.
	s, db2, im2, _ := startService([]*svc.State{
		{ID: "sbox-a", Status: svc.SandboxStatusExited, InitProcessPid: -1},
		{ID: "sbox-b", Status: svc.SandboxStatusRunning, InitProcessPid: 202},
	})
	defer func() {
		s.sandboxManager.Stop()
		_ = s.aclMgr.Close()
		_ = im2.ShutDown()
		_ = db2.Close()
	}()
	require.Equal(t, dnsmessage.RCodeSuccess, queryManagedDNS(t, nrB.Ip, im2.BridgeIp, "example.com."), "B managed DNS must work before Delete(A)")
	require.NoError(t, s.deleteSandbox(context.Background(), "sbox-a"))
	require.Equal(t, dnsmessage.RCodeSuccess, queryManagedDNS(t, nrB.Ip, im2.BridgeIp, "example.com."), "B managed DNS must continue working after Delete(A)")
	tapAfter, err := net.InterfaceByName(nrB.Interface.Name)
	require.NoError(t, err)
	require.Equal(t, tapB.Index, tapAfter.Index)

	// 3. P2-1: Rebuild same-ID A' with a fresh tokenized LeaseID, delete A',
	// and verify C can register cleanly on A''s released endpoint.
	leaseA2, err := im2.AllocateFor("sbox-a")
	require.NoError(t, err)
	nrA2, err := networkmanager.NewNetResource(leaseA2)
	require.NoError(t, err)
	require.NotEmpty(t, nrA2.LeaseID)
	writeBundle("sbox-a", leaseA2)
	require.NoError(t, s.sandboxManager.StoreMetadata("sbox-a", &runtime.SandboxMetadata{ID: "sbox-a", RuntimeHandler: config.RuntimeNameRunsc}))
	require.NoError(t, s.aclMgr.Register(networkacl.Binding{
		SandboxID: "sbox-a",
		IP:        nrA2.Ip,
		HostVeth:  nrA2.Interface.Name,
	}, policy))
	require.NoError(t, s.deleteSandbox(context.Background(), "sbox-a"))
	require.NotContains(t, s.aclMgr.OwnerIDs(), "sbox-a", "Delete(A') must clean up A''s ACL entry")

	// With max=2 and B holding 1 slot, C must reuse the exact endpoint released by A'.
	leaseC, err := im2.AllocateFor("sbox-c")
	require.NoError(t, err)
	nrC, err := networkmanager.NewNetResource(leaseC)
	require.NoError(t, err)
	require.Equal(t, nrA2.Ip.String(), nrC.Ip.String(), "C must reuse A''s released endpoint")
	require.Equal(t, nrA2.Interface.Name, nrC.Interface.Name)
	require.NoError(t, s.aclMgr.Register(networkacl.Binding{
		SandboxID: "sbox-c",
		IP:        nrC.Ip,
		HostVeth:  nrC.Interface.Name,
	}, policy))
	require.Contains(t, s.aclMgr.OwnerIDs(), "sbox-c")
	require.Equal(t, dnsmessage.RCodeSuccess, queryManagedDNS(t, nrB.Ip, im2.BridgeIp, "example.com."), "B managed DNS must still work after A' delete and C register")
	require.NoError(t, s.aclMgr.Remove("sbox-c"))
	require.NoError(t, im2.Release(leaseC))
}
