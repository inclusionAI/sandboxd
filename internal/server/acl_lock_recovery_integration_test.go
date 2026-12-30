//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager/networkacl"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type aclRecordGate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *aclRecordGate) unblock() { g.once.Do(func() { close(g.release) }) }

func (g *aclRecordGate) wait(t *testing.T) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("ACL operation did not reach its durable write")
	}
}

type blockedACLRecords struct {
	*store.BboltStoreImp
	mu    sync.Mutex
	gates map[string]*aclRecordGate
}

func (s *blockedACLRecords) block(t *testing.T, id string) *aclRecordGate {
	t.Helper()
	g := &aclRecordGate{entered: make(chan struct{}), release: make(chan struct{})}
	s.mu.Lock()
	s.gates[id] = g
	s.mu.Unlock()
	t.Cleanup(g.unblock)
	return g
}

func (s *blockedACLRecords) StoreRecords(bucket string, records map[string][]byte) error {
	// Pause only the next per-endpoint write, outside the bbolt transaction.
	// These fixtures retain multiple records during recovery, so whole-table
	// commits bypass the operation gates.
	if bucket == "networkACLEntries.v1" && len(records) == 1 {
		for id := range records {
			s.mu.Lock()
			g := s.gates[id]
			delete(s.gates, id)
			s.mu.Unlock()
			if g != nil {
				close(g.entered)
				<-g.release
			}
		}
	}
	return s.BboltStoreImp.StoreRecords(bucket, records)
}

func newACLLockFixture(t *testing.T, backend string) (*aclStartFixture, *blockedACLRecords) {
	t.Helper()
	var records *blockedACLRecords
	f := newACLStartFixtureWithStore(t, backend, func(db *store.BboltStoreImp) store.DbStore {
		records = &blockedACLRecords{BboltStoreImp: db, gates: make(map[string]*aclRecordGate)}
		return records
	})
	return f, records
}

func startPublishedACLSandbox(t *testing.T, f *aclStartFixture, id string) {
	t.Helper()
	call, done := f.start(t, id, config.RuntimeNameKata)
	call.finish <- nil
	require.NoError(t, <-done)
}

func runACLOperation(f *aclStartFixture, id, operation string) <-chan error {
	done := make(chan error, 1)
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		if operation == "remove" {
			done <- f.service.deleteSandbox(f.ctx, id)
			return
		}
		_, err := f.service.SetNetworkPolicy(f.ctx, &runtime.SetNetworkPolicyRequest{SandboxID: id})
		done <- err
	}()
	return done
}

func TestIntegrationACLRecoveryManagerDeadline(t *testing.T) {
	for _, backend := range []string{config.NatBackendIptables, config.NatBackendBpfnat} {
		t.Run(backend, func(t *testing.T) {
			f, records := newACLLockFixture(t, backend)
			const healthy = "sbox-lock-healthy"
			const registering = "sbox-lock-registering"
			startPublishedACLSandbox(t, f, healthy)
			g := records.block(t, registering)
			started := f.launch(t, registering, config.RuntimeNameKata)
			g.wait(t) // Register holds the manager's lifecycle read lock here.
			_, err := f.service.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, 50*time.Millisecond)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			updated := runACLOperation(f, healthy, "policy")
			select {
			case err := <-updated:
				require.NoError(t, err)
			case <-time.After(2 * time.Second):
				t.Fatal("expired recovery still blocked a healthy policy update behind the in-flight registration")
			}
			require.True(t, f.service.runscACLRecoveryPending.Load())
			require.Empty(t, f.restored, "expired lock wait must not reconcile ACL state")
			g.unblock()
			select {
			case call := <-f.handler.started:
				require.Equal(t, registering, call.config.ID)
				call.finish <- nil
			case <-time.After(5 * time.Second):
				t.Fatal("registration did not continue")
			}
			require.NoError(t, <-started)
			_, err = f.service.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, time.Second)
			require.NoError(t, err)
			require.False(t, f.service.runscACLRecoveryPending.Load())
		})
	}
}

func TestIntegrationACLRecoveryDuringPolicyAndRemoval(t *testing.T) {
	for _, backend := range []string{config.NatBackendIptables, config.NatBackendBpfnat} {
		for _, operation := range []string{"policy", "remove"} {
			t.Run(backend+"/"+operation, func(t *testing.T) {
				f, records := newACLLockFixture(t, backend)
				ids := []string{"sbox-lock-a", "sbox-lock-b", "sbox-lock-c"}
				for _, id := range ids {
					startPublishedACLSandbox(t, f, id)
				}
				// Keep recovery's whole-table write distinct from C's per-entry
				// write even after A and B have been completely removed.
				startPublishedACLSandbox(t, f, "sbox-lock-retained")
				first := records.block(t, ids[0])
				second := records.block(t, ids[1])
				later := records.block(t, ids[2])
				a := runACLOperation(f, ids[0], operation)
				first.wait(t)
				b := runACLOperation(f, ids[1], operation)
				second.wait(t)
				recovered := make(chan error, 1)
				f.wg.Add(1)
				go func() {
					defer f.wg.Done()
					_, err := f.service.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, 5*time.Second)
					recovered <- err
				}()
				// Both older operations still hold readers, so a failed probe proves
				// recovery has queued ahead of later readers, not acquired the lock.
				require.Eventually(t, func() bool {
					if f.service.aclRecoveryMu.TryRLock() {
						f.service.aclRecoveryMu.RUnlock()
						return false
					}
					return true
				}, 500*time.Millisecond, time.Millisecond, "recovery must queue ahead of new ACL operations")
				c := runACLOperation(f, ids[2], operation)
				first.unblock()
				require.NoError(t, <-a)
				select {
				case <-later.entered:
					t.Fatal("later ACL operation passed recovery while an older operation was still running")
				default:
				}
				second.unblock()
				require.NoError(t, <-b)
				require.NoError(t, <-recovered)
				later.wait(t)
				require.False(t, f.service.runscACLRecoveryPending.Load(), "recovery must precede the later operation")
				later.unblock()
				require.NoError(t, <-c)
			})
		}
	}
}

func TestIntegrationACLRecoveryRejectsProxyOnKata(t *testing.T) {
	f := newACLStartFixture(t, config.NatBackendBpfnat)
	const id = "sbox-kata-proxy"
	startPublishedACLSandbox(t, f, id)
	_, err := f.service.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, time.Second)
	require.NoError(t, err)
	// A valid V2 extension must not enroll a running Kata sandbox in selective delivery.
	proxy := aclProxyPolicy()
	_, err = f.service.SetNetworkPolicy(f.ctx, &runtime.SetNetworkPolicyRequest{SandboxID: id, NetworkPolicy: proxy})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Contains(t, err.Error(), "unsupported runtime")
	// The original unconditional replacement API remains available.
	response, err := f.service.SetNetworkPolicy(f.ctx, &runtime.SetNetworkPolicyRequest{SandboxID: id})
	require.NoError(t, err)
	require.Equal(t, &runtime.SetNetworkPolicyResponse{}, response)
}

func aclProxyPolicy() *runtime.NetworkPolicy {
	deny := runtime.NetworkPolicyAction_NETWORK_POLICY_ACTION_DENY
	return &runtime.NetworkPolicy{SchemaVersion: 2, Traffic: &runtime.TrafficPolicy{
		IngressDefaultAction: deny, EgressDefaultAction: deny,
		Rules: []*runtime.TrafficRule{{
			Action:    runtime.NetworkPolicyAction_NETWORK_POLICY_ACTION_ALLOW,
			Direction: runtime.NetworkDirection_NETWORK_DIRECTION_EGRESS,
			Protocol:  runtime.NetworkProtocol_NETWORK_PROTOCOL_TCP,
			Peer:      &runtime.NetworkEndpoint{Cidr: "192.0.2.1", PortRange: &runtime.PortRange{First: 443, Last: 443}},
			Delivery:  runtime.TrafficDelivery_PROXY.Enum(),
		}},
	}}

}

func TestIntegrationACLRecoverySelectiveAdmission(t *testing.T) {
	f := newACLStartFixture(t, config.NatBackendIptables)
	f.policy = aclProxyPolicy()
	s := f.service
	t.Run("runsc pending", func(t *testing.T) {
		require.Equal(t, codes.Unavailable, status.Code(<-f.launch(t, "sbox-pending-runsc", config.RuntimeNameRunsc)))
	})
	t.Run("runc unavailable", func(t *testing.T) {
		err := <-f.launch(t, "sbox-cold-runc", config.RuntimeNameRunc)
		require.Equal(t, codes.FailedPrecondition, status.Code(err))
		require.ErrorContains(t, err, "listener")
	})
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) { sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1) }); err != nil {
			return err
		}
		return sockErr
	}}
	ln, err := lc.Listen(f.ctx, "tcp4", "0.0.0.0:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	require.NoError(t, s.aclMgr.Close())
	mgr, err := networkacl.New(networkacl.Config{Backend: config.NatBackendIptables, BridgeIP: s.interfaceMgr.BridgeIp, BridgeName: networkmanager.BridgeName, Store: f.db, SelectiveEgressPort: uint16(ln.Addr().(*net.TCPAddr).Port)})
	require.NoError(t, err)
	s.aclMgr = mgr
	list, err := s.ListAvailableRuntimes(f.ctx, &runtime.ListAvailableRuntimesRequest{})
	require.NoError(t, err)
	ready := map[string]bool{}
	for _, info := range list.Runtimes {
		ready[info.RuntimeClass] = info.SelectiveEgressV1
	}
	require.True(t, ready[config.RuntimeNameRunc])
	require.False(t, ready[config.RuntimeNameRunsc])
	require.False(t, ready[config.RuntimeNameKata])
	const id = "sbox-selective-runc"
	call, done := f.start(t, id, config.RuntimeNameRunc)
	call.finish <- nil
	require.NoError(t, <-done)
	update := func(policy *runtime.NetworkPolicy) error {
		_, err := s.SetNetworkPolicy(f.ctx, &runtime.SetNetworkPolicyRequest{SandboxID: id, NetworkPolicy: policy})
		return err
	}
	require.NoError(t, update(nil))
	require.NoError(t, update(f.policy))
	require.NoError(t, ln.Close())
	require.Eventually(t, func() bool { return !s.aclMgr.SelectiveReady() }, 10*time.Second, 100*time.Millisecond)
	require.NoError(t, update(nil))
	name := filepath.Join(s.config.RootDir, "containers", id, "sandbox-files", "resolv.conf")
	before, err := os.ReadFile(name)
	require.NoError(t, err)
	err = update(f.policy)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.ErrorContains(t, err, "listener")
	after, err := os.ReadFile(name)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestIntegrationACLRecoveryRuncClearWriteFailure(t *testing.T) {
	for _, backend := range []string{config.NatBackendIptables, config.NatBackendBpfnat} {
		t.Run(backend, func(t *testing.T) {
			f := newACLStartFixture(t, backend)
			s := f.service
			const id = "sbox-clear"
			call, done := f.start(t, id, config.RuntimeNameRunc)
			call.finish <- nil
			require.NoError(t, <-done)
			name := filepath.Join(s.config.RootDir, "containers", id, "sandbox-files", "resolv.conf")
			managed, err := os.ReadFile(name)
			require.NoError(t, err)
			gateway := s.interfaceMgr.BridgeIp.String()
			ping := func() bool {
				return exec.Command("ip", "netns", "exec", "runc-"+id, "ping", "-c1", "-W1", gateway).Run() == nil
			}
			require.False(t, ping())
			clear := func() error {
				_, err := s.SetNetworkPolicy(f.ctx, &runtime.SetNetworkPolicyRequest{SandboxID: id})
				return err
			}
			// A sealed file opens for writing but fails the actual write after policy removal.
			fd, err := unix.MemfdCreate("resolver", unix.MFD_ALLOW_SEALING)
			require.NoError(t, err)
			defer unix.Close(fd)
			_, err = unix.Write(fd, managed)
			require.NoError(t, err)
			_, err = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_WRITE)
			require.NoError(t, err)
			require.NoError(t, os.Rename(name, name+".saved"))
			require.NoError(t, os.Symlink(fmt.Sprintf("/proc/self/fd/%d", fd), name))
			err = clear()
			after, readErr := os.ReadFile(name)
			require.NoError(t, readErr)
			require.Equal(t, managed, after)
			require.NoError(t, os.Rename(name+".saved", name))
			assert.Equal(t, codes.Internal, status.Code(err))
			assert.ErrorContains(t, err, "restore direct DNS")
			assert.True(t, s.aclMgr.HasPolicy(id))
			assert.False(t, ping(), "default deny must still be enforced")
			require.NoError(t, s.aclMgr.Close())
			s.aclMgr, err = networkacl.New(networkacl.Config{Backend: backend, BridgeIP: s.interfaceMgr.BridgeIp, Store: f.db, DisableProxy: true})
			require.NoError(t, err)
			assert.True(t, s.aclMgr.HasPolicy(id), "persisted policy")
			binding, err := s.aclBinding(id)
			require.NoError(t, err)
			require.NoError(t, s.aclMgr.Restore(map[string]networkacl.Binding{id: binding}))
			require.NoError(t, clear())
			require.False(t, s.aclMgr.HasPolicy(id))
			direct, err := os.ReadFile(name)
			require.NoError(t, err)
			require.NotEqual(t, managed, direct)
			require.True(t, ping())
		})
	}
}
