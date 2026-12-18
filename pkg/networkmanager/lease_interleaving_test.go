// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkmanager

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/util/sets"
)

func TestEveryTAPSnapshotRecoversAcrossTokenHandoff(t *testing.T) {
	m := newTapRecoveryFixture(t, convergedTap(t, 13)).manager
	m.interfaces.Push(activeLeaseWithIfindex(t, 13))
	db := &gatedLeaseStore{DbStore: store.NewStoreImp(filepath.Join(t.TempDir(), "leases.db")), entered: make(chan []byte, 1), proceed: make(chan error, 1)}
	m.db = db
	recoverCommit := func(want string) {
		t.Helper()
		data, err := db.LoadRaw(config.BridgeIpBucket)
		require.NoError(t, err)
		var snapshot storedInterfaceIDs
		require.NoError(t, json.Unmarshal(data, &snapshot))
		require.Equal(t, []string{want}, snapshot.Items)
		restarted := newTapRecoveryFixture(t, convergedTap(t, 13)).manager
		for _, key := range snapshot.Items {
			restarted.usingInterfaces.add(key)
		}
		require.NoError(t, restarted.load(sets.New("10.88.0.5")))
		require.True(t, restarted.usingInterfaces.has(want))
		require.False(t, restarted.idleIp.Has("10.88.0.5"))
	}
	db.proceed <- nil
	a, err := m.AllocateFor("sbox-a")
	require.NoError(t, err)
	<-db.entered
	recoverCommit(a)
	copied, finishCopy := make(chan string, 1), make(chan struct{})
	var once sync.Once
	m.usingInterfaces.copied = func(key string) { once.Do(func() { copied <- key; <-finishCopy }) }
	saved := make(chan error, 1)
	go func() { saved <- m.store() }()
	require.Equal(t, a, <-copied)
	require.False(t, m.usingInterfaces.mu.TryLock(), "copy must exclude mutations")
	started := make(chan struct{})
	handedOut := make(chan string, 1)
	result := make(chan error, 1)
	go func() {
		close(started)
		if err := m.Recycle(a); err != nil {
			result <- err
			return
		}
		b, err := m.AllocateFor("sbox-b")
		handedOut <- b
		result <- err
	}()
	<-started
	close(finishCopy)
	<-db.entered
	// Recycle cannot make A's TAP reusable until its removal commits.
	require.True(t, m.usingInterfaces.has(a))
	require.Zero(t, m.interfaces.Length())
	db.proceed <- nil
	require.NoError(t, <-saved)
	var retiring storedInterfaceIDs
	require.NoError(t, json.Unmarshal(<-db.entered, &retiring))
	require.Empty(t, retiring.Items)
	require.Zero(t, m.interfaces.Length())
	recoverCommit(a)
	db.proceed <- nil
	var candidate storedInterfaceIDs
	require.NoError(t, json.Unmarshal(<-db.entered, &candidate))
	require.Len(t, candidate.Items, 1)
	b := candidate.Items[0]
	require.False(t, m.usingInterfaces.has(b))
	old, err := NewNetResource(a)
	require.NoError(t, err)
	next, err := NewNetResource(b)
	require.NoError(t, err)
	require.Equal(t, old.Ip, next.Ip)
	require.NotEqual(t, old.LeaseID, next.LeaseID)
	require.Equal(t, "sbox-b", next.OwnerID)
	stored, err := db.LoadRaw(config.BridgeIpBucket)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(stored, &retiring))
	require.Empty(t, retiring.Items)
	select {
	case <-handedOut:
		t.Fatal("handoff before B committed")
	default:
	}
	db.proceed <- nil
	require.NoError(t, <-result)
	require.Equal(t, b, <-handedOut)
	recoverCommit(b)
}

func ephemeralKey(ip, token string) string {
	_, peer := util.IpToVeth(ip)
	return (&NetResource{OwnerID: "sbox-retry", LeaseID: token, Lifecycle: InterfaceLifecycleEphemeral,
		NetNSPath: ephemeralNetNSPath("sbox-retry"), Interface: &net.Interface{Name: peer}, Ip: net.ParseIP(ip)}).ToString()
}

func TestEphemeralRecoveryProtectsSameIDSuccessor(t *testing.T) {
	a, b := ephemeralKey("10.88.0.2", "old"), ephemeralKey("10.88.0.3", "new")
	for _, keys := range [][]string{{a, b}, {b, a}, {a}} {
		for _, oci := range []bool{true, false} {
			if len(keys) == 1 && !oci {
				continue
			}
			t.Run(fmt.Sprintf("oldFirst=%t/count=%d/OCI=%t", keys[0] == a, len(keys), oci), func(t *testing.T) {
				root := t.TempDir()
				dir := filepath.Join(root, "sbox-retry")
				require.NoError(t, os.Mkdir(dir, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxMetaFile), nil, 0600))
				if oci {
					spec, err := json.Marshal(map[string]any{"annotations": map[string]string{config.ResourceAnnotationKeyPrefix + config.ResourceNameInterface: b}})
					require.NoError(t, err)
					require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxSpecFile), spec, 0600))
				}
				mountDir := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(mountDir, "runc-sbox-retry"), nil, 0600))
				host, _ := util.IpToVeth("10.88.0.3")
				links := &fakeLinkOperations{link: &netlink.Dummy{}}
				m := &InterfaceManager{IpRange: "10.88.0.1/16", sandboxRoot: root, linkOps: links, idleIp: util.New(""), interfaces: util.New(""),
					listLinks:   func() ([]net.Interface, error) { return []net.Interface{{Name: host}}, nil },
					listNetNS:   func() ([]os.DirEntry, error) { return os.ReadDir(mountDir) },
					deleteNetNS: func(path string) error { t.Fatalf("unmounted B %s", path); return nil },
				}
				for _, key := range keys {
					m.usingInterfaces.add(key)
				}
				require.NoError(t, m.loadLeases(sets.New("10.88.0.2", "10.88.0.3"), keys))
				require.NoError(t, m.Release(a))
				require.False(t, m.usingInterfaces.has(a))
				require.Equal(t, len(keys) == 2, m.usingInterfaces.has(b))
				require.Nil(t, links.deleted)
				require.False(t, m.idleIp.Has("10.88.0.3"))
				require.True(t, m.idleIp.Has("10.88.0.2"))
			})
		}
	}
}

func TestEphemeralDestroyRetryAndSetupOwnership(t *testing.T) {
	const id = "sbox-retry"
	links := &fakeLinkOperations{link: &netlink.Dummy{}}
	mounted := false
	unmounts := 0
	m := &InterfaceManager{db: store.NewMockStore(), linkOps: links, idleIp: util.New(""), interfaces: util.New(""), size: 2,
		setupNetNS: func(id string, r *NetResource) (string, error) {
			if mounted {
				return "", os.ErrExist
			}
			mounted = true
			return ephemeralNetNSPath(id), nil
		},
		deleteNetNS: func(path string) error {
			require.Equal(t, ephemeralNetNSPath(id), path)
			require.True(t, mounted)
			unmounts++
			mounted = false
			return nil
		},
	}
	allocate := func(ip string) (string, error) {
		_, peer := util.IpToVeth(ip)
		_, err := m.reserveEphemeralSlot()
		require.NoError(t, err)
		return m.finishEphemeral(id, &vethCreation{resource: &NetResource{Interface: &net.Interface{Name: peer}, Ip: net.ParseIP(ip)}})
	}
	a, err := allocate("10.88.0.2")
	require.NoError(t, err)
	links.lookupErr = errors.New("transient lookup")
	require.ErrorContains(t, m.Release(a), "transient lookup")
	require.True(t, mounted)
	require.True(t, m.usingInterfaces.has(a))
	require.Empty(t, m.idleIp.List())
	links.lookupErr = nil
	_, err = allocate("10.88.0.3")
	require.ErrorIs(t, err, os.ErrExist)
	require.True(t, mounted)
	require.Zero(t, unmounts)
	require.Equal(t, 1, m.total)
	links.lookupErr = netlink.LinkNotFoundError{}
	require.NoError(t, m.Release(a))
	require.False(t, mounted)
	require.Equal(t, 1, unmounts)
	links.lookupErr = nil
	b, err := allocate(m.idleIp.Pop())
	require.NoError(t, err)
	require.NoError(t, m.Release(a))
	require.True(t, mounted)
	require.True(t, m.usingInterfaces.has(b))
	require.Equal(t, 1, unmounts)
	require.NoError(t, m.Release(b))
	require.Equal(t, 2, unmounts)
}

func TestEphemeralInodeMismatchRetainsLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mount")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	var st unix.Stat_t
	require.NoError(t, unix.Stat(path, &st))
	r, err := NewNetResource(ephemeralKey("10.88.0.2", "old"))
	require.NoError(t, err)
	r.NetNSPath, r.NetNSInode = path, st.Ino
	require.NoError(t, os.Rename(path, path+".old"))
	require.NoError(t, os.WriteFile(path, nil, 0600))
	m := &InterfaceManager{linkOps: &fakeLinkOperations{lookupErr: netlink.LinkNotFoundError{}}, idleIp: util.New(""),
		deleteNetNS: func(string) error { t.Fatal("unmounted replacement"); return nil }}
	m.usingInterfaces.add(r.ToString())
	require.ErrorContains(t, m.Release(r.ToString()), "replaced network namespace")
	require.True(t, m.usingInterfaces.has(r.ToString()))
	require.Empty(t, m.idleIp.List())
}

type blockedDown struct {
	*fakeLinkOperations
	entered, proceed chan struct{}
}

func (o *blockedDown) LinkSetDown(l netlink.Link) error {
	close(o.entered)
	<-o.proceed
	return o.fakeLinkOperations.LinkSetDown(l)
}

func TestEveryTAPOperationRechecksExactToken(t *testing.T) {
	f := newTapRecoveryFixture(t, convergedTap(t, 13))
	m := f.manager
	m.interfaces.Push(activeLeaseWithIfindex(t, 13))
	a, err := m.AllocateFor("sbox-a")
	require.NoError(t, err)
	ops := &blockedDown{f.linkOps, make(chan struct{}), make(chan struct{})}
	m.linkOps = ops
	results := make(chan error, 4)
	go func() { results <- m.Release(a) }()
	<-ops.entered
	for _, op := range []func(string) error{m.Discard, m.Release, m.Deactivate} {
		go func() { results <- op(a) }()
	}
	close(ops.proceed)
	for range 4 {
		require.NoError(t, <-results)
	}
	b, err := m.AllocateFor("sbox-a")
	require.NoError(t, err)
	require.NotEqual(t, a, b)
	require.NoError(t, m.Discard(a))
	require.Nil(t, ops.deleted)
	require.Equal(t, 1, ops.setDownCount)
	require.True(t, m.usingInterfaces.has(b))
}

func TestDiscardIntentFailureNeverRecycles(t *testing.T) {
	db := &flakyRawStore{MockStore: store.NewMockStore()}
	f, key := prepareTAPDiscard(t, db)
	db.rawErr = unix.EIO
	require.ErrorIs(t, f.manager.Discard(key), unix.EIO)
	require.Nil(t, f.linkOps.deleted)
	require.Empty(t, f.manager.retiring)
	db.rawErr = nil
	require.NoError(t, f.manager.store())
	require.Empty(t, readLeaseSnapshot(t, db).Retiring)
	require.NoError(t, f.manager.Release(key))
	require.NotNil(t, f.linkOps.deleted)
	require.Zero(t, f.manager.interfaces.Length())
	require.Zero(t, f.manager.total)
}

func TestDiscardCutCannotPublishLaterTeardown(t *testing.T) {
	f, key := prepareTAPDiscard(t, newEphemeralFixture(t).db)
	m := f.manager
	require.NoError(t, m.commit(leaseTicket{key: key}))
	db := &gatedLeaseStore{DbStore: m.db, entered: make(chan []byte), proceed: make(chan error)}
	m.db = db
	done := make(chan error, 1)
	go func() { done <- m.store() }()
	<-db.entered
	m.mu.Lock()
	m.tornDown = map[string]string{key: "10.88.0.5"}
	m.mu.Unlock()
	db.proceed <- nil
	require.NoError(t, <-done)
	require.Equal(t, 1, m.total)
	require.True(t, m.usingInterfaces.has(key))
	m.db = db.DbStore
	require.NoError(t, m.Discard(key))
	require.Zero(t, m.total)
	require.Len(t, m.idleIp.List(), 1)
	require.Nil(t, f.linkOps.deleted)
}
