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
	"testing"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/runcshim"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/util/sets"
)

const networkKey = config.ResourceAnnotationKeyPrefix + config.ResourceNameInterface

// Only netlink and the named mounts are simulated. Use real inode changes,
// finishEphemeral, bbolt snapshots and fresh managers for restart.
type ephemeralFixture struct {
	root, mounts string
	db           store.DbStore
	links        *fakeLinkOperations
}

func newEphemeralFixture(t *testing.T) *ephemeralFixture {
	db, err := store.Open(filepath.Join(t.TempDir(), "network.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return &ephemeralFixture{t.TempDir(), t.TempDir(), db, &fakeLinkOperations{link: &netlink.Veth{}}}
}

func (f *ephemeralFixture) manager(hosts ...string) *InterfaceManager {
	stat := func(path string) (uint64, error) {
		var st unix.Stat_t
		err := unix.Stat(filepath.Join(f.mounts, filepath.Base(path)), &st)
		return st.Ino, err
	}
	return &InterfaceManager{
		db: f.db, size: 4, linkOps: f.links, sandboxRoot: f.root, IpRange: "10.88.0.1/16",
		interfaces: util.New[*NetResource](nil), idleIp: util.New(""),
		listLinks: func() ([]net.Interface, error) {
			var devs []net.Interface
			for _, ip := range hosts {
				name, _ := util.IpToVeth(ip)
				devs = append(devs, net.Interface{Name: name})
			}
			return devs, nil
		},
		listNetNS: func() ([]os.DirEntry, error) { return os.ReadDir(f.mounts) },
		statNetNS: stat,
		setupNetNS: func(id string, r *NetResource) (string, error) {
			path := ephemeralNetNSPath(id)
			if err := os.WriteFile(filepath.Join(f.mounts, filepath.Base(path)), nil, 0600); err != nil {
				return "", err
			}
			ino, err := stat(path)
			r.NetNSInode = ino
			return path, err
		},
		deleteNetNS: func(path string) error { return os.Remove(filepath.Join(f.mounts, filepath.Base(path))) },
	}
}

func (f *ephemeralFixture) start(t *testing.T, m *InterfaceManager, id, ip string, publish bool) string {
	t.Helper()
	key, err := allocateFixtureVeth(m, id, ip)
	require.NoError(t, err)
	dir := filepath.Join(f.root, id)
	require.NoError(t, os.MkdirAll(dir, 0700))
	data, err := json.Marshal(map[string]any{"annotations": map[string]string{networkKey: key}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxSpecFile), data, 0600))
	if publish {
		f.meta(t, id, nil)
	}
	return key
}

func (f *ephemeralFixture) meta(t *testing.T, id string, labels map[string]string) {
	t.Helper()
	data, err := proto.Marshal(&runtime.SandboxMetadata{ID: id, Labels: labels})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(f.root, id, config.SandboxMetaFile), data, 0600))
}

func readLeaseSnapshot(t *testing.T, db store.DbStore) storedInterfaceIDs {
	t.Helper()
	data, err := db.LoadRaw(config.BridgeIpBucket)
	require.NoError(t, err)
	var state storedInterfaceIDs
	require.NoError(t, json.Unmarshal(data, &state))
	return state
}

func (f *ephemeralFixture) snapshot(t *testing.T) []string {
	t.Helper()
	return readLeaseSnapshot(t, f.db).Items
}

func (f *ephemeralFixture) restart(t *testing.T, hosts ...string) *InterfaceManager {
	t.Helper()
	m := f.manager(hosts...)
	m.restoreLeases(readLeaseSnapshot(t, f.db))
	f.links.deleted = nil
	require.NoError(t, m.load(sets.New("10.88.0.2", "10.88.0.3", "10.88.0.4")))
	m.total = m.usingInterfaces.count()
	return m
}

func TestLoadIsolatesDamagedEphemeralOCI(t *testing.T) {
	for _, published := range []bool{false, true} {
		for _, data := range []string{"", "{\"annotations\":"} {
			t.Run(fmt.Sprintf("published=%t/bytes=%d", published, len(data)), func(t *testing.T) {
				f := newEphemeralFixture(t)
				m := f.manager()
				bad := f.start(t, m, "sbox-bad", "10.88.0.2", published)
				good := f.start(t, m, "sbox-good", "10.88.0.3", true)
				require.NoError(t, os.WriteFile(filepath.Join(f.root, "sbox-bad", config.SandboxSpecFile), []byte(data), 0600))
				m = f.restart(t, "10.88.0.2", "10.88.0.3")
				require.ElementsMatch(t, []string{bad, good}, m.usingInterfaces.snapshot())
				require.Equal(t, []string{"10.88.0.4"}, m.idleIp.List())
				require.ErrorContains(t, m.Release(bad), "quarantined")
				require.Nil(t, f.links.deleted)
				require.FileExists(t, filepath.Join(f.mounts, "runc-sbox-bad"))
				require.NoError(t, m.Release(good))
				require.Equal(t, []string{bad}, f.snapshot(t))
			})
		}
	}
}

func TestLoadProtectsDamagedPublishedOCIWithoutDBKey(t *testing.T) {
	f := newEphemeralFixture(t)
	m := f.manager()
	bad := f.start(t, m, "sbox-bad", "10.88.0.2", true)
	require.NoError(t, os.WriteFile(filepath.Join(f.root, "sbox-bad", config.SandboxSpecFile), nil, 0600))
	m.usingInterfaces.remove(bad)
	require.NoError(t, m.store())
	m = f.restart(t, "10.88.0.2")
	require.Nil(t, f.links.deleted)
	require.FileExists(t, filepath.Join(f.mounts, "runc-sbox-bad"))
	require.False(t, m.idleIp.Has("10.88.0.2"))
	require.True(t, m.idleIp.Has("10.88.0.3"))
}

func TestEphemeralReleaseWaitsForDurableRemoval(t *testing.T) {
	f := newEphemeralFixture(t)
	m := f.manager()
	a := f.start(t, m, "sbox-a", "10.88.0.2", true)
	db := &gatedLeaseStore{DbStore: f.db, entered: make(chan []byte, 1), proceed: make(chan error, 1)}
	m.db = db
	db.proceed <- errors.New("transient failure")
	require.ErrorContains(t, m.Release(a), "transient failure")
	<-db.entered
	require.NotNil(t, f.links.deleted)
	require.NoFileExists(t, filepath.Join(f.mounts, "runc-sbox-a"))
	require.Empty(t, m.idleIp.Pop())
	require.Equal(t, 1, m.total)
	require.True(t, m.usingInterfaces.has(a))
	require.Equal(t, []string{a}, f.snapshot(t))
	f.links.lookupErr = errors.New("must not destroy twice")
	done := make(chan error, 1)
	go func() { done <- m.Release(a) }()
	<-db.entered
	require.Empty(t, m.idleIp.Pop())
	db.proceed <- nil
	require.NoError(t, <-done)
	require.Empty(t, f.snapshot(t))
	require.Zero(t, m.total)
	require.Equal(t, []string{"10.88.0.2"}, m.idleIp.List())
	m.db = f.db
	f.links.lookupErr = nil
	b := f.start(t, m, "sbox-b", m.idleIp.Pop(), true)
	require.NoError(t, m.Release(a))
	require.Equal(t, []string{b}, f.snapshot(t))
	require.FileExists(t, filepath.Join(f.mounts, "runc-sbox-b"))
}

func TestTAPRecycleWaitsForDurableRemoval(t *testing.T) {
	m := newTapRecoveryFixture(t, convergedTap(t, 13)).manager
	db := &flakyRawStore{MockStore: store.NewMockStore()}
	m.db = db
	m.interfaces.Push(idleResource(activeLeaseWithIfindex(t, 13)))
	a, err := m.AllocateFor("sbox-a")
	require.NoError(t, err)
	db.rawErr = errors.New("transient failure")
	require.ErrorContains(t, m.Recycle(a), "transient failure")
	require.Empty(t, m.interfaces.List())
	require.True(t, m.usingInterfaces.has(a))
	db.rawErr = nil
	require.NoError(t, m.Recycle(a))
	require.Equal(t, 1, m.linkOps.(*fakeLinkOperations).setDownCount)
	require.Len(t, m.interfaces.List(), 1)
	require.False(t, m.usingInterfaces.has(a))
}

func TestLoadRecoversEphemeralIPAfterPartialDelete(t *testing.T) {
	for _, ids := range [][]string{{"sbox-a", "sbox-b"}, {"sbox-b", "sbox-a"}} {
		t.Run("retired="+ids[0], func(t *testing.T) {
			f := newEphemeralFixture(t)
			m := f.manager()
			a := f.start(t, m, ids[0], "10.88.0.2", true)
			// Old versions could leave both published bundles in this state.
			require.NoError(t, m.Release(a))
			b := f.start(t, m, ids[1], m.idleIp.Pop(), true)
			require.Equal(t, []string{b}, f.snapshot(t))
			m = f.restart(t, "10.88.0.2")
			require.Equal(t, []string{b}, m.usingInterfaces.snapshot())
			require.False(t, m.idleIp.Has("10.88.0.2"))
			require.NoError(t, m.Release(a))
			require.Nil(t, f.links.deleted)
			require.FileExists(t, filepath.Join(f.mounts, ephemeralNetNSName(ids[1])))
			require.NoError(t, m.Release(b))
			require.True(t, m.idleIp.Has("10.88.0.2"))
		})
	}
}

func TestLoadQuarantinesConflictingEphemeralIP(t *testing.T) {
	for _, mode := range []string{"two-mounts", "wrong-inode", "two-keys"} {
		t.Run(mode, func(t *testing.T) {
			f := newEphemeralFixture(t)
			m := f.manager()
			a := f.start(t, m, "sbox-a", "10.88.0.2", true)
			if mode != "two-keys" {
				require.NoError(t, m.Release(a))
			}
			b := f.start(t, m, "sbox-b", "10.88.0.2", true)
			c := f.start(t, m, "sbox-c", "10.88.0.3", true)
			switch mode {
			case "two-mounts":
				require.NoError(t, os.WriteFile(filepath.Join(f.mounts, "runc-sbox-a"), nil, 0600))
			case "wrong-inode":
				path := filepath.Join(f.mounts, "runc-sbox-b")
				require.NoError(t, os.Rename(path, filepath.Join(f.mounts, "old")))
				require.NoError(t, os.WriteFile(path, nil, 0600))
			}
			m = f.restart(t, "10.88.0.2", "10.88.0.3")
			require.ErrorContains(t, m.Release(b), "quarantined")
			if mode == "two-keys" {
				require.ErrorContains(t, m.Release(a), "quarantined")
			}
			require.Nil(t, f.links.deleted)
			require.FileExists(t, filepath.Join(f.mounts, "runc-sbox-b"))
			require.Equal(t, []string{"10.88.0.4"}, m.idleIp.List())
			require.NoError(t, m.Release(c))
			require.True(t, m.idleIp.Has("10.88.0.3"))
		})
	}
}

func TestLoadDeletesEphemeralLeaseWithWrittenOCIWithoutMetadata(t *testing.T) {
	for _, mode := range []string{"orphan", "successor", "successor-stale-db", "pending", "shim", "wrong-inode", "wrong-token"} {
		t.Run(mode, func(t *testing.T) {
			f := newEphemeralFixture(t)
			m := f.manager()
			a := f.start(t, m, "sbox-a", "10.88.0.2", false)
			dir := filepath.Join(f.root, "sbox-a")
			path := filepath.Join(f.mounts, "runc-sbox-a")
			var b string
			switch mode {
			case "successor", "successor-stale-db":
				require.NoError(t, m.Release(a))
				b = f.start(t, m, "sbox-a", m.idleIp.Pop(), true)
				require.NotEqual(t, a, b)
				if mode == "successor-stale-db" {
					m.usingInterfaces.remove(b)
					m.usingInterfaces.add(a)
					require.NoError(t, m.store())
				}
			case "pending":
				f.meta(t, "sbox-a", map[string]string{config.XPUStartPendingLabel: "true", networkKey: a})
				require.NoError(t, os.Remove(filepath.Join(dir, config.SandboxSpecFile)))
			case "shim":
				require.NoError(t, os.WriteFile(filepath.Join(dir, runcshim.ShimPIDFile), []byte("123"), 0600))
			case "wrong-inode":
				require.NoError(t, os.Rename(path, filepath.Join(f.mounts, "old")))
				require.NoError(t, os.WriteFile(path, nil, 0600))
			case "wrong-token":
				r, err := NewNetResource(a)
				require.NoError(t, err)
				r.LeaseID = "other"
				data, err := json.Marshal(map[string]any{"annotations": map[string]string{networkKey: r.ToString()}})
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxSpecFile), data, 0600))
			}
			m = f.restart(t, "10.88.0.2")
			if mode == "orphan" {
				require.Zero(t, m.usingInterfaces.count())
				require.Empty(t, f.snapshot(t))
				require.True(t, m.idleIp.Has("10.88.0.2"))
				require.NotNil(t, f.links.deleted)
				require.NoFileExists(t, path)
				return
			}
			if mode == "successor-stale-db" {
				require.ErrorContains(t, m.Release(a), "quarantined")
			}
			if mode == "successor" {
				require.NoError(t, m.Release(a))
				require.Equal(t, []string{b}, f.snapshot(t))
			} else {
				require.True(t, m.usingInterfaces.has(a))
			}
			require.Nil(t, f.links.deleted)
			require.FileExists(t, path)
			require.False(t, m.idleIp.Has("10.88.0.2"))
		})
	}
}

func TestLoadRecoversSelfPublishedEphemeralAfterHostDeleteUnmountFailure(t *testing.T) {
	for _, mode := range []string{"retry", "replacement", "still-busy", "shim"} {
		t.Run(mode, func(t *testing.T) {
			f := newEphemeralFixture(t)
			m := f.manager()
			a := f.start(t, m, "sbox-a", "10.88.0.2", true)
			path := filepath.Join(f.mounts, "runc-sbox-a")
			m.deleteNetNS = func(string) error { return unix.EBUSY }
			require.ErrorIs(t, m.Release(a), unix.EBUSY)
			require.NotNil(t, f.links.deleted)
			require.FileExists(t, path)
			require.Equal(t, []string{a}, f.snapshot(t))

			restarted := f.manager()
			switch mode {
			case "replacement":
				require.NoError(t, os.Rename(path, path+".old"))
				require.NoError(t, os.WriteFile(path, nil, 0600))
			case "still-busy":
				restarted.deleteNetNS = m.deleteNetNS
			case "shim":
				require.NoError(t, os.WriteFile(filepath.Join(f.root, "sbox-a", runcshim.ShimPIDFile), []byte("123"), 0600))
			}
			restarted.restoreLeases(readLeaseSnapshot(t, f.db))
			require.NoError(t, restarted.load(sets.New("10.88.0.2", "10.88.0.3")))
			if mode != "retry" {
				require.FileExists(t, path)
				require.Equal(t, []string{a}, f.snapshot(t))
				require.Equal(t, []string{"10.88.0.3"}, restarted.idleIp.List())
				require.ErrorContains(t, restarted.Release(a), "quarantined")
				return
			}
			require.NoFileExists(t, path)
			require.Empty(t, f.snapshot(t))
			require.False(t, restarted.usingInterfaces.has(a))
			require.True(t, restarted.idleIp.Has("10.88.0.2"))
		})
	}
}

func TestLoadRecoversSelfPublishedEphemeralAfterUnmountStoreFailure(t *testing.T) {
	f := newEphemeralFixture(t)
	m := f.manager()
	a := f.start(t, m, "sbox-a", "10.88.0.2", true)
	db := &gatedLeaseStore{DbStore: f.db, entered: make(chan []byte, 1), proceed: make(chan error, 1)}
	m.db = db
	db.proceed <- errors.New("retirement failed")
	require.ErrorContains(t, m.Release(a), "retirement failed")
	require.NotNil(t, f.links.deleted)
	require.NoFileExists(t, filepath.Join(f.mounts, "runc-sbox-a"))
	require.Equal(t, []string{a}, f.snapshot(t))

	m = f.restart(t)
	require.Empty(t, f.snapshot(t))
	require.False(t, m.usingInterfaces.has(a))
	require.True(t, m.idleIp.Has("10.88.0.2"))
	require.NoError(t, m.Release(a))
	require.Nil(t, f.links.deleted)
}

func (f *ephemeralFixture) startRunc(t *testing.T, m *InterfaceManager) string {
	t.Helper()
	key := f.start(t, m, "sbox-a", "10.88.0.2", true)
	// On-disk format of runtime/internal/common.WriteSandboxRuntimeMarker.
	require.NoError(t, os.WriteFile(filepath.Join(f.root, "sbox-a", "runtime.json"), []byte(`{"runtime":"runc"}`), 0644))
	return key
}

func TestRuncPartialDeleteRestartExplicitRetryRecoversLeaseOnce(t *testing.T) {
	for _, mode := range []string{"busy", "store"} {
		t.Run(mode, func(t *testing.T) {
			f := newEphemeralFixture(t)
			m := f.manager()
			key := f.startRunc(t, m)
			dir := filepath.Join(f.root, "sbox-a")
			path := filepath.Join(f.mounts, "runc-sbox-a")
			if mode == "busy" {
				for _, pid := range []string{runcshim.ShimPIDFile, runcshim.InitPIDFile} {
					require.NoError(t, os.WriteFile(filepath.Join(dir, pid), []byte("123"), 0600))
				}
			}
			// Fail once before the crash and again during the confirmed retry.
			fail := func() {
				t.Helper()
				unmount := m.deleteNetNS
				if mode == "busy" {
					m.deleteNetNS = func(string) error { return unix.EBUSY }
				} else {
					db := &gatedLeaseStore{DbStore: f.db, entered: make(chan []byte, 1), proceed: make(chan error, 1)}
					db.proceed <- unix.EIO
					m.db = db
				}
				err := m.ReleaseAfterRuncDelete(key)
				m.db, m.deleteNetNS = f.db, unmount
				if mode == "busy" {
					require.ErrorIs(t, err, unix.EBUSY)
					require.FileExists(t, path)
				} else {
					require.ErrorIs(t, err, unix.EIO)
					require.NoFileExists(t, path)
				}
				require.Equal(t, []string{key}, f.snapshot(t))
				require.True(t, m.usingInterfaces.has(key))
				require.Equal(t, 1, m.total)
				require.False(t, m.idleIp.Has("10.88.0.2"))
			}
			fail()
			require.NotNil(t, f.links.deleted)
			m = f.restart(t)
			require.ErrorIs(t, m.quarantined[key], errAwaitRuncDelete)
			require.ErrorContains(t, m.Release(key), "quarantined")
			require.ErrorContains(t, m.Discard(key), "quarantined")
			require.ElementsMatch(t, []string{"10.88.0.3", "10.88.0.4"}, m.idleIp.List())
			fail()
			require.ErrorIs(t, m.quarantined[key], errAwaitRuncDelete)
			require.NoError(t, m.store())
			require.Equal(t, []string{key}, f.snapshot(t))

			unmounts := 0
			remove := m.deleteNetNS
			m.deleteNetNS = func(path string) error {
				unmounts++
				return remove(path)
			}
			for range 2 {
				require.NoError(t, m.ReleaseAfterRuncDelete(key))
				require.Empty(t, f.snapshot(t))
				require.Empty(t, m.quarantined)
				require.Zero(t, m.usingInterfaces.count())
				require.Zero(t, m.total)
				require.ElementsMatch(t, []string{"10.88.0.2", "10.88.0.3", "10.88.0.4"}, m.idleIp.List())
			}
			if mode == "busy" {
				require.Equal(t, 1, unmounts)
			} else {
				require.Zero(t, unmounts)
			}
			require.Nil(t, f.links.deleted)
			require.NoFileExists(t, path)
			require.FileExists(t, filepath.Join(dir, "runtime.json"))
			// The server removes the bundle only after release succeeds.
			require.NoError(t, os.RemoveAll(dir))
			m = f.restart(t)
			require.Empty(t, m.quarantined)
			require.Zero(t, m.total)
			require.Empty(t, f.snapshot(t))
			require.ElementsMatch(t, []string{"10.88.0.2", "10.88.0.3", "10.88.0.4"}, m.idleIp.List())
		})
	}
}

func TestConfirmedDeleteRetriesAfterMetadataReadFailure(t *testing.T) {
	f := newEphemeralFixture(t)
	key := f.startRunc(t, f.manager())
	m := f.restart(t)
	meta := filepath.Join(f.root, "sbox-a", config.SandboxMetaFile)
	require.NoError(t, os.Rename(meta, meta+".saved"))
	require.NoError(t, os.Mkdir(meta, 0700))
	require.Error(t, m.ReleaseAfterRuncDelete(key))
	require.ErrorIs(t, m.quarantined[key], errAwaitRuncDelete)
	require.NoError(t, os.Remove(meta))
	require.NoError(t, os.Rename(meta+".saved", meta))
	require.NoError(t, m.ReleaseAfterRuncDelete(key))
	require.Empty(t, f.snapshot(t))
}

func TestConfirmedDeleteRetryProtectsSuccessorAndInodeMismatch(t *testing.T) {
	for _, mode := range []string{"published-path", "published-ip", "unpublished-ip", "active-path", "durable-ip", "inode", "host", "still-mounted"} {
		t.Run(mode, func(t *testing.T) {
			f := newEphemeralFixture(t)
			key := f.startRunc(t, f.manager())
			m := f.restart(t)
			require.ErrorIs(t, m.quarantined[key], errAwaitRuncDelete)
			path := filepath.Join(f.mounts, "runc-sbox-a")
			next, err := NewNetResource(key)
			require.NoError(t, err)
			next.LeaseID = "replacement"
			require.NoError(t, m.ReleaseAfterRuncDelete(next.ToString()))
			switch mode {
			case "published-path":
				spec, err := json.Marshal(map[string]any{"annotations": map[string]string{networkKey: next.ToString()}})
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(f.root, "sbox-a", config.SandboxSpecFile), spec, 0600))
			case "published-ip", "unpublished-ip":
				// Leave the competing bundle and mount outside the active and DB sets.
				f.start(t, f.manager(), "sbox-b", "10.88.0.2", mode == "published-ip")
				require.NoError(t, os.WriteFile(filepath.Join(f.root, "sbox-b", "runtime.json"), []byte(`{"runtime":"runc"}`), 0644))
				require.NoError(t, m.store())
			case "active-path":
				next.Ip = net.ParseIP("10.88.0.3")
				m.usingInterfaces.add(next.ToString())
			case "durable-ip":
				next.OwnerID, next.NetNSPath = "sbox-b", ephemeralNetNSPath("sbox-b")
				m.usingInterfaces.add(next.ToString())
				require.NoError(t, m.store())
				m.usingInterfaces.remove(next.ToString())
			case "inode":
				require.NoError(t, os.Rename(path, path+".old"))
				require.NoError(t, os.WriteFile(path, nil, 0600))
			case "host":
				m.listLinks = f.manager("10.88.0.2").listLinks
			case "still-mounted":
				m.deleteNetNS = func(string) error { return nil }
			}
			before := f.snapshot(t)
			require.Error(t, m.ReleaseAfterRuncDelete(key))
			switch mode {
			case "published-path", "published-ip", "unpublished-ip", "durable-ip":
				require.ErrorContains(t, m.ReleaseAfterRuncDelete(key), "quarantined")
			}
			require.ElementsMatch(t, before, f.snapshot(t))
			require.True(t, m.usingInterfaces.has(key))
			require.ErrorContains(t, m.Release(key), "quarantined")
			require.Equal(t, 1, m.total)
			require.False(t, m.idleIp.Has("10.88.0.2"))
			require.FileExists(t, path)
			require.Nil(t, f.links.deleted)
		})
	}
}

func TestConfirmedDeleteRetryCannotBypassTrueConflictQuarantine(t *testing.T) {
	for _, mode := range []string{"two-mounts", "two-keys", "damaged-marker"} {
		t.Run(mode, func(t *testing.T) {
			f := newEphemeralFixture(t)
			m := f.manager()
			key := f.startRunc(t, m)
			marker := filepath.Join(f.root, "sbox-a", "runtime.json")
			if mode == "damaged-marker" {
				require.NoError(t, os.WriteFile(marker, nil, 0600))
			} else {
				b := f.start(t, m, "sbox-b", "10.88.0.2", true)
				if mode == "two-mounts" {
					m.usingInterfaces.remove(b)
					require.NoError(t, m.store())
				}
			}
			m = f.restart(t)
			require.ErrorContains(t, m.ReleaseAfterRuncDelete(key), "quarantined")
			// Even if all competing evidence disappears, this was never a
			// runtime-only hold at startup.
			require.NoError(t, os.RemoveAll(filepath.Join(f.root, "sbox-b")))
			if mode != "damaged-marker" {
				require.NoError(t, os.Remove(filepath.Join(f.mounts, "runc-sbox-b")))
			}
			require.NoError(t, os.WriteFile(marker, []byte(`{"runtime":"runc"}`), 0644))
			for _, other := range m.usingInterfaces.snapshot() {
				if other != key {
					m.usingInterfaces.remove(other)
				}
			}
			require.NoError(t, m.store())
			require.ErrorContains(t, m.ReleaseAfterRuncDelete(key), "quarantined")
			require.Equal(t, []string{key}, f.snapshot(t))
			require.False(t, m.idleIp.Has("10.88.0.2"))
			require.FileExists(t, filepath.Join(f.mounts, "runc-sbox-a"))
			require.Nil(t, f.links.deleted)
		})
	}
}

func TestConfirmedDeleteProtectsConflictingBundleIP(t *testing.T) {
	for _, mode := range []string{"before-load", "before-retry", "different-ip", "wrong-owner", "damaged-meta"} {
		t.Run(mode, func(t *testing.T) {
			f := newEphemeralFixture(t)
			m := f.manager()
			key := f.startRunc(t, m)
			if mode == "before-retry" {
				m = f.restart(t)
				require.ErrorIs(t, m.quarantined[key], errAwaitRuncDelete)
			}

			// B's OCI lease, mount and runc marker survive without a DB key.
			ip := "10.88.0.2"
			if mode == "different-ip" {
				ip = "10.88.0.3"
			}
			diskOnly := f.manager()
			diskOnly.db = nil
			f.start(t, diskOnly, "sbox-b", ip, false)
			dir := filepath.Join(f.root, "sbox-b")
			meta := &runtime.SandboxMetadata{ID: "sbox-b", RuntimeHandler: config.RuntimeNameRunsc}
			if mode == "wrong-owner" {
				meta.ID, meta.RuntimeHandler = "sbox-c", config.RuntimeNameRunc
			}
			data, err := proto.Marshal(meta)
			require.NoError(t, err)
			if mode == "damaged-meta" {
				data = []byte{0xff}
			}
			require.NoError(t, os.WriteFile(filepath.Join(dir, config.SandboxMetaFile), data, 0600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "runtime.json"), []byte(`{"runtime":"runc"}`), 0644))
			require.Equal(t, []string{key}, f.snapshot(t))
			if mode != "before-retry" {
				m = f.restart(t)
			}

			if mode == "different-ip" {
				require.ErrorIs(t, m.quarantined[key], errAwaitRuncDelete)
				require.NoError(t, m.ReleaseAfterRuncDelete(key))
				require.Empty(t, f.snapshot(t))
				require.True(t, m.idleIp.Has("10.88.0.2"))
				require.False(t, m.idleIp.Has(ip))
				require.FileExists(t, filepath.Join(f.mounts, "runc-sbox-b"))
				return
			}

			checkHeld := func() {
				t.Helper()
				require.Error(t, m.ReleaseAfterRuncDelete(key))
				require.ErrorContains(t, m.Release(key), "quarantined")
				require.Equal(t, []string{key}, m.usingInterfaces.snapshot())
				require.Equal(t, []string{key}, f.snapshot(t))
				require.Equal(t, 1, m.total)
				require.ElementsMatch(t, []string{"10.88.0.3", "10.88.0.4"}, m.idleIp.List())
				require.FileExists(t, filepath.Join(f.mounts, "runc-sbox-a"))
				require.FileExists(t, filepath.Join(f.mounts, "runc-sbox-b"))
				require.Nil(t, f.links.deleted)
			}
			checkHeld()
			require.NotErrorIs(t, m.quarantined[key], errAwaitRuncDelete)
			require.NoError(t, os.RemoveAll(dir))
			checkHeld()
		})
	}
}

func allocateFixtureVeth(m *InterfaceManager, id, ip string) (string, error) {
	m.idleIp.Push(ip)
	m.buildVeth = func(ip string) (*vethCreation, error) {
		_, peer := util.IpToVeth(ip)
		return &vethCreation{resource: &NetResource{Interface: &net.Interface{Name: peer}, Ip: net.ParseIP(ip)}}, nil
	}
	return m.AllocateEphemeral(id)
}

func TestRuncPostDropRecovery(t *testing.T) {
	const ip = "10.88.0.2"
	for _, confirmed := range []bool{false, true} {
		f := newEphemeralFixture(t)
		first := f.manager()
		key := f.startRunc(t, first)
		require.NoError(t, first.ReleaseAfterRuncDelete(key))
		require.Empty(t, f.snapshot(t))
		if !confirmed {
			other := f.manager()
			require.NoError(t, other.ReleaseAfterRuncDelete(f.start(t, other, "sbox-b", ip, true)))
		}
		m := f.manager()
		m.size, m.buildVeth = 1, first.buildVeth
		require.NoError(t, m.load(sets.New(ip)))
		require.NoError(t, m.Release(key))
		m.maintainLeases()
		require.Empty(t, m.idleIp.List())
		dir := filepath.Join(f.root, "sbox-a")
		if confirmed {
			require.NoError(t, m.ReleaseAfterRuncDelete(key))
			require.NoError(t, os.RemoveAll(dir))
		} else {
			require.NoError(t, os.RemoveAll(dir))
			m.maintainLeases()
			require.Empty(t, m.idleIp.List())
			require.NoError(t, os.RemoveAll(filepath.Join(f.root, "sbox-b")))
			m.maintainLeases()
		}
		require.Equal(t, []string{ip}, m.idleIp.List())
		require.NoError(t, m.ReleaseAfterRuncDelete(key))
		m.maintainLeases()
		require.Equal(t, []string{ip}, m.idleIp.List())
		next, err := m.AllocateEphemeral("sbox-a")
		require.NoError(t, err)
		require.NotEqual(t, key, next)
		require.NoError(t, m.ReleaseAfterRuncDelete(key))
		m.maintainLeases()
		require.Empty(t, m.idleIp.List())
		require.Equal(t, []string{next}, f.snapshot(t))
		require.FileExists(t, filepath.Join(f.mounts, "runc-sbox-a"))
	}
}

func TestRuncPostDropConflict(t *testing.T) {
	const ip = "10.88.0.2"
	f := newEphemeralFixture(t)
	first := f.manager()
	key := f.startRunc(t, first)
	require.NoError(t, first.ReleaseAfterRuncDelete(key))
	m := f.manager()
	require.NoError(t, m.load(sets.New(ip)))
	mount := filepath.Join(f.mounts, "runc-sbox-a")
	require.NoError(t, os.WriteFile(mount, nil, 0600))
	require.NoError(t, m.ReleaseAfterRuncDelete(key))
	require.Empty(t, m.idleIp.List())
	require.NoError(t, os.Remove(mount))
	require.NoError(t, os.RemoveAll(filepath.Join(f.root, "sbox-a")))
	m.listLinks = f.manager(ip).listLinks
	m.maintainLeases()
	require.Empty(t, m.idleIp.List())
	m.listLinks = first.listLinks
	other := f.start(t, f.manager(), "sbox-other", ip, true)
	m.maintainLeases()
	require.Empty(t, m.idleIp.List())
	require.NoError(t, os.RemoveAll(filepath.Join(f.root, "sbox-other")))
	m.maintainLeases()
	require.Empty(t, m.idleIp.List())
	require.Equal(t, []string{other}, f.snapshot(t))
}

func TestHostVethIdentity(t *testing.T) {
	const ip = "10.88.0.2"
	host, peer := util.IpToVeth(ip)
	attrs := netlink.LinkAttrs{Name: host, Index: 73}
	for _, link := range []netlink.Link{
		&netlink.Dummy{LinkAttrs: attrs}, &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "other"}},
		&netlink.GenericLink{LinkAttrs: attrs, LinkType: "veth"},
	} {
		f := newEphemeralFixture(t)
		m := f.manager(ip)
		f.links.link = link
		require.NoError(t, m.load(sets.New(ip)))
		if link.Type() == "veth" && link.Attrs().Name == host {
			require.Same(t, link, f.links.deleted)
			require.Equal(t, []string{ip}, m.idleIp.List())
			continue
		}
		require.Empty(t, m.idleIp.List())
		require.Error(t, m.destroyDevice(net.Interface{Name: peer}))
		require.Nil(t, f.links.deleted)
	}
}

func TestRuncPostDropBoot(t *testing.T) {
	f := newEphemeralFixture(t)
	key := f.startRunc(t, f.manager())
	require.NoError(t, os.Remove(filepath.Join(f.mounts, "runc-sbox-a")))
	m := f.manager()
	db := &ambiguousStore{DbStore: newEphemeralFixture(t).db, unreadable: true}
	m.db = db
	require.NoError(t, m.load(sets.New("10.88.0.2")))
	r := m.heldBundles[key]
	require.NotNil(t, r)
	require.ErrorContains(t, m.verifyRuncVacancy("", r), "failed readback")
	db.unreadable = false
	require.ErrorIs(t, m.verifyRuncVacancy(key, r), errord.ErrNotFound)
	require.NoError(t, m.ReleaseAfterRuncDelete(key))
	require.Equal(t, []string{"10.88.0.2"}, m.idleIp.List())
	require.Zero(t, db.writes)
	require.NoError(t, db.DbStore.StoreRaw(config.BridgeIpBucket, []byte("{")))
	require.Error(t, m.verifyRuncVacancy("", r))
}

func TestRuncPostDropRetiringDuringFill(t *testing.T) {
	f := newEphemeralFixture(t)
	first, pool := f.manager(), testPool(2, 2)
	first.size, first.linkOps, first.bridgeLink = 2, pool.linkOps, pool.bridgeLink
	first.options.Workers, first.options.Prewarm = 2, 1
	old := f.startRunc(t, first)
	first.idleIp.Push("10.88.0.3")
	fill, done := make(chan struct{}), make(chan struct{})
	first.buildTap = pool.buildTap
	pauseTapBuilds(first, fill)
	go func() { defer close(done); first.fill(first.options.Prewarm, nil) }()
	<-fill
	require.NoError(t, first.ReleaseAfterRuncDelete(old))
	tap := borrowTap(t, first)
	close(fill)
	<-done
	require.NoError(t, first.Deactivate(tap))
	db := &gatedLeaseStore{DbStore: f.db, entered: make(chan []byte, 2), proceed: make(chan error, 2)}
	first.db = db
	db.proceed <- nil
	db.proceed <- unix.EIO // interrupt the final Drop after LinkDel
	require.ErrorIs(t, first.Discard(tap), unix.EIO)
	require.Equal(t, []string{tap}, readLeaseSnapshot(t, f.db).Retiring)
	m := f.manager()
	m.size, m.linkOps, m.bridgeLink, m.buildTap = 2, pool.linkOps, pool.bridgeLink, pool.buildTap
	m.listLinks = func() ([]net.Interface, error) { return []net.Interface{*first.interfaces.Top().Interface}, nil }
	m.restoreLeases(readLeaseSnapshot(t, f.db))
	require.NoError(t, m.load(sets.New("10.88.0.2", "10.88.0.3")))
	m.total = m.usingInterfaces.count() + m.interfaces.Length()
	require.Equal(t, storedInterfaceIDs{Items: []string{}}, readLeaseSnapshot(t, f.db))
	require.Empty(t, m.idleIp.List())
	require.NoError(t, os.RemoveAll(filepath.Join(f.root, "sbox-a")))
	m.maintainLeases()
	require.Equal(t, []string{"10.88.0.2"}, m.idleIp.List())
	require.NotEqual(t, borrowTap(t, m), borrowTap(t, m))
	require.NoError(t, m.ReleaseAfterRuncDelete(old))
	checkPool(t, m)
}
