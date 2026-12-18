package networkmanager

import (
	"errors"
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/store"
)

// tapRecoveryFixture builds a manager around one host TAP whose exact state
// the test controls, with every host mutation recorded by the fake link ops.
type tapRecoveryFixture struct {
	manager *InterfaceManager
	linkOps *fakeLinkOperations
	tapName string
}

func newTapRecoveryFixture(t *testing.T, tap *netlink.Tuntap) *tapRecoveryFixture {
	t.Helper()

	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: BridgeName, Index: 42}}
	linkOps := &fakeLinkOperations{link: tap}
	m := &InterfaceManager{
		size:       1,
		IpRange:    "10.88.0.1/16",
		BridgeIp:   net.ParseIP("10.88.0.1"),
		mask:       net.CIDRMask(16, 32),
		bridgeLink: bridge,
		linkOps:    linkOps,
		listLinks: func() ([]net.Interface, error) {
			return []net.Interface{{Name: tap.Attrs().Name, Index: tap.Attrs().Index}}, nil
		},
		listNetNS:  func() ([]os.DirEntry, error) { return nil, nil },
		interfaces: util.New[*NetResource](nil),
		idleIp:     util.New(""),
	}
	return &tapRecoveryFixture{manager: m, linkOps: linkOps, tapName: tap.Attrs().Name}
}

func convergedTap(t *testing.T, ifindex int) *netlink.Tuntap {
	t.Helper()
	ip := net.ParseIP("10.88.0.5").To4()
	require.NotNil(t, ip)
	hostMAC, err := tapHostMAC(ip)
	require.NoError(t, err)
	return &netlink.Tuntap{
		LinkAttrs: netlink.LinkAttrs{
			Name:         util.IpToTap(ip.String()),
			Index:        ifindex,
			MasterIndex:  42,
			HardwareAddr: hostMAC,
		},
		Mode: netlink.TUNTAP_MODE_TAP,
	}
}

func activeLeaseWithIfindex(t *testing.T, ifindex int) string {
	t.Helper()
	ip := net.ParseIP("10.88.0.5").To4()
	guestMAC, err := tapGuestMAC(ip)
	require.NoError(t, err)
	stale := &NetResource{
		SchemaVersion: NetResourceSchemaVersion,
		EndpointType:  EndpointTypeTap,
		GuestMAC:      guestMAC,
		Interface:     &net.Interface{Name: util.IpToTap(ip.String()), Index: ifindex},
		Ip:            ip,
		Mask:          net.CIDRMask(16, 32),
		Gateway:       net.ParseIP("10.88.0.1"),
		Type:          "bridge",
	}
	return stale.ToString()
}

// TestRecoveryRejectsExternallyReplacedActiveTap pins the reviewer-requested
// boundary: sandboxd never recreates a leased TAP, so an ifindex mismatch on
// an ACTIVE lease means the device was replaced externally and the owning
// sandbox's networking is already broken (the guest holds the old device).
// Recovery must refuse to adopt the replacement instead of refreshing the
// lease record over a dead endpoint.
func TestRecoveryRejectsExternallyReplacedActiveTap(t *testing.T) {
	f := newTapRecoveryFixture(t, convergedTap(t, 13))
	lease := activeLeaseWithIfindex(t, 7)
	f.manager.usingInterfaces.add(lease)

	err := f.manager.load(sets.New[string]())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "was replaced externally")
	assert.Contains(t, err.Error(), "ifindex 13, durable lease records 7")

	// The durable lease is left untouched for the operator to resolve.
	assert.True(t, f.manager.usingInterfaces.has(lease))
	assert.Zero(t, f.linkOps.setUpCount,
		"a replaced endpoint must not be adopted (no LinkSetUp)")
}

// TestRecoveryRepairsIdleOrphanMacAndBridgeDrift is the other half of the
// reviewer-requested pair: an orphan tap with no lease — e.g. left by a
// predecessor that died inside the createTapDevice window (random MAC, no
// bridge) — is adopted with its deterministic attributes repaired in place.
func TestRecoveryRepairsIdleOrphanMacAndBridgeDrift(t *testing.T) {
	tap := convergedTap(t, 13)
	tap.LinkAttrs.MasterIndex = 0 // detached
	tap.LinkAttrs.HardwareAddr = net.HardwareAddr{0x2a, 0x21, 0xc6, 0xf4, 0x97, 0xe0}
	f := newTapRecoveryFixture(t, tap)

	require.NoError(t, f.manager.load(sets.New[string]()))

	assert.Equal(t, 1, f.linkOps.setMasterCount, "bridge attach must be repaired")
	assert.Equal(t, 1, f.linkOps.setMACCount, "host MAC must be re-stamped")
	assert.Equal(t, 1, f.linkOps.setDownCount, "adopted idle tap must be set down")
	assert.Zero(t, f.linkOps.setUpCount)

	using, idle := f.manager.Status()
	assert.Empty(t, using)
	require.Len(t, idle, 1)
	adopted, err := NewNetResource(idle[0])
	require.NoError(t, err)
	require.NotNil(t, adopted.Interface)
	assert.Equal(t, f.tapName, adopted.Interface.Name)
}

// TestAllocationRefreshKeepsLeaseAndExternalStringConsistent covers the
// remaining ifindex-refresh path: a lease re-handed out by AllocateFor (no
// external consumer yet). The refreshed serialization is what gets stored
// AND what the caller persists as the sandbox annotation, so records and
// external holders can never diverge.
func TestAllocationRefreshKeepsLeaseAndExternalStringConsistent(t *testing.T) {
	f := newTapRecoveryFixture(t, convergedTap(t, 13))
	// An idle lease whose device was externally recreated while idle (no
	// consumer); AllocateFor is the post-pop validation Allocate runs.
	stale := activeLeaseWithIfindex(t, 7)

	f.manager.interfaces.Push(idleResource(stale))
	handedOut, err := f.manager.AllocateFor("sbox-owner")
	require.NoError(t, err)

	// The stored key IS the handed-out string (with current bookkeeping).
	assert.True(t, f.manager.usingInterfaces.has(handedOut))
	refreshed, err := NewNetResource(handedOut)
	require.NoError(t, err)
	assert.EqualValues(t, 13, refreshed.Interface.Index)
	assert.NotEqual(t, stale, handedOut,
		"the refreshed serialization must replace the stale one everywhere")
	assert.Equal(t, 1, f.linkOps.setUpCount)

	// Sandbox deletion with that exact string recycles cleanly.
	assert.NoError(t, f.manager.Release(handedOut))
	using, idle := f.manager.Status()
	assert.Empty(t, using)
	assert.Len(t, idle, 1)
}

func prepareTAPDiscard(t *testing.T, db store.DbStore) (*tapRecoveryFixture, string) {
	t.Helper()
	f := newTapRecoveryFixture(t, convergedTap(t, 13))
	m := f.manager
	m.db, m.total = db, 1
	m.interfaces.Push(idleResource(activeLeaseWithIfindex(t, 13)))
	key, err := m.AllocateFor("sbox-tap")
	require.NoError(t, err)
	require.NoError(t, m.Deactivate(key))
	return f, key
}

func TestDiscardPersistsRetiringIntentAndRecoversAfterCrashPostLinkDel(t *testing.T) {
	leases := newEphemeralFixture(t)
	f, key := prepareTAPDiscard(t, leases.db)
	// Include a second live lease in the same bbolt snapshot.
	m := f.manager
	m.size, m.setupNetNS = 2, leases.manager().setupNetNS
	other := leases.start(t, m, "sbox-other", "10.88.0.2", true)
	db := &gatedLeaseStore{DbStore: leases.db, entered: make(chan []byte, 1), proceed: make(chan error, 1)}
	m.db = db
	done := make(chan error, 1)
	go func() { done <- m.Discard(key) }()
	<-db.entered
	require.Nil(t, f.linkOps.deleted)
	db.proceed <- nil
	<-db.entered // LinkDel completed. Restart before the removal commits.
	defer func() {
		db.proceed <- errors.New("aborted commit")
		require.ErrorContains(t, <-done, "aborted commit")
	}()
	require.NotNil(t, f.linkOps.deleted)
	state := readLeaseSnapshot(t, leases.db)
	require.ElementsMatch(t, []string{key, other}, state.Items)
	require.Equal(t, []string{key}, state.Retiring)
	restarted := leases.manager("10.88.0.2")
	restarted.restoreLeases(state)
	require.NoError(t, restarted.load(sets.New("10.88.0.2", "10.88.0.5")))
	require.Equal(t, []string{other}, restarted.usingInterfaces.snapshot())
	require.Equal(t, []string{"10.88.0.5"}, restarted.idleIp.List())
	require.Equal(t, storedInterfaceIDs{Items: []string{other}}, readLeaseSnapshot(t, leases.db))
}

func TestDiscardSelfHealsOnSubsequentStoreSuccess(t *testing.T) {
	leases := newEphemeralFixture(t)
	f, key := prepareTAPDiscard(t, leases.db)
	m := f.manager

	db := &gatedLeaseStore{DbStore: leases.db, entered: make(chan []byte, 2), proceed: make(chan error, 2)}
	m.db = db
	db.proceed <- nil
	db.proceed <- errors.New("retirement failed")
	require.ErrorContains(t, m.Discard(key), "retirement failed")
	require.NotNil(t, f.linkOps.deleted)
	require.Equal(t, "10.88.0.5", m.tornDown[key])
	require.True(t, m.usingInterfaces.has(key))
	require.Empty(t, m.idleIp.List())
	require.Equal(t, 1, m.total)
	require.Equal(t, []string{key}, readLeaseSnapshot(t, leases.db).Retiring)

	// A retry must keep the slot and the old key until StoreRaw returns.
	<-db.entered
	<-db.entered
	done := make(chan error, 1)
	go func() { done <- m.store() }()
	<-db.entered
	require.True(t, m.usingInterfaces.has(key))
	require.Empty(t, m.idleIp.List())
	require.Equal(t, 1, m.total)
	db.proceed <- nil
	require.NoError(t, <-done)
	require.Equal(t, storedInterfaceIDs{Items: []string{}}, readLeaseSnapshot(t, leases.db))
	require.Empty(t, m.usingInterfaces.snapshot())
	require.Empty(t, m.tornDown)
	require.Empty(t, m.retiring)
	require.Zero(t, m.total)
	require.NoError(t, m.Discard(key))
	require.Equal(t, []string{"10.88.0.5"}, m.idleIp.List())
	restarted := leases.manager()
	restarted.restoreLeases(readLeaseSnapshot(t, leases.db))
	require.NoError(t, restarted.load(sets.New("10.88.0.5")))
	require.True(t, restarted.idleIp.Has("10.88.0.5"))
}

func TestDiscardFailsBeforeLinkDelWhenIntentStoreFails(t *testing.T) {
	leases := newEphemeralFixture(t)
	f, key := prepareTAPDiscard(t, leases.db)
	db := &gatedLeaseStore{DbStore: leases.db, entered: make(chan []byte, 1), proceed: make(chan error, 1)}
	f.manager.db = db
	db.proceed <- errors.New("intent failed")
	require.ErrorContains(t, f.manager.Discard(key), "intent failed")
	require.Nil(t, f.linkOps.deleted)
	require.True(t, f.manager.usingInterfaces.has(key))
	require.Empty(t, f.manager.idleIp.List())
	f.manager.db = leases.db
	require.NoError(t, f.manager.store())
	state := readLeaseSnapshot(t, leases.db)
	require.Equal(t, storedInterfaceIDs{Items: []string{key}}, state)
	restarted := newTapRecoveryFixture(t, convergedTap(t, 13))
	restarted.manager.restoreLeases(state)
	require.NoError(t, restarted.manager.load(sets.New("10.88.0.5")))
	require.Equal(t, 1, restarted.linkOps.setUpCount)
	require.False(t, restarted.manager.idleIp.Has("10.88.0.5"))
}

func TestLoadStillRejectsMissingNonRetiringActivePooledTAP(t *testing.T) {
	leases := newEphemeralFixture(t)
	_, key := prepareTAPDiscard(t, leases.db)
	m := leases.manager()
	m.restoreLeases(readLeaseSnapshot(t, leases.db))
	require.ErrorContains(t, m.load(sets.New("10.88.0.5")), "active pooled TAP for 10.88.0.5 is missing")
	require.Equal(t, []string{key}, leases.snapshot(t))
	require.Empty(t, m.idleIp.List())
}

func TestLoadFinishesDiscardOnlyOnOriginalTAP(t *testing.T) {
	leases := newEphemeralFixture(t)
	f, key := prepareTAPDiscard(t, leases.db)
	f.linkOps.deleteErr = errors.New("link still present")
	require.ErrorContains(t, f.manager.Discard(key), "link still present")
	require.NoError(t, f.manager.store())
	state := readLeaseSnapshot(t, leases.db)
	require.Equal(t, []string{key}, state.Retiring)
	replacement := newTapRecoveryFixture(t, convergedTap(t, 14))
	replacement.manager.db = leases.db
	replacement.manager.restoreLeases(state)
	require.ErrorContains(t, replacement.manager.load(sets.New("10.88.0.5")), "was replaced externally")
	require.Nil(t, replacement.linkOps.deleted)
	require.Equal(t, state, readLeaseSnapshot(t, leases.db))
	original := newTapRecoveryFixture(t, convergedTap(t, 13))
	original.manager.db = leases.db
	original.manager.restoreLeases(state)
	require.NoError(t, original.manager.load(sets.New("10.88.0.5")))
	require.NotNil(t, original.linkOps.deleted)
	require.Zero(t, original.linkOps.setUpCount)
	require.Empty(t, original.manager.interfaces.List())
	require.True(t, original.manager.idleIp.Has("10.88.0.5"))
	require.Equal(t, storedInterfaceIDs{Items: []string{}}, readLeaseSnapshot(t, leases.db))
}

func TestDiscardBusyStillFencesOriginalTap(t *testing.T) {
	f := newTapRecoveryFixture(t, convergedTap(t, 13))
	m, ops := f.manager, f.linkOps
	m.db, m.total = newEphemeralFixture(t).db, 1
	m.interfaces.Push(idleResource(activeLeaseWithIfindex(t, 13)))
	key, err := m.AllocateFor("sbox-busy")
	require.NoError(t, err)
	ops.deleteErr = unix.EBUSY
	require.ErrorIs(t, m.Discard(key), unix.EBUSY)
	require.Equal(t, []string{key}, readLeaseSnapshot(t, m.db).Retiring)
	ops.link.Attrs().Index++
	require.Error(t, m.Deactivate(key))
	require.Zero(t, ops.setDownCount)
	ops.link.Attrs().Index--
	ops.setDownErr = unix.EIO
	require.ErrorIs(t, m.Deactivate(key), unix.EIO)
	ops.setDownErr, ops.deleteErr = nil, nil
	require.NoError(t, m.Deactivate(key))
	require.NoError(t, m.Deactivate(key))
	require.Equal(t, 2, ops.setDownCount)
	require.NoError(t, m.Release(key))
	require.Zero(t, m.interfaces.Length())
	require.Zero(t, m.total)
	require.Equal(t, "10.88.0.5", m.idleIp.Pop())
	m.interfaces.Push(idleResource(activeLeaseWithIfindex(t, 13)))
	m.total++
	next, err := m.AllocateFor("sbox-next")
	require.NoError(t, err)
	ops.deleted = nil
	require.NoError(t, m.Deactivate(key))
	require.NoError(t, m.Discard(key))
	require.NoError(t, m.Release(key))
	require.Nil(t, ops.deleted)
	require.True(t, m.usingInterfaces.has(next))
	require.Equal(t, 2, ops.setDownCount)
}
