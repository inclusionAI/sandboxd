// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkmanager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Lookups return private values, like separate netlink responses. Tests
// block individual operations without serializing the other endpoints.
type poolLinks struct {
	linkOperations
	up, down, del func(netlink.Link) error
}

func (*poolLinks) LinkByName(name string) (netlink.Link, error) {
	if !strings.HasPrefix(name, config.TapPrefix) {
		return &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}}, nil
	}
	ip := util.TapToIp(name)
	mac, _ := tapHostMAC(ip)
	return &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: name, Index: int(ip[3]) + 1, MasterIndex: 42, HardwareAddr: mac}}, nil
}
func (o *poolLinks) LinkSetUp(l netlink.Link) error {
	if o.up != nil {
		return o.up(l)
	}
	return nil
}
func (o *poolLinks) LinkSetDown(l netlink.Link) error {
	if o.down != nil {
		return o.down(l)
	}
	return nil
}
func (o *poolLinks) LinkDel(l netlink.Link) error {
	if o.del != nil {
		return o.del(l)
	}
	return nil
}

func testPool(n, w int) *InterfaceManager {
	m := &InterfaceManager{
		size: n, options: config.InterfacePoolOptions{Workers: w}, db: store.NewMockStore(),
		poolState: poolState{maintain: make(chan struct{}, 1)},
		stopCh:    make(chan struct{}), runDoneCh: make(chan struct{}),
		interfaces: util.New[*NetResource](nil), idleIp: util.New(""),
		linkOps: &poolLinks{}, bridgeLink: &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: 42}},
		setupNetNS:  func(id string, _ *NetResource) (string, error) { return ephemeralNetNSPath(id), nil },
		deleteNetNS: func(string) error { return nil },
	}
	m.buildTap = func(ip string) (*NetResource, error) {
		link, _ := m.linkOps.LinkByName(util.IpToTap(ip))
		return m.tapResource(link, net.ParseIP(ip))
	}
	m.buildVeth = func(ip string) (*vethCreation, error) {
		host, peer := util.IpToVeth(ip)
		return &vethCreation{host: netlink.LinkAttrs{Name: host}, resource: &NetResource{
			EndpointType: EndpointTypeVeth, Ip: net.ParseIP(ip), Interface: &net.Interface{Name: peer},
		}}, nil
	}
	for j := range n {
		m.idleIp.Push(fmt.Sprintf("10.88.0.%d", j+2))
	}
	return m
}

func seedTap(m *InterfaceManager) *NetResource {
	r, _ := m.buildTap(m.idleIp.Pop())
	m.interfaces.Push(r)
	m.total++
	return r
}

func waitPool(t *testing.T, m *InterfaceManager, cond func() bool) {
	t.Helper()
	require.Eventually(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return cond() }, 3*time.Second, time.Millisecond)
}

func checkPool(t *testing.T, m *InterfaceManager) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	require.Zero(t, m.waiters.Len())
	require.Zero(t, m.foreground)
	require.Zero(t, m.creating)
	require.Zero(t, m.returning)
	require.Nil(t, m.pending)
	require.Empty(t, m.stranded)
	require.Empty(t, m.compensations)
	require.Equal(t, m.total, m.interfaces.Length()+m.usingInterfaces.count())
	ips := m.idleIp.List()
	for _, tap := range m.interfaces.List() {
		require.Empty(t, tap.OwnerID)
		require.Empty(t, tap.LeaseID)
		ips = append(ips, tap.Ip.String())
	}
	for _, key := range m.usingInterfaces.snapshot() {
		ips = append(ips, idleResource(key).Ip.String())
	}
	seen := map[string]bool{}
	for _, ip := range ips {
		require.False(t, seen[ip], ip)
		seen[ip] = true
	}
	require.Len(t, seen, m.size)
}

func TestPoolMixedColdBurst(t *testing.T) {
	for _, w := range []int{1, 8} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			m := testPool(100, w)
			var concurrent, peak atomic.Int32
			reached := make(chan struct{}, 100)
			proceed := make(chan struct{})
			gate := func() {
				n := concurrent.Add(1)
				for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
				}
				reached <- struct{}{}
				<-proceed
				concurrent.Add(-1)
			}
			tap, veth := m.buildTap, m.buildVeth
			m.buildTap = func(ip string) (*NetResource, error) { gate(); return tap(ip) }
			m.buildVeth = func(ip string) (*vethCreation, error) { gate(); return veth(ip) }
			keys := make([]string, 100)
			errs := make([]error, 100)
			var wg sync.WaitGroup
			for i := range 100 {
				wg.Go(func() {
					id := fmt.Sprintf("sbox-%d", i)
					if i%2 == 0 {
						keys[i], errs[i] = m.AllocateFor(id)
					} else {
						keys[i], errs[i] = m.AllocateEphemeral(id)
					}
				})
			}
			for range w {
				select {
				case <-reached:
				case <-time.After(3 * time.Second):
					t.Fatal("creates did not overlap")
				}
			}
			close(proceed)
			wg.Wait()
			require.EqualValues(t, w, peak.Load())
			for _, err := range errs {
				require.NoError(t, err)
			}
			require.ElementsMatch(t, keys, readLeaseSnapshot(t, m.db).Items)
			_, err := m.Allocate()
			require.ErrorIs(t, err, errord.ErrResourceExhausted)
			checkPool(t, m)
			for i, key := range keys {
				wg.Go(func() { errs[i] = m.Release(key) })
			}
			wg.Wait()
			for _, err := range errs {
				require.NoError(t, err)
			}
			require.Empty(t, readLeaseSnapshot(t, m.db).Items)
			checkPool(t, m)
		})
	}
}

func TestPoolFIFOAndCancellation(t *testing.T) {
	m := testPool(5, 1)
	first, err := m.admit(context.Background(), false)
	require.NoError(t, err)
	type result struct {
		r   reservation
		err error
	}
	var cancel [5]context.CancelFunc
	var done [5]chan result
	for i := range done {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		cancel[i] = stop
		done[i] = make(chan result, 1)
		go func() { r, err := m.admit(ctx, false); done[i] <- result{r, err} }()
		waitPool(t, m, func() bool { return m.waiters.Len() == i+1 })
	}
	_, err = m.admit(context.Background(), false)
	require.ErrorIs(t, err, errord.ErrResourceExhausted)
	for _, i := range []int{2, 0} {
		cancel[i]()
		require.ErrorIs(t, (<-done[i]).err, context.Canceled)
	}
	m.created()
	m.putBack(first, nil)
	for _, i := range []int{1, 3, 4} {
		select {
		case got := <-done[i]:
			require.NoError(t, got.err)
			m.created()
			m.putBack(got.r, nil)
		case <-time.After(time.Second):
			t.Fatal("lost wake or out-of-order admission", i)
		}
	}
	checkPool(t, m)
}

func TestPoolHotWhileColdBlocked(t *testing.T) {
	m := testPool(2, 1)
	key, err := m.Allocate()
	require.NoError(t, err)
	started, finish := make(chan struct{}), make(chan struct{})
	build := m.buildTap
	m.buildTap = func(ip string) (*NetResource, error) { close(started); <-finish; return build(ip) }
	done := make(chan error, 1)
	go func() { _, err := m.Allocate(); done <- err }()
	<-started
	require.NoError(t, m.Release(key))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = m.AllocateForContext(ctx, "sbox-hot")
	require.NoError(t, err)
	close(finish)
	require.NoError(t, <-done)
	checkPool(t, m)
}

func TestPoolCreationPermitEndsBeforeActivationOrCommit(t *testing.T) {
	for _, phase := range []string{"activate", "commit"} {
		t.Run(phase, func(t *testing.T) {
			m := testPool(2, 1)
			entered, finish := make(chan struct{}), make(chan struct{})
			db := &gatedLeaseStore{DbStore: m.db, entered: make(chan []byte, 2), proceed: make(chan error, 2)}
			if phase == "commit" {
				m.db = db
			} else {
				m.linkOps.(*poolLinks).up = func(l netlink.Link) error {
					if l.Attrs().Index == 3 {
						close(entered)
						<-finish
					}
					return nil
				}
			}
			done := make(chan error, 2)
			start := func() { _, err := m.Allocate(); done <- err }
			go start()
			if phase == "commit" {
				<-db.entered
			} else {
				<-entered
			}
			go start()
			if phase == "commit" {
				waitPool(t, m, func() bool { return m.pending != nil && m.creating == 0 })
				db.proceed <- nil
				db.proceed <- nil
			} else {
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(time.Second):
					t.Fatal("second activation blocked")
				}
				close(finish)
			}
			require.NoError(t, <-done)
			if phase == "commit" {
				require.NoError(t, <-done)
			}
			checkPool(t, m)
		})
	}
}

func TestPoolEarlyCancelKeepsObject(t *testing.T) {
	for _, ephemeral := range []bool{true, false} {
		m := testPool(1, 1)
		original := seedTap(m)
		r, err := m.admit(context.Background(), ephemeral)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		key, err := m.handoff(ctx, "sbox-cancel", r, ephemeral, &allocationTiming{})
		require.ErrorIs(t, err, context.Canceled)
		require.Empty(t, key)
		require.Same(t, original, m.interfaces.List()[0])
		checkPool(t, m)
	}
}

func TestPoolCancelCommittedAdd(t *testing.T) {
	for _, ephemeral := range []bool{false, true} {
		for _, fail := range []bool{false, true} {
			m := testPool(1, 1)
			db := &gatedLeaseStore{DbStore: newEphemeralFixture(t).db, entered: make(chan []byte), proceed: make(chan error)}
			m.db = db
			ctx, cancel := context.WithCancel(context.Background())
			result := make(chan error)
			go func() {
				key, err := m.allocate(ctx, "sbox-cancel", ephemeral)
				if key != "" {
					err = errors.New("delivered cancelled key")
				}
				result <- err
			}()
			var candidate storedInterfaceIDs
			require.NoError(t, json.Unmarshal(<-db.entered, &candidate))
			require.Len(t, candidate.Items, 1)
			cancel()
			db.proceed <- nil
			require.JSONEq(t, `{"items":[]}`, string(<-db.entered))
			require.True(t, m.usingInterfaces.has(candidate.Items[0]))
			require.Zero(t, m.interfaces.Length())
			require.Zero(t, m.idleIp.Length())
			if fail {
				db.proceed <- unix.EIO
			} else {
				db.proceed <- nil
			}
			err := <-result
			require.ErrorIs(t, err, context.Canceled)
			if fail {
				require.ErrorIs(t, err, unix.EIO)
				require.Equal(t, candidate, readLeaseSnapshot(t, db))
				require.Contains(t, m.compensations, candidate.Items[0])
				m.db = db.DbStore
				m.maintainLeases()
			}
			require.Empty(t, readLeaseSnapshot(t, db).Items)
			checkPool(t, m)
		}
	}
}

func TestPoolPrewarmHighAndRefill(t *testing.T) {
	prewarm := 4
	cfg := config.ResourceConfig{InterfaceCacheSize: 1, InterfacePrewarmSize: &prewarm, InterfaceRefillLowWatermark: 4}
	opts, err := cfg.InterfacePool(5, 1)
	require.NoError(t, err)
	require.Equal(t, min(5, runtime.GOMAXPROCS(0)), opts.Workers)
	m := testPool(5, 1)
	m.options, m.cacheSize = opts, opts.High
	go m.run()
	defer m.ClosePreserving()
	waitPool(t, m, func() bool { return m.interfaces.Length() == 4 })
	m.shrink()
	require.Equal(t, 4, m.interfaces.Length())
	key, err := m.Allocate()
	require.NoError(t, err)
	time.Sleep(25 * time.Millisecond)
	require.Equal(t, 3, m.interfaces.Length())
	waitPool(t, m, func() bool { return m.interfaces.Length() == 4 })
	require.NoError(t, m.Release(key))
	m.shrink()
	require.Equal(t, 4, m.interfaces.Length())
	checkPool(t, m)
}

func TestPoolBackgroundYieldsAndWakesFullPool(t *testing.T) {
	m := testPool(1, 1)
	m.options.Prewarm, m.cacheSize = 1, 1
	build := m.buildTap
	started, proceed := make(chan struct{}), make(chan struct{})
	m.buildTap = func(ip string) (*NetResource, error) { close(started); <-proceed; return build(ip) }
	go m.run()
	<-started
	done := make(chan error, 1)
	go func() { _, err := m.Allocate(); done <- err }()
	waitPool(t, m, func() bool { return m.waiters.Len() == 1 })
	close(proceed)
	require.NoError(t, <-done)
	require.NoError(t, m.ClosePreserving())
	checkPool(t, m)
}

func TestPoolCloseBroadcast(t *testing.T) {
	m := testPool(3, 1)
	m.runDoneCh = nil
	started, proceed := make(chan struct{}), make(chan struct{})
	m.buildTap = func(string) (*NetResource, error) { close(started); <-proceed; return nil, unix.EIO }
	done := make(chan error, 4)
	for range 4 {
		go func() { _, err := m.Allocate(); done <- err }()
	}
	<-started
	waitPool(t, m, func() bool { return m.waiters.Len() == 3 })
	closed := make(chan error, 1)
	go func() { closed <- m.ClosePreserving() }()
	for range 3 {
		require.ErrorIs(t, <-done, errord.ErrUnavailable)
	}
	require.Empty(t, closed)
	close(proceed)
	require.ErrorIs(t, <-done, unix.EIO)
	require.NoError(t, <-closed)
	checkPool(t, m)
}

func TestPoolForegroundPausesBackground(t *testing.T) {
	m := testPool(5, 2)
	m.options.Prewarm, m.cacheSize = 4, 4
	build := m.buildTap
	background, foreground := make(chan struct{}), make(chan struct{})
	resume, finish := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	m.buildTap = func(ip string) (*NetResource, error) {
		switch calls.Add(1) {
		case 1:
			close(background)
			<-resume
		case 2:
			close(foreground)
			<-finish
		}
		return build(ip)
	}
	go m.run()
	<-background
	done := make(chan error, 1)
	go func() { _, err := m.Allocate(); done <- err }()
	<-foreground
	close(resume)
	waitPool(t, m, func() bool { return !m.background })
	require.EqualValues(t, 2, calls.Load())
	m.StopRefill()
	close(finish)
	require.NoError(t, <-done)
	require.NoError(t, m.ClosePreserving())
	require.EqualValues(t, 2, calls.Load())
	checkPool(t, m)
}

func TestPoolEvictionBoundaries(t *testing.T) {
	m := testPool(1, 1)
	idle := seedTap(m)
	ops := m.linkOps.(*poolLinks)
	ops.del = func(netlink.Link) error { return unix.EBUSY }
	_, err := m.AllocateEphemeral("sbox-busy")
	require.ErrorIs(t, err, unix.EBUSY)
	require.Same(t, idle, m.interfaces.List()[0])
	checkPool(t, m)
	ctx, cancel := context.WithCancel(context.Background())
	ops.del = func(netlink.Link) error { cancel(); return nil }
	_, err = m.AllocateEphemeralContext(ctx, "sbox-gone")
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, m.interfaces.Length())
	checkPool(t, m)
	idle = seedTap(m)
	ops.del = nil
	key, err := m.AllocateEphemeral("sbox-evict")
	require.NoError(t, err)
	require.True(t, idle.Ip.Equal(idleResource(key).Ip))
	require.Zero(t, m.idleIp.Length())
	require.NoError(t, m.Release(key))
	checkPool(t, m)
}

func TestPoolNoGrowthOnFailureOrDisabledFill(t *testing.T) {
	m := testPool(2, 2)
	m.cacheSize = 2
	go m.run()
	build := m.buildTap
	m.StopRefill()
	require.NoError(t, m.ClosePreserving())
	require.Zero(t, m.total)
	m = testPool(2, 2)
	m.buildTap = func(string) (*NetResource, error) { return nil, unix.EMFILE }
	_, err := m.Allocate()
	require.ErrorIs(t, err, unix.EMFILE)
	checkPool(t, m)
	m.buildTap = build
	key, err := m.Allocate()
	require.NoError(t, err)
	require.NoError(t, m.Release(key))
	checkPool(t, m)
}

func TestPoolReducedLimitDrainsIdleFirst(t *testing.T) {
	m := testPool(3, 1)
	key, err := m.Allocate()
	require.NoError(t, err)
	seedTap(m)
	seedTap(m)
	m.cacheSize, m.size = 1, 1
	_, err = m.Allocate()
	require.ErrorIs(t, err, errord.ErrResourceExhausted)
	m.shrink()
	require.Equal(t, 1, m.total)
	require.True(t, m.usingInterfaces.has(key))
	require.Equal(t, []string{key}, readLeaseSnapshot(t, m.db).Items)
	require.NoError(t, m.Release(key))
	next, err := m.Allocate()
	require.NoError(t, err)
	require.NotEqual(t, key, next)
}

func TestPoolReturningSlotWakesBorrower(t *testing.T) {
	m := testPool(1, 1)
	a, err := m.Allocate()
	require.NoError(t, err)
	db := &gatedLeaseStore{DbStore: m.db, entered: make(chan []byte), proceed: make(chan error)}
	m.db = db
	done := make(chan error, 2)
	go func() { done <- m.Release(a) }()
	<-db.entered
	go func() { _, err := m.Allocate(); done <- err }()
	waitPool(t, m, func() bool { return m.waiters.Len() == 1 })
	db.proceed <- nil
	<-db.entered
	db.proceed <- nil
	require.NoError(t, <-done)
	require.NoError(t, <-done)
	checkPool(t, m)
}

func TestPoolRollbackMountOwnership(t *testing.T) {
	for _, phase := range []string{"setup", "add", "unknown"} {
		m, ops := fakeVethManager(t, "")
		m.size = 1
		m.interfaces = util.New[*NetResource](nil)
		m.idleIp = util.New("")
		m.idleIp.Push("10.88.0.2")
		m.buildVeth = m.createVeth
		m.db = &flakyRawStore{MockStore: store.NewMockStore(), rawErr: unix.EIO}
		m.setupNetNS = func(id string, r *NetResource) (string, error) {
			if phase == "setup" {
				return ephemeralNetNSPath(id), unix.EEXIST
			}
			r.NetNSInode = 123
			return ephemeralNetNSPath(id), nil
		}
		m.statNetNS = func(string) (uint64, error) {
			if phase == "unknown" {
				return 456, nil
			}
			return 123, nil
		}
		removed := 0
		m.deleteNetNS = func(string) error { removed++; return nil }
		key, err := m.AllocateEphemeral("sbox-create")
		require.Error(t, err)
		require.Empty(t, key)
		require.Same(t, ops.host, ops.deleted)
		require.Zero(t, m.usingInterfaces.count())
		if phase == "add" {
			require.Equal(t, 1, removed)
		} else {
			require.Zero(t, removed)
		}
		if phase == "unknown" {
			require.ErrorIs(t, err, errStranded)
			require.Equal(t, 1, m.total)
			require.Empty(t, m.idleIp.List())
			_, err = m.Allocate()
			require.ErrorIs(t, err, errord.ErrResourceExhausted)
		} else {
			checkPool(t, m)
		}
	}
}

func TestPoolParallelDeactivateAndRelease(t *testing.T) {
	m := testPool(2, 2)
	a, err := m.Allocate()
	require.NoError(t, err)
	b, err := m.Allocate()
	require.NoError(t, err)
	entered, proceed := make(chan string, 2), make(chan struct{})
	m.linkOps.(*poolLinks).down = func(link netlink.Link) error {
		entered <- link.Attrs().Name
		<-proceed
		return nil
	}
	done := make(chan error, 2)
	for _, key := range []string{a, b} {
		go func() {
			if err := m.Deactivate(key); err != nil {
				done <- err
				return
			}
			done <- m.Release(key)
		}()
	}
	first := <-entered
	select {
	case second := <-entered:
		require.NotEqual(t, first, second)
	case <-time.After(time.Second):
		t.Fatal("unrelated leases serialized")
	}
	close(proceed)
	for range 2 {
		require.NoError(t, <-done)
	}
	require.Empty(t, entered, "Release repeated Down")
	checkPool(t, m)
}

type lostDelete struct {
	*poolLinks
	result  string
	deleted bool
}

func (o *lostDelete) LinkDel(netlink.Link) error { o.deleted = true; return unix.EIO }
func (o *lostDelete) LinkByName(name string) (netlink.Link, error) {
	l, _ := o.poolLinks.LinkByName(name)
	if o.deleted {
		switch o.result {
		case "gone":
			return nil, netlink.LinkNotFoundError{}
		case "unknown":
			return nil, unix.EIO
		case "replacement":
			l.Attrs().Index++
		}
	}
	return l, nil
}

func TestPoolEvictionLostAck(t *testing.T) {
	for _, result := range []string{"gone", "unknown", "replacement"} {
		m := testPool(1, 1)
		seedTap(m)
		m.linkOps = &lostDelete{poolLinks: m.linkOps.(*poolLinks), result: result}
		key, err := m.AllocateEphemeral("sbox-veth")
		if result == "gone" {
			require.NoError(t, err)
			require.NotEmpty(t, key)
			checkPool(t, m)
		} else {
			require.ErrorIs(t, err, errStranded)
			require.Empty(t, key)
			require.Zero(t, m.interfaces.Length())
			require.Zero(t, m.idleIp.Length())
			require.Equal(t, 1, m.total)
		}
	}
}

func TestPoolActivationCancelled(t *testing.T) {
	for _, ephemeral := range []bool{false, true} {
		m := testPool(1, 1)
		ctx, cancel := context.WithCancel(context.Background())
		var cleanups int
		m.setupNetNS = func(id string, r *NetResource) (string, error) { cancel(); return ephemeralNetNSPath(id), nil }
		m.deleteNetNS = func(string) error { cleanups++; return nil }
		m.linkOps.(*poolLinks).up = func(netlink.Link) error { cancel(); return nil }
		m.linkOps.(*poolLinks).down = func(netlink.Link) error { cleanups++; return nil }
		key, err := m.allocate(ctx, "sbox-cancel", ephemeral)
		require.ErrorIs(t, err, context.Canceled)
		require.Empty(t, key)
		require.Equal(t, 1, cleanups)
		_, err = m.db.LoadRaw(config.BridgeIpBucket)
		require.ErrorIs(t, err, errord.ErrNotFound)
		checkPool(t, m)
	}
}

func TestPoolHighWatermarkAboveCPU(t *testing.T) {
	p := 100
	cfg := config.ResourceConfig{InterfaceCacheSize: 150, InterfacePrewarmSize: &p, InterfaceCreateConcurrency: 32}
	o, err := cfg.InterfacePool(150, 16)
	require.NoError(t, err)
	require.Equal(t, 100, o.High)
	require.Equal(t, 100, o.Prewarm)
	m := testPool(150, 32)
	m.cacheSize, m.options = o.High, o
	go m.run()
	waitPool(t, m, func() bool { return m.interfaces.Length() == 100 })
	m.shrink()
	require.Equal(t, 100, m.interfaces.Length())
	require.NoError(t, m.ClosePreserving())
	checkPool(t, m)
	p = 0
	o, err = cfg.InterfacePool(8, 8)
	require.NoError(t, err)
	require.Zero(t, o.Prewarm)
	require.Equal(t, 8, o.High)
	require.Equal(t, 8, o.Workers)
}

// Also run alone in a fresh race-enabled test binary to exercise sync.Once.
func TestPoolOptionsColdStart(t *testing.T) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			<-start
			if _, err := PoolOptions(config.ResourceConfig{MaxInstanceNum: 32, InterfaceCacheSize: 4}); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
}

func TestPoolEvictionWithHeldIP(t *testing.T) {
	m := testPool(2, 1)
	require.Equal(t, "10.88.0.2", m.idleIp.Pop())
	idle := seedTap(m)
	m.size = 0
	_, err := m.AllocateEphemeral("sbox-over")
	require.ErrorIs(t, err, errord.ErrResourceExhausted)
	m.size = 2
	r, err := m.admit(context.Background(), true)
	require.NoError(t, err)
	require.Equal(t, 1, m.creating)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = m.handoff(ctx, "sbox-cancel", r, true, &allocationTiming{})
	require.ErrorIs(t, err, context.Canceled)
	require.Same(t, idle, m.interfaces.Top())
	ops := m.linkOps.(*poolLinks)
	ops.del = func(netlink.Link) error { return unix.EBUSY }
	_, err = m.AllocateEphemeral("sbox-busy")
	require.ErrorIs(t, err, unix.EBUSY)
	require.Same(t, idle, m.interfaces.Top())
	ops.del = nil
	key, err := m.AllocateEphemeral("sbox-new")
	require.NoError(t, err)
	require.Equal(t, "10.88.0.3", idleResource(key).Ip.String())
	require.Equal(t, 1, m.total)
	require.Zero(t, m.creating)
	require.Empty(t, m.idleIp.List())
}

func TestPoolFrozenAccounting(t *testing.T) {
	for _, ephemeral := range []bool{true, false} {
		m := testPool(1, 1)
		db := &ambiguousStore{DbStore: m.db, unreadable: true}
		m.db = db
		ops := m.linkOps.(*poolLinks)
		ops.down = func(netlink.Link) error { t.Fatal("unexpected Down"); return nil }
		ops.del = ops.down
		m.deleteNetNS = func(string) error { t.Fatal("unexpected unmount"); return nil }
		key, err := m.allocate(context.Background(), "sbox-frozen", ephemeral)
		require.Error(t, err)
		require.Empty(t, key)
		require.True(t, m.isFrozen())
		using, idle := m.Status()
		require.Equal(t, []string{"10.88.0.2"}, using)
		require.Equal(t, m.total, len(using)+len(idle))
		require.Equal(t, 1, db.writes)
	}
}
