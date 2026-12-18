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

package networkmanager

import (
	"context"

	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/keyedlock"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
)

type InterfaceManager struct {
	// Recovery can retain leases above a reduced ceiling. New reservations
	// respect size even while the excess drains.
	size      int
	cacheSize int
	options   config.InterfacePoolOptions
	IpRange   string
	BridgeIp  net.IP
	idleIp    *util.Queue[string]

	interfaces      *util.Queue[*NetResource]
	usingInterfaces activeInterfaces

	bridgeLink  netlink.Link
	linkOps     linkOperations
	listLinks   func() ([]net.Interface, error)
	listNetNS   func() ([]os.DirEntry, error)
	statNetNS   func(string) (uint64, error)
	setupNetNS  func(string, *NetResource) (string, error)
	deleteNetNS func(string) error
	natBackend  string
	sysctlRoot  string
	sandboxRoot string

	mask net.IPMask

	// mu protects pool state and the committed view. total counts idle,
	// active, exclusively held and stranded slots exactly once.
	mu sync.Mutex
	poolState
	total     int
	stranded  []string
	buildTap  func(string) (*NetResource, error)
	buildVeth func(string) (*vethCreation, error)
	// Lock order: full lease key, canonical path, storeMu, mu, leaf locks.
	leaseLocks, pathLocks keyedlock.Locks
	opWG                  sync.WaitGroup
	closed, stopRefill    bool
	db                    store.DbStore
	storeMu               sync.Mutex
	// Protected by mu. Only successful writes publish retiring or active.
	pending            *leaseBatch
	frozen             error
	stats              commitStats
	retiring, poisoned map[string]bool
	down               map[string]*NetResource
	tornDown           map[string]string
	compensations      map[string]*vethCreation
	quarantined        map[string]error
	heldBundles        map[string]*NetResource // publication surviving Drop, outside total

	stopCh    chan struct{}
	runDoneCh chan struct{}

	shutdownOnce  sync.Once
	shutdownError error
}

const defaultInterfaceSysctlRoot = "/proc/sys/net/ipv4/conf"

type linkOperations interface {
	LinkAdd(netlink.Link) error
	LinkSetMTU(netlink.Link, int) error
	LinkByName(string) (netlink.Link, error)
	LinkDel(netlink.Link) error
	LinkSetMaster(link, master netlink.Link) error
	LinkSetHardwareAddr(link netlink.Link, addr net.HardwareAddr) error
	LinkSetUp(netlink.Link) error
	LinkSetDown(netlink.Link) error
}

type systemLinkOperations struct{}

func (systemLinkOperations) LinkAdd(l netlink.Link) error { return netlink.LinkAdd(l) }
func (systemLinkOperations) LinkSetMTU(l netlink.Link, mtu int) error {
	return netlink.LinkSetMTU(l, mtu)
}

func (systemLinkOperations) LinkByName(name string) (netlink.Link, error) {
	return netlink.LinkByName(name)
}

func (systemLinkOperations) LinkDel(link netlink.Link) error {
	return netlink.LinkDel(link)
}

func (systemLinkOperations) LinkSetMaster(link, master netlink.Link) error {
	return netlink.LinkSetMaster(link, master)
}

func (systemLinkOperations) LinkSetHardwareAddr(link netlink.Link, addr net.HardwareAddr) error {
	return netlink.LinkSetHardwareAddr(link, addr)
}

func (systemLinkOperations) LinkSetUp(link netlink.Link) error {
	return netlink.LinkSetUp(link)
}

func (systemLinkOperations) LinkSetDown(link netlink.Link) error {
	return netlink.LinkSetDown(link)
}

func (m *InterfaceManager) links() linkOperations {
	if m.linkOps != nil {
		return m.linkOps
	}
	return systemLinkOperations{}
}

func (m *InterfaceManager) interfacesOnHost() ([]net.Interface, error) {
	if m.listLinks != nil {
		return m.listLinks()
	}
	return net.Interfaces()
}

func (m *InterfaceManager) setupEphemeral(sandboxID string, resource *NetResource) (string, error) {
	if m.setupNetNS != nil {
		return m.setupNetNS(sandboxID, resource)
	}
	return m.setupEphemeralNetwork(sandboxID, resource)
}

func (m *InterfaceManager) ephemeralNamespaces() ([]os.DirEntry, error) {
	if m.listNetNS != nil {
		return m.listNetNS()
	}
	return os.ReadDir(ephemeralNetNSRoot)
}

func (m *InterfaceManager) deleteEphemeral(path string) error {
	if m.deleteNetNS != nil {
		return m.deleteNetNS(path)
	}
	return deleteEphemeralNetNS(path)
}

// disablePeerForwarding keeps the host IP stack from routing frames that the
// runtime reads from the peer through AF_PACKET. Without this, a reply routed
// through the bridge can be forwarded back into the same veth pair forever
// when reverse-path filtering is disabled.
func (m *InterfaceManager) disablePeerForwarding(name string) error {
	if !strings.HasPrefix(name, config.PeerVethPrefix) {
		return fmt.Errorf("refuse to change forwarding on non-peer interface %q", name)
	}
	root := m.sysctlRoot
	if root == "" {
		root = defaultInterfaceSysctlRoot
	}
	path := filepath.Join(root, name, "forwarding")
	if err := os.WriteFile(path, []byte("0\n"), 0); err != nil {
		return fmt.Errorf("disable IPv4 forwarding on peer interface %s: %w", name, err)
	}
	return nil
}

type deviceIPNet struct {
	Interface string
	Network   *net.IPNet
}

type storedInterfaceIDs struct {
	Items    []string `json:"items"`
	Retiring []string `json:"retiring,omitempty"`
}

// CacheSizeLimit exposes the configured cache target for metrics reporting.
func (m *InterfaceManager) CacheSizeLimit() int { return m.cacheSize }

func (m *InterfaceManager) begin() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.frozen != nil {
		return errord.ErrUnavailable
	}
	m.foreground++
	m.opWG.Add(1)
	return nil
}

func (m *InterfaceManager) StopRefill() {
	m.mu.Lock()
	m.stopRefill = true
	m.mu.Unlock()
}

func (m *InterfaceManager) ShutDown() error { return m.close(false) }

// ClosePreserving leaves devices, mounts, infrastructure and the shared DB
// available for recovery. The first close determines teardown policy.
func (m *InterfaceManager) ClosePreserving() error { return m.close(true) }

func (m *InterfaceManager) close(preserve bool) error {
	m.shutdownOnce.Do(func() {
		m.mu.Lock()
		m.closed, m.stopRefill = true, true
		if m.stopCh != nil {
			close(m.stopCh)
		}
		m.mu.Unlock()
		m.opWG.Wait()
		if m.runDoneCh != nil {
			<-m.runDoneCh
		}
		m.shutdownError = m.store()
		if preserve || m.shutdownError != nil {
			return
		}
		if len(m.stranded)+len(m.quarantined)+len(m.retiring)+len(m.tornDown)+len(m.poisoned)+len(m.compensations) > 0 {
			m.shutdownError = errors.New("preserving network with unresolved leases")
			return
		}
		for _, key := range m.usingInterfaces.snapshot() {
			if err := m.releaseKey(key, true, false, nil); err != nil {
				m.shutdownError = err
				return
			}
		}
		if err := m.cleanup(); err != nil {
			m.shutdownError = err
			return
		}
		m.shutdownError = m.cleanupNetworkInfrastructure()
	})
	return m.shutdownError
}

func (m *InterfaceManager) isFrozen() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.frozen != nil
}

func (m *InterfaceManager) Recycle(id string) error                { return m.Release(id) }
func (m *InterfaceManager) Release(id string) error                { return m.release(id, false, false) }
func (m *InterfaceManager) ReleaseAfterRuncDelete(id string) error { return m.release(id, false, true) }
func (m *InterfaceManager) Discard(id string) error                { return m.release(id, true, false) }

func (m *InterfaceManager) release(id string, discard, runcDeleted bool) error {
	if err := m.begin(); err != nil {
		return err
	}
	defer m.end()
	return m.releaseKey(id, discard, runcDeleted, nil)
}

// Deactivate is the network fence before FS and ACL cleanup. Stash a
// token-free idle value, but publish it only after a successful Drop.
func (m *InterfaceManager) Deactivate(id string) error {
	if err := m.begin(); err != nil {
		return err
	}
	defer m.end()
	unlock, _ := m.leaseLocks.Acquire(context.Background(), id)
	defer unlock()
	m.mu.Lock()
	skip := !m.usingInterfaces.has(id) || m.tornDown[id] != ""
	m.mu.Unlock()
	if skip {
		return nil
	}
	r, err := NewNetResource(id)
	if err != nil || r.Lifecycle == InterfaceLifecycleEphemeral {
		return err
	}
	_, err = m.deactivate(id, r)
	return err
}

func (m *InterfaceManager) deactivate(id string, r *NetResource) (*NetResource, error) {
	m.mu.Lock()
	idle, retiring := m.down[id], m.retiring[id]
	m.mu.Unlock()
	if idle != nil {
		return idle, nil
	}
	if err := m.applyTapState(r, false, retiring); err != nil {
		return nil, err
	}
	r.OwnerID, r.LeaseID = "", ""
	idle = r
	m.mu.Lock()
	if m.down == nil {
		m.down = make(map[string]*NetResource)
	}
	m.down[id] = idle
	m.mu.Unlock()
	return idle, nil
}

func (m *InterfaceManager) releaseKey(id string, discard, runcDeleted bool, attempt *vethCreation) error {
	unlock, _ := m.leaseLocks.Acquire(context.Background(), id)
	defer unlock()
	m.mu.Lock()
	if !m.usingInterfaces.has(id) {
		held := m.heldBundles[id]
		m.mu.Unlock()
		if runcDeleted && held != nil {
			m.recheckBundle(id, held, true)
		}
		return nil
	}
	if m.frozen != nil {
		m.mu.Unlock()
		return errord.ErrUnavailable
	}
	m.returning++
	defer func() {
		m.mu.Lock()
		m.returning--
		m.wakeHead()
		m.mu.Unlock()
	}()
	reason, retiring, gone := m.quarantined[id], m.retiring[id], m.tornDown[id] != ""
	if discard && reason == nil {
		if m.poisoned == nil {
			m.poisoned = make(map[string]bool)
		}
		m.poisoned[id] = true
	}
	destroy := m.poisoned[id] || retiring || gone
	m.mu.Unlock()
	r, err := NewNetResource(id)
	if err != nil {
		return err
	}
	if r.Interface == nil {
		return errors.New("missing lease interface")
	}
	if reason != nil && !(runcDeleted && reason == errAwaitRuncDelete) {
		return fmt.Errorf("lease quarantined: %w", reason)
	}
	if gone {
		return m.dropDestroyed(id, r.Ip.String())
	}
	if r.Lifecycle == InterfaceLifecycleEphemeral {
		releasePath, _ := m.pathLocks.Acquire(context.Background(), filepath.Clean(r.NetNSPath))
		defer releasePath()
		if reason == errAwaitRuncDelete {
			return m.retryRuncDelete(id, r)
		}
		if attempt != nil {
			if err := m.rollbackVeth(attempt); err != nil {
				return err
			}
			return m.dropDestroyed(id, r.Ip.String())
		}
	} else if !destroy {
		idle, err := m.deactivate(id, r)
		if err != nil {
			return err
		}
		return m.commit(leaseTicket{op: dropLease, key: id, idle: idle})
	} else if r.EndpointType == EndpointTypeTap && !retiring {
		if err := m.commit(leaseTicket{key: id}); err != nil {
			return err
		}
	}
	if err := m.destroyDevice(*r.Interface); err != nil {
		return err
	}
	if r.Lifecycle == InterfaceLifecycleEphemeral {
		if err := m.deleteLeasedNamespace(r); err != nil {
			return err
		}
	}
	return m.dropDestroyed(id, r.Ip.String())
}

// A crash after Drop can leave a published bundle as the only reason
// an IP was withheld at startup. The path lock excludes another setup
// while we check the disk, namespace and host. Never tear anything down.
func (m *InterfaceManager) recheckBundle(key string, r *NetResource, confirmed bool) {
	path, ip := r.NetNSPath, r.Ip.String()
	unlock, _ := m.pathLocks.Acquire(context.Background(), path)
	defer unlock()
	id, err := sandboxIDFromEphemeralNetNSPath(path)
	if err != nil {
		return
	}
	dir := filepath.Join(m.sandboxRoot, id)
	_, err = os.Lstat(dir)
	missing := os.IsNotExist(err)
	// The server confirms runc Delete before removing the directory.
	// Only that exact token can discharge its own remaining publication.
	if !missing && (!confirmed || err != nil || r.OwnerID != id || r.LeaseID == "" ||
		r.NetNSInode == 0 || checkRuntimeMarkers(dir) != errAwaitRuncDelete) {
		return
	}
	if _, err := m.namespaceInode(path); !os.IsNotExist(err) {
		return
	}
	b, err := m.ephemeralBundles("")
	if err != nil || b.uncertain.Has(path) || b.uncertainIPs.Has(ip) || b.written[path] != "" || b.writtenIPs.Has(ip) {
		return
	}
	if missing {
		if b.published[path].key != "" || len(b.byIP[ip]) != 0 {
			return
		}
	} else if b.published[path].key != key || len(b.byIP[ip]) != 1 {
		return
	}
	if m.verifyRuncVacancy("", r) != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed && m.frozen == nil && m.heldBundles[key] == r {
		delete(m.heldBundles, key)
		for _, other := range m.heldBundles {
			if other.Ip.Equal(r.Ip) {
				return
			}
		}
		m.idleIp.Push(ip)
		m.wakeHead()
	}
}

func (m *InterfaceManager) dropDestroyed(id, ip string) error {
	err := m.commit(leaseTicket{op: dropLease, key: id, ip: ip})
	if err != nil {
		m.mu.Lock()
		if m.tornDown == nil {
			m.tornDown = make(map[string]string)
		}
		if m.usingInterfaces.has(id) {
			m.tornDown[id] = ip
		}
		m.mu.Unlock()
	}
	return err
}

func (m *InterfaceManager) Status() ([]string, []string) {
	m.mu.Lock()
	using := append(m.usingInterfaces.snapshot(), m.stranded...)
	idle := m.interfaces.List()
	// Copy headers before admitting a new borrower, who can update owner
	// and ifindex. Serialize outside mu.
	resources := make([]NetResource, len(idle))
	for j, r := range idle {
		resources[j] = *r
		if r.Interface != nil {
			dev := *r.Interface
			resources[j].Interface = &dev
		}
	}
	m.mu.Unlock()
	out := make([]string, len(resources))
	for j := range resources {
		out[j] = resources[j].ToString()
	}
	return using, out
}

// cleanup removes both idle and still-leased TAP/veth endpoints. The server normally
// releases all sandbox leases before this method runs, but including the using
// set keeps a failed sandbox deletion from leaking sandbox network interfaces.
func (m *InterfaceManager) cleanup() error {
	logrus.Debugf("start to cleanup interfaces")

	interfaces := m.usingInterfaces.snapshot()
	for _, r := range m.interfaces.List() {
		interfaces = append(interfaces, r.ToString())
	}
	seen := make(map[string]struct{}, len(interfaces))
	var errs []error
	for _, devStr := range interfaces {
		if devStr == "" || m.quarantined[devStr] != nil || m.tornDown[devStr] != "" {
			continue
		}
		dev, err := NewNetResource(devStr)
		if err != nil {
			logrus.Errorf("parse net resource failed: %v", err)
			errs = append(errs, fmt.Errorf("parse network resource: %w", err))
			continue
		}
		if dev.Interface == nil {
			logrus.Errorf("interface metadata missing when cleanup: %s", dev.ToString())
			errs = append(errs, fmt.Errorf("interface metadata missing for network resource %s", dev.ToString()))
			continue
		}
		if _, duplicate := seen[dev.Interface.Name]; duplicate {
			continue
		}
		seen[dev.Interface.Name] = struct{}{}
		if err := m.destroyDevice(*dev.Interface); err != nil {
			logrus.Errorf("destroy interface %s failed: %v", dev.ToString(), err)
			errs = append(errs, fmt.Errorf("destroy interface %s: %w", dev.Interface.Name, err))
			continue
		}
		if dev.Lifecycle == InterfaceLifecycleEphemeral {
			if err := m.deleteLeasedNamespace(dev); err != nil {
				errs = append(errs, err)
			}
		}

		// Slow down the deletion to reduce performance impact to host
		time.Sleep(20 * time.Millisecond)
	}

	logrus.Debugf("finish to cleanup interfaces")
	return errors.Join(errs...)
}

func (m *InterfaceManager) cleanupNetworkInfrastructure() error {
	var errs []error
	if mgr, ok := NetworkManagers[m.natBackend]; !ok {
		errs = append(errs, fmt.Errorf("no corresponding network manager for natBackend: %s", m.natBackend))
	} else if err := mgr.CleanupSNATRules(m.IpRange); err != nil {
		errs = append(errs, fmt.Errorf("cleanup SNAT rules for %s: %w", m.IpRange, err))
	}

	if m.bridgeLink == nil {
		return errors.Join(errs...)
	}
	current, err := m.links().LinkByName(BridgeName)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if !errors.As(err, &notFound) {
			errs = append(errs, fmt.Errorf("find bridge %s: %w", BridgeName, err))
		}
		return errors.Join(errs...)
	}
	if current == nil {
		return errors.Join(errs...)
	}
	expectedIndex := m.bridgeLink.Attrs().Index
	currentIndex := current.Attrs().Index
	if expectedIndex != 0 && currentIndex != expectedIndex {
		errs = append(
			errs,
			fmt.Errorf(
				"refusing to delete replacement bridge %s: expected index %d, got %d",
				BridgeName,
				expectedIndex,
				currentIndex,
			),
		)
		return errors.Join(errs...)
	}
	if err := m.links().LinkDel(current); err != nil {
		errs = append(errs, fmt.Errorf("delete bridge %s: %w", BridgeName, err))
	}
	return errors.Join(errs...)
}

func (m *InterfaceManager) restoreLeases(state storedInterfaceIDs) {
	for _, key := range state.Items {
		m.usingInterfaces.add(key)
	}
	m.retiring = make(map[string]bool, len(state.Retiring))
	for _, key := range state.Retiring {
		m.retiring[key] = true
	}
}

func NewInterfaceManager(
	db store.DbStore,
	ipRange string,
	size int,
	cacheSize int,
	natBackend string,
	sandboxRoots ...string,
) (*InterfaceManager, error) {
	return NewInterfaceManagerWithConfig(db, ipRange, config.ResourceConfig{MaxInstanceNum: size, InterfaceCacheSize: cacheSize}, natBackend, sandboxRoots...)
}

func PoolOptions(cfg config.ResourceConfig) (config.InterfacePoolOptions, error) {
	n := MaxSandboxLimit(cfg.MaxInstanceNum)
	c := min(n, max(0, cfg.InterfaceCacheSize))
	if c == 0 {
		return cfg.InterfacePool(n, 0)
	}
	return cfg.InterfacePool(n, min(c, calcluteCacheSize(c)))
}

func NewInterfaceManagerWithConfig(db store.DbStore, ipRange string, cfg config.ResourceConfig, natBackend string, sandboxRoots ...string) (*InterfaceManager, error) {
	size := MaxSandboxLimit(cfg.MaxInstanceNum)
	options, err := PoolOptions(cfg)
	if err != nil {
		return nil, err
	}
	gatewayIp, mask, ips, err := util.GenerateIp(ipRange, uint32(size))
	if err != nil {
		return nil, err
	}
	logrus.Infof("interface pool N=%d H_cpu=%d H_eff=%d P=%d L=%d W=%d", size, options.CPUHigh, options.High, options.Prewarm, options.Low, options.Workers)
	// load using id from db
	idData, err := db.LoadRaw(config.BridgeIpBucket)
	if err != nil && !errord.IsNotFound(err) {
		return nil, err
	}
	var usingID storedInterfaceIDs
	if idData != nil {
		if err = json.Unmarshal(idData, &usingID); err != nil {
			return nil, err
		} else {
			logrus.Infof("load network interface using id num: %v", len(usingID.Items))
		}
	}

	bridgeFound, err := bridgeExists()
	if err != nil {
		return nil, fmt.Errorf("query bridge %s: %w", BridgeName, err)
	}
	if !bridgeFound {
		if err := checkIPRangeAvailable(ipRange); err != nil {
			return nil, err
		}
	}

	if err := initBridge(ipRange, natBackend); err != nil {
		if cleanErr := cleanBridge(ipRange, natBackend); cleanErr != nil {
			logrus.Warnf("clean bridge after init failed: %v", cleanErr)
		}
		return nil, err
	}

	bridgeLink, err := netlink.LinkByName(BridgeName)
	if err != nil {
		return nil, err
	}

	var sandboxRoot string
	if len(sandboxRoots) > 0 {
		sandboxRoot = sandboxRoots[0]
	}
	manager := &InterfaceManager{
		db:          db,
		cacheSize:   options.High,
		options:     options,
		idleIp:      util.New(""),
		size:        size,
		poolState:   poolState{maintain: make(chan struct{}, 1)},
		IpRange:     ipRange,
		BridgeIp:    gatewayIp,
		interfaces:  util.New[*NetResource](nil),
		bridgeLink:  bridgeLink,
		natBackend:  natBackend,
		sandboxRoot: sandboxRoot,
		mask:        mask,
		stopCh:      make(chan struct{}),
		runDoneCh:   make(chan struct{}),
	}

	manager.buildTap = manager.createTapDevice
	manager.buildVeth = manager.createVeth
	manager.restoreLeases(usingID)
	if err = manager.load(ips); err != nil {
		// Never tear down endpoints owned by running sandboxes merely because
		// recovery or a schema migration failed. The operator must drain or fix
		// those sandboxes before startup can continue.
		if manager.usingInterfaces.count() != 0 {
			return nil, err
		}
		cleanupErr := errors.Join(manager.cleanup(), manager.cleanupNetworkInfrastructure())
		if cleanupErr != nil {
			return nil, errors.Join(err, fmt.Errorf("rollback network initialization: %w", cleanupErr))
		}
		return nil, err
	}
	manager.total = manager.usingInterfaces.count() + manager.interfaces.Length()
	go manager.run()
	return manager, nil
}

func validateIPRangeNoOverlap(ipRange string, devices []deviceIPNet) error {
	_, sandboxNet, err := net.ParseCIDR(ipRange)
	if err != nil {
		return fmt.Errorf("parse ip_range %q: %w", ipRange, err)
	}

	for _, dev := range devices {
		if dev.Network == nil {
			continue
		}
		if ipNetOverlaps(sandboxNet, dev.Network) {
			return fmt.Errorf(
				"configured network ip_range %s overlaps existing interface %s address %s; choose a different [plugin.network].ip_range",
				ipRange, dev.Interface, dev.Network.String(),
			)
		}
	}
	return nil
}

func ipNetOverlaps(a, b *net.IPNet) bool {
	if a == nil || b == nil || ipNetVersion(a) != ipNetVersion(b) {
		return false
	}
	return a.Contains(b.IP) || b.Contains(a.IP)
}

func ipNetVersion(network *net.IPNet) int {
	if network == nil || network.IP == nil {
		return 0
	}
	if network.IP.To4() != nil {
		return 4
	}
	if network.IP.To16() != nil {
		return 6
	}
	return 0
}

func checkIPRangeAvailable(ipRange string) error {
	devices, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("list interfaces: %w", err)
	}

	networks := make([]deviceIPNet, 0)
	for idx := range devices {
		dev := devices[idx]
		if dev.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := dev.Addrs()
		if err != nil {
			return fmt.Errorf("list addresses for interface %s: %w", dev.Name, err)
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
				continue
			}
			networks = append(networks, deviceIPNet{Interface: dev.Name, Network: ipNet})
		}
	}
	return validateIPRangeNoOverlap(ipRange, networks)
}

func bridgeExists() (bool, error) {
	if _, err := netlink.LinkByName(BridgeName); err != nil {
		if strings.Contains(err.Error(), "not found") {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// initBridge will create bridge and add iptable rule.
func initBridge(ipRange string, natBackend string) error {
	// check if bridge exists.
	bridgeFound, err := bridgeExists()
	if err != nil {
		logrus.Warnf("check bridge %s exists failed: %v", BridgeName, err)
		return err
	}
	if !bridgeFound {
		// create bridge.
		logrus.Infof("bridge %s not exists, create it", BridgeName)
		if err = netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: BridgeName}}); err != nil {
			return err
		}
		// add address.
		addr, err := netlink.ParseAddr(ipRange)
		if err != nil {
			return err
		}
		if err = netlink.AddrAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: BridgeName}}, addr); err != nil {
			return err
		}
		// set address and up.
		if err = netlink.LinkSetUp(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: BridgeName}}); err != nil {
			return err
		}
	}

	// get link by name again and set mac address.
	bridgeLink, err := netlink.LinkByName(BridgeName)
	if err != nil {
		return err
	}
	macAddress, _ := net.ParseMAC(bridgeMac)
	if err = netlink.LinkSetHardwareAddr(bridgeLink, macAddress); err != nil {
		return err
	}

	if mgr, ok := NetworkManagers[natBackend]; !ok {
		return fmt.Errorf("no corresponding network manager for natBackend: %s", natBackend)
	} else {
		if err = mgr.SetupSNATRules(ipRange); err != nil {
			return err
		}
	}

	return nil
}

// cleanBridge is used to clean bridge and iptable rule after init failed.
func cleanBridge(ipRange string, natBackend string) error {
	var errs []error
	bridge, err := netlink.LinkByName(BridgeName)
	if err == nil {
		if err := netlink.LinkDel(bridge); err != nil {
			errs = append(errs, fmt.Errorf("delete bridge %s: %w", BridgeName, err))
		}
	} else {
		var notFound netlink.LinkNotFoundError
		if !errors.As(err, &notFound) {
			errs = append(errs, fmt.Errorf("find bridge %s: %w", BridgeName, err))
		}
	}

	if mgr, ok := NetworkManagers[natBackend]; !ok {
		errs = append(errs, fmt.Errorf("no corresponding network manager for natBackend: %s", natBackend))
	} else {
		if err := mgr.CleanupSNATRules(ipRange); err != nil {
			errs = append(errs, fmt.Errorf("cleanup SNAT rules for %s: %w", ipRange, err))
		}
	}

	return errors.Join(errs...)
}

func (m *InterfaceManager) destroyDevice(dev net.Interface) error {
	ops, closeLinks, err := m.openLinks()
	if err != nil {
		return err
	}
	defer closeLinks()
	if strings.HasPrefix(dev.Name, config.TapPrefix) {
		tap, err := ops.LinkByName(dev.Name)
		if err != nil {
			var notFound netlink.LinkNotFoundError
			if errors.As(err, &notFound) {
				return nil
			}
			return fmt.Errorf("get TAP device %s failed: %w", dev.Name, err)
		}
		if tap != nil {
			if dev.Index <= 0 || tap.Attrs().Index != dev.Index || tap.Type() != "tuntap" || tap.Attrs().Name != dev.Name {
				return fmt.Errorf("refuse to delete replaced TAP %s: %w", dev.Name, errStranded)
			}
			if err := ops.LinkDel(tap); err != nil {
				// A lost acknowledgement may mean the deletion succeeded. Never
				// requeue a missing or replaced TAP.
				current, lookup := ops.LinkByName(dev.Name)
				var absent netlink.LinkNotFoundError
				if errors.As(lookup, &absent) {
					return nil
				}
				if lookup != nil || current == nil || current.Type() != "tuntap" || current.Attrs().Index != dev.Index {
					return errors.Join(errStranded, err, lookup)
				}
				return fmt.Errorf("delete TAP device %s: %w", dev.Name, err)
			}
		}
		return nil
	}
	ip := util.VethToIp(dev.Name)
	host, peer := util.IpToVeth(ip.String())
	if ip.To4() == nil || (dev.Name != host && dev.Name != peer) {
		return fmt.Errorf("invalid veth name %q", dev.Name)
	}
	link, err := lookupHostVeth(ops, host)
	if err != nil {
		var missing netlink.LinkNotFoundError
		if errors.As(err, &missing) {
			return nil
		}
		return err
	}
	return ops.LinkDel(link)
}

func lookupHostVeth(ops linkOperations, name string) (netlink.Link, error) {
	link, err := ops.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("get host device %s: %w", name, err)
	}
	if link == nil || link.Attrs().Name != name || link.Type() != "veth" {
		return nil, fmt.Errorf("cannot verify host veth %s", name)
	}
	return link, nil
}

type NetResource struct {
	OwnerID       string           `json:"ownerID,omitempty"`
	LeaseID       string           `json:"leaseID,omitempty"`
	SchemaVersion int              `json:"schemaVersion,omitempty" protobuf:"varint,7,opt,name=schemaVersion"`
	EndpointType  string           `json:"endpointType,omitempty" protobuf:"bytes,8,opt,name=endpointType"`
	GuestMAC      net.HardwareAddr `json:"guestMAC,omitempty" protobuf:"bytes,9,opt,name=guestMAC"`
	Interface     *net.Interface   `json:"interface" protobuf:"bytes,0,opt,name=interface"`
	Ip            net.IP           `json:"ip" protobuf:"bytes,1,opt,name=ip"`
	Mask          net.IPMask       `json:"mask" protobuf:"bytes,2,opt,name=mask"`
	Gateway       net.IP           `json:"gateway" protobuf:"bytes,3,opt,name=gateway"`
	Type          string           `json:"type" protobuf:"bytes,4,opt,name=type"`
	NetNSInode    uint64           `json:"netnsInode,omitempty"`
	NetNSPath     string           `json:"netnsPath,omitempty" protobuf:"bytes,5,opt,name=netnsPath"`
	Lifecycle     string           `json:"lifecycle,omitempty" protobuf:"bytes,6,opt,name=lifecycle"`
}

func (n *NetResource) ToString() string {
	// marshal to json
	bytes, _ := json.Marshal(n)
	return string(bytes)
}

func (n *NetResource) FromString(s string) error {
	return json.Unmarshal([]byte(s), n)
}

func NewNetResource(str string) (*NetResource, error) {
	n := &NetResource{}
	err := n.FromString(str)
	return n, err
}

// A sandbox can only run maxTaskCount tasks at the same time.
// So an interface cache larger than maxTaskCount is meaningless.
func calcluteCacheSize(cacheSize int) int {
	cellNum, err := getLocalCpuNum()
	return cacheSizeForCPU(cacheSize, cellNum, err)
}

func cacheSizeForCPU(cacheSize, cellNum int, err error) int {
	if err != nil {
		logrus.Errorf("get local cpu num failed: %v", err)
		return cacheSize
	}

	minTaskSize := 0.5 // 0.5c
	maxTaskCount := int(math.Ceil(float64(cellNum) / minTaskSize))
	if cacheSize > maxTaskCount {
		cacheSize = maxTaskCount
	}

	return cacheSize
}
