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
	"crypto/rand"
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
	// size is the pool ceiling (max): using + idle + in-flight creates never
	// exceed it. Named "size" for historical reasons.
	size      int
	cacheSize int
	options   config.InterfacePoolOptions
	IpRange   string
	BridgeIp  net.IP
	idleIp    *util.Queue[string]

	interfaces      *util.Queue[string]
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

	// mu guards total and the slow-path pool decisions (reserve / fill /
	// shrink). The fast paths (Allocate hit, Recycle) only touch the
	// self-locking queues and usingInterfaces map and do not take mu.
	mu sync.Mutex
	// total = usingInterfaces.count() + interfaces.Length() + in-flight
	// creates. Authoritative count checked against size. Guarded by mu.
	total    int
	stranded []string
	// deviceMu serializes kernel TAP/veth create and destroy operations. The maintenance
	// goroutine owns normal pool resizing, while Discard may synchronously
	// destroy a poisoned lease from a request rollback.
	deviceMu sync.Mutex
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
	down, tornDown     map[string]string
	quarantined        map[string]error
	createReqs         chan *createRequest
	stopCh             chan struct{}
	runDoneCh          chan struct{}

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
	return setupEphemeralNetwork(sandboxID, resource)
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

// createRequest is submitted by Allocate when the idle pool is empty but the
// pool is still below max. It asks the single maintenance goroutine to create
// one interface on demand; the result is delivered back on result.
type createRequest struct {
	result chan createResult
}

type createResult struct {
	id  string
	err error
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
		m.mu.Unlock()
		m.opWG.Wait()
		if m.stopCh != nil {
			close(m.stopCh)
		}
		if m.runDoneCh != nil {
			<-m.runDoneCh
		}
		m.shutdownError = m.store()
		if preserve || m.shutdownError != nil {
			return
		}
		if len(m.stranded)+len(m.quarantined)+len(m.retiring)+len(m.tornDown)+len(m.poisoned) > 0 {
			m.shutdownError = errors.New("preserving network with unresolved leases")
			return
		}
		for _, key := range m.usingInterfaces.snapshot() {
			if err := m.releaseKey(key, true, false); err != nil {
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

// run is the single maintenance goroutine: it performs all create/destroy
// serially. It fills the idle pool to cacheSize once at startup, then serves
// on-demand create requests and periodically shrinks excess idle back to
// cacheSize.
func (m *InterfaceManager) run() {
	if m.runDoneCh != nil {
		defer close(m.runDoneCh)
	}
	m.fillToCacheSize()
	ticker := time.NewTicker(shrinkInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case req := <-m.createReqs:
			id, err := m.doCreate()
			if err != nil {
				logrus.Errorf("create interface on demand failed: %v", err)
				m.mu.Lock()
				m.total-- // release the reservation
				m.mu.Unlock()
				req.result <- createResult{err: err}
				continue
			}
			// Hand the new interface straight to the waiting Allocate; it goes
			// to using (the reservation already accounts for it in total).
			req.result <- createResult{id: id}
		case <-ticker.C:
			m.maintainLeases()
			m.shrink()
		}
	}
}

// fillToCacheSize creates idle interfaces until idle reaches cacheSize (or max).
func (m *InterfaceManager) fillToCacheSize() {
	for {
		select {
		case <-m.stopCh:
			return
		default:
		}

		m.mu.Lock()
		if m.stopRefill || m.frozen != nil || m.interfaces.Length() >= m.options.Prewarm || m.total >= m.size {
			m.mu.Unlock()
			return
		}
		m.total++
		m.mu.Unlock()

		id, err := m.doCreate()
		if err != nil {
			logrus.Errorf("fill interface pool failed: %v", err)
			m.mu.Lock()
			m.total--
			m.mu.Unlock()
			return
		}
		m.interfaces.Push(id)
	}
}

// shrink trims idle interfaces down to cacheSize. Teardown is paced: Linux
// unregisters net devices asynchronously on a kworker holding the RTNL lock, so
// back-to-back deletes would starve foreground veth creation.
func (m *InterfaceManager) shrink() {
	for {
		m.mu.Lock()
		if m.interfaces.Length() <= m.cacheSize {
			m.mu.Unlock()
			return
		}
		devStr := m.interfaces.Pop()
		if devStr == "" {
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()

		// Decrement total only after the device is really gone. doDestroy
		// mutates nothing on failure, so on error we put the (still-live) idle
		// interface back and keep total intact — no leak, no count drift. Stop
		// this round instead of spinning on a device that won't delete; the
		// next shrink tick retries.
		if err := m.doDestroy(devStr); err != nil {
			logrus.Errorf("shrink: %v; requeue idle interface, retry next cycle", err)
			m.interfaces.Push(devStr)
			return
		}
		m.mu.Lock()
		m.total--
		m.mu.Unlock()

		time.Sleep(interfaceDestroyPacing)
	}
}

// doCreate builds one persistent TAP endpoint for the reusable pool.
// deviceMu serializes the maintenance worker and synchronous ephemeral
// allocations.
func (m *InterfaceManager) doCreate() (string, error) {
	m.deviceMu.Lock()
	defer m.deviceMu.Unlock()

	ip := m.idleIp.Pop()
	if ip == "" {
		return "", fmt.Errorf("no idle ip available")
	}
	r, err := m.createTapDevice(ip)
	if err != nil {
		m.failedCreate(ip, err)
		return "", err
	}
	return r.ToString(), nil
}

func (m *InterfaceManager) failedCreate(ip string, err error) {
	if errors.Is(err, errStranded) {
		m.mu.Lock()
		m.stranded = append(m.stranded, ip)
		m.total++ // offset caller's reservation release
		m.mu.Unlock()
		return
	}
	m.idleIp.Push(ip)
}

func (m *InterfaceManager) doCreateEphemeral() (*vethCreation, error) {
	m.deviceMu.Lock()
	defer m.deviceMu.Unlock()
	ip := m.idleIp.Pop()
	if ip == "" {
		return nil, fmt.Errorf("no idle ip available")
	}
	v, err := m.createVeth(ip)
	if err != nil {
		m.failedCreate(ip, err)
	}
	return v, err
}

// doDestroy tears down one TAP or veth endpoint and returns its IP to the pool on
// success. deviceMu serializes calls from the maintenance goroutine and
// synchronous Discard operations. On error nothing is mutated (the ip is not
// returned), so the caller can safely roll back: the veth is still live and
// fully described by devStr.
func (m *InterfaceManager) doDestroy(devStr string) error {
	m.deviceMu.Lock()
	defer m.deviceMu.Unlock()

	dev, err := NewNetResource(devStr)
	if err != nil {
		return fmt.Errorf("parse net resource %q failed: %v", devStr, err)
	}
	if err := m.destroyDevice(*dev.Interface); err != nil {
		return fmt.Errorf("destroy interface %s failed: %v", dev.ToString(), err)
	}
	logrus.Infof("deleted interface: %s ", dev.Interface.Name)
	m.idleIp.Push(dev.Ip.String())
	return nil
}

func (m *InterfaceManager) cacheNum() int {
	return m.interfaces.Length()
}

// Allocate hands out an idle TAP/IP pair as a fully serialised NetResource
// blob. The string form is what sandbox.OccupiedResource carries around and
// what eventually lands in the OCI spec annotations, so callers should
// preserve it verbatim through Recycle.
//
// Fast path: pop the idle queue. On a miss it either reserves a slot and waits
// for the maintenance goroutine to create one on demand (when below max), or
// fails fast with ErrResourceExhausted (at max, no blocking, no timeout).
//
// The lease is made durable in the active set before it is returned, matching
// the write-before-handoff boundary AllocateEphemeral already uses.
func (m *InterfaceManager) Allocate() (string, error) {
	return m.AllocateFor("")
}

// AllocateFor binds a fresh capability to the exact serialized key persisted
// in both the active set and OCI annotations. Reusing a TAP/IP never reuses
// the key, even when the sandbox ID and ifindex are unchanged.
func (m *InterfaceManager) AllocateFor(owner string) (string, error) {
	if err := m.begin(); err != nil {
		return "", err
	}
	defer m.opWG.Done()

	if netResourceStr := m.interfaces.Pop(); netResourceStr != "" {
		return m.markUsingPooled(netResourceStr, owner)
	}

	m.mu.Lock()
	if m.total >= m.size {
		m.mu.Unlock()
		return "", errord.ErrResourceExhausted
	}
	m.total++ // reserve a slot for the about-to-be-created interface
	m.mu.Unlock()

	req := &createRequest{result: make(chan createResult, 1)}
	m.createReqs <- req
	res := <-req.result
	if res.err != nil {
		// total was already decremented by the maintenance goroutine.
		return "", res.err
	}
	return m.markUsingPooled(res.id, owner)
}

func (m *InterfaceManager) markUsingPooled(raw, owner string) (string, error) {
	key, err := m.markUsing(raw, owner)
	if err != nil {
		return "", err
	}
	if err := m.commit(leaseTicket{op: addLease, key: key}); err != nil {
		r, _ := NewNetResource(key)
		if m.isFrozen() {
			return "", err
		}
		return "", errors.Join(err, m.rollbackTap(r))
	}
	return key, nil
}

func (m *InterfaceManager) isFrozen() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.frozen != nil
}

func (m *InterfaceManager) rollbackTap(r *NetResource) error {
	err := m.setTapState(r, false)
	r.OwnerID, r.LeaseID = "", ""
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.stranded = append(m.stranded, r.ToString())
		return errors.Join(errStranded, err)
	}
	m.interfaces.Push(r.ToString())
	return nil
}

// AllocateEphemeral creates a fresh veth and named network namespace for one
// sandbox. It never consumes or produces an idle interface. When the pooled
// cache already occupies the global limit, one idle pooled interface is
// evicted first so cache capacity cannot starve an ephemeral request.
func (m *InterfaceManager) AllocateEphemeral(sandboxID string) (string, error) {
	if err := m.begin(); err != nil {
		return "", err
	}
	defer m.opWG.Done()
	if !config.IsValidSandboxID(sandboxID) {
		return "", fmt.Errorf("invalid sandbox ID %q", sandboxID)
	}

	evicted, err := m.reserveEphemeralSlot()
	if err != nil {
		return "", err
	}
	if evicted != "" {
		if err := m.doDestroy(evicted); err != nil {
			m.interfaces.Push(evicted)
			return "", fmt.Errorf("evict idle interface for ephemeral network: %w", err)
		}
	}

	created, err := m.doCreateEphemeral()
	if err != nil {
		m.releaseReservedSlot()
		return "", err
	}
	return m.finishEphemeral(sandboxID, created)
}

func (m *InterfaceManager) finishEphemeral(sandboxID string, v *vethCreation) (string, error) {
	unlock, _ := m.pathLocks.Acquire(context.Background(), ephemeralNetNSPath(sandboxID))
	defer unlock()
	resource := v.resource
	resource.Lifecycle = InterfaceLifecycleEphemeral
	resource.OwnerID, resource.LeaseID = sandboxID, rand.Text()
	path, err := m.setupEphemeral(sandboxID, resource)
	if err == nil {
		resource.NetNSPath = path
		key := resource.ToString()
		if err = m.commit(leaseTicket{op: addLease, key: key}); err == nil {
			return key, nil
		}
		if m.isFrozen() {
			return "", err
		}
	}
	err = rollbackError(err, m.rollbackVeth(v))
	m.failedCreate(resource.Ip.String(), err)
	m.releaseReservedSlot()
	return "", err
}

func (m *InterfaceManager) reserveEphemeralSlot() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.total < m.size {
		m.total++
		return "", nil
	}
	if idle := m.interfaces.Pop(); idle != "" {
		// total is unchanged: the evicted cache entry reserves the slot until
		// the newly created ephemeral interface takes its place.
		return idle, nil
	}
	return "", errord.ErrResourceExhausted
}

func (m *InterfaceManager) releaseReservedSlot() {
	m.mu.Lock()
	if m.total > 0 {
		m.total--
	}
	m.mu.Unlock()
}

// markUsing moves a freshly popped/created interface string into the using set.
func (m *InterfaceManager) markUsing(netResourceStr, owner string) (string, error) {
	netResource, err := NewNetResource(netResourceStr)
	if err != nil {
		return "", err
	}
	if netResource.Interface == nil {
		return "", fmt.Errorf("interface is nil for resource %s, this indicates a creation failure", netResourceStr)
	}
	netResource.OwnerID, netResource.LeaseID = owner, rand.Text()
	if err := m.setTapState(netResource, true); err != nil {
		return "", errors.Join(err, m.rollbackTap(netResource))
	}
	return netResource.ToString(), nil
}

func (m *InterfaceManager) Recycle(id string) error                { return m.Release(id) }
func (m *InterfaceManager) Release(id string) error                { return m.release(id, false, false) }
func (m *InterfaceManager) ReleaseAfterRuncDelete(id string) error { return m.release(id, false, true) }
func (m *InterfaceManager) Discard(id string) error                { return m.release(id, true, false) }

func (m *InterfaceManager) release(id string, discard, runcDeleted bool) error {
	if err := m.begin(); err != nil {
		return err
	}
	defer m.opWG.Done()
	return m.releaseKey(id, discard, runcDeleted)
}

// Deactivate is the network fence before FS and ACL cleanup. Stash a
// token-free idle value, but publish it only after a successful Drop.
func (m *InterfaceManager) Deactivate(id string) error {
	if err := m.begin(); err != nil {
		return err
	}
	defer m.opWG.Done()
	unlock, _ := m.leaseLocks.Acquire(context.Background(), id)
	defer unlock()
	m.mu.Lock()
	skip := !m.usingInterfaces.has(id) || m.tornDown[id] != "" || m.retiring[id]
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

func (m *InterfaceManager) deactivate(id string, r *NetResource) (string, error) {
	m.mu.Lock()
	idle := m.down[id]
	m.mu.Unlock()
	if idle != "" {
		return idle, nil
	}
	if err := m.setTapState(r, false); err != nil {
		return "", err
	}
	r.OwnerID, r.LeaseID = "", ""
	idle = r.ToString()
	m.mu.Lock()
	if m.down == nil {
		m.down = make(map[string]string)
	}
	m.down[id] = idle
	m.mu.Unlock()
	return idle, nil
}

func (m *InterfaceManager) releaseKey(id string, discard, runcDeleted bool) error {
	unlock, _ := m.leaseLocks.Acquire(context.Background(), id)
	defer unlock()
	m.mu.Lock()
	if !m.usingInterfaces.has(id) {
		m.mu.Unlock()
		return nil
	}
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
	defer m.mu.Unlock()
	return append(m.usingInterfaces.snapshot(), m.stranded...), m.interfaces.List()
}

// cleanup removes both idle and still-leased TAP/veth endpoints. The server normally
// releases all sandbox leases before this method runs, but including the using
// set keeps a failed sandbox deletion from leaking sandbox network interfaces.
func (m *InterfaceManager) cleanup() error {
	logrus.Debugf("start to cleanup interfaces")

	interfaces := append(m.interfaces.List(), m.usingInterfaces.snapshot()...)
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
		db:        db,
		cacheSize: options.High, options: options,
		idleIp:      util.New(""),
		size:        size,
		createReqs:  make(chan *createRequest, size),
		IpRange:     ipRange,
		BridgeIp:    gatewayIp,
		interfaces:  util.New(""),
		bridgeLink:  bridgeLink,
		natBackend:  natBackend,
		sandboxRoot: sandboxRoot,
		mask:        mask,
		stopCh:      make(chan struct{}),
		runDoneCh:   make(chan struct{}),
	}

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
			if dev.Index != 0 && (tap.Attrs().Index != dev.Index || tap.Type() != "tuntap") {
				return fmt.Errorf("refuse to delete replaced TAP %s", dev.Name)
			}
			if err := ops.LinkDel(tap); err != nil {
				return fmt.Errorf("delete TAP device %s: %w", dev.Name, err)
			}
		}
		return nil
	}
	ip := util.VethToIp(dev.Name)
	hostVethName, _ := util.IpToVeth(ip.String())
	/*
		    On Host
			ip link del vethPair.hostVeth
	*/
	// try to get host veth
	hostVeth, err := ops.LinkByName(hostVethName)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil
		}
		return fmt.Errorf("get host device %s failed: %w", hostVethName, err)
	}

	// 3. host device exists. delete it.
	if hostVeth != nil {
		if err = ops.LinkDel(hostVeth); err != nil {
			return err
		}
	}

	return nil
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
