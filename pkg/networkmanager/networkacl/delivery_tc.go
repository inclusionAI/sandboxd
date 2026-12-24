// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"bytes"
	"errors"
	"fmt"
	"net"

	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	deliveryFilterPriority = 31901
	// Encode clsact ownership in the filter so a restarted daemon can
	// distinguish a borrowed qdisc from one it may remove when empty.
	deliveryHandle      = 0x53440001
	ownedDeliveryHandle = 0x53440002
)

// The port and source pair is checked before redirecting into the bridge
// master. IPv4 mangle still chooses the path, and filter authorizes it.
func deliveryFlower(index, bridge int, ip net.IP, owned bool) *netlink.Flower {
	handle := uint32(deliveryHandle)
	if owned {
		handle = ownedDeliveryHandle
	}
	host := uint16(unix.PACKET_HOST)
	edit := netlink.NewSkbEditAction()
	edit.PType = &host
	redirect := netlink.NewMirredAction(bridge)
	redirect.MirredAction = netlink.TCA_INGRESS_REDIR
	return &netlink.Flower{
		FilterAttrs: netlink.FilterAttrs{LinkIndex: index, Parent: netlink.HANDLE_MIN_INGRESS, Protocol: unix.ETH_P_IP, Priority: deliveryFilterPriority, Handle: handle},
		EthType:     unix.ETH_P_IP, SrcIP: ip.To4(), SrcIPMask: net.CIDRMask(32, 32),
		Actions: []netlink.Action{edit, redirect},
	}
}

func matchesDelivery(f *netlink.Flower, bridge int, ip net.IP) bool {
	if (f.Handle != deliveryHandle && f.Handle != ownedDeliveryHandle) || f.Protocol != unix.ETH_P_IP ||
		f.EthType != unix.ETH_P_IP || !f.SrcIP.Equal(ip) || !bytes.Equal(f.SrcIPMask, net.CIDRMask(32, 32)) || len(f.DestIP) != 0 || len(f.Actions) != 2 {
		return false
	}
	edit, ok := f.Actions[0].(*netlink.SkbEditAction)
	redirect, redirected := f.Actions[1].(*netlink.MirredAction)
	return ok && edit.PType != nil && *edit.PType == unix.PACKET_HOST && edit.Action == netlink.TC_ACT_PIPE &&
		redirected && redirect.MirredAction == netlink.TCA_INGRESS_REDIR && redirect.Ifindex == bridge
}

// Redirected packets bypass bridge learning. Pin the assigned guest MAC
// while TC owns the path, then let the bridge learn it normally again.
// The bridge also removes the entry when the port disappears.
func (m *Manager) updateFDB(old, next persistedEntry) error {
	pin := next.Policy.RequiresProxy()
	e := next
	if !pin {
		if !old.Policy.RequiresProxy() && !old.PendingFDBRemoval {
			return nil
		}
		e = old
	}
	if m.steering == nil || len(e.GuestMAC) == 0 {
		return nil
	}
	link, err := netlink.LinkByIndex(e.IfIndex)
	if err != nil {
		var missing netlink.LinkNotFoundError
		if !pin && (errors.As(err, &missing) || errors.Is(err, unix.ENODEV)) {
			return nil
		}
		return err
	}
	if link.Attrs().Name != e.HostVeth || link.Attrs().MasterIndex != int(m.steering.ifIndex) {
		if !pin {
			return nil
		}
		return fmt.Errorf("unexpected bridge port %s", e.HostVeth)
	}
	n := &netlink.Neigh{Family: unix.AF_BRIDGE, LinkIndex: e.IfIndex, Flags: netlink.NTF_MASTER, State: netlink.NUD_NOARP, HardwareAddr: e.GuestMAC}
	if pin {
		return netlink.NeighSet(n)
	}
	err = netlink.NeighDel(n)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

// Called under the endpoint operation guard or exclusive restore. Never
// replace a foreign filter, or follow a recycled port name to a new ifindex.
func (m *Manager) syncDeliveryPort(entry persistedEntry, enable bool) error {
	link, err := netlink.LinkByIndex(entry.IfIndex)
	if err != nil {
		var missing netlink.LinkNotFoundError
		if !enable && (errors.As(err, &missing) || errors.Is(err, unix.ENODEV)) {
			m.qdiscMu.Lock()
			delete(m.ownedQdiscs, entry.IfIndex)
			m.qdiscMu.Unlock()
			return nil
		}
		return err
	}
	bridge := int(m.steering.ifIndex)
	if link.Attrs().Name != entry.HostVeth || link.Attrs().MasterIndex != bridge {
		if !enable {
			return nil
		}
		return fmt.Errorf("unexpected delivery port %s at index %d on bridge %d", entry.HostVeth, entry.IfIndex, bridge)
	}
	if m.iptables == nil {
		return errors.Join(
			m.attachOneLocked(link, netlink.HANDLE_MIN_INGRESS, ingressHandle, "sd_acl_out", m.objects.ManagedOut, true),
			m.attachOneLocked(link, netlink.HANDLE_MIN_EGRESS, egressHandle, "sd_acl_in", m.objects.ManagedIn, true),
		)
	}
	ip := net.ParseIP(entry.IP)
	filters, err := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return err
	}
	found := false
	for _, candidate := range filters {
		if candidate.Attrs().Priority != deliveryFilterPriority {
			continue
		}
		f, ok := candidate.(*netlink.Flower)
		if !ok || !matchesDelivery(f, bridge, ip) {
			if enable {
				return fmt.Errorf("delivery filter priority %d in use on %s", deliveryFilterPriority, entry.HostVeth)
			}
			continue
		}
		if f.Handle == ownedDeliveryHandle {
			m.qdiscMu.Lock()
			m.ownedQdiscs[entry.IfIndex] = struct{}{}
			m.qdiscMu.Unlock()
		}
		if enable {
			found = true
			continue
		}
		if err := m.deleteFilter(f); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	if !enable {
		return m.removeOwnedQdiscLocked(link)
	}
	if found {
		return nil
	}
	owned, err := m.ensureEndpointClsact(link)
	if err != nil {
		return err
	}
	if err := netlink.FilterAdd(deliveryFlower(entry.IfIndex, bridge, ip, owned)); err != nil {
		return errors.Join(fmt.Errorf("attach delivery filter to %s: %w", entry.HostVeth, err), m.removeOwnedQdiscLocked(link))
	}
	return nil
}

// Reuse the node readiness tick. Never hold the index lock across netlink,
// nor reattach to an endpoint being removed or restored.
func (m *Manager) reconcileDeliveryPorts() bool {
	m.mu.RLock()
	var ids []string
	for _, id := range m.sourceIndex {
		if m.entries[id].Policy.RequiresProxy() {
			ids = append(ids, id)
		}
	}
	m.mu.RUnlock()
	ready := true
	for _, id := range ids {
		m.lifecycleMu.RLock()
		op, entry, err := m.acquireOperation(id, false)
		if err != nil {
			m.lifecycleMu.RUnlock()
			continue
		}
		if entry.Policy.RequiresProxy() {
			err = m.syncDeliveryPort(entry, true)
		}
		m.releaseOperation(id, op)
		m.lifecycleMu.RUnlock()
		if err != nil {
			logrus.Warnf("reconcile selective delivery on %s: %v", entry.HostVeth, err)
			ready = false
		}
	}
	return ready
}
