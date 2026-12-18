// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkmanager

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"net"

	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var errOpenLinks = errors.New("open route handle")

// Each kernel operation owns its route socket, including any lookup and
// verification it performs. Only startup and final bridge cleanup use links().
func (m *InterfaceManager) openLinks() (linkOperations, func(), error) {
	if m.linkOps != nil {
		return m.linkOps, func() {}, nil
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, nil, errors.Join(errOpenLinks, err)
	}
	return h, h.Close, nil
}

func (m *InterfaceManager) bridge() netlink.Link {
	a := m.bridgeLink.Attrs()
	return &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: a.Index, Name: a.Name, MTU: a.MTU}}
}

// This error retains a local slot without creating a durable lease.
var errStranded = errors.New("network endpoint quarantined after incomplete rollback")

func rollbackError(cause, cleanup error) error {
	if cleanup != nil {
		return errors.Join(cause, errStranded, cleanup)
	}
	return cause
}

// Host credentials are local to this attempt, never part of the peer lease.
type vethCreation struct {
	resource *NetResource
	host     netlink.LinkAttrs
}

func (v *vethCreation) owns(link netlink.Link) bool {
	if link == nil {
		return false
	}
	a := link.Attrs()
	return link.Type() == "veth" && a.Name == v.host.Name && bytes.Equal(a.HardwareAddr, v.host.HardwareAddr) && (v.host.Index == 0 || a.Index == v.host.Index)
}

func (v *vethCreation) remove(ops linkOperations) error {
	link, err := ops.LinkByName(v.host.Name)
	var absent netlink.LinkNotFoundError
	if errors.As(err, &absent) {
		return nil
	}
	if err != nil || !v.owns(link) {
		return err
	}
	if err := ops.LinkDel(link); err != nil {
		current, lookup := ops.LinkByName(v.host.Name)
		if errors.As(lookup, &absent) || lookup == nil && !v.owns(current) {
			return nil
		}
		return errors.Join(err, lookup)
	}
	return nil
}

func (m *InterfaceManager) rollbackVeth(v *vethCreation) error {
	ops, closeLinks, err := m.openLinks()
	if err != nil {
		return err
	}
	defer closeLinks()
	if err := v.remove(ops); err != nil {
		return err
	}
	return m.deleteLeasedNamespace(v.resource)
}

func (m *InterfaceManager) createVeth(ip string) (_ *vethCreation, retErr error) {
	ops, closeLinks, err := m.openLinks()
	if err != nil {
		return nil, err
	}
	defer closeLinks()
	host, peer := util.IpToVeth(ip)
	mac := make(net.HardwareAddr, 6)
	rand.Read(mac)
	mac[0] = mac[0]&0xfc | 2
	v := &vethCreation{host: netlink.LinkAttrs{Name: host, HardwareAddr: mac}}
	pair := &netlink.Veth{LinkAttrs: v.host, PeerName: peer}
	err = ops.LinkAdd(pair)
	v.host.Index = pair.Index
	if errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	// Even a lost acknowledgement can leave our exact host on the bridge.
	defer func() {
		if retErr != nil {
			retErr = rollbackError(retErr, v.remove(ops))
		}
	}()
	if err != nil {
		return nil, err
	}
	link, err := ops.LinkByName(host)
	if err != nil {
		return nil, err
	}
	if !v.owns(link) || link.Attrs().Index <= 0 {
		return nil, fmt.Errorf("unexpected veth identity for %s", host)
	}
	v.host.Index = link.Attrs().Index
	if err = ops.LinkSetUp(link); err != nil {
		return nil, err
	}
	if err = ops.LinkSetMaster(link, m.bridge()); err != nil {
		return nil, err
	}
	p, err := ops.LinkByName(peer)
	if err != nil {
		return nil, err
	}
	if p.Type() != "veth" || p.Attrs().Name != peer {
		return nil, fmt.Errorf("unexpected peer identity for %s", peer)
	}
	if err = ops.LinkSetUp(p); err != nil {
		return nil, err
	}
	if err = m.disablePeerForwarding(peer); err != nil {
		return nil, err
	}
	v.resource = &NetResource{
		SchemaVersion: NetResourceSchemaVersion,
		EndpointType:  EndpointTypeVeth,
		GuestMAC:      append(net.HardwareAddr(nil), p.Attrs().HardwareAddr...),
		Interface:     interfaceFromLink(p),
		Ip:            net.ParseIP(ip),
		Mask:          m.mask,
		Gateway:       m.BridgeIp,
		Type:          "bridge",
	}
	return v, nil
}
