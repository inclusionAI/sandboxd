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
	"bytes"
	"errors"
	"fmt"
	"net"

	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// NetResourceSchemaVersion is bumped when the persisted endpoint contract
	// changes incompatibly.
	NetResourceSchemaVersion = 1

	EndpointTypeTap  = "tap"
	EndpointTypeVeth = "veth"
)

func deterministicMAC(prefix byte, ip net.IP) (net.HardwareAddr, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("deterministic endpoint MAC requires IPv4, got %q", ip)
	}
	return net.HardwareAddr{0x02, prefix, ip4[0], ip4[1], ip4[2], ip4[3]}, nil
}

// GuestHardwareAddr returns the MAC presented inside a sandbox. Legacy veth
// resources used the peer MAC for both the host endpoint and the guest link.
func (n *NetResource) GuestHardwareAddr() net.HardwareAddr {
	if n == nil {
		return nil
	}
	if len(n.GuestMAC) != 0 {
		return append(net.HardwareAddr(nil), n.GuestMAC...)
	}
	if n.Interface == nil {
		return nil
	}
	return append(net.HardwareAddr(nil), n.Interface.HardwareAddr...)
}

func tapHostMAC(ip net.IP) (net.HardwareAddr, error) {
	return deterministicMAC(0xfd, ip)
}

func tapGuestMAC(ip net.IP) (net.HardwareAddr, error) {
	return deterministicMAC(0xfc, ip)
}

func interfaceFromLink(link netlink.Link) *net.Interface {
	attrs := link.Attrs()
	return &net.Interface{
		Index:        attrs.Index,
		MTU:          attrs.MTU,
		Name:         attrs.Name,
		HardwareAddr: append(net.HardwareAddr(nil), attrs.HardwareAddr...),
		Flags:        attrs.Flags,
	}
}

// The nonpersistent FD owns the entire partial create. A failed exclusive
// attach cannot confer ownership of an existing same-name device.
func (m *InterfaceManager) createTapDevice(ip string) (*NetResource, error) {
	parsed := net.ParseIP(ip)
	if parsed.To4() == nil {
		return nil, fmt.Errorf("TAP requires IPv4: %s", ip)
	}
	name := util.IpToTap(ip)
	req, err := unix.NewIfreq(name)
	if err != nil {
		return nil, err
	}
	req.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	ops, closeLinks, err := m.openLinks()
	if err != nil {
		return nil, err
	}
	defer closeLinks()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return nil, fmt.Errorf("create exclusive TAP %s: %w", name, err)
	}
	link, err := ops.LinkByName(name)
	if err != nil {
		return nil, err
	}
	bridge := m.bridge()
	if mtu := bridge.Attrs().MTU; mtu > 0 && mtu != link.Attrs().MTU {
		if err = ops.LinkSetMTU(link, mtu); err != nil {
			return nil, err
		}
	}
	mac, _ := tapHostMAC(parsed)
	if err = ops.LinkSetHardwareAddr(link, mac); err != nil {
		return nil, err
	}
	if err = ops.LinkSetMaster(link, bridge); err != nil {
		return nil, err
	}
	if err = ops.LinkSetDown(link); err != nil {
		return nil, err
	}
	current, err := ops.LinkByName(name)
	if err != nil {
		return nil, err
	}
	if current.Type() != "tuntap" || current.Attrs().Index != link.Attrs().Index {
		return nil, fmt.Errorf("unexpected TAP identity for %s", name)
	}
	r, err := m.tapResource(current, parsed)
	if err != nil {
		return nil, err
	}
	// No fallible work after persistence. Further cleanup requires this index.
	if err = unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1); err != nil {
		return nil, err
	}
	return r, nil
}

func (m *InterfaceManager) tapResource(link netlink.Link, ip net.IP) (*NetResource, error) {
	guestMAC, err := tapGuestMAC(ip)
	if err != nil {
		return nil, err
	}
	return &NetResource{
		SchemaVersion: NetResourceSchemaVersion,
		EndpointType:  EndpointTypeTap,
		GuestMAC:      guestMAC,
		Interface:     interfaceFromLink(link),
		Ip:            append(net.IP(nil), ip...),
		Mask:          append(net.IPMask(nil), m.mask...),
		Gateway:       append(net.IP(nil), m.BridgeIp...),
		Type:          "bridge",
	}, nil
}

func (m *InterfaceManager) setTapState(resource *NetResource, up bool) error {
	return m.applyTapState(resource, up, false)
}

func (m *InterfaceManager) applyTapState(resource *NetResource, up, retiring bool) error {
	if resource == nil || resource.Interface == nil {
		return errors.New("TAP resource interface is missing")
	}
	if resource.SchemaVersion > NetResourceSchemaVersion {
		return fmt.Errorf(
			"unsupported network resource schema %d (max %d)",
			resource.SchemaVersion,
			NetResourceSchemaVersion,
		)
	}
	if resource.EndpointType != EndpointTypeTap {
		if retiring {
			return fmt.Errorf("cannot verify retiring TAP")
		}
		return nil
	}
	ip4 := resource.Ip.To4()
	if ip4 == nil {
		return fmt.Errorf("TAP resource has invalid IPv4 address %q", resource.Ip)
	}
	expectedName := util.IpToTap(ip4.String())
	if resource.Interface.Name != expectedName {
		return fmt.Errorf(
			"TAP resource identity mismatch: interface %q, want %q",
			resource.Interface.Name,
			expectedName,
		)
	}
	ops, closeLinks, err := m.openLinks()
	if err != nil {
		return err
	}
	defer closeLinks()
	link, err := ops.LinkByName(expectedName)
	if err != nil {
		return fmt.Errorf("find pooled TAP %s: %w", expectedName, err)
	}
	if link == nil || link.Attrs().Name != expectedName {
		return fmt.Errorf("cannot verify pooled TAP %s", expectedName)
	}
	if link.Type() != "tuntap" {
		return fmt.Errorf("pooled endpoint %s has type %q, want tuntap", expectedName, link.Type())
	}
	// A failed Discard can leave a live TAP. Fence only that device,
	// without repairing or adopting a replacement.
	if retiring {
		if resource.Interface.Index <= 0 || link.Attrs().Index != resource.Interface.Index {
			return fmt.Errorf("cannot verify retiring TAP %s", expectedName)
		}
		return ops.LinkSetDown(link)
	}
	// Host-side drift (stale bridge attach, host MAC randomised by an
	// unclean predecessor or foreign tooling) is repaired in place instead of
	// failing the allocation or daemon recovery: the endpoint identity is
	// fully determined by its name, so re-stamping the deterministic
	// attributes can only converge it back to the expected state. Identity
	// violations (wrong type above, wrong name earlier) stay hard errors.
	if m.bridgeLink == nil {
		return fmt.Errorf("pooled TAP %s has no %s to attach to", expectedName, BridgeName)
	}
	if link.Attrs().MasterIndex != m.bridgeLink.Attrs().Index {
		if err := ops.LinkSetMaster(link, m.bridge()); err != nil {
			return fmt.Errorf(
				"reattach pooled TAP %s to %s: %w", expectedName, BridgeName, err,
			)
		}
		logrus.Warnf(
			"networkmanager: repaired pooled TAP %s bridge attach (was not on %s)",
			expectedName, BridgeName,
		)
	}
	expectedHostMAC, _ := tapHostMAC(ip4)
	if !bytes.Equal(link.Attrs().HardwareAddr, expectedHostMAC) {
		if err := ops.LinkSetHardwareAddr(link, expectedHostMAC); err != nil {
			return fmt.Errorf(
				"restore pooled TAP %s host MAC to %s: %w", expectedName, expectedHostMAC, err,
			)
		}
		logrus.Warnf(
			"networkmanager: repaired pooled TAP %s host MAC %s -> %s",
			expectedName, link.Attrs().HardwareAddr, expectedHostMAC,
		)
	}
	expectedGuestMAC, _ := tapGuestMAC(ip4)
	if !bytes.Equal(resource.GuestHardwareAddr(), expectedGuestMAC) {
		return fmt.Errorf(
			"pooled TAP %s guest MAC is %s, want %s",
			expectedName,
			resource.GuestHardwareAddr(),
			expectedGuestMAC,
		)
	}
	if resource.Interface.Index != 0 && resource.Interface.Index != link.Attrs().Index {
		// The kernel ifindex is bookkeeping, not identity (it changes whenever
		// the device is recreated). This refresh only runs on consumer-less
		// paths — a lease being (re)handed out by AllocateFor or returned by
		// Recycle — where the refreshed serialization becomes the string the
		// caller persists and later releases, so records and external holders
		// stay consistent. Recovery of an ACTIVE lease whose device was
		// replaced externally is rejected by load() before this point.
		logrus.Warnf(
			"networkmanager: pooled TAP %s index drifted (%d, lease records %d); refreshing lease",
			expectedName, link.Attrs().Index, resource.Interface.Index,
		)
		resource.Interface.Index = link.Attrs().Index
	}
	if up {
		if err := ops.LinkSetUp(link); err != nil {
			return fmt.Errorf("activate pooled TAP %s: %w", expectedName, err)
		}
		return nil
	}
	if err := ops.LinkSetDown(link); err != nil {
		return fmt.Errorf("deactivate pooled TAP %s: %w", expectedName, err)
	}
	return nil
}
