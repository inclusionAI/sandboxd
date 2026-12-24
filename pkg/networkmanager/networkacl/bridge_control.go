// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"fmt"
	"net"
	"strings"

	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/vishvananda/netlink"
)

const controlOwnerKey = "networkACL.bridgeControl.v1"

func bridgeAddress(link netlink.Link, gateway string) bool {
	if link.Type() != "bridge" {
		return false
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err == nil {
		for _, addr := range addrs {
			if addr.IP.String() == gateway {
				return true
			}
		}
	}
	return false
}

// The control listener outlives sandboxd. Keep its input guard across shutdown,
// even when selective delivery is disabled. Only explicit opt-out removes it.
func (m *Manager) configureControl(bridge string, port, relay uint16) error {
	db, gateway := m.store, m.bridgeIP.String()
	if db == nil && port == 0 {
		return nil
	}
	if db == nil {
		return fmt.Errorf("bridge control requires persistent ownership")
	}
	owner, err := db.LoadRaw(controlOwnerKey)
	if err != nil && !errord.IsNotFound(err) {
		return err
	}
	if len(owner) == 0 && port == 0 {
		return nil
	}
	if len(owner) > 0 && string(owner) != bridge {
		return fmt.Errorf("bridge control ownership mismatch")
	}
	tables, err := runNetworkTool("", "nft", "list", "tables")
	if err != nil {
		return err
	}
	batch := ""
	if strings.Contains("\n"+tables+"\n", "\ntable ip sd_control\n") {
		table, err := runNetworkTool("", "nft", "list", "table", "ip", "sd_control")
		if err != nil {
			return err
		}
		if len(owner) == 0 || !strings.Contains(table, `comment "sandboxd control v1"`) {
			return fmt.Errorf("foreign table ip sd_control")
		}
		batch = "delete table ip sd_control\n"
	}
	if port == 0 {
		if batch != "" {
			if err := nft(batch); err != nil {
				return err
			}
		}
		return db.StoreRaw(controlOwnerKey, nil)
	}
	link, err := netlink.LinkByName(bridge)
	if err != nil || !linkName.MatchString(bridge) || !bridgeAddress(link, gateway) || port == 53 || port == relay {
		return fmt.Errorf("invalid bridge control endpoint %s:%d on %s", gateway, port, bridge)
	}
	m.controlBridge = link.Attrs().Index
	if err := db.StoreRaw(controlOwnerKey, []byte(bridge)); err != nil {
		return err
	}
	// iif resolves to the current ifindex. A replacement bridge must be
	// reconciled before it can reach the listener. TPROXY retains the original
	// destination, so the relay guard only drops direct connections.
	batch += fmt.Sprintf(`create table ip sd_control { comment "sandboxd control v1"; }
add set ip sd_control sources { type ipv4_addr; }
add chain ip sd_control input { type filter hook input priority -20; policy accept; }
add rule ip sd_control input ip daddr %[1]s tcp dport %[2]d iif "%[3]s" ip saddr @sources accept
add rule ip sd_control input ip daddr %[1]s tcp dport %[2]d counter drop
`, gateway, port, bridge)
	if relay != 0 {
		batch += fmt.Sprintf("add rule ip sd_control input ip daddr %s tcp dport %d counter drop\n", gateway, relay)
	}
	sources, err := m.controlSources()
	if err != nil {
		return err
	}
	return nft(batch + sources)
}

// A daemon restart must not revoke control access while runtime inventory
// is pending. Preserve only live, matching bridge ports. Retaining a control
// endpoint does not enable DNS or declare the runtime ready.
func (m *Manager) controlSources() (string, error) {
	if len(m.entries) == 0 {
		return "", nil
	}
	links, err := netlink.LinkList()
	if err != nil {
		return "", err
	}
	ports := make(map[int]string)
	for _, link := range links {
		if link.Attrs().MasterIndex == m.controlBridge {
			ports[link.Attrs().Index] = link.Attrs().Name
		}
	}
	var batch strings.Builder
	for _, e := range m.entries {
		if e.Orphaned {
			continue
		}
		ip := net.ParseIP(e.IP).To4()
		if ip != nil && e.HostVeth != "" && ports[e.IfIndex] == e.HostVeth {
			fmt.Fprintf(&batch, "add element ip sd_control sources { %s }\n", ip)
		}
	}
	return batch.String(), nil
}

func controlSource(ip string, remove bool) error {
	addr := net.ParseIP(ip).To4()
	if addr == nil {
		return fmt.Errorf("invalid control source %q", ip)
	}
	element := fmt.Sprintf(" element ip sd_control sources { %s }\n", addr)
	// Add and delete atomically so rollback and repeated removal are idempotent.
	batch := "add" + element
	if remove {
		batch += "delete" + element
	}
	return nft(batch)
}

func controlReady(bridge, gateway string, control, relay uint16) bool {
	guard, err := runNetworkTool("", "nft", "-n", "-s", "list", "chain", "ip", "sd_control", "input")
	drop := func(port uint16) bool {
		return strings.Contains(guard, fmt.Sprintf("ip daddr %s tcp dport %d counter drop", gateway, port))
	}
	return err == nil && drop(control) && (relay == 0 || drop(relay)) && strings.Contains(guard, fmt.Sprintf("ip daddr %s tcp dport %d iif %q ip saddr @sources accept", gateway, control, bridge))
}
