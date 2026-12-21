// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Reserved by the node, never supplied by the sandbox policy. TC owns bits
// 24-26; only a successful TPROXY lookup sets bit 26 in PREROUTING.
const (
	deliveryTable    = 31901
	deliveryPriority = 10901
	deliveryMask     = 0x07000000
	intercepted      = 0x06000000
	steeringOwnerKey = "networkACL.steering.v1"
)

type steering struct {
	db      store.DbStore
	port    uint16
	bridge  string
	gateway string
	local   []netip.AddrPort
	ifIndex uint32
	healthy atomic.Bool
	broute  bool
}

var linkName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func runNetworkTool(input, tool string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func nft(input string) error {
	_, err := runNetworkTool(input, "nft", "-f", "-")
	return err
}

func localEndpoints(raw []string, listener uint16) ([]netip.AddrPort, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("list node addresses: %w", err)
	}
	local := make(map[string]bool)
	for _, a := range addrs {
		if network, ok := a.(*net.IPNet); ok {
			local[network.IP.String()] = true
		}
	}
	var endpoints []netip.AddrPort
	for _, item := range raw {
		ep, err := netip.ParseAddrPort(item)
		if err != nil || !ep.Addr().Is4() || !ep.Addr().IsGlobalUnicast() || !local[ep.Addr().String()] ||
			ep.Port() == 0 || ep.Port() == 53 || ep.Port() == listener {
			return nil, fmt.Errorf("invalid trusted local TCP endpoint %q: require a node IPv4 address and non-reserved port", item)
		}
		if !slices.Contains(endpoints, ep) {
			endpoints = append(endpoints, ep)
		}
	}
	return endpoints, nil
}

func (s *steering) rules() string {
	var reserved, direct strings.Builder
	source := fmt.Sprintf("iifname %q", s.bridge)
	priority := "mangle"
	var early, ports, guard string
	if s.broute {
		// br_netfilter would run TPROXY before the bridge hands the skb to
		// IPv4, losing its transparent socket. Route only enrolled pairs.
		early = fmt.Sprintf(`add set bridge sd_delivery endpoints { type ifname . ipv4_addr; }
add chain bridge sd_delivery early { type filter hook prerouting priority -310; policy accept; }
add rule bridge sd_delivery early meta ibrname %q iifname . ip saddr @endpoints meta pkttype set host meta broute set 1
`, s.bridge)
		// Run strictly after iptables mangle and before destination NAT.
		priority = "mangle + 1"
		source = "iifname . ip saddr @endpoints"
		ports = "add set ip sd_delivery endpoints { type ifname . ipv4_addr; }\n"
		guard = fmt.Sprintf("add rule ip sd_delivery forward %s oifname %q counter drop\n", source, s.bridge)
	}
	for _, ep := range s.local {
		// A conflicting PROXY selection must neither reach the listener nor
		// silently become a direct connection to a node service.
		fmt.Fprintf(&reserved, "add rule ip sd_delivery pre %s ip daddr %s tcp dport %d meta mark & 0x07000000 == 0x02000000 counter drop\n", source, ep.Addr(), ep.Port())
		fmt.Fprintf(&direct, "add rule ip sd_delivery input %s ip daddr %s tcp dport %d meta mark & 0x07000000 == 0x01000000 counter accept\n", source, ep.Addr(), ep.Port())
	}
	return fmt.Sprintf(`create table bridge sd_delivery { comment "sandboxd selective v1"; }
%[7]sadd chain bridge sd_delivery lateral { type filter hook forward priority -310; policy accept; }
add rule bridge sd_delivery lateral meta ibrname "%[1]s" ether type ip meta mark & 0x07000000 != 0 counter drop
create table ip sd_delivery { comment "sandboxd selective v1"; }
%[8]sadd chain ip sd_delivery pre { type filter hook prerouting priority %[10]s; policy accept; }
%[4]sadd rule ip sd_delivery pre %[6]s meta mark & 0x07000000 == 0x02000000 meta l4proto tcp tproxy to :%[2]d meta mark set meta mark | 0x04000000 counter accept
add rule ip sd_delivery pre %[6]s meta mark & 0x07000000 == 0x02000000 counter drop
add chain ip sd_delivery forward { type filter hook forward priority -10; policy accept; }
add rule ip sd_delivery forward %[6]s meta mark & 0x03000000 == 0x02000000 counter drop
%[9]sadd chain ip sd_delivery input { type filter hook input priority -10; policy accept; }
add rule ip sd_delivery input %[6]s ip daddr %[3]s meta l4proto { tcp, udp } th dport 53 meta mark & 0x07000000 == 0x01000000 accept
%[5]sadd rule ip sd_delivery input %[6]s meta mark & 0x07000000 { 0x01000000, 0x02000000 } counter drop
`, s.bridge, s.port, s.gateway, reserved.String(), direct.String(), source, early, ports, guard, priority)
}

// If PREROUTING is missing, or its route disappears, neither a pending
// nor a delivered proxy mark may fall through to the main routing table.
func (s *steering) fallback(action string) error {
	args := []string{"-4", "rule", action, "priority", strconv.Itoa(deliveryPriority + 1)}
	if !s.broute {
		args = append(args, "iif", s.bridge)
	}
	_, err := runNetworkTool("", "ip", append(args, "fwmark", "0x02000000/0x03000000", "prohibit")...)
	return err
}

func (s *steering) deliveryRule() *netlink.Rule {
	r := netlink.NewRule()
	if !s.broute {
		r.IifName = s.bridge
	}
	r.Family = unix.AF_INET
	r.Table = deliveryTable
	r.Priority = deliveryPriority
	r.Mask = deliveryMask
	r.Mark = intercepted
	return r
}

func deliveryRoute() (netlink.Route, error) {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return netlink.Route{}, err
	}
	return netlink.Route{LinkIndex: lo.Attrs().Index, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST, Table: deliveryTable, Protocol: unix.RTPROT_STATIC, Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}}, nil
}

type routingState struct{ route, rule, guard bool }

// Installation and the periodic probe must recognize the same routing state.
func (s *steering) routing(route netlink.Route) (routingState, error) {
	var state routingState
	routes, err := netlink.RouteListFiltered(unix.AF_INET, &route, netlink.RT_FILTER_TABLE)
	if err != nil {
		return state, err
	}
	for _, r := range routes {
		if len(routes) != 1 || r.Type != route.Type || r.Protocol != route.Protocol || r.LinkIndex != route.LinkIndex || (r.Dst != nil && r.Dst.String() != "0.0.0.0/0") {
			return state, fmt.Errorf("routing table %d already in use", deliveryTable)
		}
	}
	rules, err := netlink.RuleList(unix.AF_INET)
	if err != nil {
		return state, err
	}
	state.route = len(routes) != 0
	iif := s.deliveryRule().IifName
	for _, r := range rules {
		if r.Priority == deliveryPriority+1 {
			details, e := runNetworkTool("", "ip", "-4", "rule", "show", "priority", strconv.Itoa(r.Priority))
			if e != nil || state.guard || r.IifName != iif || r.Mark != 0x02000000 || r.Mask != 0x03000000 || !strings.HasSuffix(strings.TrimSpace(details), "prohibit") {
				return state, fmt.Errorf("delivery fallback rule conflict")
			}
			state.guard = true
			continue
		}
		if r.Priority != deliveryPriority && r.Table != deliveryTable && (r.Mark < 0 || r.Mask&deliveryMask == 0) {
			continue
		}
		if state.rule || r.Priority != deliveryPriority || r.Table != deliveryTable || r.Mask != deliveryMask || r.Mark != intercepted || r.Invert || r.IifName != iif || r.OifName != "" || r.Src != nil || r.Dst != nil {
			return state, fmt.Errorf("delivery mark, priority or routing table conflict: %s", r.String())
		}
		state.rule = true
	}
	return state, nil
}

// Refuse to overwrite foreign tables, policy rules or routes. On restart the
// two static tables are replaced in one nft commit.
func (s *steering) install() error {
	if !linkName.MatchString(s.bridge) || s.port == 53 {
		return fmt.Errorf("invalid bridge or reserved delivery port")
	}
	link, err := netlink.LinkByName(s.bridge)
	if err != nil {
		return err
	}
	s.ifIndex = uint32(link.Attrs().Index)
	batch, err := ownedTables()
	if err != nil {
		return err
	}
	recovering, err := s.owned()
	if err != nil {
		return err
	}
	return s.installRules(batch, recovering || batch != "")
}

func (s *steering) owned() (bool, error) {
	if s.db == nil {
		return false, nil
	}
	value, err := s.db.LoadRaw(steeringOwnerKey)
	if errord.IsNotFound(err) || (err == nil && len(value) == 0) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if string(value) == "iptables:"+s.bridge {
		if s.port == 0 {
			s.broute = true
		}
		if !s.broute {
			return false, fmt.Errorf("drain and disable selective delivery before switching backend")
		}
		return true, nil
	}
	if string(value) != s.bridge || s.broute {
		return false, fmt.Errorf("selective delivery bridge ownership mismatch")
	}
	return true, nil
}

// CleanupDisabled handles a restart that disables the entire ACL plugin.
// A node that never enabled delivery must not require nft or policy routing.
func CleanupDisabled(db store.DbStore, bridge string) error {
	return (&Manager{store: db}).disableSteering(bridge)
}

func (m *Manager) disableSteering(bridge string) error {
	s := &steering{db: m.store, bridge: bridge}
	owned, err := s.owned()
	if err != nil {
		return err
	}
	if owned && m.entries == nil {
		m.entries = make(map[string]persistedEntry)
		if err := m.loadState(); err != nil {
			return err
		}
	}
	for _, entry := range m.entries {
		if entry.Policy.RequiresProxy() {
			return fmt.Errorf("drain selective sandboxes before disabling selective egress")
		}
	}
	if !owned {
		return nil
	}
	return s.close()
}

func ownedTables() (string, error) {
	tables, err := runNetworkTool("", "nft", "list", "tables")
	if err != nil {
		return "", err
	}
	var batch strings.Builder
	for _, family := range []string{"ip", "bridge"} {
		name := "table " + family + " sd_delivery"
		if !strings.Contains("\n"+tables+"\n", "\n"+name+"\n") {
			continue
		}
		current, e := runNetworkTool("", "nft", "list", "table", family, "sd_delivery")
		if e != nil {
			return "", e
		}
		if !strings.Contains(current, `comment "sandboxd selective v1"`) {
			return "", fmt.Errorf("foreign %s", name)
		}
		batch.WriteString("delete " + name + "\n")
	}
	return batch.String(), nil
}

func (s *steering) installRules(batch string, recovering bool) error {
	route, err := deliveryRoute()
	if err != nil {
		return err
	}
	prev, err := s.routing(route)
	if err != nil {
		return err
	}
	if !recovering && prev != (routingState{}) {
		return fmt.Errorf("delivery routing resources already in use")
	}
	// Journal ownership before the first routing change. A crash before
	// nft commits otherwise leaves no evidence that these routes are ours.
	if s.db != nil {
		owner := s.bridge
		if s.broute {
			owner = "iptables:" + owner
		}
		if err := s.db.StoreRaw(steeringOwnerKey, []byte(owner)); err != nil {
			return err
		}
	}
	if !prev.guard {
		if err = s.fallback("add"); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				_ = s.fallback("del")
			}
		}()
	}
	if !prev.route {
		if err = netlink.RouteAdd(&route); err != nil {
			return err
		}
	}
	if !prev.rule {
		if err = netlink.RuleAdd(s.deliveryRule()); err != nil {
			if !prev.route {
				err = errors.Join(err, netlink.RouteDel(&route))
			}
			return err
		}
	}
	if err = nft(batch + s.rules()); err != nil {
		if !prev.rule {
			err = errors.Join(err, netlink.RuleDel(s.deliveryRule()))
		}
		if !prev.route {
			err = errors.Join(err, netlink.RouteDel(&route))
		}
	}
	return err
}

func (s *steering) close() error {
	batch, err := ownedTables()
	if err != nil {
		return err
	}
	route, err := deliveryRoute()
	if err != nil {
		return err
	}
	state, err := s.routing(route)
	if err != nil {
		return err
	}
	if state.rule {
		if err := netlink.RuleDel(s.deliveryRule()); err != nil {
			return err
		}
	}
	if state.route {
		if err := netlink.RouteDel(&route); err != nil {
			return err
		}
	}
	if state.guard {
		if err := s.fallback("del"); err != nil {
			return err
		}
	}
	if batch != "" {
		if err := nft(batch); err != nil {
			return err
		}
	}
	if s.db != nil {
		return s.db.StoreRaw(steeringOwnerKey, nil)
	}
	return nil
}

func (s *steering) monitor(stop <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.healthy.Store(s.probe())
		case <-stop:
			return
		}
	}
}

// ss -H -4 -lnt prints state, queues, local endpoint, then peer.
// The peer wildcard says nothing about the actual bind address.
func transparentListener(out string, port uint16) bool {
	fields := strings.Fields(out)
	return len(fields) >= 5 && fields[0] == "LISTEN" && strings.Count(out, "LISTEN") == 1 &&
		fields[3] == "0.0.0.0:"+strconv.Itoa(int(port)) && strings.Contains(out, "transparent")
}

// Admission reads the last sample without invoking external tools;
// the dataplane never relaxes its forwarding rules based on this sample.
func (s *steering) probe() bool {
	link, err := netlink.LinkByName(s.bridge)
	if err != nil || uint32(link.Attrs().Index) != s.ifIndex {
		return false
	}
	// A normal listening socket is not an IP_TRANSPARENT endpoint.
	out, err := runNetworkTool("", "ss", "-H", "-4", "-lnt", "--inet-sockopt", "sport", "=", fmt.Sprintf(":%d", s.port))
	if err != nil || !transparentListener(out, s.port) {
		return false
	}
	pre, err := runNetworkTool("", "nft", "list", "chain", "ip", "sd_delivery", "pre")
	if err != nil || !strings.Contains(pre, fmt.Sprintf("tproxy to :%d ", s.port)) {
		return false
	}
	if s.broute {
		early, err := runNetworkTool("", "nft", "list", "chain", "bridge", "sd_delivery", "early")
		if err != nil || !strings.Contains(early, "broute set 1") {
			return false
		}
	}
	_, err = runNetworkTool("", "nft", "list", "chain", "bridge", "sd_delivery", "lateral")
	if err != nil {
		return false
	}
	route, err := deliveryRoute()
	if err != nil {
		return false
	}
	state, err := s.routing(route)
	return err == nil && state.route && state.rule && state.guard
}
