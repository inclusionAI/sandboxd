// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// The pinned netlink version dumps every flow to userspace and discards
// individual delete errors. Ask the kernel for this original source only.
// Older kernels can ignore CTA_FILTER, so always check the tuple again.
func listDNSFlows(ip net.IP) ([][]byte, error) {
	const (
		ctaFilter = 25 // linux/netfilter/nfnetlink_conntrack.h
		origFlags = 1  // CTA_FILTER_ORIG_FLAGS
		sourceIP  = 1  // CTA_FILTER_F_CTA_IP_SRC (native endian)
	)
	req := ctRequest(nl.IPCTNL_MSG_CT_GET, unix.NLM_F_DUMP)
	tuple := nl.NewRtAttr(nl.CTA_TUPLE_ORIG|unix.NLA_F_NESTED, nil)
	addr := tuple.AddRtAttr(nl.CTA_TUPLE_IP|unix.NLA_F_NESTED, nil)
	addr.AddRtAttr(nl.CTA_IP_V4_SRC, ip.To4())
	req.AddData(tuple)
	flags := nl.NewRtAttr(ctaFilter|unix.NLA_F_NESTED, nil)
	flags.AddRtAttr(origFlags, nl.Uint32Attr(sourceIP))
	req.AddData(flags)
	rows, err := req.Execute(unix.NETLINK_NETFILTER, 0)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		rows, err = ctRequest(nl.IPCTNL_MSG_CT_GET, unix.NLM_F_DUMP).Execute(unix.NETLINK_NETFILTER, 0)
	}
	return rows, err
}

func deleteDNSFlows(ip net.IP, filter netlink.CustomConntrackFilter) error {
	rows, err := listDNSFlows(ip)
	if err != nil {
		return fmt.Errorf("list sandbox conntrack entries: %w", err)
	}
	for _, row := range rows {
		if len(row) < 4 {
			return unix.EINVAL
		}
		attrs := row[4:] // skip nfgenmsg
		flow, err := dnsFlow(attrs)
		if err != nil {
			return fmt.Errorf("decode sandbox conntrack entry: %w", err)
		}
		if !filter.MatchConntrackFlow(&flow) {
			continue
		}
		del := ctRequest(nl.IPCTNL_MSG_CT_DELETE, unix.NLM_F_ACK)
		del.AddRawData(attrs) // includes the original tuple and CTA_ID
		if _, err := del.Execute(unix.NETLINK_NETFILTER, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("delete DNS conntrack entry: %w", err)
		}
	}
	return nil
}

func ctRequest(op, flags int) *nl.NetlinkRequest {
	req := nl.NewNetlinkRequest(int(netlink.ConntrackTable)<<8|op, flags)
	req.AddData(&nl.Nfgenmsg{NfgenFamily: unix.AF_INET, Version: nl.NFNETLINK_V0})
	return req
}

// Decode only the fields used by domainPeerConntrackFilter. Keep the raw
// attributes for deletion, including protocols without TCP/UDP ports.
func dnsFlow(data []byte) (netlink.ConntrackFlow, error) {
	var flow netlink.ConntrackFlow
	get := func(data []byte, path ...uint16) ([]byte, error) {
		for _, typ := range path {
			attrs, err := nl.ParseRouteAttr(data)
			if err != nil {
				return nil, err
			}
			data = nil
			for _, attr := range attrs {
				if attr.Attr.Type&nl.NLA_TYPE_MASK == typ {
					data = attr.Value
					break
				}
			}
			if len(data) == 0 {
				return nil, unix.EINVAL
			}
		}
		return data, nil
	}
	var err error
	if flow.Forward.SrcIP, err = get(data, nl.CTA_TUPLE_ORIG, nl.CTA_TUPLE_IP, nl.CTA_IP_V4_SRC); err != nil {
		return flow, err
	}
	if flow.Forward.DstIP, err = get(data, nl.CTA_TUPLE_ORIG, nl.CTA_TUPLE_IP, nl.CTA_IP_V4_DST); err != nil {
		return flow, err
	}
	if flow.Reverse.SrcIP, err = get(data, nl.CTA_TUPLE_REPLY, nl.CTA_TUPLE_IP, nl.CTA_IP_V4_SRC); err != nil {
		return flow, err
	}
	proto, err := get(data, nl.CTA_TUPLE_ORIG, nl.CTA_TUPLE_PROTO, nl.CTA_PROTO_NUM)
	if err != nil {
		return flow, err
	}
	flow.Forward.Protocol = proto[0]
	return flow, nil
}
