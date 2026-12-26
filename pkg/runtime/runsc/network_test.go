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

package runsc

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
)

func TestBuildNetworkArgs(t *testing.T) {
	rawSocket, err := os.CreateTemp(t.TempDir(), "raw-socket")
	if err != nil {
		t.Fatal(err)
	}
	defer rawSocket.Close()

	args, err := BuildNetworkArgs(NetworkConfig{
		Interface: &net.Interface{
			Index:        1,
			MTU:          1500,
			Name:         "tap.0a580002",
			HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		},
		IP:          net.ParseIP("10.88.0.2"),
		LinkAddress: net.HardwareAddr{0x02, 0xfc, 0x0a, 0x58, 0x00, 0x02},
		Mask:        net.CIDRMask(24, 32),
		Gateway:     net.ParseIP("10.88.0.1"),
	}, rawSocket)
	if err != nil {
		t.Fatal(err)
	}
	if len(args.FDBasedLinks) != 1 || args.FDBasedLinks[0].Name != "eth0" || args.Defaultv4Gateway.Name != "eth0" {
		t.Fatalf("guest links = %+v, default route = %+v", args.FDBasedLinks, args.Defaultv4Gateway)
	}
	if len(args.LoopbackLinks) != 1 {
		t.Fatalf("loopback links = %+v", args.LoopbackLinks)
	}

	want := map[string]int{
		"127.0.0.1": 8,
		"::1":       128,
	}
	got := make(map[string]int)
	for _, address := range args.LoopbackLinks[0].Addresses {
		got[address.Address.String()] = address.PrefixLen
	}
	if len(got) != len(want) {
		t.Fatalf("loopback addresses = %+v, want %+v", got, want)
	}
	for address, prefixLen := range want {
		if got[address] != prefixLen {
			t.Fatalf("loopback address %s/%d missing from %+v", address, prefixLen, got)
		}
	}
}

func TestBuildNetworkArgsV3EdgeCases(t *testing.T) {
	rawSocket, err := os.CreateTemp(t.TempDir(), "raw-socket")
	if err != nil {
		t.Fatal(err)
	}
	defer rawSocket.Close()

	// net.ParseIP returns a 16-byte IPv4-in-IPv6 slice. V3 must unmap it so no
	// "::ffff:" prefix is ever emitted.
	ip16 := net.ParseIP("10.88.0.2")
	gw16 := net.ParseIP("10.88.0.1")
	if len(ip16) != net.IPv6len || len(gw16) != net.IPv6len {
		t.Fatalf("expected 16-byte slices from net.ParseIP, got %d and %d", len(ip16), len(gw16))
	}

	args, err := buildNetworkArgsV3(NetworkConfig{
		Interface: &net.Interface{
			Index:        1,
			MTU:          1500,
			Name:         "tap.0a580002",
			HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		},
		IP:          ip16,
		LinkAddress: net.HardwareAddr{0x02, 0xfc, 0x0a, 0x58, 0x00, 0x02},
		Mask:        net.CIDRMask(24, 32),
		Gateway:     gw16,
	}, rawSocket)
	if err != nil {
		t.Fatal(err)
	}

	fp, ok := any(args).(filePayloader)
	if !ok || len(fp.filePayload()) != 1 {
		t.Fatalf("createLinksAndRoutesArgsV3 must implement filePayloader with 1 FD")
	}
	if len(args.FDBasedLinks) != 1 || args.FDBasedLinks[0].Name != "eth0" || args.Defaultv4Gateway.Name != "eth0" {
		t.Fatalf("guest NIC name must remain eth0: links=%+v default=%+v", args.FDBasedLinks, args.Defaultv4Gateway)
	}

	// Host bits preserved on interface address, cleared on route destination.
	ifaceAddr := args.FDBasedLinks[0].Addresses[0]
	if !ifaceAddr.Addr().Is4() || ifaceAddr.Addr().Is4In6() || ifaceAddr.String() != "10.88.0.2/24" {
		t.Fatalf("interface address = %q (is4=%t, is4in6=%t), want 10.88.0.2/24",
			ifaceAddr.String(), ifaceAddr.Addr().Is4(), ifaceAddr.Addr().Is4In6())
	}
	routeDest := args.FDBasedLinks[0].Routes[0].Destination
	if routeDest != routeDest.Masked() || routeDest.String() != "10.88.0.0/24" {
		t.Fatalf("route destination = %q (masked=%q), want 10.88.0.0/24", routeDest.String(), routeDest.Masked().String())
	}
	if args.FDBasedLinks[0].Routes[0].Gateway.IsValid() {
		t.Fatalf("direct route gateway must be zero/invalid, got %v", args.FDBasedLinks[0].Routes[0].Gateway)
	}
	if got := args.Defaultv4Gateway.Route.Destination.String(); got != "0.0.0.0/0" {
		t.Fatalf("default v4 destination = %q, want 0.0.0.0/0", got)
	}
	if gw := args.Defaultv4Gateway.Route.Gateway; !gw.Is4() || gw.Is4In6() || gw.String() != "10.88.0.1" {
		t.Fatalf("default v4 gateway = %q, want 10.88.0.1", gw.String())
	}

	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "::ffff:") {
		t.Fatalf("v3 payload contains IPv4-mapped IPv6 address: %s", raw)
	}
	var decoded struct {
		Defaultv6Gateway struct {
			Route struct {
				Destination string `json:"Destination"`
				Gateway     string `json:"Gateway"`
			} `json:"Route"`
			Name string `json:"Name"`
		} `json:"Defaultv6Gateway"`
		FDBasedLinks []struct {
			Routes []struct {
				Gateway string `json:"Gateway"`
			} `json:"Routes"`
		} `json:"FDBasedLinks"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Defaultv6Gateway.Route.Destination != "" || decoded.Defaultv6Gateway.Route.Gateway != "" || decoded.Defaultv6Gateway.Name != "" {
		t.Fatalf("zero Defaultv6Gateway must serialize empty strings, got %+v", decoded.Defaultv6Gateway)
	}
	if decoded.FDBasedLinks[0].Routes[0].Gateway != "" {
		t.Fatalf("zero direct route gateway must serialize empty string, got %q", decoded.FDBasedLinks[0].Routes[0].Gateway)
	}
}
