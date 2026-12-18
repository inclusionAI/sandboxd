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

package util

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"github.com/inclusionAI/sandboxd/config"
	"k8s.io/apimachinery/pkg/util/sets"
)

func IPv4Pool(ipRange string, maxNum uint32) (net.IP, net.IPMask, error) {
	gateway, network, err := net.ParseCIDR(ipRange)
	if err != nil {
		return nil, nil, err
	}
	if _, bits := network.Mask.Size(); bits != 32 || gateway.To4() == nil {
		return nil, nil, fmt.Errorf("ip_range %q must be IPv4", ipRange)
	}
	g := uint64(binary.BigEndian.Uint32(gateway.To4()))
	b := g | uint64(^binary.BigEndian.Uint32(network.Mask))
	var available uint64
	if b > g {
		available = b - g - 1
	}
	if b <= g || available < uint64(maxNum) {
		return nil, nil, fmt.Errorf("ip_range %q has %d available addresses after gateway, need %d", ipRange, available, maxNum)
	}
	return gateway, network.Mask, nil
}

func GenerateIp(ipRange string, maxNum uint32) (net.IP, net.IPMask, sets.Set[string], error) {
	gateway, mask, err := IPv4Pool(ipRange, maxNum)
	if err != nil {
		return nil, nil, nil, err
	}
	g := binary.BigEndian.Uint32(gateway.To4())
	ips := sets.New[string]()
	ip := make(net.IP, 4)
	for i := uint32(1); i <= maxNum; i++ {
		binary.BigEndian.PutUint32(ip, g+i)
		ips.Insert(ip.String())
	}
	return gateway, mask, ips, nil
}

func IpToVeth(ip string) (host, peer string) {
	parsedIp := net.ParseIP(ip)
	ipInHex := hex.EncodeToString(parsedIp.To4())
	return config.HostVethPrefix + ipInHex, config.PeerVethPrefix + ipInHex
}

func IpToTap(ip string) string {
	parsedIP := net.ParseIP(ip)
	ipInHex := hex.EncodeToString(parsedIP.To4())
	return config.TapPrefix + ipInHex
}

func VethToIp(veth string) net.IP {
	if strings.HasPrefix(veth, config.HostVethPrefix) {
		veth = veth[len(config.HostVethPrefix):]
	} else if strings.HasPrefix(veth, config.PeerVethPrefix) {
		veth = veth[len(config.PeerVethPrefix):]
	}
	ip, _ := hex.DecodeString(veth)
	return ip
}

func TapToIp(tap string) net.IP {
	tap = strings.TrimPrefix(tap, config.TapPrefix)
	ip, _ := hex.DecodeString(tap)
	return ip
}
