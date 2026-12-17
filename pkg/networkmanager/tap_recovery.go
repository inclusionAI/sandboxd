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
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/util/sets"
)

type ephemeralClaim struct {
	key      string
	resource *NetResource
}

// load reconciles durable leases against the versioned endpoint schema. Pooled
// runtimes recover only TAPs. runc's explicitly ephemeral veth/netns leases
// retain their independent lifecycle.
func (m *InterfaceManager) load(ips sets.Set[string]) error {
	return m.loadLeases(ips, m.usingInterfaces.snapshot())
}

func (m *InterfaceManager) loadLeases(ips sets.Set[string], keys []string) error {
	_, ipv4Net, err := net.ParseCIDR(m.IpRange)
	if err != nil {
		return err
	}

	devs, err := m.interfacesOnHost()
	if err != nil {
		return err
	}

	hostIPs := sets.New[string]()
	peerByIP := make(map[string]net.Interface)
	tapByIP := make(map[string]net.Interface)
	for _, dev := range devs {
		switch {
		case strings.HasPrefix(dev.Name, config.HostVethPrefix):
			ip := util.VethToIp(dev.Name)
			if ip.To4() != nil && ipv4Net.Contains(ip) {
				hostIPs.Insert(ip.String())
			}
		case strings.HasPrefix(dev.Name, config.PeerVethPrefix):
			ip := util.VethToIp(dev.Name)
			if ip.To4() != nil && ipv4Net.Contains(ip) {
				peerByIP[ip.String()] = dev
			}
		case strings.HasPrefix(dev.Name, config.TapPrefix):
			ip := util.TapToIp(dev.Name)
			if ip.To4() != nil && ipv4Net.Contains(ip) {
				tapByIP[ip.String()] = dev
			}
		}
	}

	activeTapByIP := make(map[string]string)
	var ephemeralLeases []ephemeralClaim
	namespaces := make(map[string]int)
	livePaths := make(map[string]string)
	for _, id := range keys {
		resource, parseErr := NewNetResource(id)
		if parseErr != nil {
			return fmt.Errorf("decode durable network lease: %w", parseErr)
		}
		if resource.Interface == nil {
			return fmt.Errorf("durable network lease is missing interface metadata: %s", id)
		}
		if resource.Lifecycle == InterfaceLifecycleEphemeral {
			ephemeralLeases = append(ephemeralLeases, ephemeralClaim{id, resource})
			path := filepath.Clean(resource.NetNSPath)
			namespaces[path]++
			if resource.NetNSPath != "" && hostIPs.Has(resource.Ip.String()) {
				if other := livePaths[path]; other != "" && other != id {
					return fmt.Errorf("conflicting live ephemeral leases for %s", path)
				}
				livePaths[path] = id
			}
			continue
		}
		if resource.EndpointType == "" &&
			strings.HasPrefix(resource.Interface.Name, config.PeerVethPrefix) {
			return fmt.Errorf(
				"legacy pooled veth lease %s is still active; drain existing sandboxes before enabling the TAP interface cache",
				resource.Interface.Name,
			)
		}
		if resource.SchemaVersion != NetResourceSchemaVersion ||
			resource.EndpointType != EndpointTypeTap ||
			!strings.HasPrefix(resource.Interface.Name, config.TapPrefix) {
			return fmt.Errorf(
				"unsupported active pooled network lease schema=%d endpoint=%q interface=%q; drain existing sandboxes before upgrading",
				resource.SchemaVersion,
				resource.EndpointType,
				resource.Interface.Name,
			)
		}
		ip := resource.Ip.To4()
		if ip == nil || !ipv4Net.Contains(ip) {
			return fmt.Errorf("active pooled TAP lease has invalid IP %q", resource.Ip)
		}
		if previous, duplicate := activeTapByIP[ip.String()]; duplicate {
			return fmt.Errorf("duplicate active TAP leases for %s: %s and %s", ip, previous, id)
		}
		activeTapByIP[ip.String()] = id
		ips.Delete(ip.String())
	}

	// Index every claimant before cleaning any missing host end. An old
	// durable key may share a legacy path with a different, live token.
	published, err := m.publishedEphemeral()
	if err != nil {
		return err
	}
	knownNetNS := sets.New[string]()
	ephemeralByIP := make(map[string]string)
	for path := range namespaces {
		knownNetNS.Insert(path)
	}
	for path, claim := range published {
		knownNetNS.Insert(path)
		if other := livePaths[path]; other != "" && other != claim.key {
			return fmt.Errorf("conflicting published and live ephemeral leases for %s", path)
		}
		ip := claim.resource.Ip.String()
		if other := ephemeralByIP[ip]; other != "" && other != claim.key {
			return fmt.Errorf("conflicting published ephemeral devices for %s", ip)
		}
		ephemeralByIP[ip] = claim.key
		ips.Delete(ip)
	}
	for _, claim := range ephemeralLeases {
		ip := claim.resource.Ip.String()
		if !hostIPs.Has(ip) {
			continue
		}
		if other := ephemeralByIP[ip]; other != "" && other != claim.key {
			return fmt.Errorf("conflicting ephemeral devices for %s", ip)
		}
		ephemeralByIP[ip] = claim.key
	}
	for _, claim := range ephemeralLeases {
		id, resource := claim.key, claim.resource
		ip := resource.Ip.String()
		path := filepath.Clean(resource.NetNSPath)
		unclaimed := published[path].key == "" && namespaces[path] == 1
		if !hostIPs.Has(ip) {
			m.usingInterfaces.remove(id)
			m.storeMark.Store(true)
			if unclaimed {
				if err := m.deleteLeasedNamespace(resource); err != nil {
					logrus.Warnf("drop stale ephemeral lease %s: %v", id, err)
				}
			}
			continue
		}
		// A failed setup may have quarantined only a veth, with no mount.
		orphan := resource.NetNSPath == ""
		if !orphan && m.sandboxRoot != "" && unclaimed {
			sandboxID, idErr := sandboxIDFromEphemeralNetNSPath(path)
			if idErr != nil {
				return idErr
			}
			_, statErr := os.Stat(filepath.Join(m.sandboxRoot, sandboxID, config.SandboxMetaFile))
			orphan = os.IsNotExist(statErr)
		}
		if orphan {
			if destroyErr := m.destroyDevice(*resource.Interface); destroyErr == nil {
				hostIPs.Delete(ip)
				delete(ephemeralByIP, ip)
				m.usingInterfaces.remove(id)
				m.storeMark.Store(true)
				if unclaimed {
					if err := m.deleteLeasedNamespace(resource); err != nil {
						logrus.Warnf("delete orphaned ephemeral namespace %s: %v", path, err)
					}
				}
				continue
			} else {
				logrus.Warnf("retain orphaned ephemeral lease %s: %v", id, destroyErr)
			}
		}
		ips.Delete(ip)
	}

	for ip, dev := range tapByIP {
		link, linkErr := m.links().LinkByName(dev.Name)
		if linkErr != nil {
			return fmt.Errorf("recover pooled TAP %s: %w", dev.Name, linkErr)
		}
		current, resourceErr := m.tapResource(link, net.ParseIP(ip))
		if resourceErr != nil {
			return resourceErr
		}
		if activeID, active := activeTapByIP[ip]; active {
			stored, parseErr := NewNetResource(activeID)
			if parseErr != nil {
				return parseErr
			}
			// An ifindex mismatch on an active lease means the kernel device
			// was replaced externally: sandboxd never recreates a leased TAP
			// (createTapDevice refuses to replace one, and MAC/bridge repairs
			// do not change the ifindex), and the guest still holds the OLD
			// device — that sandbox's networking is already broken. Refuse to
			// adopt the replacement instead of relabeling a broken state as
			// healthy by refreshing the lease record.
			if stored.Interface.Index != 0 && stored.Interface.Index != link.Attrs().Index {
				return fmt.Errorf(
					"active pooled TAP %s was replaced externally (ifindex %d, durable lease records %d); remove the owning sandbox or restore the device",
					dev.Name, link.Attrs().Index, stored.Interface.Index,
				)
			}
			if stateErr := m.setTapState(stored, true); stateErr != nil {
				return fmt.Errorf("recover active pooled TAP %s: %w", dev.Name, stateErr)
			}
		} else {
			if stateErr := m.setTapState(current, false); stateErr != nil {
				return fmt.Errorf("recover idle pooled TAP %s: %w", dev.Name, stateErr)
			}
			m.interfaces.Push(current.ToString())
		}
		ips.Delete(ip)
	}
	for ip, id := range activeTapByIP {
		if _, found := tapByIP[ip]; !found {
			return fmt.Errorf("active pooled TAP for %s is missing (lease %s)", ip, id)
		}
	}

	// Pooled veth pairs from the pre-TAP cache are safe to remove only when no
	// durable lease owns them. Active legacy leases failed startup above.
	for ip, dev := range peerByIP {
		if !hostIPs.Has(ip) {
			continue
		}
		if _, active := ephemeralByIP[ip]; active {
			return fmt.Errorf("ephemeral veth peer %s unexpectedly remains in the host namespace", dev.Name)
		}
		if destroyErr := m.destroyDevice(dev); destroyErr != nil {
			ips.Delete(ip)
			logrus.Warnf("retain legacy idle veth for %s after cleanup failure: %v", ip, destroyErr)
			continue
		}
		hostIPs.Delete(ip)
		logrus.Infof("deleted legacy idle pooled veth for %s during TAP cache migration", ip)
	}

	// A host end without a durable ephemeral lease can only be left by an
	// interrupted allocation. Delete it rather than making its IP allocatable.
	for ip := range hostIPs {
		if _, active := ephemeralByIP[ip]; active {
			continue
		}
		_, peerName := util.IpToVeth(ip)
		if destroyErr := m.destroyDevice(net.Interface{Name: peerName}); destroyErr != nil {
			ips.Delete(ip)
			logrus.Warnf("retain orphaned host veth for %s after cleanup failure: %v", ip, destroyErr)
		} else {
			logrus.Warnf("deleted orphaned ephemeral host veth for %s", ip)
		}
	}

	entries, readErr := m.ephemeralNamespaces()
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ephemeralNetNSPrefix) {
			continue
		}
		path := filepath.Join(ephemeralNetNSRoot, entry.Name())
		if knownNetNS.Has(path) {
			continue
		}
		if deleteErr := m.deleteEphemeral(path); deleteErr != nil {
			logrus.Warnf("delete orphaned ephemeral namespace %s: %v", path, deleteErr)
		}
	}

	for _, ip := range ips.UnsortedList() {
		if ipv4Net.Contains(net.ParseIP(ip)) {
			m.idleIp.Push(ip)
		}
	}

	logrus.Debugf(
		"load network interface idle num: %v, using num: %v, idle ip: %v",
		m.interfaces.Length(),
		m.usingInterfaces.count(),
		m.idleIp.Length(),
	)
	return nil
}

// publishedEphemeral also protects mounts and host devices absent from
// the pool snapshot. Read only the network annotation from each bundle.
func (m *InterfaceManager) publishedEphemeral() (map[string]ephemeralClaim, error) {
	byPath := make(map[string]ephemeralClaim)
	if m.sandboxRoot == "" {
		return byPath, nil
	}
	entries, err := os.ReadDir(m.sandboxRoot)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !config.IsValidSandboxID(entry.Name()) {
			continue
		}
		dir := filepath.Join(m.sandboxRoot, entry.Name())
		var spec struct{ Annotations map[string]string }
		data, err := os.ReadFile(filepath.Join(dir, config.SandboxSpecFile))
		if os.IsNotExist(err) {
			data, err = os.ReadFile(filepath.Join(dir, config.SandboxMetaFile))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			var meta runtime.SandboxMetadata
			if err := proto.Unmarshal(data, &meta); err != nil {
				return nil, err
			}
			if meta.Labels[config.XPUStartPendingLabel] != "true" {
				continue
			}
			spec.Annotations = meta.Labels
		} else if err != nil {
			return nil, err
		} else if err := json.Unmarshal(data, &spec); err != nil {
			return nil, err
		}
		key := spec.Annotations[config.ResourceAnnotationKeyPrefix+config.ResourceNameInterface]
		if key == "" {
			continue
		}
		resource, err := NewNetResource(key)
		if err != nil {
			return nil, err
		}
		if resource.Lifecycle != InterfaceLifecycleEphemeral || resource.NetNSPath == "" {
			continue
		}
		path := filepath.Clean(resource.NetNSPath)
		if other := byPath[path].key; other != "" && other != key {
			return nil, fmt.Errorf("conflicting published ephemeral leases for %s", path)
		}
		byPath[path] = ephemeralClaim{key, resource}
	}
	return byPath, nil
}
