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
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/runcshim"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/errord"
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

	hostIPs, conflicts := sets.New[string](), sets.New[string]()
	peerByIP := make(map[string]net.Interface)
	tapByIP := make(map[string]net.Interface)
	for _, dev := range devs {
		switch {
		case strings.HasPrefix(dev.Name, config.HostVethPrefix):
			ip := util.VethToIp(dev.Name)
			if ip.To4() != nil && ipv4Net.Contains(ip) {
				host, _ := util.IpToVeth(ip.String())
				if _, err := lookupHostVeth(m.links(), dev.Name); err != nil || host != dev.Name {
					logrus.Warnf("protect IP %s: unverified host veth %q (%v)", ip, dev.Name, err)
					conflicts.Insert(ip.String())
					continue
				}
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
	durableIPs := make(map[string]int)
	durablePaths := make(map[string]int)
	livePaths := make(map[string]int)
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
			durableIPs[resource.Ip.String()]++
			durablePaths[path]++
			if resource.NetNSPath != "" && hostIPs.Has(resource.Ip.String()) {
				livePaths[path]++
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
		if !m.retiring[id] {
			ips.Delete(ip.String())
		} else if resource.Interface.Name != util.IpToTap(ip.String()) {
			return fmt.Errorf("invalid retiring TAP identity for %s", ip)
		}
	}

	// Index all bundles and active keys before acting on any one of them.
	bundles, err := m.ephemeralBundles("")
	if err != nil {
		return err
	}
	knownNetNS := bundles.uncertain.Clone()
	held := bundles.uncertainIPs.Union(conflicts)
	for path, owner := range bundles.published {
		knownNetNS.Insert(path)
		// A matching durable key is accounted for below, after recovery.
		if !m.usingInterfaces.has(owner.key) {
			held.Insert(owner.resource.Ip.String())
		}
	}
	for _, claim := range ephemeralLeases {
		r := claim.resource
		ip, path := r.Ip.String(), filepath.Clean(r.NetNSPath)
		knownNetNS.Insert(path)
		_, peerOnHost := peerByIP[ip]
		_, tapOnHost := tapByIP[ip]
		live := hostIPs.Has(ip)
		// Missing old host ends sharing a successor's path can be forgotten
		// without ever touching the mount, even for pre-inode records.
		owner := bundles.published[path].key
		shared := !live && (livePaths[path] > 0 || (owner != "" && owner != claim.key))
		var err error
		switch {
		case durableIPs[ip] != 1 || activeTapByIP[ip] != "":
			err = fmt.Errorf("multiple durable leases")
		case tapOnHost || m.retiring[claim.key]:
			err = fmt.Errorf("conflicting TAP or discard intent")
		case bundles.uncertainIPs.Has(ip) || conflicts.Has(ip):
			err = fmt.Errorf("ambiguous ephemeral IP ownership")
		case shared:
			err = m.retireLease(claim.key)
		case !live && durablePaths[path] > 1 && r.NetNSPath != "":
			err = fmt.Errorf("multiple stale leases for namespace")
		case bundles.uncertain.Has(path) || livePaths[path] > 1 || (peerOnHost && r.NetNSPath != ""):
			err = fmt.Errorf("ambiguous namespace ownership")
		default:
			err = m.recoverEphemeral(claim, bundles, live)
		}
		if err != nil {
			logrus.Warnf("quarantine ephemeral lease for %s (%s): %v", ip, path, err)
			if m.quarantined == nil {
				m.quarantined = make(map[string]error)
			}
			m.quarantined[claim.key] = err
		}
		if m.usingInterfaces.has(claim.key) {
			ips.Delete(ip)
			held.Insert(ip)
		} else if live {
			hostIPs.Delete(ip)
		}
	}
	// A damaged bundle can also outlive its DB key. If its mount is still
	// present, unidentified host ends cannot safely be swept as orphans.
	for path := range bundles.uncertain {
		if livePaths[path] == 0 {
			if _, err := m.namespaceInode(path); !os.IsNotExist(err) {
				held = held.Union(hostIPs)
				ips.Delete(hostIPs.UnsortedList()...)
				break
			}
		}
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
			if conflicts.Has(ip) {
				return fmt.Errorf("active pooled TAP for %s conflicts with an unverified host device", ip)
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
			if m.retiring[activeID] {
				if stored.Interface.Index <= 0 || link.Attrs().Name != stored.Interface.Name || link.Type() != "tuntap" {
					return fmt.Errorf("cannot verify retiring TAP %s", dev.Name)
				}
				if err := m.links().LinkDel(link); err != nil {
					return fmt.Errorf("delete retiring TAP %s: %w", dev.Name, err)
				}
				continue
			}
			if stateErr := m.setTapState(stored, true); stateErr != nil {
				return fmt.Errorf("recover active pooled TAP %s: %w", dev.Name, stateErr)
			}
		} else if !held.Has(ip) {
			if stateErr := m.setTapState(current, false); stateErr != nil {
				return fmt.Errorf("recover idle pooled TAP %s: %w", dev.Name, stateErr)
			}
			m.interfaces.Push(current)
		}
		ips.Delete(ip)
	}
	for ip, id := range activeTapByIP {
		// Only a durable discard intent permits a missing TAP. The IP
		// remains in the candidate set until all removals have committed.
		if m.retiring[id] {
			if err := m.retireLease(id); err != nil {
				return err
			}
			continue
		}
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
		if held.Has(ip) {
			continue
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
		if held.Has(ip) {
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

	// Finalize publication holds only after startup Drops. Live leases,
	// quarantined addresses and surviving TAPs have left the generated set.
	for ip, claims := range bundles.byIP {
		if !ips.Has(ip) || !held.Has(ip) || conflicts.Has(ip) ||
			bundles.uncertainIPs.Has(ip) || bundles.writtenIPs.Has(ip) {
			continue
		}
		if m.heldBundles == nil {
			m.heldBundles = make(map[string]*NetResource)
		}
		for _, claim := range claims {
			m.heldBundles[claim.key] = claim.resource
		}
	}
	ips.Delete(held.UnsortedList()...)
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

// Publication and path protection are separate. A complete spec written
// before meta.pb can corroborate a durable key but cannot claim the lease.
type ephemeralBundles struct {
	published    map[string]ephemeralClaim
	byIP         map[string][]ephemeralClaim
	written      map[string]string
	writtenIPs   sets.Set[string]
	uncertain    sets.Set[string]
	uncertainIPs sets.Set[string]
}

func (m *InterfaceManager) ephemeralBundles(retryKey string) (*ephemeralBundles, error) {
	b := &ephemeralBundles{
		published:    make(map[string]ephemeralClaim),
		byIP:         make(map[string][]ephemeralClaim),
		written:      make(map[string]string),
		writtenIPs:   sets.New[string](),
		uncertain:    sets.New[string](),
		uncertainIPs: sets.New[string](),
	}
	if m.sandboxRoot == "" {
		return b, nil
	}
	entries, err := os.ReadDir(m.sandboxRoot)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() || !config.IsValidSandboxID(id) {
			continue
		}
		path := ephemeralNetNSPath(id)
		dir := filepath.Join(m.sandboxRoot, id)
		claim, published, err := readEphemeralBundle(dir, id)
		// Missing or unreadable metadata for the exact retry key prevents
		// release without proving that another lease owns the IP.
		if retryKey != "" && claim.key == retryKey && !published {
			continue
		}
		if err != nil {
			logrus.Warnf("protect ephemeral namespace for %s: %v", id, err)
			b.uncertain.Insert(path)
			// A contradictory bundle can protect its IP but cannot prove ownership.
			if claim.resource != nil && claim.resource.Ip.To4() != nil {
				b.uncertainIPs.Insert(claim.resource.Ip.String())
			}
			continue
		}
		if !published {
			if claim.key != "" {
				b.written[path] = claim.key
				b.writtenIPs.Insert(claim.resource.Ip.String())
			}
			// The shim can start before metadata publication. Keep the
			// unpublished IP claim even when a marker protects its path.
			if err := checkRuntimeMarkers(dir); err != nil {
				b.uncertain.Insert(path)
			}
			continue
		}
		if claim.key == "" {
			b.uncertain.Insert(path)
			continue
		}
		b.published[path] = claim
		ip := claim.resource.Ip.String()
		b.byIP[ip] = append(b.byIP[ip], claim)
	}
	return b, nil
}

func readEphemeralBundle(dir, id string) (ephemeralClaim, bool, error) {
	var meta runtime.SandboxMetadata
	data, err := os.ReadFile(filepath.Join(dir, config.SandboxMetaFile))
	published := !os.IsNotExist(err)
	// Even with damaged metadata, the OCI spec may identify an IP to protect.
	var metaErr error
	if published {
		metaErr = err
		if metaErr == nil {
			metaErr = proto.Unmarshal(data, &meta)
		}
	}
	var spec struct{ Annotations map[string]string }
	data, err = os.ReadFile(filepath.Join(dir, config.SandboxSpecFile))
	switch {
	case os.IsNotExist(err) && !published:
		return ephemeralClaim{}, false, nil
	case os.IsNotExist(err) && metaErr == nil && meta.Labels[config.XPUStartPendingLabel] == "true":
		spec.Annotations = meta.Labels
	case err != nil:
		return ephemeralClaim{}, false, err
	default:
		if err := json.Unmarshal(data, &spec); err != nil {
			return ephemeralClaim{}, false, err
		}
	}
	if metaErr == nil && meta.ID != "" && meta.ID != id {
		metaErr = fmt.Errorf("metadata owner mismatch")
	}
	key := spec.Annotations[config.ResourceAnnotationKeyPrefix+config.ResourceNameInterface]
	if key == "" {
		return ephemeralClaim{}, published, metaErr
	}
	r, err := NewNetResource(key)
	if err != nil {
		return ephemeralClaim{}, false, err
	}
	if r.Lifecycle != InterfaceLifecycleEphemeral {
		return ephemeralClaim{}, published, metaErr
	}
	if metaErr != nil {
		var readErr *os.PathError
		if errors.As(metaErr, &readErr) && r.matchesEphemeralOwner(id) {
			return ephemeralClaim{key, r}, false, metaErr
		}
		return ephemeralClaim{resource: r}, false, metaErr
	}
	if !r.matchesEphemeralOwner(id) || (meta.RuntimeHandler != "" && meta.RuntimeHandler != config.RuntimeNameRunc) {
		return ephemeralClaim{resource: r}, false, fmt.Errorf("invalid ephemeral identity")
	}
	return ephemeralClaim{key, r}, published, nil
}

var errAwaitRuncDelete = errors.New("cannot exclude running sandbox (runtime.json)")

func checkRuntimeMarkers(dir string) error {
	// runc Delete can leave both PID files alongside its ownership marker.
	// A foreign or damaged marker must never authorize a retry.
	data, err := os.ReadFile(filepath.Join(dir, "runtime.json"))
	if !os.IsNotExist(err) {
		var marker struct{ Runtime string }
		if err == nil && json.Unmarshal(data, &marker) == nil && marker.Runtime == config.RuntimeNameRunc {
			return errAwaitRuncDelete
		}
		return fmt.Errorf("cannot verify runc runtime marker")
	}
	for _, marker := range []string{runcshim.ShimPIDFile, runcshim.InitPIDFile} {
		if _, err := os.Stat(filepath.Join(dir, marker)); !os.IsNotExist(err) {
			return fmt.Errorf("cannot exclude running sandbox (%s)", marker)
		}
	}
	return nil
}

func (r *NetResource) matchesEphemeralOwner(id string) bool {
	_, peer := util.IpToVeth(r.Ip.String())
	return r.Ip.To4() != nil && r.Interface != nil && r.Interface.Name == peer &&
		(r.OwnerID == "" || r.OwnerID == id) && r.NetNSPath == ephemeralNetNSPath(id)
}

// With a unique DB key and host end, a competing published claim is
// historical only when the current token owns the live inode and every
// competing mount has disappeared. Never pick a winner by directory order.
func (m *InterfaceManager) recoverEphemeral(claim ephemeralClaim, b *ephemeralBundles, live bool) error {
	r := claim.resource
	path, ip := r.NetNSPath, r.Ip.String()
	owner := b.published[path]
	var markerErr error
	if path != "" {
		id, err := sandboxIDFromEphemeralNetNSPath(path)
		if err != nil || !r.matchesEphemeralOwner(id) {
			return fmt.Errorf("invalid durable identity")
		}
		if key := b.written[path]; key != "" && key != claim.key {
			return fmt.Errorf("unpublished token mismatch")
		}
		if owner.key != "" && owner.key != claim.key {
			return fmt.Errorf("published token mismatch")
		}
		if !live && owner.key == claim.key {
			markerErr = checkRuntimeMarkers(filepath.Join(m.sandboxRoot, id))
		}
	}
	if len(b.byIP[ip]) != 0 && owner.key == "" {
		return fmt.Errorf("device claimed by another sandbox")
	}
	// Check identity before destroying the host end. The unmount checks
	// the inode again, after link deletion. Legacy keys have no inode.
	if path != "" && (r.NetNSInode != 0 || b.written[path] != "") {
		inode, err := m.namespaceInode(path)
		if err != nil {
			if !os.IsNotExist(err) || (live && r.NetNSInode != 0) {
				return fmt.Errorf("cannot verify namespace: %w", err)
			}
		} else if inode != r.NetNSInode {
			return fmt.Errorf("namespace inode mismatch")
		}
	}
	if len(b.byIP[ip]) > 1 {
		if !live || r.LeaseID == "" || r.NetNSInode == 0 {
			return fmt.Errorf("cannot verify current device owner")
		}
		for _, other := range b.byIP[ip] {
			if other.key != claim.key {
				if _, err := m.namespaceInode(other.resource.NetNSPath); !os.IsNotExist(err) {
					return fmt.Errorf("competing namespace may still exist")
				}
			}
		}
	}
	// Classify a runtime-only hold only after ruling out competing claims
	// and replacement mounts. An ambiguous lease stays quarantined even
	// if the competing evidence disappears before the next Delete.
	if markerErr != nil {
		if r.OwnerID == "" || r.LeaseID == "" || r.NetNSInode == 0 || b.writtenIPs.Has(ip) {
			return fmt.Errorf("cannot verify exclusive marked lease")
		}
		return markerErr
	}
	if !live && owner.key == claim.key && r.NetNSInode == 0 {
		// A legacy key cannot prove ownership of a surviving mount.
		if _, err := m.namespaceInode(path); !os.IsNotExist(err) {
			return fmt.Errorf("cannot verify legacy namespace ownership")
		}
		return m.retireLease(claim.key)
	}
	if live && path != "" && (m.sandboxRoot == "" || owner.key != "") {
		return nil
	}
	if live {
		if err := m.destroyDevice(*r.Interface); err != nil {
			return err
		}
	}
	if err := m.deleteLeasedNamespace(r); err != nil {
		return err
	}
	return m.retireLease(claim.key)
}

// Caller holds the lease and path locks. The host end was absent at startup. Never delete
// a link that has appeared since then, even if it has the expected name.
func (m *InterfaceManager) retryRuncDelete(key string, r *NetResource) error {
	ip := r.Ip.String()
	b, err := m.ephemeralBundles(key)
	if err != nil {
		return err
	}
	// A competing bundle can disappear while its namespace remains mounted.
	quarantineConflict := func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.quarantined[key] = fmt.Errorf("conflicting network lease for %s", ip)
		return m.quarantined[key]
	}
	if b.uncertainIPs.Has(ip) || b.writtenIPs.Has(ip) ||
		slices.ContainsFunc(b.byIP[ip], func(c ephemeralClaim) bool { return c.key != key }) {
		return quarantineConflict()
	}
	if b.published[r.NetNSPath].key != key ||
		checkRuntimeMarkers(filepath.Join(m.sandboxRoot, r.OwnerID)) != errAwaitRuncDelete {
		return fmt.Errorf("cannot verify exclusive runc bundle for %s", ip)
	}
	if err := m.verifyRuncVacancy(key, r); err != nil {
		if err == errCompetingIP {
			return quarantineConflict()
		}
		return err
	}
	if err := m.deleteLeasedNamespace(r); err != nil {
		return err
	}
	if _, err := m.namespaceInode(r.NetNSPath); !os.IsNotExist(err) {
		return fmt.Errorf("cannot confirm removal of namespace %s", r.NetNSPath)
	}
	return m.dropDestroyed(key, ip)
}

var errCompetingIP = errors.New("competing network lease")

// A nonempty key must still own the durable lease. After Drop no key
// may claim the IP or path. Both cases require an empty host inventory
// for this IP, and neither permits deleting a new device.
func (m *InterfaceManager) verifyRuncVacancy(key string, r *NetResource) error {
	ip := r.Ip.String()
	if m.db == nil {
		return fmt.Errorf("missing network lease store")
	}
	// A host boot change clears the bucket. Only a publication without
	// a durable lease can be discharged against that empty inventory.
	var state storedInterfaceIDs
	data, err := m.db.LoadRaw(config.BridgeIpBucket)
	if err == nil {
		if err := json.Unmarshal(data, &state); err != nil {
			return err
		}
		if state.Items == nil {
			return errors.New("missing items in network lease snapshot")
		}
	} else if key != "" || !errord.IsNotFound(err) {
		return err
	}
	if key != "" && (!slices.Contains(state.Items, key) || slices.Contains(state.Retiring, key)) {
		return fmt.Errorf("cannot verify durable lease for %s", ip)
	}
	for _, other := range append(append(state.Items, state.Retiring...), m.usingInterfaces.snapshot()...) {
		if key != "" && other == key {
			continue
		}
		next, err := NewNetResource(other)
		if err == nil && next.Ip.Equal(r.Ip) {
			return errCompetingIP
		}
		if err != nil || filepath.Clean(next.NetNSPath) == r.NetNSPath {
			return fmt.Errorf("cannot exclude competing lease for %s", ip)
		}
	}
	devs, err := m.interfacesOnHost()
	if err != nil {
		return err
	}
	host, peer := util.IpToVeth(ip)
	tap := util.IpToTap(ip)
	for _, dev := range devs {
		if dev.Name == host || dev.Name == peer || dev.Name == tap {
			return fmt.Errorf("replacement device for %s", ip)
		}
	}
	return nil
}
