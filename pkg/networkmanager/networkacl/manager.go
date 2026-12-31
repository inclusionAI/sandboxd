// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

package networkacl

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/google/uuid"
	"github.com/inclusionAI/sandboxd/internal/contextlock"
	"github.com/inclusionAI/sandboxd/pkg/errord"
	"github.com/inclusionAI/sandboxd/pkg/store"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	bpffsRoot     = "/sys/fs/bpf"
	pinRoot       = bpffsRoot + "/sandboxd/networkacl"
	stateStoreKey = "networkACLState"

	filterPriority = 31900
	ingressHandle  = 0xc1
	egressHandle   = 0xc2
)

type Config struct {
	SelectiveEgressPort                uint16
	BridgeControlPort                  uint16
	TrustedLocalEndpoints              []string
	BridgeName                         string
	Backend                            string
	BridgeIP                           net.IP
	ResolverPath                       string
	Store                              store.DbStore
	DNSProxyConcurrencyLimit           int
	DNSProxyPerSandboxConcurrencyLimit int
	DisableProxy                       bool
	DisableAttach                      bool
}

type Binding struct {
	SandboxID string
	IP        net.IP
	HostVeth  string
	GuestMAC  net.HardwareAddr
}

type persistedEntry struct {
	// Per registration, guarded by the endpoint operation. Never persisted.
	tcpNames *tcpNames

	Incarnation  string                 `json:"incarnation,omitempty"`
	Revision     uint64                 `json:"revision,omitempty"`
	IP           string                 `json:"ip"`
	HostVeth     string                 `json:"host_veth"`
	GuestMAC     net.HardwareAddr       `json:"guest_mac,omitempty"`
	IfIndex      int                    `json:"ifindex"`
	Generation   uint64                 `json:"generation"`
	Policy       Policy                 `json:"policy"`
	DomainGrants []persistedDomainGrant `json:"domain_grants,omitempty"`
	Orphaned     bool                   `json:"orphaned,omitempty"`
	// True only for a fresh empty policy that has never attempted kernel rules.
	// Missing in older records means cleanup must conservatively inspect rules.
	KernelPolicyAbsent bool `json:"kernel_policy_absent,omitempty"`
	// A non-PROXY replacement is durable before the old bridge pin is removed.
	PendingFDBRemoval bool `json:"pending_fdb_removal,omitempty"`
}

type persistedDomainGrant struct {
	Question string `json:"question"`
	IP       string `json:"ip"`
	// Zero retains only the PROXY path. It never grants access.
	ExpiresAt int64  `json:"expires_at_unix_nano"`
	RuleIndex uint16 `json:"rule_index"`
	// Endpoint revision of the last DNS answer, independent of its TTL.
	LearnedAt uint64 `json:"learned_at_revision,omitempty"`
}

type persistedState struct {
	Entries map[string]persistedEntry `json:"entries"`
}

type bpfObjects struct {
	ManagedOut     *ebpf.Program `ebpf:"managed_out"`
	ManagedIn      *ebpf.Program `ebpf:"managed_in"`
	DeliveryDrops  *ebpf.Map     `ebpf:"DELIVERY_DROPS"`
	EgressProgram  *ebpf.Program `ebpf:"sandboxd_acl_egress"`
	IngressProgram *ebpf.Program `ebpf:"sandboxd_acl_ingress"`
	LegacyPolicies *ebpf.Map     `ebpf:"POLICY_MAP"`
	LegacyRules    *ebpf.Map     `ebpf:"RULE_MAP"`
	Policies       *ebpf.Map     `ebpf:"POLICY_V3_MAP"`
	DomainPolicies *ebpf.Map     `ebpf:"DOMAIN_V3_MAP"`
	UpdatingPeers  *ebpf.Map     `ebpf:"UPDATING_PEERS"`
	PeerEpochs     *ebpf.Map     `ebpf:"PEER_EPOCHS"`
	Connections    *ebpf.Map     `ebpf:"CONN_V3_MAP"`
	TCPChanges     *ebpf.Map     `ebpf:"TCP_CHANGES"`
	TCPDomains     *ebpf.Map     `ebpf:"TCP_DOMAINS"`
	TCPCarry       *ebpf.Map     `ebpf:"TCP_CARRY"`
	Fragments      *ebpf.Map     `ebpf:"FRAGMENT_V3_MAP"`
	Config         *ebpf.Map     `ebpf:"CONFIG_MAP"`
}

func (o *bpfObjects) close() error {
	return errors.Join(closeProgram(o.ManagedOut), closeProgram(o.ManagedIn), closeMap(o.DeliveryDrops), closeProgram(o.EgressProgram), closeProgram(o.IngressProgram),
		closeMap(o.LegacyPolicies), closeMap(o.LegacyRules), closeMap(o.Policies),
		closeMap(o.DomainPolicies), closeMap(o.PeerEpochs), closeMap(o.UpdatingPeers), closeMap(o.Connections), closeMap(o.Fragments),
		closeMap(o.TCPChanges), closeMap(o.TCPDomains), closeMap(o.TCPCarry), closeMap(o.Config))
}

func closeProgram(program *ebpf.Program) error {
	if program == nil {
		return nil
	}
	return program.Close()
}

func closeMap(bpfMap *ebpf.Map) error {
	if bpfMap == nil {
		return nil
	}
	return bpfMap.Close()
}

type policyValue struct {
	Generation     uint64
	SandboxIP      uint32
	TrafficEnabled uint8
	TrafficDefault uint8
	DNSEnabled     uint8
	Mode           uint8
}

const maxCompiledRules = 256

type policyV3Rule struct {
	PeerIP           uint32
	Priority         uint32
	PeerPortFirst    uint16
	PeerPortLast     uint16
	SandboxPortFirst uint16
	SandboxPortLast  uint16
	PeerPrefix       uint8
	Action           uint8
	Directions       uint8
	Protocol         uint8
	MatchFlags       uint8
	Proxy            uint8
	Reserved         [2]uint8
}

type policyV3Value struct {
	Generation           uint64
	SandboxIP            uint32
	RuleCount            uint16
	TrafficEnabled       uint8
	IngressDefaultAction uint8
	EgressDefaultAction  uint8
	DNSEnabled           uint8
	Mode                 uint8
	UpdateBarrier        uint8
	DNSEpoch             uint32
	BridgeIfIndex        uint32
	HasDomainRules       uint8
	Reserved             [3]uint8
	TCPIncarnation       uint64
	Rules                [maxCompiledRules]policyV3Rule
}

type domainPolicyKey struct {
	Generation uint64
	IfIndex    uint32
	PeerIP     uint32
}

type domainPolicyRule struct {
	ExpiresAt        uint64
	Priority         uint32
	PeerPortFirst    uint16
	PeerPortLast     uint16
	SandboxPortFirst uint16
	SandboxPortLast  uint16
	Action           uint8
	Protocol         uint8
	Proxy            uint8
	Reserved         uint8
}

type domainPolicyValue struct {
	RuleCount uint16
	Reserved  [6]uint8
	Rules     [maxCompiledRules]domainPolicyRule
}

type ruleKey struct {
	Generation  uint64
	IfIndex     uint32
	PeerIP      uint32
	PeerPort    uint16
	Direction   uint8
	Protocol    uint8
	SandboxPort uint16
	MatchFlags  uint8
	Reserved    uint8
}

type connectionKey struct {
	Generation  uint64
	IfIndex     uint32
	PeerIP      uint32
	PeerPort    uint16
	SandboxPort uint16
	Protocol    uint8
	Reserved    [3]uint8
}

type connectionValue struct {
	ExpiresAt              uint64
	AuthorizationExpiresAt uint64
	Path                   uint32
	DNSEpoch               uint32
	PolicyGeneration       uint64
}

type fragmentValue struct {
	ExpiresAt uint64
	Path      uint32
	DNSEpoch  uint32
}

type fragmentKey struct {
	Generation     uint64
	IfIndex        uint32
	SourceIP       uint32
	DestinationIP  uint32
	Identification uint16
	Protocol       uint8
	Direction      uint8
}

const (
	ruleMatchPeerAny uint8 = 0x01
	ruleMatchValid   uint8 = 0x80
)

type Manager struct {
	steering      *steering
	controlBridge int
	closeMu       sync.Mutex
	mu            sync.RWMutex
	operations    map[string]*entryOperation
	persistMu     sync.Mutex
	durable       map[string]persistedEntry
	qdiscMu       sync.Mutex
	lifecycleMu   contextlock.RWMutex
	closed        bool
	removals      map[string]*removal

	store         store.DbStore
	bridgeIP      net.IP
	objects       bpfObjects
	entries       map[string]persistedEntry
	sourceIndex   map[string]string
	ownedQdiscs   map[int]struct{}
	dns           *dnsProxy
	iptables      *iptablesBackend
	disableAttach bool
	deleteFilter  func(netlink.Filter) error
	grantStop     chan struct{}
	grantStopOnce sync.Once
	grantWG       sync.WaitGroup

	// Entries outlive a failed publish until repair or endpoint cleanup.
	stagedPeers sync.Map // ifindex -> []domainPolicyKey
	domainKeys  sync.Map // ifindex -> domainKeySet, guarded by the endpoint operation
	domainStats domainMapStats
}

func New(config Config) (*Manager, error) {
	bridgeIP := config.BridgeIP.To4()
	if bridgeIP == nil {
		return nil, fmt.Errorf("network ACL bridge IP must be IPv4")
	}
	manager := &Manager{
		store:         config.Store,
		bridgeIP:      append(net.IP(nil), bridgeIP...),
		entries:       make(map[string]persistedEntry),
		sourceIndex:   make(map[string]string),
		ownedQdiscs:   make(map[int]struct{}),
		disableAttach: config.DisableAttach,
		deleteFilter:  netlink.FilterDel,
		grantStop:     make(chan struct{}),
	}
	if err := manager.loadState(); err != nil {
		return nil, err
	}
	backend := config.Backend
	if backend == "" {
		backend = aclBackendBPFNAT
	}
	if config.SelectiveEgressPort != 0 && ((backend == aclBackendBPFNAT && config.DisableAttach) || config.DisableProxy) {
		return nil, fmt.Errorf("selective egress requires an active ACL backend and DNS proxy")
	}
	var endpoints []netip.AddrPort
	if config.SelectiveEgressPort != 0 {
		var err error
		trusted := config.TrustedLocalEndpoints
		if config.BridgeControlPort != 0 {
			trusted = append(slices.Clone(trusted), fmt.Sprintf("%s:%d", bridgeIP, config.BridgeControlPort))
		}
		endpoints, err = localEndpoints(trusted, config.SelectiveEgressPort)
		if err != nil {
			return nil, err
		}
	}
	if config.SelectiveEgressPort == 0 {
		if err := manager.disableSteering(config.BridgeName); err != nil {
			return nil, err
		}
	}
	if err := manager.configureControl(config.BridgeName, config.BridgeControlPort, config.SelectiveEgressPort); err != nil {
		return nil, fmt.Errorf("initialize bridge control: %w", err)
	}
	switch backend {
	case aclBackendIPTables:
		iptablesBackend, backendErr := newIPTablesBackend(bridgeIP)
		if backendErr != nil {
			return nil, backendErr
		}
		manager.iptables = iptablesBackend
	case aclBackendBPFNAT:
		if err := manager.loadBPF(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported network ACL backend %q", backend)
	}
	failed := true
	defer func() {
		if failed {
			if manager.iptables != nil && manager.iptables.conntrack != nil {
				manager.iptables.conntrack.Close()
			}
			_ = manager.objects.close()
			if manager.iptables != nil && len(manager.entries) == 0 {
				_ = manager.iptables.close()
			}
		}
	}()
	if manager.iptables != nil && config.SelectiveEgressPort != 0 && manager.iptables.batch == nil {
		return nil, fmt.Errorf("selective egress requires matching iptables save/restore tools")
	}
	if !config.DisableProxy {
		globalLimit := config.DNSProxyConcurrencyLimit
		if globalLimit == 0 {
			globalLimit = DefaultDNSProxyConcurrencyLimit
		}
		perSandboxLimit := config.DNSProxyPerSandboxConcurrencyLimit
		if perSandboxLimit == 0 {
			perSandboxLimit = DefaultDNSProxyPerSandboxConcurrencyLimit
		}
		proxy, err := newDNSProxy(
			bridgeIP,
			config.ResolverPath,
			globalLimit,
			perSandboxLimit,
			manager.authorizeDNS,
			manager.observeDNS,
		)
		if err != nil {
			return nil, err
		}
		manager.dns = proxy
		logrus.Infof(
			"network ACL DNS proxy concurrency limited to %d globally and %d per sandbox",
			globalLimit,
			perSandboxLimit,
		)
	}
	if config.SelectiveEgressPort != 0 {
		manager.steering = &steering{controlPort: config.BridgeControlPort, bridgeOnly: manager.controlBridge != 0, useIPTables: manager.iptables != nil, db: config.Store, port: config.SelectiveEgressPort, bridge: config.BridgeName, gateway: bridgeIP.String(), local: endpoints}
		if manager.iptables != nil {
			manager.iptables.steering = manager.steering
			manager.iptables.syncPort = manager.syncDeliveryPort
		}
		if err := manager.steering.install(); err != nil {
			if manager.dns != nil {
				_ = manager.dns.close()
			}
			return nil, fmt.Errorf("initialize selective delivery: %w", err)
		}
		manager.steering.healthy.Store(manager.steering.probe())
	}
	if manager.steering != nil || manager.controlBridge != 0 {
		manager.grantWG.Go(func() { manager.monitorSteering(config.BridgeName, config.BridgeControlPort) })
	}
	manager.grantWG.Add(1)
	go manager.sweepDomainGrants()
	failed = false
	logrus.Infof("network ACL initialized, backend=%s bridge=%s", backend, bridgeIP)
	return manager, nil
}

func (m *Manager) loadBPF() error {
	if err := ensureBPFFS(); err != nil {
		return err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove BPF memlock limit: %w", err)
	}
	if err := os.MkdirAll(pinRoot, 0700); err != nil {
		return fmt.Errorf("create network ACL pin directory: %w", err)
	}
	spec, err := loadNetworkacl()
	if err != nil {
		return fmt.Errorf("read embedded network ACL object: %w", err)
	}
	if err := spec.LoadAndAssign(&m.objects, &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{PinPath: pinRoot},
	}); err != nil {
		return fmt.Errorf("load embedded network ACL object: %w", err)
	}
	key := uint32(0)
	value := ipv4Value(m.bridgeIP)
	if err := m.objects.Config.Update(&key, &value, ebpf.UpdateAny); err != nil {
		return errors.Join(fmt.Errorf("configure network ACL bridge IP: %w", err), m.objects.close())
	}
	if err := m.indexPinnedDomains(); err != nil {
		return errors.Join(fmt.Errorf("index pinned domain keys: %w", err), m.objects.close())
	}
	return nil
}

func ensureBPFFS() error {
	if err := os.MkdirAll(bpffsRoot, 0755); err != nil {
		return fmt.Errorf("create bpffs mount point: %w", err)
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(bpffsRoot, &stat); err != nil {
		return fmt.Errorf("stat bpffs: %w", err)
	}
	if stat.Type == unix.BPF_FS_MAGIC {
		return nil
	}
	if err := unix.Mount("bpffs", bpffsRoot, "bpf", 0, ""); err != nil {
		return fmt.Errorf("mount bpffs at %s: %w", bpffsRoot, err)
	}
	return nil
}

// OwnerIDs snapshots persisted ACL owners, including records whose sandbox
// metadata is unavailable. Startup inventory failure must retain these too.
func (m *Manager) OwnerIDs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.entries))
	for id := range m.entries {
		ids = append(ids, id)
	}
	return ids
}

// HasPolicy reports whether the persisted owner needs managed runc DNS at startup.
func (m *Manager) HasPolicy(id string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.entries[id].Policy.Empty()
}

func (m *Manager) Restore(active map[string]Binding) error {
	return m.RestoreRetaining(active, nil)
}

// RestoreRetaining leaves unverified owners' existing policy, generation and
// endpoint state intact. Retained IDs are neither activated nor treated as
// orphans, even if their current endpoint cannot be inspected. The caller must
// keep their runtime admission closed and retry authoritative reconciliation.
func (m *Manager) RestoreRetaining(active map[string]Binding, retained map[string]bool) error {
	return m.RestoreRetainingContext(context.Background(), active, retained)
}

// RestoreRetainingContext bounds the wait for in-flight manager operations.
// Once reconciliation starts, its kernel and durable changes finish together.
func (m *Manager) RestoreRetainingContext(ctx context.Context, active map[string]Binding, retained map[string]bool) error {
	if err := m.lifecycleMu.LockContext(ctx); err != nil {
		return err
	}
	defer m.lifecycleMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.closed {
		return errord.ErrUnavailable
	}
	m.operations = make(map[string]*entryOperation)
	resolved := make(map[string]persistedEntry, len(active))
	entryRestoreOld := make(map[string]persistedEntry, len(active))
	for sandboxID, binding := range active {
		if retained[sandboxID] {
			continue
		}
		entry, ok := m.entries[sandboxID]
		if !ok {
			return fmt.Errorf("active sandbox %s has no managed network ACL state; drain the node before enabling ACL", sandboxID)
		}
		link, err := netlink.LinkByName(binding.HostVeth)
		if err != nil {
			return fmt.Errorf("restore network ACL for %s: find host endpoint %s: %w", sandboxID, binding.HostVeth, err)
		}
		// Never transfer a pending removal to a replacement port or guest.
		if entry.PendingFDBRemoval && (entry.IfIndex != link.Attrs().Index ||
			entry.HostVeth != binding.HostVeth || !slices.Equal(entry.GuestMAC, binding.GuestMAC)) {
			entry.PendingFDBRemoval = false
		}
		oldEntry := entry
		entry.IP = binding.IP.String()
		entry.HostVeth = binding.HostVeth
		entry.GuestMAC = binding.GuestMAC
		entry.IfIndex = link.Attrs().Index
		entry.Orphaned = false
		entry.Incarnation = uuid.NewString()
		entry.tcpNames = nil
		if entry.Policy.RequiresProxy() {
			entry.tcpNames = &tcpNames{}
			// A same-manager restore replaces the incarnation but not
			// the unpinned maps. Retain cleanup keys through a retry,
			// without inheriting the old name observations.
			if oldEntry.tcpNames != nil && oldEntry.IfIndex == entry.IfIndex {
				entry.tcpNames.staged = oldEntry.tcpNames.staged
			}
		}
		entry.Revision++
		if m.iptables == nil || entry.Policy.Empty() {
			// Pinned BPF state still enforces the old generation on the
			// live endpoint while the new generation is being staged.
			oldEntry = entry
		}
		entryRestoreOld[sandboxID] = oldEntry
		if !entry.Policy.Empty() {
			entry.Generation++
			if entry.Generation == 0 {
				entry.Generation = 1
			}
		}
		resolved[sandboxID] = entry
		if m.iptables == nil {
			// Do not advance a BPF owner's durable generation until its
			// replacement succeeds. A failed restore can be retried.
			entry.Generation = oldEntry.Generation
		}
		// Publish the resolved ownership before reconciling inactive entries.
		// cleanupEntryLocked uses this to refuse destructive cleanup when stale
		// metadata collides with an active sandbox's current ifindex.
		m.entries[sandboxID] = entry
	}

	// Clean inactive entries before replacing active filters. An orphan may
	// refer to an ifindex that the kernel has since reused, so cleaning it after
	// active restoration could delete the newly restored policy.
	inactive := make(map[string]persistedEntry)
	for sandboxID, entry := range m.entries {
		if _, ok := resolved[sandboxID]; ok {
			continue
		}
		if retained[sandboxID] {
			continue
		}
		inactive[sandboxID] = entry
	}
	if err := m.reconcileOrphansLocked(inactive); err != nil {
		return fmt.Errorf("reconcile restored network ACL state: %w", err)
	}

	var evicted int64
	for sandboxID := range resolved {
		// Earlier handoffs may have reclaimed history from this owner.
		entry := m.entries[sandboxID]
		entry.Generation = resolved[sandboxID].Generation
		n, err := m.applyPolicyWithRoom(sandboxID, entryRestoreOld[sandboxID], &entry, resolved)
		if err != nil {
			return errors.Join(
				fmt.Errorf("restore network ACL for %s: %w", sandboxID, err),
				m.persistLocked(),
			)
		}
		evicted += n
		entry.PendingFDBRemoval = false
		m.entries[sandboxID] = entry
		m.sourceIndex[entry.IP] = sandboxID
	}
	if m.controlBridge != 0 {
		m.mu.Unlock()
		// Exclusive lifecycle access keeps the registration set stable.
		sources, err := m.controlSources()
		if err == nil {
			err = nft("flush set ip sd_control sources\n" + sources)
		}
		m.mu.Lock()
		if err != nil {
			return fmt.Errorf("restore bridge control sources: %w", err)
		}
	}
	if err := m.persistLocked(); err != nil {
		return fmt.Errorf("persist restored network ACL state: %w", err)
	}
	m.domainStats.evictions.Add(evicted)
	return nil
}

func (m *Manager) Register(binding Binding, policy Policy) error {
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	if policy.RequiresProxy() && !m.SelectiveReady() {
		return fmt.Errorf("selective egress is unavailable: %w", errord.ErrFailedPrecondition)
	}
	if binding.SandboxID == "" || binding.IP.To4() == nil || binding.HostVeth == "" {
		return fmt.Errorf("network ACL binding requires sandbox ID, IPv4 address, and host endpoint")
	}
	link, err := netlink.LinkByName(binding.HostVeth)
	if err != nil {
		return fmt.Errorf("find host endpoint %s: %w", binding.HostVeth, err)
	}
	if m.controlBridge != 0 {
		bridge, err := netlink.LinkByIndex(m.controlBridge)
		if err != nil || link.Attrs().MasterIndex != m.controlBridge || !bridgeAddress(bridge, m.bridgeIP.String()) {
			return fmt.Errorf("bridge control unavailable: %w", errord.ErrFailedPrecondition)
		}
	}
	// Reserve all endpoint identities before crossing either the durable or kernel
	// barrier. No index lock is held while a prior orphan is reclaimed.
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return errord.ErrUnavailable
		}
		if m.removals[binding.SandboxID] != nil || (m.operations[binding.SandboxID] != nil && m.operations[binding.SandboxID].users != 0) {
			m.mu.Unlock()
			return errord.ErrUnavailable
		}
		orphan := ""
		var orphanEntry persistedEntry
		for id, entry := range m.entries {
			if id != binding.SandboxID && entry.IP != binding.IP.String() && entry.HostVeth != binding.HostVeth && entry.IfIndex != link.Attrs().Index {
				continue
			}
			if m.removals[id] != nil || (m.operations[id] != nil && m.operations[id].users != 0) {
				m.mu.Unlock()
				return fmt.Errorf("network ACL endpoint is being changed: %w", errord.ErrUnavailable)
			}
			if !entry.Orphaned {
				m.mu.Unlock()
				return fmt.Errorf("network ACL state for sandbox %s conflicts with active sandbox %s", binding.SandboxID, id)
			}
			orphan = id
			orphanEntry = entry
			break
		}
		if orphan != "" {
			m.mu.Unlock()
			if err := m.remove(orphan, &orphanEntry); err != nil {
				return fmt.Errorf("reconcile orphaned network ACL: %w", err)
			}
			continue
		}
		entry := persistedEntry{Incarnation: uuid.NewString(), Revision: 1, IP: binding.IP.String(), HostVeth: binding.HostVeth, GuestMAC: binding.GuestMAC, IfIndex: link.Attrs().Index, Policy: policy, KernelPolicyAbsent: policy.Empty()}
		if policy.RequiresProxy() {
			entry.tcpNames = &tcpNames{}
		}
		if !policy.Empty() {
			entry.Generation = 1
		}
		op := m.operationLocked(binding.SandboxID)
		op.users++
		op.mu.Lock() // A newly reserved identity has no existing operation.
		m.entries[binding.SandboxID] = entry
		m.mu.Unlock()
		defer m.releaseOperation(binding.SandboxID, op)
		if err := m.persistEntry(binding.SandboxID, &entry); err != nil {
			m.mu.Lock()
			delete(m.entries, binding.SandboxID)
			m.mu.Unlock()
			return fmt.Errorf("persist initial network ACL for %s: %w", binding.SandboxID, err)
		}
		// A link may have disappeared while waiting for storage. Revalidate before
		// installing rules; a reused ifindex must not receive the old policy.
		current, err := netlink.LinkByName(binding.HostVeth)
		if err == nil && current.Attrs().Index != entry.IfIndex {
			err = fmt.Errorf("network ACL endpoint changed during registration")
		}
		if err == nil {
			err = m.applyLocked(persistedEntry{}, entry, reconcileEndpoint)
		}
		if err == nil && m.controlBridge != 0 {
			err = controlSource(entry.IP, false)
		}
		if err != nil {
			return errors.Join(err, m.removeEntry(binding.SandboxID, entry))
		}
		m.mu.Lock()
		m.sourceIndex[entry.IP] = binding.SandboxID
		m.mu.Unlock()
		return nil
	}
}

func (m *Manager) SetPolicy(sandboxID string, policy Policy) error {
	return m.setPolicy(sandboxID, policy, nil)
}

// ClearPolicy restores direct DNS only after removing the kernel policy.
// A failed resolver write rolls back through the same endpoint operation,
// including the old generation and its learned grants.
func (m *Manager) ClearPolicy(sandboxID string, restoreDNS func() error) error {
	return m.setPolicy(sandboxID, Policy{}, restoreDNS)
}

func (m *Manager) setPolicy(sandboxID string, policy Policy, restoreDNS func() error) error {
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	op, old, err := m.acquireOperation(sandboxID, false)
	if err != nil {
		return err
	}
	defer m.releaseOperation(sandboxID, op)
	same, err := m.unchangedProxyPolicy(old, policy)
	if err != nil || same {
		return err
	}
	next := old
	next.Policy = policy
	if !policy.RequiresProxy() {
		next.tcpNames = nil
	} else if next.tcpNames == nil {
		next.tcpNames = &tcpNames{}
	}
	next.KernelPolicyAbsent = false
	next.DomainGrants = nil
	if old.Policy.RequiresProxy() || policy.RequiresProxy() {
		next.DomainGrants, err = projectGrants(old, policy)
		if err != nil {
			return err
		}
	}
	next.Generation++
	if next.Generation == 0 {
		next.Generation = 1
	}
	next.Revision++
	next.PendingFDBRemoval = old.Policy.RequiresProxy() && !policy.RequiresProxy() && len(old.GuestMAC) != 0
	if err := m.persistEntry(sandboxID, &next); err != nil {
		return fmt.Errorf("persist network ACL update for %s: %w", sandboxID, err)
	}
	evicted, err := m.applyPolicyWithRoom(sandboxID, old, &next, nil)
	if err == nil && next.PendingFDBRemoval {
		next.PendingFDBRemoval = false
		err = wrapOptionalError("commit bridge pin removal", m.persistEntry(sandboxID, &next))
	}
	if err == nil && restoreDNS != nil {
		err = restoreDNS()
	}
	if err != nil {
		old.KernelPolicyAbsent = false
		old.Revision = next.Revision + 1
		rollbackErr := m.rollbackApplyLocked(old, next)
		persistErr := m.persistEntry(sandboxID, &old)
		m.publishEntry(sandboxID, old)
		return errors.Join(err, wrapOptionalError("roll back network ACL update", rollbackErr), wrapOptionalError("persist rolled-back network ACL update", persistErr))
	}
	m.publishEntry(sandboxID, next)
	m.domainStats.evictions.Add(evicted)
	return nil
}

func (m *Manager) rollbackApplyLocked(old, attempted persistedEntry) error {
	if m.iptables != nil {
		return errors.Join(m.iptables.rollback(old, attempted), m.updateFDB(attempted, old))
	}
	return m.applyLocked(attempted, old, replacePolicy)
}

func wrapOptionalError(message string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", message, err)
}

// reconcileOrphansLocked persists cleanup intent before changing kernel state.
// Kernel cleanup is idempotent and removes only sandboxd-owned map entries,
// rules, and TC filters. If the final metadata write fails, the orphan remains
// durable and in memory so a later reconciliation can safely retry it.
func (m *Manager) reconcileOrphansLocked(candidates map[string]persistedEntry) error {
	if len(candidates) == 0 {
		return nil
	}

	previous := make(map[string]persistedEntry, len(candidates))
	previousPresent := make(map[string]bool, len(candidates))
	previousSourceIndex := make(map[string]string, len(m.sourceIndex))
	intentChanged := false
	for ip, sandboxID := range m.sourceIndex {
		previousSourceIndex[ip] = sandboxID
	}
	for sandboxID, candidate := range candidates {
		entry, ok := m.entries[sandboxID]
		previousPresent[sandboxID] = ok
		if !ok {
			entry = candidate
		}
		previous[sandboxID] = entry
		if !entry.Orphaned {
			entry.Orphaned = true
			intentChanged = true
		}
		delete(m.sourceIndex, entry.IP)
		m.entries[sandboxID] = entry
	}

	// This is the write-ahead barrier. A failed write returns before policy
	// maps, rules, or TC filters are changed, so durable state can never claim
	// that a cleanup-pending entry is still active.
	if intentChanged {
		if err := m.persistLocked(); err != nil {
			for sandboxID, entry := range previous {
				if previousPresent[sandboxID] {
					m.entries[sandboxID] = entry
				} else {
					delete(m.entries, sandboxID)
				}
			}
			m.sourceIndex = previousSourceIndex
			return fmt.Errorf("persist network ACL cleanup intent: %w", err)
		}
	}

	var cleanupErrs []error
	cleaned := make(map[string]persistedEntry, len(candidates))
	for sandboxID := range candidates {
		entry, ok := m.entries[sandboxID]
		if !ok {
			continue
		}
		if err := m.cleanupEntryLocked(sandboxID, entry); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("clean network ACL for %s: %w", sandboxID, err))
			continue
		}
		cleaned[sandboxID] = entry
		delete(m.entries, sandboxID)
	}

	// A failed write leaves the durable cleanup intent intact. Restore the same
	// orphan entries in memory so this process follows the same retry path as a
	// restarted process.
	if err := m.persistLocked(); err != nil {
		for sandboxID, entry := range cleaned {
			m.entries[sandboxID] = entry
		}
		return errors.Join(
			errors.Join(cleanupErrs...),
			fmt.Errorf("persist removal of cleaned network ACL state: %w", err),
		)
	}
	return errors.Join(cleanupErrs...)
}

func (m *Manager) cleanupEntryLocked(sandboxID string, entry persistedEntry) error {
	if err := m.checkCleanupOwnershipLocked(sandboxID, entry); err != nil {
		return err
	}
	return m.cleanupKernel(entry)
}

func (m *Manager) cleanupKernel(entry persistedEntry) error {
	if m.iptables != nil {
		return errors.Join(m.iptables.cleanup(entry), m.updateFDB(entry, persistedEntry{}))
	}
	m.clearTCPUpdate(entry)

	return errors.Join(
		m.removePolicyMapLocked(entry.IfIndex),
		m.detachLocked(entry),
		m.updateFDB(entry, persistedEntry{}),
		m.deleteRulesLocked(entry.IfIndex, 0),
		m.deleteDynamicStateLocked(entry.IfIndex, 0, 0),
	)
}

type applyMode uint8

const (
	reconcileEndpoint applyMode = iota // registration or daemon recovery
	replacePolicy                      // live update or its rollback
)

func (m *Manager) applyLocked(old, next persistedEntry, mode applyMode) error {
	if err := m.updateFDB(old, next); err != nil {
		return fmt.Errorf("update selective bridge forwarding: %w", err)
	}
	if m.iptables != nil {
		next.tcpNames.observe(next.DomainGrants)
		return m.iptables.apply(old, next)
	}
	if next.Policy.Empty() {
		if old.IfIndex == 0 {
			return nil
		}
		if err := m.removePolicyMapLocked(old.IfIndex); err != nil {
			return err
		}
		m.clearTCPUpdate(old)
		if err := m.detachLocked(old); err != nil {
			// SetPolicy restores the previous map and both filters on error.
			return fmt.Errorf("detach cleared network ACL from %s: %w", old.HostVeth, err)
		}
		if err := m.deleteRulesLocked(old.IfIndex, 0); err != nil {
			logrus.Warnf("delete cleared network ACL rules from %s: %v", old.HostVeth, err)
		}
		if err := m.deleteDynamicStateLocked(old.IfIndex, 0, 0); err != nil {
			logrus.Warnf("delete cleared network ACL state from %s: %v", old.HostVeth, err)
		}
		return nil
	}
	value, err := compileBPFPolicy(next)
	if err != nil {
		return err
	}
	if value.DNSEpoch != 0 {
		value.BridgeIfIndex = m.steering.ifIndex
		// Scope TCP state to this registration, not a reusable IP/ifindex.
		// Policy generations are validated in the connection value on every hit.
		id, err := uuid.Parse(next.Incarnation)
		if err != nil {
			return fmt.Errorf("invalid selective incarnation: %w", err)
		}
		value.TCPIncarnation = binary.BigEndian.Uint64(id[8:])
	}
	key := uint32(next.IfIndex)
	var active policyV3Value
	lookupErr := m.objects.Policies.Lookup(&key, &active)
	policyAlreadyActive := lookupErr == nil
	previousIfIndex := old.IfIndex
	previousGeneration := old.Generation
	if policyAlreadyActive {
		// Persisted metadata can be one generation ahead after a failed daemon
		// restore. The pinned policy map is authoritative for the generation
		// actually enforcing this endpoint, so clean that dynamic state after
		// the replacement becomes active.
		previousIfIndex = next.IfIndex
		previousGeneration = active.Generation
		// Keep the registration key for retired proxy flows, independently
		// of DNS learning. Never inherit another endpoint's incarnation.
		if mode == replacePolicy && value.DNSEpoch == 0 {
			value.TCPIncarnation = active.TCPIncarnation
		}
	}
	if lookupErr != nil && !errors.Is(lookupErr, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("inspect active network ACL policy: %w", lookupErr)
	}

	// TC follows the endpoint, not the policy generation. Recovery must refresh
	// both programs even with a pinned policy. A legacy endpoint with no policy
	// has no filters; all other live replacements keep the same program pair.
	attach := mode == reconcileEndpoint || old.Policy.Empty()
	// Stage an initial policy before either filter can start consuming it.
	if !policyAlreadyActive {
		if err := m.objects.Policies.Update(&key, &value, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("stage network ACL generation %d: %w", next.Generation, err)
		}
		empty := next
		empty.DomainGrants = nil
		if err := m.publishGrants(empty, next); err != nil {
			if cleanup := m.removeV3PolicyMapLocked(next.IfIndex); cleanup != nil {
				return fmt.Errorf("remove staged policy after %v: %w", err, cleanup)
			}
			return fmt.Errorf("stage derived domain grants for generation %d: %w", next.Generation, err)
		}
	}
	if attach {
		// The policy is pinned, but replacement classifiers start with an
		// empty UPDATING_PEERS map. Protect both directions before handoff.
		if err := m.promotePeerBarrier(key, &active); err != nil {
			return err
		}
		// Keep staged maps on partial attachment until lifecycle cleanup.
		if err := m.attachLocked(next); err != nil {
			return err
		}
	}
	var delta *tcpUpdate
	if policyAlreadyActive {
		// Domain policies use generation-scoped keys, so populate the complete
		// next generation while both directions still consult the old policy.
		// This is essential for default-allow policies with domain DENY rules:
		// switching the policy first would create a transient allow window.
		empty := next
		empty.DomainGrants = nil
		if err := m.publishGrants(empty, next); err != nil {
			return fmt.Errorf("stage derived domain grants for generation %d: %w", next.Generation, err)
		}
		if mode == replacePolicy && active.DNSEpoch != 0 && value.DNSEpoch != 0 &&
			active.TCPIncarnation == value.TCPIncarnation && active.Generation == old.Generation {
			var err error
			delta, err = m.stageTCPUpdate(old, next)
			if err != nil {
				return errors.Join(fmt.Errorf("stage selective TCP changes: %w", err), m.applyDomainGrantsLocked(next, empty))
			}
		}
		if err := m.objects.Policies.Update(&key, &value, ebpf.UpdateAny); err != nil {
			if delta != nil {
				m.clearTCPUpdate(next)
			}
			cleanupErr := m.applyDomainGrantsLocked(next, empty)
			return errors.Join(
				fmt.Errorf("activate network ACL generation %d: %w", next.Generation, err),
				wrapOptionalError("remove inactive derived domain grants", cleanupErr),
			)
		}
	}
	if previousGeneration != 0 && previousGeneration != next.Generation {
		m.clearTCPUpdate(old)
		if err := m.deleteRulesLocked(previousIfIndex, previousGeneration); err != nil {
			logrus.Warnf("delete old network ACL generation %d for %s: %v", previousGeneration, next.IP, err)
		}
		// The pinned policy owns the TCP keys, even when the persisted
		// registration has already been replaced during recovery.
		var retiredTCP uint64
		if active.TCPIncarnation != value.TCPIncarnation {
			retiredTCP = active.TCPIncarnation
		}
		if err := m.collectDynamicState(previousIfIndex, previousGeneration, retiredTCP, value.TCPIncarnation, delta); err != nil {
			logrus.Warnf("delete old network ACL state generation %d for %s: %v", previousGeneration, next.IP, err)
		}
	}
	return nil
}

func compileBPFPolicy(entry persistedEntry) (policyV3Value, error) {
	value := policyV3Value{
		Generation: entry.Generation,
		SandboxIP:  ipv4Value(net.ParseIP(entry.IP)),
	}
	if entry.Policy.RequiresProxy() {
		value.DNSEpoch = 1
	}
	if entry.Policy.Traffic != nil {
		value.TrafficEnabled = 1
		value.IngressDefaultAction = entry.Policy.Traffic.ActionFor(directionIngress)
		value.EgressDefaultAction = entry.Policy.Traffic.ActionFor(directionEgress)
		value.Mode = entry.Policy.Traffic.Mode
		for _, rule := range entry.Policy.Traffic.Rules {
			if rule.PeerDomain != "" {
				value.HasDomainRules = 1
				continue
			}
			if value.RuleCount == maxCompiledRules {
				return policyV3Value{}, fmt.Errorf("compiled traffic policy exceeds %d rules", maxCompiledRules)
			}
			peerFirst, peerLast := rule.PeerPorts()
			sandboxFirst, sandboxLast := rule.SandboxPorts()
			peerPrefix := rule.PeerPrefix
			if !rule.PeerAny && entry.Policy.SchemaVersion < networkPolicySchemaV2 && peerPrefix == 0 {
				peerPrefix = 32
			}
			compiled := policyV3Rule{
				PeerIP:           ipv4Value(net.IP(rule.PeerIP[:])),
				Priority:         rule.Priority,
				PeerPortFirst:    peerFirst,
				PeerPortLast:     peerLast,
				SandboxPortFirst: sandboxFirst,
				SandboxPortLast:  sandboxLast,
				PeerPrefix:       peerPrefix,
				Action:           rule.Action,
				Protocol:         rule.Protocol,
			}
			if rule.Proxy {
				compiled.Proxy = 1
			}
			for _, direction := range rule.Directions {
				compiled.Directions |= direction
			}
			if rule.PeerAny {
				compiled.MatchFlags |= ruleMatchPeerAny
			}
			value.Rules[value.RuleCount] = compiled
			value.RuleCount++
		}
	}
	if entry.Policy.NeedsDNSProxy() {
		value.DNSEnabled = 1
	}
	return value, nil
}

func (m *Manager) writeRulesLocked(entry persistedEntry) error {
	if entry.Policy.Traffic == nil {
		return nil
	}
	for _, rule := range entry.Policy.Traffic.Rules {
		for _, direction := range rule.Directions {
			matchFlags := ruleMatchValid
			if rule.PeerAny {
				matchFlags |= ruleMatchPeerAny
			}
			key := ruleKey{
				Generation:  entry.Generation,
				IfIndex:     uint32(entry.IfIndex),
				PeerIP:      ipv4Value(net.IP(rule.PeerIP[:])),
				PeerPort:    networkPort(rule.PeerPort),
				Direction:   direction,
				Protocol:    rule.Protocol,
				SandboxPort: networkPort(rule.SandboxPort),
				MatchFlags:  matchFlags,
			}
			value := rule.Action
			var existing uint8
			if err := m.objects.LegacyRules.Lookup(&key, &existing); err == nil {
				// Duplicate protobuf rules compile to the same key. Preserve a
				// deny regardless of request ordering.
				if existing == actionDeny || value == actionAllow {
					continue
				}
			} else if !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("inspect staged network ACL rule: %w", err)
			}
			if err := m.objects.LegacyRules.Update(&key, &value, ebpf.UpdateAny); err != nil {
				_ = m.deleteRulesLocked(entry.IfIndex, entry.Generation)
				return fmt.Errorf("stage network ACL generation %d: %w", entry.Generation, err)
			}
		}
	}
	return nil
}

// Advance before deleting the cursor. Otherwise GET_NEXT_KEY restarts at the
// first key and can exhaust the iterator on a busy node. Keep only one key.
func deleteMatching[K, V any](table *ebpf.Map, match func(*K, *V) bool) error {
	it := table.Iterate()
	var key, pending K
	var value V
	var errs []error
	var remove bool
	for {
		more := it.Next(&key, &value)
		if remove {
			if err := table.Delete(&pending); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, err)
			}
		}
		if !more {
			if err := it.Err(); err != nil {
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		}
		remove = match(&key, &value)
		if remove {
			pending = key
		}
	}
}

func (m *Manager) deleteRulesLocked(ifindex int, generation uint64) error {
	if ifindex == 0 {
		return nil
	}
	return deleteMatching(m.objects.LegacyRules, func(k *ruleKey, _ *uint8) bool {
		return k.IfIndex == uint32(ifindex) && (generation == 0 || k.Generation == generation)
	})
}

func (m *Manager) deleteDynamicStateLocked(ifindex int, generation, retiredTCP uint64) error {
	return m.collectDynamicState(ifindex, generation, retiredTCP, 0, nil)
}

func (m *Manager) collectDynamicState(ifindex int, generation, retiredTCP, activeTCP uint64, delta *tcpUpdate) error {
	if ifindex == 0 {
		return nil
	}
	var carryErr error
	connections := deleteMatching(m.objects.Connections, func(k *connectionKey, v *connectionValue) bool {
		if k.IfIndex != uint32(ifindex) {
			return false
		}
		owner := generation
		if v.Path != 0 {
			if delta != nil && k.Generation == activeTCP && k.Protocol == unix.IPPROTO_TCP {
				if err := m.carryTCP(delta, *k, *v, generation); err != nil && carryErr == nil {
					carryErr = fmt.Errorf("track idle TCP continuity: %w", err)
				}
				return false
			}
			owner = retiredTCP
		}
		return generation == 0 || (owner != 0 && k.Generation == owner)
	})
	fragments := deleteMatching(m.objects.Fragments, func(k *fragmentKey, _ *fragmentValue) bool {
		return k.IfIndex == uint32(ifindex) && (generation == 0 || k.Generation == generation)
	})
	domains := m.deleteDomainGeneration(uint32(ifindex), generation)
	// A cookie alone cannot authorize a packet. Once the matching flows
	// and fragments are gone, leave unused cookies to the bounded LRU.
	return errors.Join(carryErr, connections, fragments, domains, m.clearPeerBarrier(uint32(ifindex)))
}

func (m *Manager) removePolicyMapLocked(ifindex int) error {
	return errors.Join(
		m.removeV3PolicyMapLocked(ifindex),
		m.removeLegacyPolicyMapLocked(ifindex),
	)
}

func (m *Manager) removeV3PolicyMapLocked(ifindex int) error {
	if ifindex == 0 {
		return nil
	}
	key := uint32(ifindex)
	err := m.objects.Policies.Delete(&key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		err = nil
	}
	return err
}

func (m *Manager) removeLegacyPolicyMapLocked(ifindex int) error {
	if ifindex == 0 {
		return nil
	}
	key := uint32(ifindex)
	legacyErr := m.objects.LegacyPolicies.Delete(&key)
	if errors.Is(legacyErr, ebpf.ErrKeyNotExist) {
		legacyErr = nil
	}
	return legacyErr
}

func (m *Manager) attachLocked(entry persistedEntry) error {
	if m.disableAttach {
		return nil
	}
	link, err := netlink.LinkByIndex(entry.IfIndex)
	if err != nil {
		return fmt.Errorf("find host endpoint index %d: %w", entry.IfIndex, err)
	}
	if link.Attrs() == nil || link.Attrs().Name != entry.HostVeth {
		return fmt.Errorf(
			"refusing to attach network ACL to unexpected link for %s at ifindex %d",
			entry.HostVeth,
			entry.IfIndex,
		)
	}
	out, in := m.objects.EgressProgram, m.objects.IngressProgram
	// The program pair is fixed for this endpoint. The policy map enables
	// proxy delivery only while at least one rule requires it.
	if m.steering != nil {
		out, in = m.objects.ManagedOut, m.objects.ManagedIn
	}
	if err := m.attachOneLocked(link, netlink.HANDLE_MIN_INGRESS, ingressHandle,
		"sd_acl_out", out, false); err != nil {
		_ = m.removeOwnedQdiscLocked(link)
		return err
	}
	if err := m.attachOneLocked(link, netlink.HANDLE_MIN_EGRESS, egressHandle,
		"sd_acl_in", in, false); err != nil {
		_ = m.detachOneLocked(link, netlink.HANDLE_MIN_INGRESS, ingressHandle, "sd_acl_out")
		_ = m.removeOwnedQdiscLocked(link)
		return err
	}
	return nil
}

func (m *Manager) attachOneLocked(link netlink.Link, parent uint32, handle uint16, name string, program *ebpf.Program, repair bool) error {
	wantedHandle := netlink.MakeHandle(0, handle)
	install := netlink.FilterReplace
	if repair {
		// Policy updates use pinned maps. Never replace a live program in
		// the readiness loop, even if another owner races the check.
		filters, err := netlink.FilterList(link, parent)
		if err != nil {
			return err
		}
		for _, f := range filters {
			if f.Attrs().Priority != filterPriority || f.Attrs().Handle != wantedHandle {
				continue
			}
			if bpf, ok := f.(*netlink.BpfFilter); ok && bpf.Name == name && bpf.DirectAction {
				return nil
			}
			return fmt.Errorf("conflicting %s filter on %s", name, link.Attrs().Name)
		}
		install = netlink.FilterAdd
	}
	if _, err := m.ensureEndpointClsact(link); err != nil {
		return err
	}
	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: link.Attrs().Index,
			Parent:    parent,
			Handle:    wantedHandle,
			Protocol:  unix.ETH_P_ALL,
			Priority:  filterPriority,
		},
		Fd: program.FD(), Name: name, DirectAction: true,
	}
	if err := install(filter); err != nil {
		return fmt.Errorf("attach %s to %s: %w", name, link.Attrs().Name, err)
	}
	return nil
}

func (m *Manager) detachLocked(entry persistedEntry) error {
	if m.disableAttach || entry.IfIndex == 0 {
		return nil
	}
	link, err := netlink.LinkByIndex(entry.IfIndex)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) || errors.Is(err, unix.ENODEV) {
			return nil
		}
		return err
	}
	err = errors.Join(
		m.detachOneLocked(link, netlink.HANDLE_MIN_INGRESS, ingressHandle, "sd_acl_out"),
		m.detachOneLocked(link, netlink.HANDLE_MIN_EGRESS, egressHandle, "sd_acl_in"),
	)
	if err != nil {
		return err
	}
	return m.removeOwnedQdiscLocked(link)
}

func (m *Manager) detachOneLocked(link netlink.Link, parent uint32, handle uint16, name string) error {
	wantedHandle := netlink.MakeHandle(0, handle)
	filters, err := netlink.FilterList(link, parent)
	if err != nil {
		return err
	}
	for _, candidate := range filters {
		filter, ok := candidate.(*netlink.BpfFilter)
		if !ok || filter.Handle != wantedHandle || filter.Name != name || filter.Priority != filterPriority {
			continue
		}
		if err := m.deleteFilter(filter); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	return nil
}

func ensureClsact(link netlink.Link) (bool, error) {
	qdiscs, err := netlink.QdiscList(link)
	if err != nil {
		return false, err
	}
	for _, qdisc := range qdiscs {
		if qdisc.Type() == "clsact" {
			return false, nil
		}
	}
	qdisc := &netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: link.Attrs().Index,
		Handle:    netlink.MakeHandle(0xffff, 0),
		Parent:    netlink.HANDLE_CLSACT,
	}, QdiscType: "clsact"}
	if err := netlink.QdiscAdd(qdisc); err != nil {
		return false, fmt.Errorf("add clsact to %s: %w", link.Attrs().Name, err)
	}
	return true, nil
}

func (m *Manager) ensureEndpointClsact(link netlink.Link) (bool, error) {
	created, err := ensureClsact(link)
	if err != nil {
		return false, err
	}
	m.qdiscMu.Lock()
	defer m.qdiscMu.Unlock()
	if created {
		m.ownedQdiscs[link.Attrs().Index] = struct{}{}
	}
	_, owned := m.ownedQdiscs[link.Attrs().Index]
	return owned, nil
}

func (m *Manager) removeOwnedQdiscLocked(link netlink.Link) error {
	m.qdiscMu.Lock()
	_, owned := m.ownedQdiscs[link.Attrs().Index]
	m.qdiscMu.Unlock()
	if !owned {
		return nil
	}
	ingress, ingressErr := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
	egress, egressErr := netlink.FilterList(link, netlink.HANDLE_MIN_EGRESS)
	if ingressErr != nil || egressErr != nil || len(ingress) != 0 || len(egress) != 0 {
		return errors.Join(ingressErr, egressErr)
	}
	qdiscs, err := netlink.QdiscList(link)
	if err != nil {
		return err
	}
	for _, qdisc := range qdiscs {
		if qdisc.Type() == "clsact" {
			if err := netlink.QdiscDel(qdisc); err != nil && !errors.Is(err, unix.ENOENT) {
				return err
			}
			break
		}
	}
	m.qdiscMu.Lock()
	delete(m.ownedQdiscs, link.Attrs().Index)
	m.qdiscMu.Unlock()
	return nil
}

func (m *Manager) authorizeDNS(source net.IP, names []string) (dnsAuthorization, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sandboxID, ok := m.sourceIndex[source.String()]
	if !ok {
		return dnsAuthorization{}, false
	}
	entry, ok := m.entries[sandboxID]
	if !ok || entry.Orphaned {
		return dnsAuthorization{}, false
	}
	for _, name := range names {
		if !entry.Policy.AllowDNS(name) {
			return dnsAuthorization{}, false
		}
	}
	return dnsAuthorization{SandboxID: sandboxID, Incarnation: entry.Incarnation, Generation: entry.Generation}, true
}

func (m *Manager) sweepDomainGrants() {
	defer m.grantWG.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if err := m.expireDomainGrants(); err != nil {
				logrus.Warnf("expire network ACL domain grants: %v", err)
			}
		case <-m.grantStop:
			return
		}
	}
}

func (m *Manager) expireDomainGrants() error {
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	m.mu.RLock()
	ids := make([]string, 0)
	for id, entry := range m.entries {
		if !entry.Orphaned && len(entry.DomainGrants) != 0 {
			ids = append(ids, id)
		}
	}
	m.mu.RUnlock()
	var errs []error
	for _, id := range ids {
		if err := m.expireEntryGrants(id); err != nil && !errors.Is(err, errord.ErrNotFound) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) expireEntryGrants(id string) error {
	op, current, err := m.acquireOperation(id, false)
	if err != nil {
		return err
	}
	defer m.releaseOperation(id, op)
	now := time.Now().UnixNano()
	if !slices.ContainsFunc(current.DomainGrants, func(g persistedDomainGrant) bool {
		return g.ExpiresAt != 0 && g.ExpiresAt <= now
	}) {
		return nil
	}
	next := current
	next.DomainGrants = current.retainDomainGrants(now, nil)
	next.Revision++
	if err := m.publishGrants(current, next); err != nil {
		return err
	}
	if err := m.persistEntry(id, &next); err != nil {
		return errors.Join(fmt.Errorf("persist expired grants for %s: %w", id, err), m.applyDomainGrantsLocked(next, current))
	}
	m.publishEntry(id, next)
	return nil
}

const maxDerivedDomainGrants = 4096

// DNS rotation revokes access to the old answer just like TTL expiry. Keep
// only the delivery requirement for clients that still cache the address.
func (e persistedEntry) retainDomainGrants(now int64, replaced map[string]struct{}) []persistedDomainGrant {
	out := make([]persistedDomainGrant, 0, len(e.DomainGrants))
	for _, g := range e.DomainGrants {
		if _, replace := replaced[g.Question]; replace || g.ExpiresAt <= now {
			if e.Policy.Traffic == nil || int(g.RuleIndex) >= len(e.Policy.Traffic.Rules) || !e.Policy.Traffic.Rules[g.RuleIndex].Proxy {
				continue
			}
			g.ExpiresAt = 0
		}
		out = append(out, g)
	}
	return out
}

func (m *Manager) observeDNS(
	authorization dnsAuthorization,
	source net.IP, queryNames, grantNames []string, response []byte,
) ([]byte, error) {
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	m.mu.RLock()
	sandboxID, ok := m.sourceIndex[source.String()]
	entry, entryOK := m.entries[sandboxID]
	if !ok || !entryOK || sandboxID != authorization.SandboxID || entry.Incarnation != authorization.Incarnation || entry.Generation != authorization.Generation {
		m.mu.RUnlock()
		return nil, fmt.Errorf("network endpoint or policy changed while resolving DNS for %s", source)
	}
	hasDomainRules := entryOK && !entry.Orphaned && policyHasDomainRules(entry.Policy)
	queryAllowed := entryOK && !entry.Orphaned
	if queryAllowed {
		for _, name := range queryNames {
			if !entry.Policy.AllowDNS(name) {
				queryAllowed = false
				break
			}
		}
	}
	m.mu.RUnlock()
	if !ok || !entryOK || entry.Orphaned {
		return nil, fmt.Errorf("DNS response source %s is not an active sandbox", source)
	}
	if !queryAllowed {
		return nil, fmt.Errorf("network policy changed while resolving DNS for %s", source)
	}
	if !hasDomainRules {
		return response, nil
	}

	rewritten, resolved, err := resolveDNSResponse(response, grantNames)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	op, current, err := m.acquireOperation(sandboxID, false)
	if err != nil {
		return nil, err
	}
	defer m.releaseOperation(sandboxID, op)
	if current.Incarnation != entry.Incarnation || current.Generation != entry.Generation || current.IP != source.String() {
		return nil, fmt.Errorf("network policy changed while resolving DNS for %s", source)
	}
	for _, name := range queryNames {
		if !current.Policy.AllowDNS(name) {
			return nil, fmt.Errorf("network policy changed while resolving DNS for %s", source)
		}
	}
	// Only original A/ANY questions can replace grants. A matching
	// question with an empty answer must still withdraw its old grant.
	replacedQuestions := make(map[string]struct{}, len(grantNames))
	for _, name := range grantNames {
		for _, rule := range current.Policy.Traffic.Rules {
			if rule.PeerDomain != "" && domainMatches(name, rule.PeerDomain, rule.PeerWildcard) {
				replacedQuestions[canonicalDNSName(name)] = struct{}{}
				break
			}
		}
	}
	if len(replacedQuestions) == 0 {
		return rewritten, nil
	}
	previous := current
	next := current
	next.Revision++
	next.DomainGrants = current.retainDomainGrants(now.UnixNano(), replacedQuestions)
	for question, addresses := range resolved {
		for ruleIndex, rule := range current.Policy.Traffic.Rules {
			if rule.PeerDomain == "" || !domainMatches(question, rule.PeerDomain, rule.PeerWildcard) {
				continue
			}
			for _, address := range addresses {
				next.DomainGrants = append(next.DomainGrants, persistedDomainGrant{
					Question:  question,
					IP:        net.IP(address.IP[:]).String(),
					ExpiresAt: now.Add(time.Duration(address.TTL) * time.Second).UnixNano(),
					RuleIndex: uint16(ruleIndex),
					LearnedAt: next.Revision,
				})
			}
		}
	}
	var evicted int64
	next.DomainGrants, evicted = compactDomainGrants(next.DomainGrants)
	if len(next.DomainGrants) > maxDerivedDomainGrants {
		return nil, fmt.Errorf("sandbox %s has %d derived domain grants; maximum is %d", sandboxID, len(next.DomainGrants), maxDerivedDomainGrants)
	}
	if err := m.publishGrants(previous, next); err != nil {
		n, err := m.retryWithDomainRoom(sandboxID, previous, &next, err, nil)
		if err != nil {
			return nil, err
		}
		evicted += n
	} else if err := m.persistEntry(sandboxID, &next); err != nil {
		rollbackErr := m.applyDomainGrantsLocked(next, previous)
		return nil, errors.Join(fmt.Errorf("persist DNS grants for %s: %w", sandboxID, err), rollbackErr)
	}
	m.publishEntry(sandboxID, next)
	if evicted != 0 && m.iptables == nil {
		m.domainStats.evictions.Add(evicted)
	}
	return rewritten, nil
}

func policyHasDomainRules(policy Policy) bool {
	if policy.Traffic == nil {
		return false
	}
	for _, rule := range policy.Traffic.Rules {
		if rule.PeerDomain != "" {
			return true
		}
	}
	return false
}

func deduplicateDomainGrants(grants []persistedDomainGrant) []persistedDomainGrant {
	kept, _ := compactDomainGrants(grants)
	return kept
}

func compactDomainGrants(grants []persistedDomainGrant) ([]persistedDomainGrant, int64) {
	type grantKey struct {
		question string
		ip       string
		rule     uint16
	}
	unique := make(map[grantKey]persistedDomainGrant, len(grants))
	for _, grant := range grants {
		key := grantKey{question: grant.Question, ip: grant.IP, rule: grant.RuleIndex}
		if previous, ok := unique[key]; !ok || grant.ExpiresAt > previous.ExpiresAt {
			unique[key] = grant
		}
	}
	out := make([]persistedDomainGrant, 0, len(unique))
	for _, grant := range unique {
		out = append(out, grant)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExpiresAt == 0 || out[j].ExpiresAt == 0 {
			if out[i].ExpiresAt != out[j].ExpiresAt {
				return out[i].ExpiresAt != 0
			}
			if out[i].LearnedAt != out[j].LearnedAt {
				return out[i].LearnedAt > out[j].LearnedAt
			}
		}
		if out[i].Question != out[j].Question {
			return out[i].Question < out[j].Question
		}
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		return out[i].RuleIndex < out[j].RuleIndex
	})
	// Never evict a live rule, including DENY. Leave live overflow for
	// the caller to reject before publishing any part of the answer.
	if len(out) > maxDerivedDomainGrants && out[maxDerivedDomainGrants].ExpiresAt == 0 {
		dropped := make(map[string]struct{})
		for _, g := range out[maxDerivedDomainGrants:] {
			dropped[g.IP] = struct{}{}
		}
		out = out[:maxDerivedDomainGrants]
		for _, g := range out {
			delete(dropped, g.IP)
		}
		return out, int64(len(dropped))
	}
	return out, 0
}

type grantKey struct {
	peer      string
	ruleIndex uint16
}

// A zero range guards the entire peer. Selective TCP does not invalidate
// established connections on a DNS update. On the bridge gateway, keep
// unrelated node traffic on the normal ACL path while guarding every
// possible domain port, including rules whose answers are being removed.
type peerGuard struct {
	First, Last uint16
}

func gatewayGuard(p Policy) peerGuard {
	var guard peerGuard
	if !p.RequiresProxy() {
		return guard
	}
	for _, r := range p.Traffic.Rules {
		if r.PeerDomain == "" || r.Protocol != 0 && r.Protocol != unix.IPPROTO_TCP {
			continue
		}
		first, last := r.PeerPorts()
		if first == 0 || last < first {
			return peerGuard{}
		}
		if guard.First == 0 || first < guard.First {
			guard.First = first
		}
		guard.Last = max(guard.Last, last)
	}
	return guard
}

// Multiple questions can supply the same rule for an IP. Compare the
// effective deadline before translating it to the kernel clock.
func domainDeadlines(entry persistedEntry) map[grantKey]int64 {
	deadlines := make(map[grantKey]int64, len(entry.DomainGrants))
	for _, g := range entry.DomainGrants {
		key := grantKey{peer: g.IP, ruleIndex: g.RuleIndex}
		deadlines[key] = max(deadlines[key], g.ExpiresAt)
	}
	return deadlines
}

type domainChanges struct {
	peers      map[string]struct{} // includes changes to delivery-only records
	invalidate map[string]struct{} // only changes to timed grants
	revoked    map[string]struct{} // positive deadline replaced by history
}

func changedDomainPeers(old, fresh map[grantKey]int64) domainChanges {
	c := domainChanges{peers: make(map[string]struct{}), invalidate: make(map[string]struct{})}
	for key, before := range old {
		after, ok := fresh[key]
		if ok && before == after {
			continue
		}
		c.peers[key.peer] = struct{}{}
		if before != after {
			c.invalidate[key.peer] = struct{}{}
		}
		if ok && before > 0 && after == 0 {
			if c.revoked == nil {
				c.revoked = make(map[string]struct{})
			}
			c.revoked[key.peer] = struct{}{}
		}
	}
	for key, after := range fresh {
		if _, ok := old[key]; !ok {
			c.peers[key.peer] = struct{}{}
			if after != 0 {
				c.invalidate[key.peer] = struct{}{}
			}
		}
	}
	return c
}

// A renewal must preserve every effective rule, including other names sharing
// an IP. Zero marks a gap (the previous grant expired) or a material change.
func renewalDeadline(previous, next map[domainPolicyKey]domainPolicyValue) uint64 {
	if len(previous) == 0 || len(previous) != len(next) {
		return 0
	}
	deadline := ^uint64(0)
	for key, old := range previous {
		value, ok := next[key]
		if !ok || value.RuleCount != old.RuleCount {
			return 0
		}
		for i := range old.RuleCount {
			a, b := old.Rules[i], value.Rules[i]
			if a.Proxy != 0 && a.ExpiresAt == 0 && a == b {
				continue
			}
			if a.ExpiresAt == 0 || b.ExpiresAt < a.ExpiresAt {
				return 0
			}
			deadline = min(deadline, a.ExpiresAt)
			a.ExpiresAt = b.ExpiresAt
			if a != b {
				return 0
			}
		}
	}
	return deadline
}

// Only extend live entries on an active, healthy endpoint. If an update fails
// or races expiry, use the full barrier/cleanup path to reconcile all keys.
func (m *Manager) renewDomainGrants(entry persistedEntry, previous, next map[domainPolicyKey]domainPolicyValue) bool {
	deadline := renewalDeadline(previous, next)
	if deadline == 0 {
		return false
	}
	var active policyV3Value
	if err := m.objects.Policies.Lookup(uint32(entry.IfIndex), &active); err != nil ||
		active.Generation != entry.Generation || active.UpdateBarrier != 0 {
		return false
	}
	now, err := monotonicNanoseconds()
	if err != nil || now >= deadline {
		return false
	}
	for key, value := range next {
		if value != previous[key] {
			if err := m.writeDomain(key, &value, ebpf.UpdateExist); err != nil {
				return false
			}
		}
	}
	now, err = monotonicNanoseconds()
	return err == nil && now < deadline
}

func (m *Manager) applyDomainGrantsLocked(previous, next persistedEntry) error {
	next.tcpNames.observe(next.DomainGrants)
	if m.iptables != nil {
		return m.iptables.applyDomainGrants(previous, next)
	}
	// Each compiled peer has space for 256 rules. Avoid materializing two
	// full maps of inactive addresses for a single DNS renewal. Compile all
	// rules sharing a changed IP, and always rebuild in full during repair.
	index := uint32(next.IfIndex)
	var changes domainChanges
	history := func(g persistedDomainGrant) bool { return g.ExpiresAt == 0 }
	if slices.ContainsFunc(previous.DomainGrants, history) || slices.ContainsFunc(next.DomainGrants, history) {
		changes = changedDomainPeers(domainDeadlines(previous), domainDeadlines(next))
		if _, repairing := m.stagedPeers.Load(index); repairing {
			// A staged peer may have lost an authorization in the failed
			// transaction even if this retry sees identical grants.
			changes.peers, changes.invalidate = nil, nil
		} else if len(changes.peers) == 0 {
			return nil
		}
	}
	wallNow := time.Now()
	monotonicNow, err := monotonicNanoseconds()
	if err != nil {
		return err
	}
	previousValues, err := compileDomainPoliciesAt(previous, wallNow, monotonicNow, true, changes.peers)
	if err != nil {
		return err
	}
	nextValues, err := compileDomainPoliciesAt(next, wallNow, monotonicNow, false, changes.peers)
	if err != nil {
		return err
	}
	// A wall-clock expiry can compile to zero on both sides while the
	// published monotonic deadline is still in the future after suspend.
	if len(changes.revoked) == 0 && m.renewDomainGrants(next, previousValues, nextValues) {
		return nil
	}
	changed := make([]domainPolicyKey, 0, len(nextValues))
	for key, value := range nextValues {
		if old, ok := previousValues[key]; ok && old == value {
			if _, revoked := changes.revoked[uint32IPv4(key.PeerIP).String()]; !revoked {
				continue
			}
		}
		changed = append(changed, key)
	}
	for key := range previousValues {
		if _, keep := nextValues[key]; !keep {
			changed = append(changed, key)
		}
	}

	var active policyV3Value
	err = m.objects.Policies.Lookup(index, &active)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("inspect active policy before derived-domain update: %w", err)
	}
	if err != nil || active.Generation != next.Generation {
		// Staging a new generation cannot affect live packets.
		return m.replaceDomainPeers(changed, previousValues, nextValues, changes.invalidate)
	}

	// Stage the entire set before a single policy write activates the barrier.
	// A reverse update after a failure keeps the full barrier until repaired.
	if active.UpdateBarrier == 0 {
		// Retry a failed cleanup before staging a different set.
		if err := m.clearPeerBarrier(index); err != nil {
			return err
		}
	} else {
		// A failed rollback may have left a peer inconsistent even when
		// its desired rule has not changed in this update.
		if err := m.promotePeerBarrier(index, &active); err != nil {
			return err
		}
		if staged, ok := m.stagedPeers.Load(index); ok {
			for _, key := range staged.([]domainPolicyKey) {
				_, revoked := changes.revoked[uint32IPv4(key.PeerIP).String()]
				if !revoked && previousValues[key] == nextValues[key] {
					changed = append(changed, key)
				}
			}
		}
	}
	if len(changed) != 0 {
		m.stagedPeers.Store(index, changed)
	}
	if active.UpdateBarrier == 0 {
		for _, key := range changed {
			var guard peerGuard
			if m.bridgeIP != nil && key.PeerIP == ipv4Value(m.bridgeIP) {
				guard = gatewayGuard(next.Policy)
			}
			if err := m.objects.UpdatingPeers.Put(&key, guard); err != nil {
				return errors.Join(fmt.Errorf("stage DNS peer barrier: %w", err), m.clearPeerBarrier(index))
			}
		}
		active.UpdateBarrier = barrierPeers
		if err := m.objects.Policies.Update(index, &active, ebpf.UpdateExist); err != nil {
			return errors.Join(fmt.Errorf("install DNS peer barrier: %w", err), m.clearPeerBarrier(index))
		}
	}

	err = m.replaceDomainPeers(changed, previousValues, nextValues, changes.invalidate)
	// A capacity error reaches here only after every affected map key
	// was restored. Finish this peer-scoped update normally. Expanding
	// its barrier to the entire endpoint would drop unrelated traffic.
	// A pre-existing repair barrier must still fail closed.
	var full *domainMapFull
	if active.UpdateBarrier == barrierPeers && errors.As(err, &full) {
		err = nil
	}
	if err != nil {
		active.UpdateBarrier = barrierAll
	} else {
		active.UpdateBarrier = 0
		if active.DNSEpoch != 0 {
			active.DNSEpoch++
			if active.DNSEpoch == 0 {
				active.DNSEpoch = 1
			}
		}
	}
	if publishErr := m.objects.Policies.Update(index, &active, ebpf.UpdateExist); publishErr != nil {
		// The barrier is still live. Keep its exact keys for repair.
		if err != nil {
			return fmt.Errorf("publish DNS update after %v: %w", err, publishErr)
		}
		return fmt.Errorf("publish DNS update: %w", publishErr)
	}
	if err != nil {
		return err
	}
	if err := m.clearPeerBarrier(index); err != nil {
		return err
	}
	if full != nil {
		full.rolledBack = true
		return full
	}
	return nil
}

const (
	barrierAll   = 1
	barrierPeers = 2 // BARRIER_PEERS in networkacl.bpf.c
)

func (m *Manager) promotePeerBarrier(index uint32, active *policyV3Value) error {
	if active.UpdateBarrier != barrierPeers {
		return nil
	}
	active.UpdateBarrier = barrierAll
	if err := m.objects.Policies.Update(index, active, ebpf.UpdateExist); err != nil {
		return fmt.Errorf("promote DNS peer barrier: %w", err)
	}
	return nil
}

func deletePeerKey(table *ebpf.Map, key domainPolicyKey) error {
	err := table.Delete(&key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (m *Manager) clearPeerBarrier(index uint32) error {
	staged, ok := m.stagedPeers.Load(index)
	if !ok {
		return nil
	}
	var err error
	for _, key := range staged.([]domainPolicyKey) {
		err = errors.Join(err, deletePeerKey(m.objects.UpdatingPeers, key))
	}
	if err == nil {
		m.stagedPeers.Delete(index)
	}
	return err
}

func (m *Manager) replaceDomainPeers(
	changed []domainPolicyKey, previous, next map[domainPolicyKey]domainPolicyValue, invalidate map[string]struct{},
) error {
	// Free obsolete slots before inserting replacements, including on repair.
	// Undo in reverse order so a full map can also accommodate rollback.
	removed := 0
	for i, key := range changed {
		if _, keep := next[key]; !keep {
			changed[i], changed[removed] = changed[removed], key
			removed++
		}
	}
	apply := func(key domainPolicyKey, values map[domainPolicyKey]domainPolicyValue) error {
		if value, ok := values[key]; ok {
			return m.writeDomain(key, &value, ebpf.UpdateAny)
		}
		return m.deleteDomainKey(key)
	}
	// Old decisions stay in the bounded LRUs until reuse, eviction or
	// endpoint cleanup. Never walk node-wide maps under a DNS barrier.
	for i, key := range changed {
		err := apply(key, next)
		if errors.Is(err, unix.E2BIG) {
			// Only pending insertions require space. Updates of existing
			// peers and multiple rules for one IP occupy no extra keys.
			missing := 0
			for _, pending := range changed[i:] {
				if _, exists := previous[pending]; !exists {
					missing++
				}
			}
			err = &domainMapFull{cause: err, missing: missing}
		}
		// Retiring a TCP selector alone cannot invalidate UDP state.
		if err == nil && invalidate != nil {
			if _, reset := invalidate[uint32IPv4(key.PeerIP).String()]; !reset {
				continue
			}
		}
		if err == nil {
			err = deletePeerKey(m.objects.PeerEpochs, key)
		}
		if err != nil {
			var rollback error
			for j := i; j >= 0; j-- {
				rollback = errors.Join(rollback, apply(changed[j], previous))
			}
			if rollback != nil {
				return fmt.Errorf("rollback domain update after %v: %w", err, rollback)
			}
			return fmt.Errorf("update derived domain peer: %w", err)
		}
	}
	return nil
}

func compileDomainPolicies(entry persistedEntry) (map[domainPolicyKey]domainPolicyValue, error) {
	wallNow := time.Now()
	monotonicNow, err := monotonicNanoseconds()
	if err != nil {
		return nil, err
	}
	return compileDomainPoliciesAt(entry, wallNow, monotonicNow, false, nil)
}

func compileDomainPoliciesAt(
	entry persistedEntry, wallNow time.Time, monotonicNow uint64, includeExpired bool, peers map[string]struct{},
) (map[domainPolicyKey]domainPolicyValue, error) {
	values := make(map[domainPolicyKey]domainPolicyValue)
	if entry.Generation == 0 || entry.Policy.Traffic == nil {
		return values, nil
	}
	type expiryByRule map[uint16]int64
	byPeer := make(map[uint32]expiryByRule)
	for _, grant := range entry.DomainGrants {
		if _, changed := peers[grant.IP]; peers != nil && !changed {
			continue
		}
		if int(grant.RuleIndex) >= len(entry.Policy.Traffic.Rules) {
			continue
		}
		rule := entry.Policy.Traffic.Rules[grant.RuleIndex]
		if rule.PeerDomain == "" || (!includeExpired && !rule.Proxy && grant.ExpiresAt <= wallNow.UnixNano()) {
			continue
		}
		ip := net.ParseIP(grant.IP).To4()
		if ip == nil {
			return nil, fmt.Errorf("persisted domain grant IP %q is not IPv4", grant.IP)
		}
		peer := ipv4Value(ip)
		if byPeer[peer] == nil {
			byPeer[peer] = make(expiryByRule)
		}
		byPeer[peer][grant.RuleIndex] = max(byPeer[peer][grant.RuleIndex], grant.ExpiresAt)
	}
	for peer, expiries := range byPeer {
		indices := make([]int, 0, len(expiries))
		for index := range expiries {
			indices = append(indices, int(index))
		}
		sort.Ints(indices)
		if len(indices) > maxCompiledRules {
			return nil, fmt.Errorf("peer %s has %d derived rules; maximum is %d", uint32IPv4(peer), len(indices), maxCompiledRules)
		}
		var value domainPolicyValue
		for _, rawIndex := range indices {
			index := uint16(rawIndex)
			rule := entry.Policy.Traffic.Rules[index]
			peerFirst, peerLast := rule.PeerPorts()
			sandboxFirst, sandboxLast := rule.SandboxPorts()
			expiresAt := uint64(0)
			if expiries[index] > wallNow.UnixNano() {
				remaining := time.Duration(expiries[index] - wallNow.UnixNano())
				expiresAt = monotonicNow + uint64(remaining)
			}
			value.Rules[value.RuleCount] = domainPolicyRule{
				ExpiresAt:        expiresAt,
				Priority:         rule.Priority,
				PeerPortFirst:    peerFirst,
				PeerPortLast:     peerLast,
				SandboxPortFirst: sandboxFirst,
				SandboxPortLast:  sandboxLast,
				Action:           rule.Action,
				Protocol:         rule.Protocol,
			}
			if rule.Proxy {
				value.Rules[value.RuleCount].Proxy = 1
			}
			value.RuleCount++
		}
		values[domainPolicyKey{Generation: entry.Generation, IfIndex: uint32(entry.IfIndex), PeerIP: peer}] = value
	}
	return values, nil
}

func monotonicNanoseconds() (uint64, error) {
	var value unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &value); err != nil {
		return 0, fmt.Errorf("read monotonic clock: %w", err)
	}
	return uint64(value.Nano()), nil
}

func uint32IPv4(value uint32) net.IP {
	var bytes [4]byte
	binary.LittleEndian.PutUint32(bytes[:], value)
	return net.IP(bytes[:])
}

func (m *Manager) Close() error {
	m.closeMu.Lock()
	defer m.closeMu.Unlock()
	var errs []error
	m.grantStopOnce.Do(func() {
		if m.grantStop != nil {
			close(m.grantStop)
		}
	})
	m.grantWG.Wait()
	if m.dns != nil {
		if err := m.dns.close(); err != nil {
			errs = append(errs, err)
		}
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	if m.iptables != nil && m.iptables.conntrack != nil {
		m.iptables.conntrack.Close()
	}
	if err := m.objects.close(); err != nil {
		errs = append(errs, err)
	}
	// Shutdown removes live sandboxes before closing the manager, so the
	// normal path reaches this point with no entries. If sandbox cleanup or
	// service initialization failed, keep TC filters and pinned maps in place:
	// a running sandbox must remain fail-closed until the next daemon restores
	// and reconciles its policy.
	if len(m.entries) == 0 {
		if m.steering != nil {
			errs = append(errs, m.steering.close())
		}
		for _, name := range []string{
			"POLICY_MAP", "RULE_MAP", "CONNECTION_MAP",
			"POLICY_V2_MAP", "DOMAIN_V2_MAP", "CONN_V2_MAP",
			"POLICY_V3_MAP", "DOMAIN_V3_MAP", "CONN_V3_MAP",
			"FRAGMENT_MAP", "FRAGMENT_V3_MAP", "CONFIG_MAP",
		} {
			if err := os.Remove(filepath.Join(pinRoot, name)); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
		}
		if err := os.Remove(pinRoot); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
		if m.iptables != nil {
			if err := m.iptables.close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func ipv4Value(ip net.IP) uint32 {
	return binary.LittleEndian.Uint32(ip.To4())
}

func networkPort(port uint16) uint16 {
	var encoded [2]byte
	binary.BigEndian.PutUint16(encoded[:], port)
	return binary.LittleEndian.Uint16(encoded[:])
}
