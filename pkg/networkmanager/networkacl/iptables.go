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

package networkacl

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-iptables/iptables"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	aclBackendIPTables = "iptables"
	aclBackendBPFNAT   = "bpfnat"

	filterTable                 = "filter"
	forwardChain                = "FORWARD"
	inputChain                  = "INPUT"
	outputChain                 = "OUTPUT"
	dropBarrierChain            = "SD-ACL-DROP"
	ipv4ProbeChain              = "SD-ACL4-PROBE"
	ipv6ProbeChain              = "SD-ACL6-PROBE"
	ipsetProbeName              = "SDACLPROBE"
	aclConnectionMark           = uint32(0xa5c10000)
	aclConnectionMarkMask       = uint32(0xffff0000)
	aclConnectionSourceBit      = uint32(0x00000001)
	aclConnectionDestinationBit = uint32(0x00000002)
)

type iptablesHook struct {
	chain string
	rule  []string
}

type iptablesClient interface {
	Append(table, chain string, rulespec ...string) error
	Insert(table, chain string, pos int, rulespec ...string) error
	Delete(table, chain string, rulespec ...string) error
	DeleteIfExists(table, chain string, rulespec ...string) error
	Exists(table, chain string, rulespec ...string) (bool, error)
	ChainExists(table, chain string) (bool, error)
	NewChain(table, chain string) error
	ClearChain(table, chain string) error
	DeleteChain(table, chain string) error
	List(table, chain string) ([]string, error)
	ListChains(table string) ([]string, error)
}

var newACLIPTablesClient = func() (iptablesClient, error) {
	return iptables.New()
}

var newACLIP6TablesClient = func() (iptablesClient, error) {
	return iptables.NewWithProtocol(iptables.ProtocolIPv6)
}

type iptablesBackend struct {
	steering             *steering
	syncPort             func(persistedEntry, bool) error
	batch                *filterBatch
	client               iptablesClient
	ipv6Client           iptablesClient
	bridgeIP             net.IP
	ipset                ipsetClient
	deleteConntrackForIP func(net.IP) error
	conntrack            *conntrackBatcher
}

type ipsetClient interface {
	Run(args ...string) error
	Output(args ...string) (string, error)
	Restore(input string) error
}

type commandIPSet struct {
	path string
}

func (c commandIPSet) Run(args ...string) error {
	output, err := exec.Command(c.path, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ipset %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (c commandIPSet) Restore(input string) error {
	cmd := exec.Command(c.path, "restore")
	cmd.Stdin = strings.NewReader(input)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ipset restore: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (c commandIPSet) Output(args ...string) (string, error) {
	output, err := exec.Command(c.path, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ipset %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return string(output), nil
}

func newIPTablesBackend(bridgeIP net.IP) (*iptablesBackend, error) {
	if err := ensureBridgeNetfilter(); err != nil {
		return nil, err
	}
	client, err := newACLIPTablesClient()
	if err != nil {
		return nil, fmt.Errorf("open iptables: %w", err)
	}
	ipv6Client, err := newACLIP6TablesClient()
	if err != nil {
		return nil, fmt.Errorf("open ip6tables: %w", err)
	}
	ipsetPath, err := exec.LookPath("ipset")
	if err != nil {
		return nil, fmt.Errorf("iptables ACL requires ipset: %w", err)
	}
	backend := &iptablesBackend{
		client: client, ipv6Client: ipv6Client,
		bridgeIP: append(net.IP(nil), bridgeIP.To4()...),
		ipset:    commandIPSet{path: ipsetPath},
	}
	if err := backend.validatePrerequisites(); err != nil {
		return nil, err
	}
	if err := backend.ensureDropBarrier(); err != nil {
		return nil, err
	}
	backend.conntrack = newConntrackBatcher(deleteConntrackEndpoints)
	backend.batch = findFilterBatch()
	return backend, nil
}

func (b *iptablesBackend) validatePrerequisites() error {
	// Probe the exact IPv4 physdev and negated-address syntax used to bind
	// policy ownership to a sandbox endpoint and reject spoofed addresses.
	if exists, err := b.client.ChainExists(filterTable, ipv4ProbeChain); err != nil {
		return fmt.Errorf("inspect iptables ACL prerequisite probe: %w", err)
	} else if exists {
		if err := b.client.ClearChain(filterTable, ipv4ProbeChain); err != nil {
			return fmt.Errorf("clear stale iptables ACL prerequisite probe: %w", err)
		}
		if err := b.client.DeleteChain(filterTable, ipv4ProbeChain); err != nil {
			return fmt.Errorf("delete stale iptables ACL prerequisite probe: %w", err)
		}
	}
	if err := b.client.NewChain(filterTable, ipv4ProbeChain); err != nil {
		return fmt.Errorf("create iptables ACL prerequisite probe: %w", err)
	}
	cleanupIPv4 := func() error {
		return errors.Join(
			b.client.ClearChain(filterTable, ipv4ProbeChain),
			b.client.DeleteChain(filterTable, ipv4ProbeChain),
		)
	}
	if err := b.client.Append(
		filterTable, ipv4ProbeChain,
		"-m", "physdev", "--physdev-in", "sd-acl-probe", "!", "-s", "192.0.2.1", "-j", "DROP",
	); err != nil {
		return errors.Join(
			fmt.Errorf("iptables ACL requires IPv4 physdev anti-spoof matching: %w", err),
			cleanupIPv4(),
		)
	}
	if err := b.client.Append(
		filterTable, ipv4ProbeChain,
		"-m", "conntrack", "--ctstate", "NEW",
		"-j", "CONNMARK", "--set-xmark", aclConnectionMarkSpec(aclConnectionSourceBit),
	); err != nil {
		return errors.Join(
			fmt.Errorf("iptables ACL requires conntrack and the CONNMARK target: %w", err),
			cleanupIPv4(),
		)
	}
	if err := b.client.Append(
		filterTable, ipv4ProbeChain,
		"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "--ctdir", "REPLY",
		"-m", "connmark", "--mark", aclConnectionMarkSpec(aclConnectionSourceBit), "-j", "RETURN",
	); err != nil {
		return errors.Join(
			fmt.Errorf("iptables ACL requires the connmark match: %w", err),
			cleanupIPv4(),
		)
	}
	ipv4OutputProbe := []string{
		"-m", "physdev", "--physdev-is-bridged", "--physdev-out", "sd-acl-probe",
		"!", "-d", "192.0.2.1", "-j", "DROP",
	}
	if err := b.client.Insert(filterTable, outputChain, 1, ipv4OutputProbe...); err != nil {
		return errors.Join(
			fmt.Errorf("iptables ACL requires IPv4 bridged OUTPUT matching: %w", err),
			cleanupIPv4(),
		)
	}
	if err := b.client.Delete(filterTable, outputChain, ipv4OutputProbe...); err != nil {
		return errors.Join(
			fmt.Errorf("remove IPv4 bridged OUTPUT prerequisite probe: %w", err),
			cleanupIPv4(),
		)
	}
	if err := cleanupIPv4(); err != nil {
		return fmt.Errorf("remove iptables ACL prerequisite probe: %w", err)
	}

	// Exercise the exact IPv6 filter-table match used by per-sandbox hooks.
	// Merely constructing an ip6tables client is lazy and would otherwise let
	// an incapable node report ready until the first policy is created.
	if exists, err := b.ipv6Client.ChainExists(filterTable, ipv6ProbeChain); err != nil {
		return fmt.Errorf("inspect ip6tables ACL prerequisite probe: %w", err)
	} else if exists {
		if err := b.ipv6Client.ClearChain(filterTable, ipv6ProbeChain); err != nil {
			return fmt.Errorf("clear stale ip6tables ACL prerequisite probe: %w", err)
		}
		if err := b.ipv6Client.DeleteChain(filterTable, ipv6ProbeChain); err != nil {
			return fmt.Errorf("delete stale ip6tables ACL prerequisite probe: %w", err)
		}
	}
	if err := b.ipv6Client.NewChain(filterTable, ipv6ProbeChain); err != nil {
		return fmt.Errorf("create ip6tables ACL prerequisite probe: %w", err)
	}
	cleanupIPv6 := func() error {
		return errors.Join(
			b.ipv6Client.ClearChain(filterTable, ipv6ProbeChain),
			b.ipv6Client.DeleteChain(filterTable, ipv6ProbeChain),
		)
	}
	if err := b.ipv6Client.Append(
		filterTable, ipv6ProbeChain,
		"-m", "physdev", "--physdev-is-bridged", "-j", "RETURN",
	); err != nil {
		return errors.Join(
			fmt.Errorf("iptables ACL requires the IPv6 physdev match: %w", err),
			cleanupIPv6(),
		)
	}
	ipv6OutputProbe := []string{
		"-m", "physdev", "--physdev-is-bridged", "--physdev-out", "sd-acl-probe", "-j", "RETURN",
	}
	if err := b.ipv6Client.Insert(filterTable, outputChain, 1, ipv6OutputProbe...); err != nil {
		return errors.Join(
			fmt.Errorf("iptables ACL requires IPv6 bridged OUTPUT matching: %w", err),
			cleanupIPv6(),
		)
	}
	if err := b.ipv6Client.Delete(filterTable, outputChain, ipv6OutputProbe...); err != nil {
		return errors.Join(
			fmt.Errorf("remove IPv6 bridged OUTPUT prerequisite probe: %w", err),
			cleanupIPv6(),
		)
	}
	if err := cleanupIPv6(); err != nil {
		return fmt.Errorf("remove ip6tables ACL prerequisite probe: %w", err)
	}

	// Domain rules depend on timeout-capable IPv4 hash sets. Probe the kernel
	// modules at startup instead of failing a sandbox request later.
	_ = b.ipset.Run("destroy", ipsetProbeName)
	if err := b.ipset.Run(
		"create", ipsetProbeName, "hash:ip", "family", "inet",
		"timeout", "1", "maxelem", "1",
	); err != nil {
		return fmt.Errorf("iptables ACL requires timeout-capable hash:ip sets: %w", err)
	}
	if err := b.ipset.Run("destroy", ipsetProbeName); err != nil {
		return fmt.Errorf("remove ipset ACL prerequisite probe: %w", err)
	}
	return nil
}

func ensureBridgeNetfilter() error {
	for _, path := range []string{
		"/proc/sys/net/bridge/bridge-nf-call-iptables",
		"/proc/sys/net/bridge/bridge-nf-call-ip6tables",
	} {
		value, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("iptables ACL requires br_netfilter and %s=1: %w", path, err)
		}
		if strings.TrimSpace(string(value)) == "1" {
			continue
		}
		if err := os.WriteFile(path, []byte("1\n"), 0); err != nil {
			return fmt.Errorf("enable bridge netfilter at %s: %w", path, err)
		}
	}
	return nil
}

func (b *iptablesBackend) ensureDropBarrier() error {
	exists, err := b.client.ChainExists(filterTable, dropBarrierChain)
	if err != nil {
		return fmt.Errorf("inspect network ACL drop barrier: %w", err)
	}
	if !exists {
		if err := b.client.NewChain(filterTable, dropBarrierChain); err != nil {
			return fmt.Errorf("create network ACL drop barrier: %w", err)
		}
		if err := b.client.Append(filterTable, dropBarrierChain, "-j", "DROP"); err != nil {
			return fmt.Errorf("populate network ACL drop barrier: %w", err)
		}
		return nil
	}
	rules, err := b.client.List(filterTable, dropBarrierChain)
	if err != nil {
		return fmt.Errorf("read network ACL drop barrier: %w", err)
	}
	if len(rules) >= 2 {
		if target, canonical := stableRuleTarget(rules[1], dropBarrierChain); canonical && target == "DROP" {
			return nil
		}
	}
	if err := b.client.Insert(filterTable, dropBarrierChain, 1, "-j", "DROP"); err != nil {
		return fmt.Errorf("populate network ACL drop barrier: %w", err)
	}
	return nil
}

func aclIPTablesHooks(ip net.IP, hostVeth, stableEgress, stableIngress string) []iptablesHook {
	return []iptablesHook{
		{chain: forwardChain, rule: []string{
			"-s", ip.String(), "-j", stableEgress,
		}},
		{chain: forwardChain, rule: []string{
			"-m", "physdev", "--physdev-in", hostVeth, "!", "-s", ip.String(), "-j", "DROP",
		}},
		{chain: inputChain, rule: []string{
			"-s", ip.String(), "-j", stableEgress,
		}},
		{chain: inputChain, rule: []string{
			"-m", "physdev", "--physdev-in", hostVeth, "!", "-s", ip.String(), "-j", "DROP",
		}},
		{chain: forwardChain, rule: []string{
			"-d", ip.String(), "-j", stableIngress,
		}},
		{chain: forwardChain, rule: []string{
			"-m", "physdev", "--physdev-out", hostVeth, "!", "-d", ip.String(), "-j", "DROP",
		}},
		{chain: outputChain, rule: []string{
			"-d", ip.String(), "-j", stableIngress,
		}},
		{chain: outputChain, rule: []string{
			"-m", "physdev", "--physdev-is-bridged", "--physdev-out", hostVeth,
			"!", "-d", ip.String(), "-j", "DROP",
		}},
	}
}

// IPv4 policy matching cannot safely interpret IPv6 packets. Drop them on
// the sandbox's physical bridge port whenever an ACL is active, matching the
// IPv6 verdict of the TC eBPF backend. physdev is required because the L3
// interface observed by ip6tables is sandbox0 rather than the enslaved veth.
func aclIP6TablesHooks(hostVeth string) []iptablesHook {
	return []iptablesHook{
		{chain: forwardChain, rule: []string{"-m", "physdev", "--physdev-in", hostVeth, "-j", "DROP"}},
		{chain: inputChain, rule: []string{"-m", "physdev", "--physdev-in", hostVeth, "-j", "DROP"}},
		{chain: forwardChain, rule: []string{"-m", "physdev", "--physdev-out", hostVeth, "-j", "DROP"}},
		{chain: outputChain, rule: []string{
			"-m", "physdev", "--physdev-is-bridged", "--physdev-out", hostVeth, "-j", "DROP",
		}},
	}
}

func iptablesChainNames(ip net.IP, generation uint64) (stableEgress, stableIngress, genEgress, genIngress string) {
	v4 := ip.To4()
	ipHex := fmt.Sprintf("%02X%02X%02X%02X", v4[0], v4[1], v4[2], v4[3])
	stableEgress = "SD-A-" + ipHex + "-E"
	stableIngress = "SD-A-" + ipHex + "-I"
	generationHex := fmt.Sprintf("%08X", uint32(generation))
	genEgress = "SD-G-" + ipHex + "-" + generationHex + "-E"
	genIngress = "SD-G-" + ipHex + "-" + generationHex + "-I"
	return
}

func (b *iptablesBackend) apply(old, next persistedEntry) error {
	if old.KernelPolicyAbsent && next.KernelPolicyAbsent && next.Policy.Empty() && next.Generation == 0 {
		return nil
	}
	if next.Policy.Empty() {
		if old.IfIndex == 0 {
			return nil
		}
		return b.cleanup(old)
	}
	ip := net.ParseIP(next.IP).To4()
	if ip == nil {
		return fmt.Errorf("iptables ACL sandbox IP %q is not IPv4", next.IP)
	}
	stableEgress, stableIngress, nextEgress, nextIngress := iptablesChainNames(ip, next.Generation)
	if old.Policy.Empty() && b.batch != nil {
		fresh, err := b.batch.fresh(ip, next.HostVeth)
		if err != nil {
			return err
		}
		if fresh {
			return b.createBatch(ip, next)
		}
	}
	stableEgressExists := false
	stableIngressExists := false
	if old.Policy.Empty() {
		// A previous failed activation can leave a stable dispatcher and hook
		// behind even though durable policy state is still empty. Move every
		// such dispatcher to the drop barrier before touching generation-scoped
		// chains or domain sets, so a retry can never rebuild an active chain.
		var egressErr, ingressErr error
		stableEgressExists, egressErr = b.forceStableBarrierIfExists(stableEgress)
		stableIngressExists, ingressErr = b.forceStableBarrierIfExists(stableIngress)
		if egressErr != nil || ingressErr != nil {
			return errors.Join(egressErr, ingressErr)
		}
	}
	if !old.Policy.Empty() {
		oldIP := net.ParseIP(old.IP).To4()
		_, _, oldEgress, oldIngress := iptablesChainNames(ip, old.Generation)
		egressExists, egressErr := b.client.ChainExists(filterTable, stableEgress)
		ingressExists, ingressErr := b.client.ChainExists(filterTable, stableIngress)
		if egressErr != nil || ingressErr != nil {
			return errors.Join(egressErr, ingressErr)
		}
		if oldIP == nil || !oldIP.Equal(ip) || old.HostVeth != next.HostVeth ||
			!egressExists || !ingressExists {
			if err := b.cleanup(old); err != nil {
				return fmt.Errorf("clean incomplete iptables ACL before restore: %w", err)
			}
			old = persistedEntry{}
		} else {
			egressCanonical, egressErr := b.stableIsCanonical(stableEgress, oldEgress)
			ingressCanonical, ingressErr := b.stableIsCanonical(stableIngress, oldIngress)
			if egressErr != nil || ingressErr != nil {
				return errors.Join(egressErr, ingressErr)
			}
			generationNameCollision := old.Generation != next.Generation &&
				(oldEgress == nextEgress || oldIngress == nextIngress)
			if !egressCanonical || !ingressCanonical || generationNameCollision {
				// A failed rollback or interrupted daemon restore can leave an
				// unexpected generation reachable from a stable dispatcher. Put
				// both directions behind a canonical drop barrier before any
				// generation chain is rebuilt.
				if err := b.blockDispatchers(stableEgress, stableIngress); err != nil {
					return fmt.Errorf("repair incomplete network ACL dispatchers: %w", err)
				}
			}
		}
	}
	// Generation-specific domain sets are not referenced by the active
	// dispatchers yet. Fill and atomically swap them before installing or
	// switching the generation chains so a default-allow domain DENY policy
	// never becomes active with empty derived state.
	if err := b.stageDomainGrants(next); err != nil {
		return err
	}
	if err := b.installGeneration(nextEgress, next.Policy, directionEgress, next.Generation, ip); err != nil {
		_ = b.deleteDomainSets(ip, next.Generation, next.Policy)
		return err
	}
	if err := b.installGeneration(nextIngress, next.Policy, directionIngress, next.Generation, ip); err != nil {
		_ = b.deleteChain(nextEgress)
		_ = b.deleteDomainSets(ip, next.Generation, next.Policy)
		return err
	}
	installedIPv6, err := b.ensureHooks(b.ipv6Client, aclIP6TablesHooks(next.HostVeth))
	if err != nil {
		_ = b.deleteChain(nextEgress)
		_ = b.deleteChain(nextIngress)
		_ = b.deleteDomainSets(ip, next.Generation, next.Policy)
		return fmt.Errorf("install fail-closed IPv6 ACL hooks: %w", err)
	}

	if old.Policy.Empty() {
		if !stableEgressExists {
			if err := b.installStable(stableEgress, dropBarrierChain); err != nil {
				b.deleteHooks(b.ipv6Client, installedIPv6)
				_ = b.deleteChain(nextEgress)
				_ = b.deleteChain(nextIngress)
				return err
			}
		}
		if !stableIngressExists {
			if err := b.installStable(stableIngress, dropBarrierChain); err != nil {
				b.deleteHooks(b.ipv6Client, installedIPv6)
				if !stableEgressExists {
					_ = b.deleteChain(stableEgress)
				}
				_ = b.deleteChain(nextEgress)
				_ = b.deleteChain(nextIngress)
				return err
			}
		}
		var installed []iptablesHook
		for _, hook := range aclIPTablesHooks(ip, next.HostVeth, stableEgress, stableIngress) {
			added, err := b.insertHook(b.client, hook)
			if err != nil {
				b.deleteHooks(b.client, installed)
				b.deleteHooks(b.ipv6Client, installedIPv6)
				_ = b.deleteChain(nextEgress)
				_ = b.deleteChain(nextIngress)
				return err
			}
			if added {
				installed = append(installed, hook)
			}
		}
		// All paths owned by this endpoint now hit a drop dispatcher. Remove
		// state created before the hooks were complete, then atomically expose
		// each direction's prepared generation.
		if err := b.syncDelivery(ip, old, next); err != nil {
			return err
		}
		if err := b.deleteConntrack(ip); err != nil {
			return err
		}
		return b.activateDispatchers(stableEgress, stableIngress, nextEgress, nextIngress)
	}

	_, _, oldEgress, oldIngress := iptablesChainNames(net.ParseIP(old.IP), old.Generation)
	if err := b.blockDispatchers(stableEgress, stableIngress); err != nil {
		return err
	}
	if err := b.syncDelivery(ip, old, next); err != nil {
		return err
	}
	if err := b.replaceConnections(ip, old, next); err != nil {
		return err
	}
	if err := b.activateDispatchers(stableEgress, stableIngress, nextEgress, nextIngress); err != nil {
		return err
	}
	if oldEgress != nextEgress {
		_ = b.deleteChain(oldEgress)
	}
	if oldIngress != nextIngress {
		_ = b.deleteChain(oldIngress)
	}
	if old.Generation != 0 && old.Generation != next.Generation {
		_ = b.deleteDomainSets(net.ParseIP(old.IP), old.Generation, old.Policy)
	}
	return nil
}

// rollback restores the policy that was active before a failed replacement.
// It first canonicalizes both stable chains behind a drop barrier, which makes
// rebuilding either generation chain safe even after an interrupted previous
// rollback left duplicate dispatcher targets.
func (b *iptablesBackend) rollback(old, attempted persistedEntry) error {
	if old.Policy.Empty() {
		return b.cleanup(attempted)
	}
	if attempted.Policy.Empty() {
		// Treat the old policy as a fresh activation. cleanup keeps reachable
		// dispatchers behind the drop barrier on every pre-commit failure, and
		// a fresh apply repairs missing hooks or generation chains without first
		// exposing the endpoint as unrestricted.
		return b.apply(persistedEntry{}, old)
	}

	ip := net.ParseIP(old.IP).To4()
	if ip == nil {
		return fmt.Errorf("iptables ACL sandbox IP %q is not IPv4", old.IP)
	}
	stableEgress, stableIngress, oldEgress, oldIngress := iptablesChainNames(ip, old.Generation)
	_, _, attemptedEgress, attemptedIngress := iptablesChainNames(ip, attempted.Generation)

	// Block both directions before rebuilding the old generation.
	if err := b.blockDispatchers(stableEgress, stableIngress); err != nil {
		return fmt.Errorf("install network ACL rollback barrier: %w", err)
	}
	if err := b.stageDomainGrants(old); err != nil {
		return fmt.Errorf("restore network ACL domain grants: %w", err)
	}
	if err := b.restoreGenerations(ip, old, oldEgress, oldIngress); err != nil {
		return err
	}
	if err := b.syncDelivery(ip, attempted, old); err != nil {
		return err
	}
	if err := b.deleteConntrack(ip); err != nil {
		return fmt.Errorf("delete connection state during network ACL rollback: %w", err)
	}
	if err := b.activateDispatchers(stableEgress, stableIngress, oldEgress, oldIngress); err != nil {
		return fmt.Errorf("restore network ACL dispatchers: %w", err)
	}

	var errs []error
	if attemptedEgress != oldEgress {
		if err := b.deleteChain(attemptedEgress); err != nil {
			errs = append(errs, err)
		}
	}
	if attemptedIngress != oldIngress {
		if err := b.deleteChain(attemptedIngress); err != nil {
			errs = append(errs, err)
		}
	}
	if attempted.Generation != old.Generation {
		if err := b.deleteDomainSets(ip, attempted.Generation, attempted.Policy); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Rebuild both chains while the endpoint dispatchers are blocked.
func (b *iptablesBackend) restoreGenerations(ip net.IP, entry persistedEntry, egress, ingress string) error {
	if err := b.installGeneration(egress, entry.Policy, directionEgress, entry.Generation, ip); err != nil {
		return fmt.Errorf("restore egress network ACL generation: %w", err)
	}
	if err := b.installGeneration(ingress, entry.Policy, directionIngress, entry.Generation, ip); err != nil {
		return fmt.Errorf("restore ingress network ACL generation: %w", err)
	}
	return nil
}

func (b *iptablesBackend) installGeneration(
	chain string, policy Policy, direction uint8, generation uint64, sandboxIP net.IP,
) error {
	exists, err := b.client.ChainExists(filterTable, chain)
	if err != nil {
		return fmt.Errorf("inspect network ACL chain %s: %w", chain, err)
	}
	if exists {
		if err := b.client.ClearChain(filterTable, chain); err != nil {
			return fmt.Errorf("clear network ACL chain %s: %w", chain, err)
		}
	} else if err := b.client.NewChain(filterTable, chain); err != nil {
		return fmt.Errorf("create network ACL chain %s: %w", chain, err)
	}
	for _, rule := range b.compileRulesForSandbox(policy, direction, generation, sandboxIP) {
		if err := b.client.Append(filterTable, chain, rule...); err != nil {
			_ = b.deleteChain(chain)
			return fmt.Errorf("populate network ACL chain %s: %w", chain, err)
		}
	}
	return nil
}

func (b *iptablesBackend) compileRules(policy Policy, direction uint8, generation uint64) [][]string {
	return b.compileRulesForSandbox(policy, direction, generation, nil)
}

func aclConnectionMarkSpec(role uint32) string {
	return fmt.Sprintf(
		"0x%08x/0x%08x",
		aclConnectionMark|role,
		aclConnectionMarkMask|role,
	)
}

func aclConnectionRoles(direction uint8) (original, reply uint32) {
	if direction == directionIngress {
		return aclConnectionDestinationBit, aclConnectionSourceBit
	}
	return aclConnectionSourceBit, aclConnectionDestinationBit
}

func (b *iptablesBackend) compileRulesForSandbox(
	policy Policy, direction uint8, generation uint64, sandboxIP net.IP,
) [][]string {
	var rules [][]string
	stateful := policy.Traffic != nil && policy.Traffic.Mode == policyModeStateful
	// One conntrack entry can cross two managed endpoints. Keep independent
	// source and destination authorization bits under a shared owner prefix.
	// ORIGINAL traffic consumes the bit written by that endpoint's initial
	// direction; REPLY traffic consumes the same endpoint's opposite direction.
	// This prevents either sandbox from lending state to the other while still
	// allowing a reply across different policy generations.
	originalRole, replyRole := aclConnectionRoles(direction)
	originalMark := aclConnectionMarkSpec(originalRole)
	replyMark := aclConnectionMarkSpec(replyRole)
	selective := policy.RequiresProxy()
	if b.steering != nil && !selective {
		// A new outbound SYN can reuse a former proxy tuple. Clear just
		// its retired path bit, never the opposite endpoint's ACL role.
		if direction == directionEgress {
			rules = append(rules, []string{"-p", "tcp", "--syn", "-m", "conntrack", "--ctstate", "NEW", "--ctdir", "ORIGINAL", "-j", "CONNMARK", "--set-xmark", fmt.Sprintf("0/0x%x", proxyBit)})
		}
		retired := aclConnectionMarkSpec(aclConnectionSourceBit | proxyBit)
		rules = append(rules, []string{"-p", "tcp", "!", "--syn", "-m", "connmark", "--mark", retired, "-j", "DROP"})
	}
	if selective && direction == directionEgress {
		// Missing selector or an unclaimed proxy packet must never use a
		// broad DIRECT allowance, even if the destination is local.
		rules = append(rules, []string{"-m", "mark", "--mark", "0/0x07000000", "-j", "DROP"},
			[]string{"-m", "mark", "--mark", proxyMark, "-j", "DROP"})
	}
	if policy.NeedsDNSProxy() {
		for _, protocol := range []string{"tcp", "udp"} {
			if direction == directionEgress {
				rules = append(rules,
					[]string{"-p", protocol, "-d", b.bridgeIP.String(), "--dport", "53", "-j", "RETURN"},
					[]string{"-p", protocol, "--dport", "53", "-j", "DROP"},
				)
			} else {
				rules = append(rules,
					[]string{"-p", protocol, "-s", b.bridgeIP.String(), "--sport", "53", "-j", "RETURN"},
					[]string{"-p", protocol, "--sport", "53", "-j", "DROP"},
				)
			}
		}
	}
	if policy.Traffic == nil {
		return append(rules, []string{"-j", "RETURN"})
	}
	if stateful {
		rules = append(rules,
			[]string{"-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"},
			[]string{
				"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED",
				"--ctdir", "ORIGINAL", "-m", "connmark", "--mark", originalMark,
				"-j", "RETURN",
			},
			[]string{
				"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED",
				"--ctdir", "REPLY", "-m", "connmark", "--mark", replyMark,
				"-j", "RETURN",
			},
		)
	}
	if selective {
		rules = append(rules, []string{"-p", "tcp", "!", "--syn", "-j", "DROP"})
	}
	type indexedRule struct {
		index int
		rule  TrafficRule
	}
	ordered := make([]indexedRule, 0, len(policy.Traffic.Rules))
	for index, rule := range policy.Traffic.Rules {
		ordered = append(ordered, indexedRule{index: index, rule: rule})
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].rule.Priority != ordered[j].rule.Priority {
			return ordered[i].rule.Priority > ordered[j].rule.Priority
		}
		return ordered[i].rule.Action == actionDeny && ordered[j].rule.Action != actionDeny
	})
	for _, indexed := range ordered {
		rule := indexed.rule
		if !containsDirection(rule.Directions, direction) {
			continue
		}
		if rule.PeerDomain != "" && (sandboxIP == nil || direction != directionEgress) {
			continue
		}
		compiled := iptablesMatch(policy.SchemaVersion, rule, indexed.index, direction, generation, sandboxIP)
		if rule.Action == actionDeny {
			compiled = append(compiled, "-j", "DROP")
		} else if stateful {
			markRule := append(append([]string(nil), compiled...),
				"-m", "conntrack", "--ctstate", "NEW",
				"-j", "CONNMARK", "--set-xmark", originalMark,
			)
			rules = append(rules, markRule)
			compiled = append(compiled, "-j", "RETURN")
		} else {
			compiled = append(compiled, "-j", "RETURN")
		}
		rules = append(rules, compiled)
	}
	target := "RETURN"
	if policy.Traffic.ActionFor(direction) == actionDeny {
		target = "DROP"
	} else if stateful {
		rules = append(rules,
			[]string{
				"-m", "conntrack", "--ctstate", "NEW",
				"-j", "CONNMARK", "--set-xmark", originalMark,
			},
		)
		target = "RETURN"
	}
	return append(rules, []string{"-j", target})
}

func iptablesPortRange(first, last uint16) string {
	if first == last {
		return strconv.Itoa(int(first))
	}
	return fmt.Sprintf("%d:%d", first, last)
}

func domainSetName(ip net.IP, generation uint64, ruleIndex int, temporary bool) string {
	prefix := "S"
	if temporary {
		prefix = "T"
	}
	v4 := ip.To4()
	return fmt.Sprintf(
		"%s%02X%02X%02X%02X%08X%02X",
		prefix, v4[0], v4[1], v4[2], v4[3], uint32(generation), ruleIndex,
	)
}

// Filter owns the timed rule sets [0, maxTrafficRules). Mangle uses the
// second range so a retained IP can never match an expired ACL permission.
func proxySetIndex(index int) int { return maxTrafficRules + index }

func domainSetIndices(policy Policy) []int {
	var indices []int
	for index, rule := range policy.Traffic.Rules {
		if rule.PeerDomain == "" {
			continue
		}
		indices = append(indices, index)
		if rule.Proxy {
			indices = append(indices, proxySetIndex(index))
		}
	}
	return indices
}

func (b *iptablesBackend) ensureDomainSets(ip net.IP, generation uint64, policy Policy) error {
	for _, index := range domainSetIndices(policy) {
		name := domainSetName(ip, generation, index, false)
		if err := b.ipset.Run(
			"create", name, "hash:ip", "family", "inet", "timeout",
			strconv.Itoa(int(maxDomainGrantTTL)), "maxelem",
			strconv.Itoa(maxDerivedDomainGrants), "-exist",
		); err != nil {
			return fmt.Errorf("create domain ACL set %s: %w", name, err)
		}
	}
	return nil
}

func (b *iptablesBackend) deleteDomainSets(ip net.IP, generation uint64, policy Policy) error {
	if policy.Traffic == nil || b.ipset == nil {
		return nil
	}
	names, err := b.ipset.Output("list", "-name")
	if err != nil {
		return err
	}
	existing := make(map[string]struct{})
	for _, name := range strings.Fields(names) {
		existing[name] = struct{}{}
	}
	var errs []error
	for _, index := range domainSetIndices(policy) {
		for _, temporary := range []bool{false, true} {
			name := domainSetName(ip, generation, index, temporary)
			if _, ok := existing[name]; !ok {
				continue
			}
			if err := b.ipset.Run("destroy", name); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// A failed emergency DROP can leave a canonical dispatcher pointing at
// a generation with stale peer guards. Repair it behind a full barrier
// before retrying, even if the retry would only renew timeouts.
func (b *iptablesBackend) domainChainActive(stable, generation string) (bool, error) {
	active, err := b.stableIsCanonical(stable, generation)
	if err != nil || !active || b.batch != nil {
		// Batch guards are in the dispatcher itself.
		return active, err
	}
	rules, err := b.client.List(filterTable, generation)
	if err != nil {
		return false, fmt.Errorf("read network ACL chain %s: %w", generation, err)
	}
	for _, rule := range rules {
		if strings.HasSuffix(rule, " -j "+dropBarrierChain) {
			return false, nil
		}
	}
	return true, nil
}

func (b *iptablesBackend) applyDomainGrants(previous, next persistedEntry) (result error) {
	if next.Policy.Traffic == nil || !policyHasDomainRules(next.Policy) {
		return nil
	}
	old, fresh := domainDeadlines(previous), domainDeadlines(next)
	changes := changedDomainPeers(old, fresh)
	changed := changes.peers
	if len(changed) == 0 {
		return nil
	}
	ip := net.ParseIP(next.IP).To4()
	if ip == nil {
		return fmt.Errorf("iptables domain ACL sandbox IP %q is not IPv4", next.IP)
	}
	stableEgress, stableIngress, generationEgress, generationIngress :=
		iptablesChainNames(ip, next.Generation)
	block := func() error {
		return b.blockDispatchers(stableEgress, stableIngress)
	}
	out, errOut := b.domainChainActive(stableEgress, generationEgress)
	in, errIn := b.domainChainActive(stableIngress, generationIngress)
	if err := errors.Join(errOut, errIn); err != nil {
		return errors.Join(err, block())
	}
	active := out && in
	if active {
		for peer := range b.renewIPSetGrants(ip, next.Generation, old, fresh) {
			delete(changed, peer)
			delete(changes.invalidate, peer)
		}
		if len(changed) == 0 {
			return nil
		}
		// Guard both directions before swapping any set. Never remove a
		// partial guard after failure until the full barrier is in place.
		// A batch replaces both dispatchers on rollback, removing all
		// guards in the same commit. The individual path keeps its
		// guards in generation chains until the barrier is in place.
		egress, ingress := generationEgress, generationIngress
		if b.batch != nil {
			egress, ingress = stableEgress, stableIngress
		}
		guards := b.domainPeerGuards(ip, egress, ingress, changed, next.Policy)
		defer func() {
			if result == nil {
				result = b.changePeerGuards(guards, false)
			}
			if result != nil {
				if err := block(); err != nil {
					result = errors.Join(result, err)
					return
				}
				if b.batch == nil {
					for _, guard := range guards {
						result = errors.Join(result, b.client.DeleteIfExists(filterTable, guard.chain, guard.rule...))
					}
				}
			}
		}()
		if err := b.changePeerGuards(guards, true); err != nil {
			return err
		}
	} else if err := block(); err != nil {
		return err
	}
	if err := b.stageDomainGrants(next); err != nil {
		return err
	}
	if err := b.deleteConntrackPeers(ip, changes.invalidate, next.Policy.RequiresProxy()); err != nil {
		return err
	}
	if active {
		return nil
	}
	if b.batch == nil {
		// An individual guard deletion may have failed. Never expose a
		// partially repaired generation, even on a later DNS retry.
		if err := b.restoreGenerations(ip, next, generationEgress, generationIngress); err != nil {
			return err
		}
	}
	return b.activateDispatchers(stableEgress, stableIngress, generationEgress, generationIngress)
}

// Match packet addresses and both sides of DNAT before ESTABLISHED/RELATED.
// Like conntrack cleanup, only inspect tuples originating in this sandbox.
// A self-address answer must not catch connections initiated by the node.
func (b *iptablesBackend) domainPeerGuards(ip net.IP, egress, ingress string, peers map[string]struct{}, policy Policy) []iptablesHook {
	source := ip.String()
	var rules []iptablesHook
	for peer := range peers {
		var guard peerGuard
		if peer == b.bridgeIP.String() {
			guard = gatewayGuard(policy)
		}
		for _, dir := range []struct{ chain, flag, port string }{{egress, "-d", "--dport"}, {ingress, "-s", "--sport"}} {
			addr := []string{dir.flag, peer}
			ct := []string{"-m", "conntrack"}
			if guard.First != 0 {
				rules = append(rules, iptablesHook{dir.chain, []string{dir.flag, peer, "-p", "tcp", "-m", "tcp",
					dir.port, iptablesPortRange(guard.First, guard.Last), "-j", dropBarrierChain}})
				addr = append(addr, "!", "-p", "tcp")
				// Direct traffic is covered above. Keep both tuple guards
				// when translation or a related flow can hide the peer.
				ct = append(ct, "--ctstate", "RELATED,DNAT")
			}
			rules = append(rules, iptablesHook{dir.chain, append(addr, "-j", dropBarrierChain)})
			for _, field := range []string{"--ctorigdst", "--ctreplsrc"} {
				rules = append(rules, iptablesHook{dir.chain, append(ct, "--ctorigsrc", source, field, peer, "-j", dropBarrierChain)})
			}
		}
	}
	return rules
}

func (b *iptablesBackend) changePeerGuards(guards []iptablesHook, install bool) error {
	if b.batch != nil {
		op := "-D"
		if install {
			op = "-I"
		}
		var rules rulesBatch
		rules.hooks(op, guards)
		return b.batch.v4.commit(rules)
	}
	for _, guard := range guards {
		var err error
		if install {
			err = b.client.Insert(filterTable, guard.chain, 1, guard.rule...)
		} else {
			err = b.client.Delete(filterTable, guard.chain, guard.rule...)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func ipsetTTL(expiresAt int64) int {
	remaining := time.Until(time.Unix(0, expiresAt))
	return min(int((remaining+time.Second-1)/time.Second), int(maxDomainGrantTTL))
}

// Return only peers renewed in place. Every rule for a peer must stay
// live and keep its membership, even when other addresses rotate or expire.
func (b *iptablesBackend) renewIPSetGrants(ip net.IP, generation uint64, old, fresh map[grantKey]int64) map[string]struct{} {
	renew := make(map[string]struct{})
	for key, expiry := range fresh {
		if prior, ok := old[key]; ok && prior != expiry {
			renew[key.peer] = struct{}{}
		}
	}
	now := time.Now().UnixNano()
	for key, expiry := range old {
		next, ok := fresh[key]
		// An unchanged delivery-only selector is never a timed grant.
		if ok && expiry == 0 && next == 0 {
			continue
		}
		// Cached DNS TTLs count down in whole seconds. A backward step
		// smaller than one second can be rounding. Always program the
		// new deadline, without adding any grace to the grant.
		if !ok || min(expiry, next) <= now || expiry-next >= int64(time.Second) {
			delete(renew, key.peer)
		}
	}
	for key := range fresh {
		if _, ok := old[key]; !ok {
			delete(renew, key.peer)
		}
	}
	if len(renew) == 0 {
		return nil
	}
	deadline := int64(1<<63 - 1)
	var batch strings.Builder
	for key, expiry := range fresh {
		if _, ok := renew[key.peer]; !ok || expiry == 0 {
			continue
		}
		deadline = min(deadline, old[key], expiry)
		if old[key] == expiry {
			continue
		}
		name := domainSetName(ip, generation, int(key.ruleIndex), false)
		ttl := ipsetTTL(expiry)
		if ttl < 1 || net.ParseIP(key.peer).To4() == nil {
			return nil
		}
		fmt.Fprintf(&batch, "add %s %s timeout %d -exist\n", name, key.peer, ttl)
	}
	// A failed import may have applied a prefix. Reconcile all changed
	// peers if any old or new deadline was crossed during the import.
	if time.Now().UnixNano() >= deadline || b.ipset.Restore(batch.String()) != nil || time.Now().UnixNano() >= deadline {
		return nil
	}
	return renew
}

// Publish into either an inactive generation or a guarded live one.
func (b *iptablesBackend) stageDomainGrants(entry persistedEntry) error {
	if entry.Policy.Traffic == nil || !policyHasDomainRules(entry.Policy) {
		return nil
	}
	ip, prepared, err := b.prepareDomainGrantSets(entry)
	if err != nil {
		return err
	}
	return b.swapPreparedDomainGrantSets(ip, entry.Generation, prepared)
}

func (b *iptablesBackend) prepareDomainGrantSets(entry persistedEntry) (net.IP, []int, error) {
	ip := net.ParseIP(entry.IP).To4()
	if ip == nil {
		return nil, nil, fmt.Errorf("iptables domain ACL sandbox IP %q is not IPv4", entry.IP)
	}
	if err := b.ensureDomainSets(ip, entry.Generation, entry.Policy); err != nil {
		return nil, nil, err
	}
	sets, err := compileIPSetGrants(entry)
	if err != nil {
		return nil, nil, err
	}
	indices := make([]int, 0, len(sets))
	for index := range sets {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	prepared := make([]int, 0, len(indices))
	for _, index := range indices {
		temporary := domainSetName(ip, entry.Generation, index, true)
		_ = b.ipset.Run("destroy", temporary)
		if err := b.ipset.Run(
			"create", temporary, "hash:ip", "family", "inet", "timeout",
			strconv.Itoa(int(maxDomainGrantTTL)), "maxelem",
			strconv.Itoa(maxDerivedDomainGrants),
		); err != nil {
			b.destroyTemporarySets(ip, entry.Generation, prepared)
			return nil, nil, err
		}
		var timed strings.Builder
		prepared = append(prepared, index)
		if index >= maxTrafficRules {
			// Batch the bounded history in one process. A zero ipset timeout
			// lasts until this selector is replaced or the endpoint removed.
			var batch strings.Builder
			for address := range sets[index] {
				fmt.Fprintf(&batch, "add %s %s timeout 0\n", temporary, address)
			}
			if batch.Len() > 0 {
				if err := b.ipset.Restore(batch.String()); err != nil {
					b.destroyTemporarySets(ip, entry.Generation, prepared)
					return nil, nil, err
				}
			}
			continue
		}
		for address, expiresAt := range sets[index] {
			seconds := ipsetTTL(expiresAt)
			if seconds > 0 {
				fmt.Fprintf(&timed, "add %s %s timeout %d\n", temporary, address, seconds)
			}
		}
		if timed.Len() != 0 {
			if err := b.ipset.Restore(timed.String()); err != nil {
				b.destroyTemporarySets(ip, entry.Generation, prepared)
				return nil, nil, err
			}
		}
	}
	return ip, prepared, nil
}

func (b *iptablesBackend) swapPreparedDomainGrantSets(ip net.IP, generation uint64, prepared []int) error {
	swapped := make([]int, 0, len(prepared))
	for _, index := range prepared {
		stable := domainSetName(ip, generation, index, false)
		temporary := domainSetName(ip, generation, index, true)
		if err := b.ipset.Run("swap", temporary, stable); err != nil {
			for reverse := len(swapped) - 1; reverse >= 0; reverse-- {
				rolledIndex := swapped[reverse]
				_ = b.ipset.Run(
					"swap",
					domainSetName(ip, generation, rolledIndex, true),
					domainSetName(ip, generation, rolledIndex, false),
				)
			}
			b.destroyTemporarySets(ip, generation, prepared)
			return err
		}
		swapped = append(swapped, index)
	}
	b.destroyTemporarySets(ip, generation, prepared)
	return nil
}

func compileIPSetGrants(entry persistedEntry) (map[int]map[string]int64, error) {
	sets := make(map[int]map[string]int64)
	if entry.Policy.Traffic == nil {
		return sets, nil
	}
	for _, index := range domainSetIndices(entry.Policy) {
		sets[index] = make(map[string]int64)
	}
	now := time.Now().UnixNano()
	for _, grant := range entry.DomainGrants {
		index := int(grant.RuleIndex)
		if sets[index] == nil || index >= maxTrafficRules {
			continue
		}
		delivery := sets[proxySetIndex(index)]
		if grant.ExpiresAt <= now && delivery == nil {
			continue
		}
		if net.ParseIP(grant.IP).To4() == nil {
			return nil, fmt.Errorf("persisted domain grant IP %q is not IPv4", grant.IP)
		}
		if delivery != nil {
			delivery[grant.IP] = 0
		}
		if grant.ExpiresAt > now && grant.ExpiresAt > sets[index][grant.IP] {
			sets[index][grant.IP] = grant.ExpiresAt
		}
	}
	return sets, nil
}

func (b *iptablesBackend) destroyTemporarySets(ip net.IP, generation uint64, indices []int) {
	for _, index := range indices {
		_ = b.ipset.Run("destroy", domainSetName(ip, generation, index, true))
	}
}

func (b *iptablesBackend) deleteConntrackPeers(sandboxIP net.IP, peers map[string]struct{}, keepTCP bool) error {
	normalizedPeers := make(map[string]struct{}, len(peers))
	for peerText := range peers {
		peer := net.ParseIP(peerText).To4()
		if peer != nil {
			normalizedPeers[peer.String()] = struct{}{}
		}
	}
	if len(normalizedPeers) == 0 {
		return nil
	}
	return deleteDNSFlows(sandboxIP, domainPeerConntrackFilter{keepTCP: keepTCP, sandboxIP: sandboxIP.To4(), peers: normalizedPeers})
}

type domainPeerConntrackFilter struct {
	keepTCP   bool
	sandboxIP net.IP
	peers     map[string]struct{}
}

func (f domainPeerConntrackFilter) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	if flow == nil || (f.keepTCP && flow.Forward.Protocol == unix.IPPROTO_TCP) {
		return false
	}
	return domainPeerTupleMatches(
		f.sandboxIP, f.peers,
		flow.Forward.SrcIP, flow.Forward.DstIP, flow.Reverse.SrcIP,
	)
}

func domainPeerTupleMatches(
	sandboxIP net.IP, peers map[string]struct{}, forwardSource, forwardDestination, reverseSource net.IP,
) bool {
	if !forwardSource.Equal(sandboxIP) {
		return false
	}
	_, forwardMatch := peers[forwardDestination.String()]
	_, reverseMatch := peers[reverseSource.String()]
	return forwardMatch || reverseMatch
}

func containsDirection(directions []uint8, wanted uint8) bool {
	for _, direction := range directions {
		if direction == wanted {
			return true
		}
	}
	return false
}

func protocolName(protocol uint8) string {
	switch protocol {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	default:
		return ""
	}
}

func (b *iptablesBackend) installStable(stable, generation string) error {
	exists, err := b.client.ChainExists(filterTable, stable)
	if err != nil {
		return err
	}
	if exists {
		if err := b.client.ClearChain(filterTable, stable); err != nil {
			return err
		}
	} else if err := b.client.NewChain(filterTable, stable); err != nil {
		return err
	}
	if err := b.client.Append(filterTable, stable, "-j", generation); err != nil {
		return err
	}
	return b.client.Append(filterTable, stable, "-j", "RETURN")
}

func stableRuleTarget(rule, stable string) (string, bool) {
	fields := strings.Fields(rule)
	if len(fields) != 4 || fields[0] != "-A" || fields[1] != stable || fields[2] != "-j" {
		return "", false
	}
	return fields[3], true
}

func (b *iptablesBackend) stableIsCanonical(stable, target string) (bool, error) {
	rules, err := b.client.List(filterTable, stable)
	if err != nil {
		return false, fmt.Errorf("read network ACL chain %s: %w", stable, err)
	}
	if len(rules) != 3 {
		return false, nil
	}
	first, firstOK := stableRuleTarget(rules[1], stable)
	second, secondOK := stableRuleTarget(rules[2], stable)
	return firstOK && secondOK && first == target && second == "RETURN", nil
}

// Only accept the conditional jumps emitted by domainPeerGuards. The
// iptables listing can render a single packet address with a /32 suffix.
func (b *iptablesBackend) isDomainPeerGuard(stable string, spec []string) bool {
	if len(spec) < 4 || spec[len(spec)-2] != "-j" || spec[len(spec)-1] != dropBarrierChain {
		return false
	}
	spec = spec[:len(spec)-2]
	if spec[0] == "-d" || spec[0] == "-s" {
		var port string
		switch {
		case spec[0] == "-d" && strings.HasSuffix(stable, "-E"):
			port = "--dport"
		case spec[0] == "-s" && strings.HasSuffix(stable, "-I"):
			port = "--sport"
		default:
			return false
		}
		peer, err := netip.ParseAddr(strings.TrimSuffix(spec[1], "/32"))
		if err != nil || !peer.Is4() {
			return false
		}
		if len(spec) == 2 {
			return true
		}
		if !b.bridgeIP.Equal(peer.AsSlice()) {
			return false
		}
		if slices.Equal(spec[2:], []string{"!", "-p", "tcp"}) {
			return true
		}
		if len(spec) != 8 || !slices.Equal(spec[2:7], []string{"-p", "tcp", "-m", "tcp", port}) {
			return false
		}
		first, last, ranged := strings.Cut(spec[7], ":")
		lo, err := strconv.ParseUint(first, 10, 16)
		if err != nil || lo == 0 {
			return false
		}
		if !ranged {
			return true
		}
		hi, err := strconv.ParseUint(last, 10, 16)
		return err == nil && lo < hi
	}
	if spec[0] != "-m" || spec[1] != "conntrack" {
		return false
	}
	spec = spec[2:]
	scoped := len(spec) == 6 && spec[0] == "--ctstate" && spec[1] == "RELATED,DNAT"
	if scoped {
		spec = spec[2:]
	}
	if len(spec) != 4 || spec[0] != "--ctorigsrc" || (spec[2] != "--ctorigdst" && spec[2] != "--ctreplsrc") {
		return false
	}
	peer, err := netip.ParseAddr(strings.TrimSuffix(spec[3], "/32"))
	if err != nil || !peer.Is4() || scoped && !b.bridgeIP.Equal(peer.AsSlice()) {
		return false
	}
	src, err := netip.ParseAddr(strings.TrimSuffix(spec[1], "/32"))
	if err != nil || !src.Is4() {
		return false
	}
	se, si, _, _ := iptablesChainNames(net.IP(src.AsSlice()), 0)
	return stable == se || stable == si
}

// forceStableBarrier repairs a stable dispatcher without ever exposing an
// empty chain. A direct DROP is inserted first, all repository-owned jump
// rules are removed behind it, and then the canonical shared drop barrier is
// installed before the emergency DROP is removed.
func (b *iptablesBackend) forceStableBarrier(stable string) error {
	exists, err := b.client.ChainExists(filterTable, stable)
	if err != nil {
		return err
	}
	if !exists {
		return b.installStable(stable, dropBarrierChain)
	}
	if err := b.client.Insert(filterTable, stable, 1, "-j", "DROP"); err != nil {
		return fmt.Errorf("install emergency drop in network ACL chain %s: %w", stable, err)
	}
	rules, err := b.client.List(filterTable, stable)
	if err != nil {
		return fmt.Errorf("read blocked network ACL chain %s: %w", stable, err)
	}
	// Validate the entire listing before removing anything behind DROP.
	var stale [][]string
	for _, rule := range rules[1:] {
		if target, ok := stableRuleTarget(rule, stable); ok {
			if target != "DROP" {
				stale = append(stale, []string{"-j", target})
			}
			continue
		}
		fields := strings.Fields(rule)
		if len(fields) < 2 || fields[0] != "-A" || fields[1] != stable || !b.isDomainPeerGuard(stable, fields[2:]) {
			return fmt.Errorf("network ACL chain %s has an invalid dispatcher rule %q", stable, rule)
		}
		stale = append(stale, fields[2:])
	}
	for _, spec := range stale {
		if err := b.client.Delete(filterTable, stable, spec...); err != nil {
			return fmt.Errorf("remove stale rule from network ACL chain %s: %w", stable, err)
		}
	}
	if err := b.client.Insert(filterTable, stable, 1, "-j", dropBarrierChain); err != nil {
		return fmt.Errorf("install canonical drop in network ACL chain %s: %w", stable, err)
	}
	for {
		exists, err := b.client.Exists(filterTable, stable, "-j", "DROP")
		if err != nil {
			return err
		}
		if !exists {
			break
		}
		if err := b.client.Delete(filterTable, stable, "-j", "DROP"); err != nil {
			return fmt.Errorf("remove emergency drop from network ACL chain %s: %w", stable, err)
		}
	}
	if err := b.client.Append(filterTable, stable, "-j", "RETURN"); err != nil {
		return fmt.Errorf("finish canonical network ACL chain %s: %w", stable, err)
	}
	return nil
}

func (b *iptablesBackend) forceStableBarrierIfExists(stable string) (bool, error) {
	exists, err := b.client.ChainExists(filterTable, stable)
	if err != nil || !exists {
		return exists, err
	}
	return true, b.forceStableBarrier(stable)
}

// activateStable exposes a prepared generation from a canonical drop
// dispatcher. The generation is inserted behind the barrier first; deleting
// the barrier is the only operation that makes it reachable. If that deletion
// fails, traffic remains blocked instead of observing a half-committed policy.
func (b *iptablesBackend) activateStable(stable, target string) error {
	canonical, err := b.stableIsCanonical(stable, dropBarrierChain)
	if err != nil {
		return err
	}
	if !canonical {
		return fmt.Errorf("network ACL chain %s is not on the canonical drop barrier", stable)
	}
	if err := b.client.Insert(filterTable, stable, 2, "-j", target); err != nil {
		return fmt.Errorf("stage target %s in network ACL chain %s: %w", target, stable, err)
	}
	if err := b.client.Delete(filterTable, stable, "-j", dropBarrierChain); err != nil {
		return fmt.Errorf("activate target %s in network ACL chain %s: %w", target, stable, err)
	}
	return nil
}

func (b *iptablesBackend) insertHook(
	client iptablesClient, hook iptablesHook,
) (bool, error) {
	exists, err := client.Exists(filterTable, hook.chain, hook.rule...)
	if err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}
	if err := client.Insert(filterTable, hook.chain, 1, hook.rule...); err != nil {
		return false, fmt.Errorf("insert network ACL %s hook: %w", hook.chain, err)
	}
	return true, nil
}

func (b *iptablesBackend) ensureHooks(
	client iptablesClient, hooks []iptablesHook,
) ([]iptablesHook, error) {
	installed := make([]iptablesHook, 0, len(hooks))
	for _, hook := range hooks {
		added, err := b.insertHook(client, hook)
		if err != nil {
			b.deleteHooks(client, installed)
			return nil, err
		}
		if added {
			installed = append(installed, hook)
		}
	}
	return installed, nil
}

func (b *iptablesBackend) deleteHooks(client iptablesClient, hooks []iptablesHook) {
	for _, hook := range hooks {
		_ = client.DeleteIfExists(filterTable, hook.chain, hook.rule...)
	}
}

type endpointHook struct {
	client iptablesClient
	hook   iptablesHook
}

func (b *iptablesBackend) rollbackRemovedHooks(removed []endpointHook) error {
	var errs []error
	for index := len(removed) - 1; index >= 0; index-- {
		binding := removed[index]
		if _, err := b.insertHook(binding.client, binding.hook); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// removeEndpointHooks commits policy removal only after every reachable path
// is ready to be detached. If one deletion fails, reinstall all earlier hooks
// while their dispatchers still point at the drop barrier.
func (b *iptablesBackend) removeEndpointHooks(
	ipv4 []iptablesHook, ipv6 []iptablesHook, existingTargets map[string]bool,
) error {
	bindings := make([]endpointHook, 0, len(ipv4)+len(ipv6))
	for _, hook := range ipv4 {
		target := hook.rule[len(hook.rule)-1]
		// iptables-nft cannot inspect a jump to a nonexistent chain. Such a
		// hook cannot exist, so skip it when reconciling incomplete activation.
		if target != "DROP" && !existingTargets[target] {
			continue
		}
		bindings = append(bindings, endpointHook{client: b.client, hook: hook})
	}
	for _, hook := range ipv6 {
		bindings = append(bindings, endpointHook{client: b.ipv6Client, hook: hook})
	}

	removed := make([]endpointHook, 0, len(bindings))
	for _, binding := range bindings {
		exists, err := binding.client.Exists(filterTable, binding.hook.chain, binding.hook.rule...)
		if err != nil {
			return errors.Join(err, b.rollbackRemovedHooks(removed))
		}
		if !exists {
			continue
		}
		if err := binding.client.Delete(filterTable, binding.hook.chain, binding.hook.rule...); err != nil {
			return errors.Join(err, b.rollbackRemovedHooks(removed))
		}
		removed = append(removed, binding)
	}
	return nil
}

func (b *iptablesBackend) cleanup(entry persistedEntry) error {
	// No rule has ever been installed for this durable incarnation. Conntrack
	// still must be purged before the IP/TAP can be returned to the pool.
	if entry.KernelPolicyAbsent && entry.Policy.Empty() && entry.Generation == 0 {
		return b.deleteConntrack(net.ParseIP(entry.IP).To4())
	}
	ip := net.ParseIP(entry.IP).To4()
	if ip == nil {
		return fmt.Errorf("iptables ACL sandbox IP %q is not IPv4", entry.IP)
	}
	if b.batch != nil {
		complete, err := b.batch.hasGeneration(ip, entry.Generation)
		if err != nil {
			return err
		}
		if complete {
			return b.cleanupBatch(ip, entry)
		}
	}
	stableEgress, stableIngress, _, _ := iptablesChainNames(ip, entry.Generation)
	egressExists, egressErr := b.forceStableBarrierIfExists(stableEgress)
	ingressExists, ingressErr := b.forceStableBarrierIfExists(stableIngress)
	if egressErr != nil || ingressErr != nil {
		return errors.Join(egressErr, ingressErr)
	}
	if err := b.syncDelivery(ip, entry, persistedEntry{}); err != nil {
		return err
	}
	if err := b.deleteConntrack(ip); err != nil {
		return err
	}
	existingTargets := map[string]bool{
		stableEgress:  egressExists,
		stableIngress: ingressExists,
	}
	var errs []error
	chains, err := b.client.ListChains(filterTable)
	if err != nil {
		errs = append(errs, err)
	} else {
		ipPrefix := strings.TrimSuffix(strings.TrimPrefix(stableEgress, "SD-A-"), "-E")
		prefix := "SD-G-" + ipPrefix + "-"
		for _, chain := range chains {
			if strings.HasPrefix(chain, prefix) {
				if err := b.deleteChain(chain); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	if err := b.deleteDomainSets(ip, entry.Generation, entry.Policy); err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		// All endpoint hooks still lead to the stable drop dispatchers. A
		// failed pre-commit cleanup therefore remains restrictive while orphan
		// recovery or policy rollback retries it.
		return err
	}
	if err := b.removeEndpointHooks(
		aclIPTablesHooks(ip, entry.HostVeth, stableEgress, stableIngress),
		aclIP6TablesHooks(entry.HostVeth),
		existingTargets,
	); err != nil {
		return fmt.Errorf("remove network ACL endpoint hooks: %w", err)
	}
	// Hooks are the policy's commit point. Dispatcher deletion after this is
	// unreachable garbage collection; keep cleanup successful if a concurrent
	// or external rule reference prevents immediate collection. A later fresh
	// activation canonicalizes either retained dispatcher before reuse.
	if err := errors.Join(b.deleteChain(stableEgress), b.deleteChain(stableIngress)); err != nil {
		logrus.Warnf("delete unreachable network ACL dispatchers for %s: %v", entry.IP, err)
	}
	return nil
}

func (b *iptablesBackend) close() error {
	if b.conntrack != nil {
		b.conntrack.Close()
	}
	chains, err := b.client.ListChains(filterTable)
	if err != nil {
		return err
	}
	for _, chain := range chains {
		if strings.HasPrefix(chain, "SD-A-") {
			return nil
		}
	}
	return b.deleteChain(dropBarrierChain)
}

func (b *iptablesBackend) deleteChain(chain string) error {
	exists, err := b.client.ChainExists(filterTable, chain)
	if err != nil || !exists {
		return err
	}
	if err := b.client.ClearChain(filterTable, chain); err != nil {
		return err
	}
	return b.client.DeleteChain(filterTable, chain)
}

func (b *iptablesBackend) deleteConntrack(ip net.IP) error {
	if b.deleteConntrackForIP != nil {
		return b.deleteConntrackForIP(ip)
	}
	if b.conntrack != nil {
		return b.conntrack.Delete(ip)
	}
	// NAT rewrites one side of the reply tuple, so requiring the sandbox IP in
	// both original and reply directions can miss real standalone flows. Delete
	// every entry that contains the endpoint in any tuple position with one
	// conntrack-table scan.
	_, err := netlink.ConntrackDeleteFilter(
		netlink.ConntrackTable,
		netlink.InetFamily(unix.AF_INET),
		endpointConntrackFilter{ip: ip.To4()},
	)
	return err
}

type endpointConntrackFilter struct {
	ip net.IP
}

func (f endpointConntrackFilter) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	return flow != nil && endpointTupleMatches(
		f.ip,
		flow.Forward.SrcIP, flow.Forward.DstIP,
		flow.Reverse.SrcIP, flow.Reverse.DstIP,
	)
}

func endpointTupleMatches(endpoint, forwardSource, forwardDestination, reverseSource, reverseDestination net.IP) bool {
	return forwardSource.Equal(endpoint) || forwardDestination.Equal(endpoint) ||
		reverseSource.Equal(endpoint) || reverseDestination.Equal(endpoint)
}

func iptablesMatch(schema uint32, rule TrafficRule, index int, direction uint8, generation uint64, sandboxIP net.IP) []string {
	compiled := make([]string, 0, 14)
	protocol := protocolName(rule.Protocol)
	if protocol != "" {
		compiled = append(compiled, "-p", protocol)
	}
	if rule.PeerDomain != "" {
		compiled = append(compiled, "-m", "set", "--match-set",
			domainSetName(sandboxIP, generation, index, false), "dst")
	} else if !rule.PeerAny {
		peerFlag := "-d"
		if direction == directionIngress {
			peerFlag = "-s"
		}
		prefix := rule.PeerPrefix
		if prefix == 0 && schema != networkPolicySchemaV2 {
			prefix = 32
		}
		peerNetwork := net.IP(rule.PeerIP[:]).String()
		if prefix != 32 {
			peerNetwork = (&net.IPNet{IP: net.IP(rule.PeerIP[:]), Mask: net.CIDRMask(int(prefix), 32)}).String()
		}
		compiled = append(compiled, peerFlag, peerNetwork)
	}
	peerFirst, peerLast := rule.PeerPorts()
	if peerFirst != 0 {
		portFlag := "--dport"
		if direction == directionIngress {
			portFlag = "--sport"
		}
		compiled = append(compiled, portFlag, iptablesPortRange(peerFirst, peerLast))
	}
	sandboxFirst, sandboxLast := rule.SandboxPorts()
	if sandboxFirst != 0 {
		portFlag := "--sport"
		if direction == directionIngress {
			portFlag = "--dport"
		}
		compiled = append(compiled, portFlag, iptablesPortRange(sandboxFirst, sandboxLast))
	}
	return compiled
}
