// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager/networkacl"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/sirupsen/logrus"
)

type aclRestoreFunc func(context.Context, map[string]networkacl.Binding, map[string]bool) error

// Starting owners are process-local: their durable ACL records already exist
// before runtime startup, but sandbox metadata is not published until afterward.
func (h *sandboxService) beginACLStart(id string) {
	h.aclRecoveryMu.RLock()
	defer h.aclRecoveryMu.RUnlock()
	h.aclStartingOwners.Store(id, struct{}{})
}

func (h *sandboxService) finishACLStart(id string) {
	h.aclRecoveryMu.RLock()
	defer h.aclRecoveryMu.RUnlock()
	h.aclStartingOwners.Delete(id)
}

func (h *sandboxService) storeStartMetadata(ctx context.Context, metadata *runtime.SandboxMetadata, aclEnabled bool) error {
	if !aclEnabled {
		return h.sandboxManager.StoreMetadata(metadata.ID, metadata)
	}
	// Keep deletion from releasing/reusing this ID during the ownership handoff.
	// The pending owner protects the metadata write without a global I/O lock.
	release, err := h.aclSandboxLocks.Acquire(ctx, metadata.ID)
	if err != nil {
		return err
	}
	defer release()
	if err := h.sandboxManager.StoreMetadata(metadata.ID, metadata); err != nil {
		return err
	}
	// Recovery sees either the retained owner or published metadata, with no gap.
	// Failed publication leaves the owner retained through Start's rollback.
	h.finishACLStart(metadata.ID)
	return nil
}

func (h *sandboxService) lockACLRecovery(ctx context.Context) error {
	// Queue behind existing operations without letting later readers pass.
	// Cancellation withdraws the writer, so healthy requests can continue even
	// if an older operation has not finished yet.
	return h.aclRecoveryMu.LockContext(ctx)
}

type legacyConflictState struct {
	resource   string
	generation uint64
}

func (h *sandboxService) bindLegacyConflicts(conflicts map[string]string) {
	if len(conflicts) == 0 {
		h.legacyConflicts = nil
		return
	}
	bound := make(map[string]legacyConflictState, len(conflicts))
	for id, key := range conflicts {
		var gen uint64
		if h.sandboxManager != nil {
			if sb, err := h.sandboxManager.Get(id); err == nil && sb != nil {
				gen = sb.Generation()
			}
		}
		bound[id] = legacyConflictState{resource: key, generation: gen}
	}
	h.legacyConflicts = bound
}

func (h *sandboxService) isLegacyConflictEndpoint(c *sandbox.Sandbox, resource sandbox.OccupiedResource) bool {
	if c == nil || c.Metadata == nil {
		return false
	}
	conflict, ok := h.legacyConflicts[c.Metadata.ID]
	if !ok {
		return false
	}
	if conflict.generation != 0 && c.Generation() != conflict.generation {
		return false
	}
	resKey := resource.Resources[config.ResourceNameInterface]
	if resKey == "" {
		return true
	}
	nr, err := networkmanager.NewNetResource(resKey)
	if err != nil {
		return true
	}
	if nr.LeaseID != "" {
		return false
	}
	return conflict.resource == "" || resKey == conflict.resource
}

// A failed inventory is not evidence that retained instances stopped. Keep the
// unverified bindings/leases out of destructive ACL reconciliation and keep only
// runsc admission closed. Healthy backends still complete their strict restore.
func (h *sandboxService) initialACLBindings() (map[string]networkacl.Binding, map[string]bool, map[string]networkacl.Binding, map[string][]string, error) {
	var states []*svc.State
	unknown := false
	needsInventory := h.sandboxManager.RuntimeHealthError(config.RuntimeNameRunsc) != nil
	for _, current := range h.sandboxManager.List() {
		if current != nil && current.Metadata != nil && current.Metadata.RuntimeHandler == config.RuntimeNameRunsc {
			needsInventory = true
			break
		}
	}
	if needsInventory {
		var err error
		states, err = h.sandboxManager.RuntimeInventory(config.RuntimeNameRunsc, 10*time.Second)
		if err != nil {
			unknown = true
			h.runscACLRecoveryPending.Store(true)
			logrus.WithError(err).Warn("retaining unverified runsc ACL bindings; backend admission closed")
		}
	}
	return h.collectACLBindingsWithRetained(states, unknown, false)
}

func (h *sandboxService) activeACLBindings() (map[string]networkacl.Binding, error) {
	active, _, _, _, err := h.initialACLBindings()
	return active, err
}

func (h *sandboxService) restoreACLState(restore aclRestoreFunc, owners []string) error {
	active, retained, retainedLive, conflictPeers, err := h.initialACLBindings()
	if err != nil {
		return err
	}
	untracked := make(map[string]bool)
	if h.runscACLRecoveryPending.Load() {
		for _, id := range owners {
			if _, known := active[id]; !known {
				retained[id] = true
				if _, err := h.sandboxManager.Get(id); err != nil {
					untracked[id] = true
				}
			}
		}
	}
	if err := restore(context.Background(), active, retained); err != nil {
		return err
	}
	if h.aclMgr != nil && len(retainedLive) > 0 {
		if err := h.aclMgr.RestoreRetainedSourceIndex(context.Background(), retainedLive, conflictPeers); err != nil {
			return err
		}
	}
	if !h.runscACLRecoveryPending.Load() {
		return nil
	}
	h.sandboxManager.SetRuntimeReconciler(config.RuntimeNameRunsc, func(ctx context.Context, states []*svc.State) error {
		if !h.runscACLRecoveryPending.Load() {
			return nil
		}
		if err := h.lockACLRecovery(ctx); err != nil {
			return err
		}
		defer h.aclRecoveryMu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, state := range states {
			if state == nil || !untracked[state.ID] || (state.Status == svc.SandboxStatusExited && state.InitProcessPid <= 0) {
				continue
			}
			if _, err := h.sandboxManager.Get(state.ID); err != nil {
				return fmt.Errorf("runsc ACL owner %s still has unconfirmed runtime state without sandbox metadata", state.ID)
			}
		}
		// Only recover this backend. Other runtimes' already-restored policies
		// must not be regenerated or garbage-collected during a runsc retry.
		active, retained, retainedLive, conflictPeers, err := h.collectACLBindingsWithRetained(states, false, true)
		if err != nil {
			return err
		}
		h.aclStartingOwners.Range(func(id, _ any) bool {
			retained[id.(string)] = true
			return true
		})
		if err := restore(ctx, active, retained); err != nil {
			return err
		}
		if h.aclMgr != nil && len(retainedLive) > 0 {
			if err := h.aclMgr.RestoreRetainedSourceIndex(ctx, retainedLive, conflictPeers); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		h.runscACLRecoveryPending.Store(false)
		return nil
	})
	return nil
}

func (h *sandboxService) collectACLBindings(states []*svc.State, unknownRunsc, runscOnly bool) (map[string]networkacl.Binding, map[string]bool, error) {
	active, retained, _, _, err := h.collectACLBindingsWithRetained(states, unknownRunsc, runscOnly)
	return active, retained, err
}

func (h *sandboxService) collectACLBindingsWithRetained(states []*svc.State, unknownRunsc, runscOnly bool) (map[string]networkacl.Binding, map[string]bool, map[string]networkacl.Binding, map[string][]string, error) {
	active := make(map[string]networkacl.Binding)
	retained := make(map[string]bool)
	retainedLive := make(map[string]networkacl.Binding)
	conflictPeers := make(map[string][]string)
	stopped := make(map[string]bool)
	liveRunsc := make(map[string]bool)
	for _, state := range states {
		if state == nil {
			continue
		}
		if state.Status == svc.SandboxStatusExited && state.InitProcessPid <= 0 {
			stopped[state.ID] = true
		} else if (state.Status == svc.SandboxStatusRunning || state.Status == svc.SandboxStatusCreated) && state.InitProcessPid > 0 {
			liveRunsc[state.ID] = true
		}
	}
	conflictGroups := make(map[string][]string)
	for id, conflict := range h.legacyConflicts {
		if conflict.resource != "" {
			conflictGroups[conflict.resource] = append(conflictGroups[conflict.resource], id)
		}
	}
	for _, current := range h.sandboxManager.List() {
		if current == nil || current.Metadata == nil || current.Metadata.RuntimeHandler == config.RuntimeNameRunc {
			continue
		}
		id := current.Metadata.ID
		if conflict, ok := h.legacyConflicts[id]; ok && (conflict.generation == 0 || current.Generation() == conflict.generation) {
			retained[id] = true
			continue
		}
		runsc := current.Metadata.RuntimeHandler == config.RuntimeNameRunsc
		if runscOnly && !runsc {
			retained[id] = true
			continue
		}
		if runsc && unknownRunsc {
			retained[id] = true
		} else if runsc && stopped[id] {
			continue
		}
		binding, err := h.aclBinding(id)
		if err != nil {
			if retained[id] {
				// Missing/corrupt endpoint metadata does not authorize dropping
				// this unknown owner's persisted policy or interface lease.
				logrus.WithError(err).Warnf("retaining unresolved ACL ownership for %s", id)
				continue
			}
			return nil, nil, nil, nil, err
		}
		active[id] = binding
	}
	for resourceKey, peers := range conflictGroups {
		if unknownRunsc {
			continue
		}
		var liveCandidates []string
		ambiguous := false
		for _, peerID := range peers {
			conflict := h.legacyConflicts[peerID]
			sb, getErr := h.sandboxManager.Get(peerID)
			if getErr != nil {
				if liveRunsc[peerID] {
					ambiguous = true
					break
				}
				continue
			}
			if conflict.generation != 0 && sb.Generation() != conflict.generation {
				if liveRunsc[peerID] {
					ambiguous = true
					break
				}
				continue
			}
			if sb.Metadata == nil || sb.Metadata.RuntimeHandler != config.RuntimeNameRunsc {
				ambiguous = true
				break
			}
			if stopped[peerID] {
				continue
			}
			if liveRunsc[peerID] {
				liveCandidates = append(liveCandidates, peerID)
				continue
			}
			ambiguous = true
			break
		}
		if ambiguous || len(liveCandidates) != 1 {
			continue
		}
		winnerID := liveCandidates[0]
		binding, err := h.aclBinding(winnerID)
		if err != nil {
			continue
		}
		expected, err := networkmanager.NewNetResource(resourceKey)
		if err != nil || expected.Interface == nil || binding.IP == nil || !binding.IP.Equal(expected.Ip) || binding.HostVeth != expected.Interface.Name {
			continue
		}
		retainedLive[winnerID] = binding
		conflictPeers[winnerID] = peers
	}
	return active, retained, retainedLive, conflictPeers, nil
}

func (h *sandboxService) aclBinding(id string) (networkacl.Binding, error) {
	resources, err := h.sandboxManager.CollectResourceByID(id)
	if err != nil {
		return networkacl.Binding{}, fmt.Errorf("collect network resource for sandbox %s: %w", id, err)
	}
	encoded, ok := resources.Resources[config.ResourceNameInterface]
	if !ok {
		return networkacl.Binding{}, fmt.Errorf("sandbox %s has no network resource", id)
	}
	network, err := networkmanager.NewNetResource(encoded)
	if err != nil {
		return networkacl.Binding{}, fmt.Errorf("decode network resource for sandbox %s: %w", id, err)
	}
	if network.Interface == nil || network.Interface.Name == "" {
		return networkacl.Binding{}, fmt.Errorf("sandbox %s network endpoint is missing", id)
	}
	return networkacl.Binding{SandboxID: id, IP: network.Ip, HostVeth: network.Interface.Name}, nil
}
