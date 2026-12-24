// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/util"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager/networkacl"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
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

// A failed inventory is not evidence that retained instances stopped. Keep the
// unverified bindings/leases out of destructive ACL reconciliation and keep only
// runsc admission closed. Healthy backends still complete their strict restore.
func (h *sandboxService) initialACLBindings() (map[string]networkacl.Binding, map[string]bool, error) {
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
	return h.collectACLBindings(states, unknown, false)
}

func (h *sandboxService) activeACLBindings() (map[string]networkacl.Binding, error) {
	active, _, err := h.initialACLBindings()
	return active, err
}

func (h *sandboxService) restoreACLState(restore aclRestoreFunc, owners []string) error {
	active, retained, err := h.initialACLBindings()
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
	runc, err := h.runcRestoreIDs(active, owners)
	if err != nil {
		return err
	}
	if err := restore(context.Background(), active, retained); err != nil {
		return err
	}
	// A failed binding validation must not change any mounted resolver.
	for _, id := range runc {
		if err := h.syncRuncResolver(id, h.aclMgr.HasPolicy(id), func() error { return nil }); err != nil {
			return fmt.Errorf("restore runc DNS for %s: %w", id, err)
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
		active, retained, err := h.collectACLBindings(states, false, true)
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
		if err := ctx.Err(); err != nil {
			return err
		}
		h.runscACLRecoveryPending.Store(false)
		return nil
	})
	return nil
}

func (h *sandboxService) collectACLBindings(states []*svc.State, unknownRunsc, runscOnly bool) (map[string]networkacl.Binding, map[string]bool, error) {
	active := make(map[string]networkacl.Binding)
	retained := make(map[string]bool)
	stopped := make(map[string]bool)
	for _, state := range states {
		if state != nil && state.Status == svc.SandboxStatusExited && state.InitProcessPid <= 0 {
			stopped[state.ID] = true
		}
	}
	for _, current := range h.sandboxManager.List() {
		if current == nil || current.Metadata == nil {
			continue
		}
		id := current.Metadata.ID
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
		if errors.Is(err, os.ErrNotExist) && current.Metadata.Labels[xpuStartPendingLabel] == "true" {
			// XPU may be interrupted before config.json. Keep the existing
			// lease until the failed-start reaper completes Delete.
			retained[id] = true
			continue
		}
		if err != nil {
			if retained[id] {
				// Missing/corrupt endpoint metadata does not authorize dropping
				// this unknown owner's persisted policy or interface lease.
				logrus.WithError(err).Warnf("retaining unresolved ACL ownership for %s", id)
				continue
			}
			return nil, nil, err
		}
		active[id] = binding
	}
	return active, retained, nil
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
	return networkBinding(id, network)
}

func networkBinding(id string, network *networkmanager.NetResource) (networkacl.Binding, error) {
	if network == nil || network.Interface == nil || network.Interface.Name == "" {
		return networkacl.Binding{}, fmt.Errorf("sandbox %s network endpoint is missing", id)
	}
	host := network.Interface.Name
	if network.Lifecycle == networkmanager.InterfaceLifecycleEphemeral {
		// The allocated peer moves into runc's namespace. Only its paired
		// host link is visible to TC and the bridge netfilter hooks.
		hv, peer := util.IpToVeth(network.Ip.String())
		if network.Ip.To4() == nil || network.EndpointType != networkmanager.EndpointTypeVeth || host != peer {
			return networkacl.Binding{}, fmt.Errorf("sandbox %s has inconsistent veth metadata", id)
		}
		host = hv
	}
	return networkacl.Binding{SandboxID: id, IP: network.Ip, HostVeth: host, GuestMAC: network.GuestHardwareAddr()}, nil
}

// A crash after runtime deletion and ACL retirement can leave metadata.
// Skip only when both the owner and a fresh native inventory row are
// missing. Live or unknown instances still require strict ACL restore.
func (h *sandboxService) runcRestoreIDs(active map[string]networkacl.Binding, owners []string) ([]string, error) {
	if h.aclMgr == nil {
		return nil, nil
	}
	known := make(map[string]bool, len(owners))
	for _, id := range owners {
		known[id] = true
	}
	var ids []string
	inspected := false
	for id := range active {
		current, err := h.sandboxManager.Get(id)
		if err != nil {
			return nil, err
		}
		if current.Metadata.RuntimeHandler != config.RuntimeNameRunc {
			continue
		}
		if !known[id] && !inspected {
			states, err := h.sandboxManager.RuntimeInventory(config.RuntimeNameRunc, 10*time.Second)
			if err != nil {
				return nil, err
			}
			for _, state := range states {
				if state != nil {
					known[state.ID] = true
				}
			}
			inspected = true
		}
		if !known[id] {
			delete(active, id)
			continue
		}
		ids = append(ids, id)
	}
	return ids, nil
}
