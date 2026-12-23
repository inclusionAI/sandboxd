// Copyright (c) 2026 Ant Group Corporation.
//
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/sirupsen/logrus"
)

// PublishedCgroupLeases reads the same resource ownership used by Delete.
// A successful Start publishes its bundle before the periodic pool snapshot.
// Do this before the pool drains cgroups it considers available for reuse.
func PublishedCgroupLeases(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var leases []string
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() || !config.IsValidSandboxID(id) {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, id, config.SandboxMetaFile)); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		resources, err := loadOccupiedResources(root, id)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read cgroup ownership for %s: %w", id, err)
		}
		if lease := resources.Resources[config.ResourceNameCgroup]; lease != "" {
			leases = append(leases, lease)
		}
	}
	return leases, nil
}

// Reconcile historical Wait failures before the first RPC can publish a stale
// 128. Share runsc's existing orphan scan and poll other backends only if they
// own an ambiguous record. Housekeeping retries unsuccessful inventories.
func (m *Manager) recoverRuntimeStates() {
	needed := make(map[string]bool)
	if m.serviceHandler.Has(config.RuntimeNameRunsc) {
		m.runscRecoveryPending.Store(true)
		needed[config.RuntimeNameRunsc] = true
	}
	var legacy []*Sandbox
	for _, sb := range m.sandboxes.Items() {
		if sb != nil && sb.Metadata != nil && sb.Status != nil && errors.Is(sb.Status.Get().legacyWaitErr, errLegacyInventoryPending) {
			needed[sb.Metadata.RuntimeHandler] = true
			legacy = append(legacy, sb)
		}
	}
	if len(needed) == 0 {
		return
	}
	states, polled := m.collectRuntimeStates(10*time.Second, slices.Collect(maps.Keys(needed))...)
	for _, sb := range legacy {
		id := sb.Metadata.ID
		owner := sb.Metadata.RuntimeHandler
		if err := m.reconcileStatus(id, sb, states[runtimeSandboxKey{owner, id}], polled[owner]); err != nil {
			logrus.WithError(err).Warnf("reconcile legacy exit for %s during recovery", id)
		}
	}
}

// Called only inside runsc's single in-flight poll. A failed cleanup is retried
// on the next successful inventory, before runsc can be advertised again.
func (m *Manager) reconcileStoppedRunscStates(ctx context.Context, handler svc.Handler, states []*svc.State) error {
	activeIDs := make(map[string]bool)
	for _, id := range m.sandboxes.Keys() {
		activeIDs[id] = true
	}
	for _, state := range states {
		if state == nil {
			continue
		}
		if !config.IsValidSandboxID(state.ID) || m.sandboxes.Has(state.ID) {
			activeIDs[state.ID] = true
			continue
		}
		if state.Status != svc.SandboxStatusExited || state.InitProcessPid > 0 {
			activeIDs[state.ID] = true
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if publisher, ok := handler.(svc.CheckpointPublisher); ok {
			_, pending, err := publisher.CheckpointState(state.ID)
			if pending || err != nil {
				activeIDs[state.ID] = true
				m.idGenerator.Reserve(state.ID)
				continue
			}
		}
		if err := handler.Delete(ctx, state.ID); err != nil {
			return fmt.Errorf("delete stopped orphan runsc sandbox %s: %w", state.ID, err)
		}
		logrus.Infof("retired stopped orphan runsc sandbox %s during startup recovery", state.ID)
	}
	if reconciler, ok := handler.(svc.OrphanGenerationReconciler); ok {
		if err := reconciler.ReconcileOrphanGenerations(ctx, activeIDs); err != nil {
			return err
		}
	}
	return nil
}
