// Copyright (c) 2026 Ant Group Corporation.
//
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/golang/protobuf/proto"
	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	svc "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/sirupsen/logrus"
)

const XPUStartPendingLabel = config.XPUStartPendingLabel

// XPU starts publish metadata before the runtime writes its OCI spec.
func hasPreliminaryResources(meta *runtime.SandboxMetadata) bool {
	return meta.Labels[XPUStartPendingLabel] == "true"
}

// The pending marker and resource keys are server-owned. The ordinary
// cgroup-lease label alone has never been proof of a checkout.
func pendingResources(root, id string, labels map[string]string) (OccupiedResource, error) {
	lease, err := readCgroupLease(filepath.Join(root, id), id, labels, "")
	if err != nil {
		return OccupiedResource{}, err
	}
	r := OccupiedResource{ID: id, CgroupLease: lease, Resources: make(map[string]string)}
	for _, name := range []string{config.ResourceNameCgroup, config.ResourceNameInterface} {
		if value := labels[config.ResourceAnnotationKeyPrefix+name]; value != "" {
			r.Resources[name] = value
		}
	}
	return r, nil
}

type LegacyClaims struct {
	Owners    map[string]string
	Conflicts map[string]string
}

// PublishedLeases reads the same resource ownership used by Delete.
// A successful Start publishes its bundle before the periodic pool snapshot.
// Do this before the pool drains cgroups it considers available for reuse.
func PublishedLeases(root string) ([]cgroupmanager.PublishedLease, *LegacyClaims, error) {
	legacy := &LegacyClaims{Owners: make(map[string]string), Conflicts: make(map[string]string)}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil, err
	}
	var leases []cgroupmanager.PublishedLease
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() || !config.IsValidSandboxID(id) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, id, config.SandboxMetaFile))
		if errors.Is(err, os.ErrNotExist) {
			// An interrupted publication cannot confer teardown authority.
			// Preserve any identifiable child and the serial high-water mark.
			r, readErr := loadOccupiedResources(root, id)
			if errors.Is(readErr, os.ErrNotExist) {
				record, err := privateLease(filepath.Join(root, id), id)
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					return nil, nil, err
				}
				record.OwnerID = ""
				leases = append(leases, record.PublishedLease)
			} else if readErr != nil {
				return nil, nil, readErr
			} else if path := r.Resources[config.ResourceNameCgroup]; path != "" {
				leases = append(leases, cgroupmanager.PublishedLease{Path: path, Lease: cgroupmanager.Lease{Serial: r.CgroupLease.Serial}})
			}
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		var meta runtime.SandboxMetadata
		if err := proto.Unmarshal(data, &meta); err != nil {
			return nil, nil, err
		}
		if meta.ID != id {
			return nil, nil, fmt.Errorf("sandbox metadata ID does not match %q", id)
		}
		resources, err := loadOccupiedResources(root, id)
		if errors.Is(err, os.ErrNotExist) {
			if !hasPreliminaryResources(&meta) {
				// A published private record with no matching OCI spec must not
				// let pool recovery mistake the child for an idle group.
				if _, statErr := os.Stat(filepath.Join(root, id, cgroupLeaseFile)); !errors.Is(statErr, os.ErrNotExist) {
					return nil, nil, fmt.Errorf("cannot verify cgroup lease without OCI spec for %s: %w", id, err)
				}
				continue
			}
			resources, err = pendingResources(root, id, meta.Labels)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read cgroup ownership for %s: %w", id, err)
		}
		if resources.CgroupLease.Serial != 0 {
			if hasPreliminaryResources(&meta) {
				if _, err := pendingResources(root, id, meta.Labels); err != nil {
					return nil, nil, err
				}
			} else if _, userLabel := meta.Labels[CgroupLeaseLabel]; userLabel {
				return nil, nil, fmt.Errorf("private cgroup lease conflicts with legacy user metadata for %s", id)
			}
		}
		if key := resources.Resources[config.ResourceNameInterface]; key != "" {
			var endpoint struct{ LeaseID string }
			if err := json.Unmarshal([]byte(key), &endpoint); err != nil {
				return nil, nil, err
			}
			if endpoint.LeaseID == "" {
				if previous, found := legacy.Owners[key]; found {
					if previous != "" {
						legacy.Conflicts[previous] = key
					}
					legacy.Conflicts[id] = key
					legacy.Owners[key] = ""
				} else {
					legacy.Owners[key] = id
				}
			}
		}
		if lease := resources.Resources[config.ResourceNameCgroup]; lease != "" {
			leases = append(leases, cgroupmanager.PublishedLease{Path: lease, Lease: resources.CgroupLease})
		}
	}
	return leases, legacy, nil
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
	for _, state := range states {
		if state == nil || !config.IsValidSandboxID(state.ID) || m.sandboxes.Has(state.ID) {
			continue
		}
		if state.Status != svc.SandboxStatusExited || state.InitProcessPid > 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := handler.Delete(ctx, state.ID); err != nil {
			return fmt.Errorf("delete stopped orphan runsc sandbox %s: %w", state.ID, err)
		}
		logrus.Infof("retired stopped orphan runsc sandbox %s during startup recovery", state.ID)
	}
	return nil
}
