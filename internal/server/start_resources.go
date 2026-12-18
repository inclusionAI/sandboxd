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

package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/pkg/cgroupmanager"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	"github.com/inclusionAI/sandboxd/pkg/sandbox"
	"github.com/sirupsen/logrus"
)

type preparedStartResources struct {
	sandbox.OccupiedResource
	sandboxIP string
	network   *networkmanager.NetResource
}

func (h *sandboxService) prepareStartResources(ctx context.Context, runtimeName, sandboxID string) (*preparedStartResources, error) {
	required, err := requiredStartResources(runtimeName, h.config.DisableCgroup)
	if err != nil {
		return nil, err
	}
	return prepareRequiredStartResources(ctx,
		sandboxID,
		required,
		func(name string, lease *cgroupmanager.Lease) (string, *networkmanager.NetResource, error) {
			return h.allocateStartResource(ctx, runtimeName, sandboxID, name, lease)
		},
		h.releaseStartResources,
	)
}

func prepareRequiredStartResources(ctx context.Context,
	sandboxID string,
	required []string,
	allocate func(string, *cgroupmanager.Lease) (string, *networkmanager.NetResource, error),
	release func(sandbox.OccupiedResource) error,
) (*preparedStartResources, error) {
	results := make([]resourceResult, len(required))
	var wg sync.WaitGroup
	for i, name := range required {
		wg.Go(func() {
			var lease cgroupmanager.Lease
			value, network, err := allocate(name, &lease)
			results[i] = resourceResult{lease: lease, name: name, value: value, network: network, err: err}
		})
	}
	wg.Wait()

	resources := &preparedStartResources{
		OccupiedResource: sandbox.OccupiedResource{
			ID:        sandboxID,
			Resources: make(map[string]string, len(required)),
		},
	}

	var firstErr error
	for _, result := range results {
		if result.err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("allocate resource %s failed: %w", result.name, result.err)
			}
			continue
		}
		resources.Resources[result.name] = result.value
		if result.name == config.ResourceNameCgroup {
			resources.CgroupLease = result.lease
		}
		if result.network != nil {
			resources.network = result.network
			resources.sandboxIP = result.network.Ip.String()
		}
	}
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	if firstErr != nil {
		if err := release(resources.OccupiedResource); err != nil {
			logrus.Warnf("rollback start resources for %s failed after allocation error: %v", sandboxID, err)
		}
		return nil, firstErr
	}
	return resources, nil
}

func requiredStartResources(runtimeName string, disableCgroup bool) ([]string, error) {
	configured := config.RuntimeResources[runtimeName]
	if configured == nil {
		return nil, fmt.Errorf("runtime %s is not supported when preparing resources", runtimeName)
	}
	if disableCgroup && runtimeName != config.RuntimeNameRunsc {
		return nil, fmt.Errorf("runtime %s requires cgroup management", runtimeName)
	}
	required := make([]string, 0, len(configured))
	for _, name := range configured {
		if disableCgroup && name == config.ResourceNameCgroup {
			continue
		}
		required = append(required, name)
	}
	return required, nil
}

type resourceResult struct {
	lease   cgroupmanager.Lease
	name    string
	value   string
	network *networkmanager.NetResource
	err     error
}

func (h *sandboxService) allocateStartResource(ctx context.Context,
	runtimeName,
	sandboxID,
	name string,
	lease *cgroupmanager.Lease,
) (string, *networkmanager.NetResource, error) {
	var stats cgroupmanager.AllocationStats
	started := time.Now()
	defer func() {
		if config.IsFirecrackerFamily(runtimeName) {
			fields := logrus.Fields{
				"sandbox_id": sandboxID,
				"resource":   name,
				"elapsed_us": time.Since(started).Microseconds(),
			}
			if name == config.ResourceNameCgroup {
				fields["cgroup_alloc_hit"] = stats.Hit
				fields["cgroup_wait_ms"] = float64(stats.Wait.Microseconds()) / 1e3
				fields["cgroup_create_ms"] = float64(stats.Create.Microseconds()) / 1e3
				fields["cgroup_oom_add_ms"] = float64(stats.Watch.Microseconds()) / 1e3
				fields["cgroup_alloc_ms"] = float64(stats.Elapsed.Microseconds()) / 1e3
			}
			logrus.WithFields(fields).Info("firecracker start resource allocation")
		}
	}()
	switch name {
	case config.ResourceNameCgroup:
		if h.cgroupMgr == nil {
			return "", nil, fmt.Errorf("cgroup manager not configured")
		}
		value, checkout, measured, err := h.cgroupMgr.AllocateWithStats(ctx, sandboxID)
		*lease, stats = checkout, measured
		return value, nil, err
	case config.ResourceNameInterface:
		if h.networkMgr == nil {
			return "", nil, fmt.Errorf("network manager not configured")
		}
		network, err := h.networkMgr.Prepare(ctx, runtimeName, sandboxID)
		if err != nil {
			return "", nil, err
		}
		return network.resource, network.config, nil
	default:
		return "", nil, fmt.Errorf("resource %s is not registered", name)
	}
}

// deactivateStartNetwork disconnects a pooled TAP while retaining its lease.
// Runtime deletion must complete first, and ACL removal must happen afterward.
func (h *sandboxService) deactivateStartNetwork(resources sandbox.OccupiedResource) error {
	resource, ok := resources.Resources[config.ResourceNameInterface]
	if !ok || resource == "" {
		return nil
	}
	if h.networkMgr == nil {
		return fmt.Errorf("network manager not configured")
	}
	if err := h.networkMgr.withLease(resources.ID, resource, endpointPool.Deactivate); err != nil {
		return fmt.Errorf("deactivate sandbox network endpoint: %w", err)
	}
	return nil
}

func (h *sandboxService) releaseStartResources(resources sandbox.OccupiedResource) error {
	return h.releaseResources(resources, endpointPool.Release)
}

func (h *sandboxService) releaseResources(resources sandbox.OccupiedResource, releaseNetwork func(endpointPool, string) error) error {
	var errs []error
	for name, value := range resources.Resources {
		if err := h.releaseStartResource(resources, name, value, releaseNetwork); err != nil {
			errs = append(errs, fmt.Errorf("release resource %s[%s] failed: %w", name, value, err))
			continue
		}
		if name != config.ResourceNameInterface {
			logrus.Infof("release resource %s[%s] success", name, value)
		}
	}
	return errors.Join(errs...)
}

func (h *sandboxService) releaseStartResource(resources sandbox.OccupiedResource, name, value string, releaseNetwork func(endpointPool, string) error) error {
	switch name {
	case config.ResourceNameCgroup:
		if h.cgroupMgr == nil {
			return fmt.Errorf("cgroup manager not configured")
		}
		if resources.CgroupLease.OwnerID != resources.ID || resources.ID == "" {
			return nil
		}
		return h.cgroupMgr.RecycleLease(value, resources.CgroupLease)
	case config.ResourceNameInterface:
		if h.networkMgr == nil {
			return fmt.Errorf("network manager not configured")
		}
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			start := time.Now()
			defer func() {
				logrus.WithFields(logrus.Fields{"sandbox_id": resources.ID, "network_release_us": time.Since(start).Microseconds()}).Debug("network lease release")
			}()
		}
		return h.networkMgr.withLease(resources.ID, value, releaseNetwork)
	default:
		return fmt.Errorf("resource %s is not registered", name)
	}
}
