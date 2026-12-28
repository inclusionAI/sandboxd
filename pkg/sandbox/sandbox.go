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

package sandbox

import (
	"strings"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/internal/util"
	spec "github.com/opencontainers/runtime-spec/specs-go"
)

// Sandbox contains all resources associated with the sandbox. All methods to
// mutate the internal state are thread-safe.
type Sandbox struct {
	generation uint64
	// metadata stores the metadata of the sandbox. Can not be modified.
	Metadata *runtime.SandboxMetadata
	// Status stores the status of the sandbox.
	Status StatusStorage
	// PATH is the path to the sandbox's data. Under this path, there is a config.json and metadata.pb file.
	Spec *spec.Spec
	PATH string
	// Captured before the attempt is published, while its cgroup is owned.
	oomEvent <-chan struct{}
}

// Generation identifies a published instance within this manager. It survives
// metadata refreshes but never ID reuse. In-flight calls end with the daemon.
func (c *Sandbox) Generation() uint64 { return c.generation }

type EventType string

const (
	EventTypeCreate EventType = "create"
	EventTypeStart  EventType = "start"
	EventTypeExit   EventType = "exit"
	EventTypeDelete EventType = "delete"
)

type Event struct {
	Type      EventType                `json:"type"`
	SandboxID string                   `json:"id"`
	MetaData  *runtime.SandboxMetadata `json:"metadata"`
	// lifecycle information
	Pid       int32     `json:"pid"`
	ExitedAt  time.Time `json:"exited_at"`
	ExitCode  int32     `json:"exit_code"`
	OOMKilled bool      `json:"oom_killed,omitempty"`
	Reason    string    `json:"reason"`
}

func (c *Sandbox) EnvValue(key string) string {
	if c.Spec == nil || c.Spec.Process == nil {
		return ""
	}
	for _, env := range c.Spec.Process.Env {
		s := strings.Split(env, "=")
		if len(s) == 2 && s[0] == key {
			return s[1]
		}
	}
	return ""
}

func (c *Sandbox) ApiStatus() *runtime.SandboxStatus {
	if c.Status == nil || c.Spec == nil || c.Metadata == nil || c.Spec.Process == nil {
		return &runtime.SandboxStatus{}
	}
	envKv := make([]*runtime.KeyValue, 0)
	for _, env := range c.Spec.Process.Env {
		if len(strings.Split(env, "=")) != 2 {
			continue
		}
		envKv = append(envKv, &runtime.KeyValue{
			Key:   strings.Split(env, "=")[0],
			Value: strings.Split(env, "=")[1],
		})
	}

	copyLabels := make(map[string]string)
	if c.Metadata.Labels != nil {
		for k, v := range c.Metadata.Labels {
			copyLabels[k] = v
		}
	}
	copyMetricLabels := make(map[string]string)
	if c.Metadata.MetricLabels != nil {
		for k, v := range c.Metadata.MetricLabels {
			copyMetricLabels[k] = v
		}
	}

	var copyResource *runtime.LinuxSandboxResources
	s := c.Status.Get()
	resource := s.Resources
	if resource != nil {
		copyResourcesUnified := make(map[string]string)
		if resource.Unified != nil {
			copyResourcesUnified = make(map[string]string, len(resource.Unified))
			for k, v := range resource.Unified {
				copyResourcesUnified[k] = v
			}
		}

		copyHugePageLimits := make([]*runtime.HugepageLimit, len(resource.HugepageLimits))
		for idx := range resource.HugepageLimits {
			copyHugePageLimits[idx] = &runtime.HugepageLimit{
				PageSize: resource.HugepageLimits[idx].PageSize,
				Limit:    resource.HugepageLimits[idx].Limit,
			}
		}
		copyResource = &runtime.LinuxSandboxResources{
			CpuPeriod:              resource.CpuPeriod,
			CpuQuota:               resource.CpuQuota,
			CpuShares:              resource.CpuShares,
			MemoryLimitInBytes:     resource.MemoryLimitInBytes,
			OomScoreAdj:            resource.OomScoreAdj,
			CpusetCpus:             resource.CpusetCpus,
			CpusetMems:             resource.CpusetMems,
			HugepageLimits:         copyHugePageLimits,
			Unified:                copyResourcesUnified,
			MemorySwapLimitInBytes: resource.MemorySwapLimitInBytes,
		}
	}

	return &runtime.SandboxStatus{
		ID:           c.Metadata.ID,
		Command:      c.Spec.Process.Args,
		Runtime:      c.Metadata.RuntimeHandler,
		State:        s.State(),
		StartedAt:    util.MustInt64(s.StartedAt),
		FinishedAt:   util.MustInt64(s.FinishedAt),
		ExitCode:     s.ExitCode,
		ExitReason:   s.ExitReason(),
		Labels:       copyLabels,
		MetricLabels: copyMetricLabels,
		Mounts:       util.MountToApi(c.Spec.Mounts),
		Envs:         envKv,
		Stdout:       c.Metadata.Stdout,
		Stderr:       c.Metadata.Stderr,
		Resources:    copyResource,
		ProcessUser:  &runtime.ProcessUser{Uid: c.Spec.Process.User.UID, Gid: c.Spec.Process.User.GID},
	}
}
