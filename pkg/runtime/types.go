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

package runtime

import "time"

type State struct {
	ID               string        `json:"id"`
	InitProcessPid   int           `json:"pid"`
	Status           SandboxStatus `json:"status"`
	Created          string        `json:"created"`
	ObservationError error         `json:"-"`
}

// UnknownState records a per-container inventory failure without closing the backend.
func UnknownState(id string, cause error) *State {
	return &State{ID: id, InitProcessPid: -1, Status: SandboxStatusUnknown, ObservationError: cause}
}

type SandboxStatus string

const (
	// SandboxStatusCreated is the status of a container after it has been created.
	SandboxStatusCreated SandboxStatus = "created"
	// SandboxStatusRunning is the status of a container after it has been started.
	SandboxStatusRunning SandboxStatus = "running"
	// SandboxStatusExited is the status of a container after it has exited.
	SandboxStatusExited SandboxStatus = "stopped"
	// SandboxStatusUnknown is the status of a container when its status cannot be determined.
	SandboxStatusUnknown SandboxStatus = "unknown"
)

// ExitSource identifies what the runtime actually observed. An ordinary
// successful Wait supplies the process status. Adapters reporting a different
// source (or an old ambiguous record) must identify it explicitly.
type ExitSource string

const (
	ExitFromProcess     ExitSource = "monitor"
	ExitFromRuntimeStop ExitSource = "runtime_stopped"
	ExitFromUnknown     ExitSource = "unknown"
)

type Exit struct {
	Source   ExitSource
	ExitedAt time.Time
	ExitCode int
	// Set by runtimes that can distinguish exit(137) from SIGKILL.
	ProcessExitedNormally bool
}
