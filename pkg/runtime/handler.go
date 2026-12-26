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

import (
	"context"
	"errors"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
)

// Handler is the lifecycle boundary implemented by sandbox runtimes.
type Handler interface {
	Start(context.Context, StartConfig) error
	Delete(context.Context, string) error
	// List returns the known attempts. Only confirmed absence may omit an ID.
	// Return Unknown for an inconclusive record and an error if membership itself
	// cannot be determined. Subsequent polls retry incomplete observations.
	List(context.Context) ([]*State, error)
	Wait(context.Context, string) (Exit, error)
}

// ErrCheckpointSourceStopPending means a complete checkpoint is already sealed,
// but the runtime could not confirm termination of the non-live source. The
// caller owns the checkpoint and may retry source termination through Delete.
var ErrCheckpointSourceStopPending = errors.New("checkpoint sealed, source stop unconfirmed")

// ErrCheckpointOutputUncertain protects a stopping capture after a lost
// result. Its output may be the only recovery copy. Never treat it as sealed.
var ErrCheckpointOutputUncertain = errors.New("stopping checkpoint output unconfirmed")

// CheckpointHandler is an optional capability implemented by runtimes that
// can save and restore caller-owned checkpoint artifacts.
type CheckpointHandler interface {
	Checkpoint(context.Context, CheckpointConfig) error
	Restore(context.Context, StartConfig) error
}

// CheckpointRecovery reports a stopped capture that must survive deletion
// and restart until Checkpoint completes publication.
type CheckpointRecovery interface {
	CheckpointPending(id string) (bool, error)
}

// RetainedCheckpointHandler coordinates a caller-reserved directory with the
// server's output barrier. A stopping capture stays pending until that barrier
// succeeds. Completion only releases the local deletion guard.
type RetainedCheckpointHandler interface {
	CheckpointRecovery
	ValidateCaptureOwner(ctx context.Context, id, directory string, retry bool) (bool, error)
	CompleteStoppedCheckpoint(id, directory string) error
}

// CheckpointRestoreCapabilities describes the optional application-facing
// handoff interface exposed inside a restored sandbox. Empty paths mean the
// runtime supports transparent checkpoint/restore without application help.
type CheckpointRestoreCapabilities struct {
	InputPolicy           runtime.CheckpointInputPolicy
	CheckpointHandoffPath string
	RestoreEnvPath        string
	FilesystemCheckpoint  bool
}

// CheckpointRestoreCapabilitiesProvider optionally describes the guest-facing
// application handoff exposed by a CheckpointHandler.
type CheckpointRestoreCapabilitiesProvider interface {
	CheckpointRestoreCapabilities() CheckpointRestoreCapabilities
}

// CheckpointDependencies is the public portion of a retained capture's
// durable receipt. The runtime can include a private binding in the same file.
// Only positively released inputs of this execution may be dropped.
type CheckpointDependencies struct {
	Version             int      `json:"version"`
	Execution           string   `json:"execution"`
	Scope               string   `json:"scope"`
	Output              string   `json:"output"`
	Retained            []string `json:"retained"`
	Released            []string `json:"released"`
	DeferredReclamation bool     `json:"deferred_reclamation"`
}

const CheckpointDependenciesFile = "checkpoint-dependencies.json"

// ErrCheckpointSourceRunning marks a completed filesystem capture failure
// whose writer has exited and whose source has returned to service.
var ErrCheckpointSourceRunning = errors.New("checkpoint source is running")

type CheckpointConfig struct {
	ID        string
	Directory string
	// CgroupPath is the runtime-owned source cgroup. It is internal runtime
	// metadata rather than a public checkpoint option.
	CgroupPath   string
	Compress     bool
	LeaveRunning bool
	// SnapshotType requests a specific checkpoint flavor ("Full",
	// "Incremental", or "SoftDirty" for Firecracker); empty leaves the
	// runtime's automatic tier selection in charge. Runtimes without
	// incremental checkpoints ignore it.
	SnapshotType string
	// Filesystem selects filesystem-only capture.
	Filesystem bool
	// PersistFilesystem seals the output of a filesystem capture.
	// Call it exactly once after capture and before any destructive stop.
	PersistFilesystem func(context.Context) error
}

// HostResourcesProvider maps guest-visible resources to the host cgroup that
// encloses a runtime process. VM handlers use it to retain private VMM
// headroom without changing resources exposed to the guest.
type HostResourcesProvider interface {
	HostResources(*runtime.LinuxSandboxResources) *runtime.LinuxSandboxResources
}

// StartRequestValidator rejects unsupported request sources before sandboxd
// prepares images and runtime resources.
type StartRequestValidator interface {
	ValidateStartRequest(*runtime.StartRequest) error
}

type StartConfig struct {
	ID                      string
	Hostname                string
	Command                 []string
	Mounts                  []*runtime.Mount
	Rootfs                  string
	RootfsReadonly          bool
	Resources               *runtime.LinuxSandboxResources
	Envs                    []*runtime.KeyValue
	Stdout                  string
	Stderr                  string
	Cwd                     string
	CgroupPath              string
	Annotations             map[string]string
	Network                 *networkmanager.NetResource
	DisableCgroup           bool
	SpecUpdates             *SpecUpdates
	WritableLayerLimitBytes uint64
	ExtraConfig             string
	EnableKVM               bool
	CheckpointDir           string
	FilesystemDir           string
	// ProcessUser selects the numeric target OCI user. An override retains the
	// base umask and clears previous groups/name. Restore credentials belong to the runtime.
	ProcessUser *User
	// InitialFiles are platform-owned gVisor files installed before the first process.
	// Restore must use the saved filesystem state instead of replaying them.
	InitialFiles []InitialFile
	ManagedHosts *ManagedHostsState
}

// SpecUpdates contains provider-resolved OCI changes. Device providers use
// this boundary so vendor-specific discovery and authorization do not leak
// into the runsc client.
type SpecUpdates struct {
	// Envs carries provider-owned device visibility settings. Prestart is used
	// by providers such as NVIDIA whose toolkit performs injection in an OCI
	// hook; Ascend resolves the corresponding OCI objects before runc starts.
	Envs        []*runtime.KeyValue
	Prestart    []Hook
	Annotations map[string]string
	// LinuxDevices and DeviceCgroupRules authorize provider-selected device
	// nodes. Mounts carries the provider's read-only driver/runtime files.
	LinuxDevices      []LinuxDevice
	DeviceCgroupRules []LinuxDeviceCgroup
	Mounts            []Mount
	// PrependLibraryPaths adds driver library directories ahead of the final
	// image/request LD_LIBRARY_PATH without replacing application directories.
	PrependLibraryPaths []string
	// RequiresHostWritableRootfs requests a private writable rootfs view
	// before provider hooks execute. It is separate from the writable layer
	// visible to workloads after the sandbox starts.
	RequiresHostWritableRootfs bool
}

func NewFakeRuntimeHandler() *FakeRuntimeHandler {
	return &FakeRuntimeHandler{}
}

type FakeRuntimeHandler struct{}

func (f *FakeRuntimeHandler) Start(ctx context.Context, _ StartConfig) error {
	return getErrorFromContext(ctx)
}

func (f *FakeRuntimeHandler) Delete(ctx context.Context, _ string) error {
	return getErrorFromContext(ctx)
}

func (f *FakeRuntimeHandler) List(ctx context.Context) ([]*State, error) {
	return []*State{}, getErrorFromContext(ctx)
}

func (f *FakeRuntimeHandler) Wait(ctx context.Context, _ string) (Exit, error) {
	return Exit{
		ExitedAt: time.Time{},
		ExitCode: 0,
	}, getErrorFromContext(ctx)
}

func getErrorFromContext(ctx context.Context) error {
	if errStr, ok := ctx.Value("ERROR").(string); ok {
		return errors.New(errStr)
	}
	return nil
}

var _ Handler = &FakeRuntimeHandler{}
