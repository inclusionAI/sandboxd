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

package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/cgroups/v3"
	cgroup1 "github.com/containerd/cgroups/v3/cgroup1"
	"github.com/containerd/cgroups/v3/cgroup2"
	runtimeapi "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/firecrackerproto"
	"github.com/inclusionAI/sandboxd/internal/util"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	runtimecommon "github.com/inclusionAI/sandboxd/pkg/runtime/internal/common"
	"github.com/sirupsen/logrus"
)

const (
	firecrackerArtifactsDir    = "firecracker"
	firecrackerStateFilename   = "state.json"
	firecrackerDeletingState   = "firecracker-deleting.json"
	firecrackerAPISocket       = "api.sock"
	firecrackerVsock           = firecrackerproto.HostAgentSocketName
	firecrackerVirtioFSSocket  = "virtiofs.sock"
	firecrackerAgentTimeout    = 15 * time.Second
	firecrackerShutdownTimeout = 2 * time.Second
	// Guest flush budget before pausing for a checkpoint. Syncing a heavily
	// dirty writable layer can exceed the default 1s agent round-trip, but
	// the pause window must not grow unbounded on a stuck guest.
	firecrackerFlushTimeout = 2 * time.Second
	firecrackerMinMemoryMiB = uint32(128)
	firecrackerMaxVCPUs     = uint32(32)
	// checkpoint_mode values: the conservative default and the incremental
	// chain. An unset value normalizes to full.
	firecrackerCheckpointModeFull        = "full"
	firecrackerCheckpointModeIncremental = "incremental"
)

var (
	_ runtimecore.Handler                 = &Handler{}
	_ runtimecore.CheckpointHandler       = &Handler{}
	_ runtimecore.StartRequestValidator   = &Handler{}
	_ runtimecore.SandboxDefaultsProvider = &Handler{}
	_ runtimecore.HostResourcesProvider   = &Handler{}
)

type firecrackerPersistedState struct {
	DAXRoot     *daxRootContract          `json:"dax_root,omitempty"`
	Sealed      bool                      `json:"sealed,omitempty"`
	ID          string                    `json:"id"`
	PID         int                       `json:"pid"`
	BundlePath  string                    `json:"bundle_path"`
	APIPath     string                    `json:"api_path"`
	VsockPath   string                    `json:"vsock_path"`
	OverlayPath string                    `json:"overlay_path"`
	VirtioFS    *firecrackerVirtioFSState `json:"virtio_fs,omitempty"`
	CreatedAt   string                    `json:"created_at"`
	// MemoryMiB is the guest memory size in MiB, recorded so incremental
	// checkpoints can preallocate or clone a full-size base memory file.
	MemoryMiB uint32 `json:"memory_mib,omitempty"`
	// Vcpus is the guest vCPU count at Start time, recorded so checkpoints
	// can stamp the compatibility tuple (the vmstate itself pins the count
	// for a restore).
	Vcpus uint32 `json:"vcpus,omitempty"`
	// BaseMemoryPath points at the memory image the Firecracker dirty-page
	// ledger currently tracks — the previous artifact's own memory file, or
	// the file a restore loaded.
	BaseMemoryPath string `json:"base_memory_path,omitempty"`
	// BaseMemoryIncremental marks a base that came from a restore, which the
	// Firecracker pagemap ledger (not the soft-dirty window) diffs against.
	BaseMemoryIncremental bool `json:"base_memory_incremental,omitempty"`
	// BaseMemoryLineageLost marks that the VMM dirty-page ledger may be
	// armed against a base sandboxd no longer holds: a checkpoint failed
	// after the VMM wrote and re-armed its window, or the daemon restarted
	// and cannot tell which generation the surviving VMM tracks. While set,
	// the next checkpoint must take a Full snapshot — Full ignores the
	// ledger and writes the complete memory image, and the window re-opens
	// only after that write, so patching later deltas onto the Full
	// artifact is a safe superset.
	BaseMemoryLineageLost bool                   `json:"base_memory_lineage_lost,omitempty"`
	Configured            bool                   `json:"configured,omitempty"`
	Exited                bool                   `json:"exited,omitempty"`
	ExitedAt              string                 `json:"exited_at,omitempty"`
	ExitCode              int                    `json:"exit_code,omitempty"`
	ExitSource            runtimecore.ExitSource `json:"exit_source,omitempty"`
}

type firecrackerInstance struct {
	mu          sync.RWMutex
	state       firecrackerPersistedState
	exit        runtimecore.Exit
	done        chan struct{}
	vmmExit     chan error
	doneOnce    sync.Once
	operationMu sync.Mutex
	// Serialize background filesystem operations with retirement and ID reuse.
	artifactsMu sync.Mutex
	deleting    bool
}

func (instance *firecrackerInstance) snapshot() firecrackerPersistedState {
	instance.mu.RLock()
	defer instance.mu.RUnlock()
	return instance.state
}

func (instance *firecrackerInstance) markDeleting() {
	instance.artifactsMu.Lock()
	instance.deleting = true
	instance.artifactsMu.Unlock()
}

func (instance *firecrackerInstance) markConfigured() {
	instance.mu.Lock()
	instance.state.Configured = true
	instance.mu.Unlock()
}

func (instance *firecrackerInstance) setMemoryMiB(size uint32) {
	instance.mu.Lock()
	instance.state.MemoryMiB = size
	instance.mu.Unlock()
}

func (instance *firecrackerInstance) setVcpus(count uint32) {
	instance.mu.Lock()
	instance.state.Vcpus = count
	instance.mu.Unlock()
}

func (instance *firecrackerInstance) setBaseMemory(path string, incremental bool) {
	instance.mu.Lock()
	instance.state.BaseMemoryPath = path
	instance.state.BaseMemoryIncremental = incremental
	instance.state.BaseMemoryLineageLost = false
	instance.mu.Unlock()
}

// markBaseMemoryLineageLost drops the incremental lineage and records that
// the VMM soft-dirty ledger may still be armed against the discarded base.
// The next checkpoint must take a Full snapshot: with the ledger armed a
// SoftDirty request writes only the window delta, which would silently lose
// every page written before the discarded generation.
func (instance *firecrackerInstance) markBaseMemoryLineageLost() {
	instance.mu.Lock()
	instance.state.BaseMemoryPath = ""
	instance.state.BaseMemoryIncremental = false
	instance.state.BaseMemoryLineageLost = true
	instance.mu.Unlock()
}

// clearBaseMemory drops the incremental lineage without asserting anything
// about the VMM ledger state; only callers that know the ledger is not armed
// (a fresh sandbox that never checkpointed) may use it. Lineage-unsafe
// callers must use markBaseMemoryLineageLost instead.
func (instance *firecrackerInstance) clearBaseMemory() bool {
	instance.mu.Lock()
	changed := instance.state.BaseMemoryPath != ""
	instance.state.BaseMemoryPath = ""
	instance.state.BaseMemoryIncremental = false
	instance.mu.Unlock()
	return changed
}

func (instance *firecrackerInstance) finish(exit runtimecore.Exit) bool {
	finished := false
	instance.doneOnce.Do(func() {
		instance.mu.Lock()
		instance.exit = exit
		instance.state.Exited = true
		instance.state.ExitedAt = exit.ExitedAt.Format(time.RFC3339Nano)
		instance.state.ExitCode = exit.ExitCode
		instance.state.ExitSource = exit.Source
		instance.mu.Unlock()
		close(instance.done)
		finished = true
	})
	return finished
}

func (instance *firecrackerInstance) result() runtimecore.Exit {
	instance.mu.RLock()
	defer instance.mu.RUnlock()
	return instance.exit
}

func (instance *firecrackerInstance) withActiveArtifacts(action func() error) error {
	instance.artifactsMu.Lock()
	defer instance.artifactsMu.Unlock()
	if instance.deleting {
		return nil
	}
	return action()
}

// Handler manages the Firecracker microVM lifecycle.
type Handler struct {
	daxImages           map[string]struct{}
	shutdownGracePeriod time.Duration
	checkpointCgroup    string
	checkpointMemoryMax int64

	sealedHelper          string
	sealedScratch         string
	sealedReadonlyScratch string
	writableIOEngine      string
	writableCacheType     string
	binary                string
	sandboxRoot           string
	storageRoot           string
	runtimeRoot           string
	kernelPath            string
	initrdPath            string
	kernelArgs            string
	kvmDevice             string
	defaultVCPUs          uint32
	defaultMem            uint32
	defaultDisk           uint64
	ociLoader             runtimecore.OciLoader
	virtiofsdPath         string
	virtioFSEnabled       bool

	mu        sync.RWMutex
	instances map[string]*firecrackerInstance
	recovery  runtimecommon.BundleRecovery

	// compatMu guards the cached binary/kernel digests behind the
	// compatibility tuple; hashing a vmlinux is a one-off per daemon.
	compatMu      sync.Mutex
	compatDigests *firecrackerCheckpointCompat

	// kvmBackend is the KVM vendor backend identity probed from the KVM
	// ABI (MSR index list) at handler construction. Vendor modules must not
	// be changed during the daemon's lifetime; drain VMMs and restart the
	// daemon when changing the host backend. NewHandler hard-fails when it cannot
	// determine the backend or when the probed backend does not match
	// the runtimeName's requirement.
	kvmBackend string

	// runtimeName is the config-level runtime identifier ("firecracker" or
	// "firecracker-pvm"). It is written into sandbox runtime markers and
	// read back by recovery, the sbox exec CLI, and the server's
	// checkpoint orchestration.
	runtimeName string

	// tscFrequencyKHz is the node's TSC frequency read from a probe vCPU
	// via KVM_GET_TSC_KHZ at handler construction. Zero means the
	// frequency could not be read on hardware KVM, preserving legacy behavior.
	// PVM registration and restores require a verified non-zero frequency.
	tscFrequencyKHz uint32

	// tscScalingSupported reports KVM_CAP_TSC_CONTROL for the loaded
	// backend. PVM reports false (no KVM_SET_TSC_KHZ); hardware backends
	// report true on modern Intel CPUs. When false, a TSC frequency
	// mismatch between the checkpoint and this node is a hard error.
	tscScalingSupported bool

	// digestCache memoizes verified checkpoint component digests so warm
	// restores from a stable directory skip the re-hash.
	digestCache checkpointDigestCache

	// checkpointMode is the validated plugin.runtime.firecracker
	// checkpoint_mode: full keeps upstream Full snapshots, incremental
	// enables the three-tier chain.
	checkpointMode string

	// shrinkBeforeCheckpoint gates the pre-pause guest page-cache drop;
	// see FirecrackerConfig.ShrinkBeforeCheckpoint for why it is off by
	// default.
	shrinkBeforeCheckpoint bool

	// checkpointWriteback starts background writeback for completed memory
	// artifacts so a later XFS reflink does not inherit the previous
	// generation's buffered-I/O debt.
	checkpointWriteback *checkpointWritebackScheduler
}

var _ runtimecore.Handler = &Handler{}
var _ runtimecore.CheckpointHandler = &Handler{}
var _ runtimecore.CheckpointRestoreCapabilitiesProvider = &Handler{}

func (handler *Handler) CheckpointRestoreCapabilities() runtimecore.CheckpointRestoreCapabilities {
	return runtimecore.CheckpointRestoreCapabilities{
		CheckpointHandoffPath: firecrackerproto.CheckpointHandoffPath,
		RestoreEnvPath:        firecrackerproto.RestoreEnvPath,
	}
}

func (handler *Handler) ValidateStartRequest(
	request *runtimeapi.StartRequest,
) error {
	extraConfig, err := parseFirecrackerExtraConfig(request.GetExtraConfig())
	if err != nil {
		return err
	}
	mountTargets := make([]string, 0, len(request.GetMounts()))
	for _, mount := range request.GetMounts() {
		if mount != nil {
			mountTargets = append(mountTargets, mount.GetTarget())
		}
	}
	if err := validateFirecrackerNativeWritableMounts(
		extraConfig.NativeWritableMounts,
		mountTargets,
	); err != nil {
		return err
	}
	if rootfs := request.GetRootfs(); rootfs != nil &&
		(rootfs.GetType() == runtimeapi.RootfsSrcType_IMAGE ||
			rootfs.GetImageUrl() != "") {
		if !handler.virtioFSEnabled {
			return errors.New(
				"Firecracker OCI image rootfs requires virtio-fs",
			)
		}
	}
	for _, mount := range request.GetMounts() {
		if mount == nil {
			continue
		}
		if _, ok := mount.GetSource().(*runtimeapi.Mount_ImageUrl); ok {
			return fmt.Errorf(
				"Firecracker does not support OCI image mount at %s",
				mount.GetTarget(),
			)
		}
	}
	return nil
}

// NewHandler creates the hardware-KVM Firecracker handler, preserving the
// existing constructor API. Use NewHandlerForRuntime for the PVM variant.
func NewHandler(
	cfg config.Config,
	binary string,
	loader runtimecore.OciLoader,
) (*Handler, error) {
	return NewHandlerForRuntime(cfg, binary, loader, config.RuntimeNameFirecracker)
}

// ShutdownGracePeriod validates the runtime setting and resolves its zero default.
func ShutdownGracePeriod(ms int) (time.Duration, error) {
	if ms < 0 || ms > 10000 {
		return 0, fmt.Errorf("shutdown_grace_period_ms must be between 0 and 10000, got %d", ms)
	}
	if ms == 0 {
		return firecrackerShutdownTimeout, nil
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// NewHandlerForRuntime initializes the explicitly selected Firecracker variant.
func NewHandlerForRuntime(
	cfg config.Config,
	binary string,
	loader runtimecore.OciLoader,
	runtimeName string,
) (*Handler, error) {
	var firecrackerConfig config.FirecrackerConfig
	var requiredBackend string
	switch runtimeName {
	case config.RuntimeNameFirecracker:
		firecrackerConfig = cfg.RuntimeConfig.Firecracker
		requiredBackend = KvmBackendHardware
	case config.RuntimeNameFirecrackerPVM:
		if runtime.GOARCH != "amd64" {
			return nil, fmt.Errorf(
				"firecracker (%s): the PVM backend is x86-64 only (this build is %s); "+
					"the MSR-index-list and TSC probes are x86 KVM ABI",
				runtimeName, runtime.GOARCH,
			)
		}
		firecrackerConfig = cfg.RuntimeConfig.FirecrackerPVM
		requiredBackend = KvmBackendPVM
	default:
		return nil, fmt.Errorf(
			"firecracker: unsupported runtime name %q (expected %q or %q)",
			runtimeName, config.RuntimeNameFirecracker, config.RuntimeNameFirecrackerPVM,
		)
	}
	applyFirecrackerDefaults(&firecrackerConfig)
	if args := firecrackerConfig.KernelArgs; runtime.GOARCH == "amd64" &&
		args != config.DefaultFirecrackerKernelArgs && !slices.Contains(strings.Fields(args), "reboot=k") {
		logrus.WithField("runtime", runtimeName).Warn("custom kernel_args omit reboot=k, guest shutdown may require host intervention")
	}
	grace, err := ShutdownGracePeriod(firecrackerConfig.ShutdownGracePeriodMillis)
	if err != nil {
		return nil, err
	}
	if err := validateSealedConfig(firecrackerConfig, runtimeName); err != nil {
		return nil, err
	}
	if err := validateFirecrackerWritablePolicy(firecrackerConfig); err != nil {
		return nil, err
	}
	binary = firecrackerConfigPath(binary)
	for description, path := range map[string]string{
		"Firecracker binary": binary,
		"Firecracker kernel": firecrackerConfig.KernelImagePath,
		"Firecracker initrd": firecrackerConfig.InitrdPath,
	} {
		if err := validateFirecrackerRegularFile(path, description, description == "Firecracker binary"); err != nil {
			return nil, err
		}
	}
	if err := validateFirecrackerKVM(firecrackerConfig.KVMDevice); err != nil {
		return nil, err
	}
	if err := validateFirecrackerCheckpointMode(firecrackerConfig.CheckpointMode); err != nil {
		return nil, err
	}
	if firecrackerConfig.VirtioFSEnabled {
		if err := validateFirecrackerRegularFile(
			firecrackerConfig.VirtioFSDPath,
			"virtiofsd binary",
			true,
		); err != nil {
			return nil, err
		}
	}
	if filepath.Clean(firecrackerConfig.KVMDevice) !=
		filepath.Clean(config.DefaultKVMDevice) {
		return nil, fmt.Errorf(
			"stock Firecracker requires KVM at %s",
			config.DefaultKVMDevice,
		)
	}
	if strings.TrimSpace(cfg.RuntimeConfig.FilestoreDir) == "" {
		return nil, errors.New("Firecracker requires plugin.runtime.filestore_dir")
	}
	if _, err := exec.LookPath("mkfs.ext4"); err != nil {
		return nil, fmt.Errorf("Firecracker requires mkfs.ext4: %w", err)
	}
	sandboxRoot := filepath.Join(cfg.RootDir, "containers")
	storageRoot := filepath.Join(cfg.RuntimeConfig.FilestoreDir, ".firecracker")
	for path, mode := range map[string]os.FileMode{
		firecrackerproto.HostRuntimeRoot: 0700,
		sandboxRoot:                      0755,
		storageRoot:                      0700,
	} {
		if err := os.MkdirAll(path, mode); err != nil {
			return nil, fmt.Errorf("create Firecracker directory %s: %w", path, err)
		}
	}
	daxImages := make(map[string]struct{}, len(firecrackerConfig.PrewarmedEROFSVerity))
	for _, digest := range firecrackerConfig.PrewarmedEROFSVerity {
		if !isFirecrackerCompatDigest(digest) {
			return nil, fmt.Errorf("prewarmed_erofs_verity requires lowercase SHA-256 fs-verity digests")
		}
		daxImages[digest] = struct{}{}
	}
	handler := &Handler{
		daxImages:              daxImages,
		shutdownGracePeriod:    grace,
		binary:                 binary,
		sandboxRoot:            sandboxRoot,
		storageRoot:            storageRoot,
		runtimeRoot:            firecrackerproto.HostRuntimeRoot,
		sealedHelper:           firecrackerConfig.SealedCheckpointHelper,
		sealedScratch:          firecrackerConfig.SealedCheckpointScratch,
		sealedReadonlyScratch:  firecrackerConfig.SealedCheckpointReadonlyScratch,
		writableIOEngine:       firecrackerConfig.WritableIOEngine,
		writableCacheType:      firecrackerConfig.WritableCacheType,
		kernelPath:             firecrackerConfig.KernelImagePath,
		initrdPath:             firecrackerConfig.InitrdPath,
		kernelArgs:             firecrackerConfig.KernelArgs,
		kvmDevice:              firecrackerConfig.KVMDevice,
		defaultVCPUs:           firecrackerConfig.DefaultVCPUCount,
		defaultMem:             firecrackerConfig.DefaultMemoryMiB,
		shrinkBeforeCheckpoint: firecrackerConfig.ShrinkBeforeCheckpoint,
		checkpointMode:         firecrackerConfig.CheckpointMode,
		checkpointWriteback:    newCheckpointWritebackScheduler(),
		defaultDisk:            firecrackerConfig.DefaultOverlaySizeBytes,
		ociLoader:              loader,
		virtiofsdPath:          firecrackerConfig.VirtioFSDPath,
		virtioFSEnabled:        firecrackerConfig.VirtioFSEnabled,
		runtimeName:            runtimeName,
		instances:              make(map[string]*firecrackerInstance),
	}
	// Probe the actual KVM vendor backend from the ABI and enforce the
	// match with the runtimeName's requirement. On non-x86 architectures
	// (arm64), the MSR-index-list probe is unavailable; the plain
	// firecracker handler skips it and records the hardware-KVM identity.
	// The PVM handler already
	// refuses to register on non-x86 above.
	var backend string
	var probeErr error
	if runtime.GOARCH == "amd64" {
		backend, probeErr = probeKvmBackend(firecrackerConfig.KVMDevice)
	} else {
		backend = KvmBackendHardware
		probeErr = nil
	}
	if probeErr != nil {
		return nil, fmt.Errorf(
			"firecracker (%s): %v (device %s): checkpoints cannot record a "+
				"verifiable backend identity and restores cannot be gated safely",
			runtimeName, probeErr, firecrackerConfig.KVMDevice,
		)
	}
	if backend != requiredBackend {
		return nil, fmt.Errorf(
			"firecracker (%s): this node's KVM backend is %q but the runtime "+
				"requires %q (load the corresponding kvm module or select the "+
				"other firecracker runtime variant)",
			runtimeName, backend, requiredBackend,
		)
	}
	handler.kvmBackend = backend
	logrus.Infof(
		"firecracker (%s): KVM backend probed as %q on %s",
		runtimeName, backend, firecrackerConfig.KVMDevice,
	)
	// Probe TSC capabilities and frequency for the restore-time gate.
	// PVM requires both probes to succeed with non-zero results: without
	// TSC scaling, a restore cannot be verified safe across nodes unless
	// the local frequency is known. A PVM handler that cannot determine
	// its own TSC frequency would produce compat tuples that silently
	// skip the frequency check, defeating the gate.
	// On non-x86 the TSC probes are skipped entirely (arm64 KVM has no
	// KVM_GET_TSC_KHZ); the plain firecracker handler records 0 and the
	// restore-time check is skipped, matching the legacy behavior. The
	// PVM handler already refuses to register on non-x86 above.
	if runtime.GOARCH == "amd64" {
		tscCaps, tscErr := probeKvmTSCCapabilities(firecrackerConfig.KVMDevice)
		if tscErr != nil {
			if backend == KvmBackendPVM {
				return nil, fmt.Errorf(
					"firecracker (%s): TSC capability probe failed: %v — "+
						"the PVM runtime requires a verifiable TSC capability "+
						"to gate restores (no TSC scaling means the frequency "+
						"must be known)", runtimeName, tscErr,
				)
			}
			logrus.Warnf("firecracker: TSC capability probe failed (non-fatal on hardware KVM): %v", tscErr)
		} else {
			handler.tscScalingSupported = tscCaps.ScalingSupported
		}
		freqKHz, freqErr := probeKvmTSCFrequency(firecrackerConfig.KVMDevice)
		if freqErr != nil || freqKHz == 0 {
			if backend == KvmBackendPVM {
				return nil, fmt.Errorf(
					"firecracker (%s): TSC frequency probe returned %d kHz (err: %v) — "+
						"the PVM runtime requires a non-zero local TSC frequency "+
						"to gate restores (KVM_CAP_TSC_CONTROL=0 means cross-frequency "+
						"restore is unsafe without verification)", runtimeName, freqKHz, freqErr,
				)
			}
			logrus.Warnf("firecracker: TSC frequency probe failed or returned 0 (non-fatal on hardware KVM): kHz=%d err=%v", freqKHz, freqErr)
		} else {
			handler.tscFrequencyKHz = freqKHz
			logrus.Infof("firecracker (%s): TSC frequency probed as %d kHz", runtimeName, freqKHz)
		}
		if backend == KvmBackendPVM && !handler.tscScalingSupported && handler.tscFrequencyKHz > 0 {
			logrus.Infof(
				"firecracker (%s): PVM backend does not support TSC scaling; "+
					"compat tuples record tsc_frequency_khz=%d and restores on "+
					"nodes with a different frequency are rejected at verification",
				runtimeName, handler.tscFrequencyKHz,
			)
		}
	}
	checkpointGroup, checkpointMax, err := configureCheckpointMemory(cfg)
	if err != nil {
		return nil, fmt.Errorf("configure Firecracker checkpoint memory: %w", err)
	}
	handler.checkpointCgroup = checkpointGroup
	handler.checkpointMemoryMax = checkpointMax
	if _, err := handler.recoverInstances(context.Background()); err != nil {
		logrus.WithError(err).Warnf("%s: initial inventory unavailable", handler.runtimeName)
	}
	return handler, nil
}

func applyFirecrackerDefaults(value *config.FirecrackerConfig) {
	if value.WritableIOEngine == "" {
		value.WritableIOEngine = config.DefaultFirecrackerWritableIOEngine
	}
	if value.WritableCacheType == "" {
		value.WritableCacheType = config.DefaultFirecrackerWritableCacheType
	}
	if value.KernelImagePath == "" {
		value.KernelImagePath = config.DefaultFirecrackerKernel
	}
	if value.InitrdPath == "" {
		value.InitrdPath = config.DefaultFirecrackerInitrd
	}
	if value.KernelArgs == "" {
		value.KernelArgs = config.DefaultFirecrackerKernelArgs
	}
	if value.KVMDevice == "" {
		value.KVMDevice = config.DefaultKVMDevice
	}
	if value.DefaultVCPUCount == 0 {
		value.DefaultVCPUCount = config.DefaultFirecrackerVCPUs
	}
	if value.DefaultMemoryMiB == 0 {
		value.DefaultMemoryMiB = config.DefaultFirecrackerMemoryMiB
	}
	if value.DefaultOverlaySizeBytes == 0 {
		value.DefaultOverlaySizeBytes = config.DefaultFirecrackerOverlayBytes
	}
	if value.CheckpointMode == "" {
		value.CheckpointMode = firecrackerCheckpointModeFull
	}
	if value.VirtioFSDPath == "" {
		value.VirtioFSDPath = config.DefaultFirecrackerVirtioFSD
	}
}

func validateFirecrackerWritablePolicy(value config.FirecrackerConfig) error {
	switch value.WritableIOEngine {
	case "Sync", "Async", "SyncDirect", "AsyncDirect":
	default:
		return fmt.Errorf("unsupported firecracker writable_io_engine %q: want Sync, Async, SyncDirect, or AsyncDirect", value.WritableIOEngine)
	}
	switch value.WritableCacheType {
	case "Unsafe", "Writeback":
	default:
		return fmt.Errorf("unsupported firecracker writable_cache_type %q: want Unsafe or Writeback", value.WritableCacheType)
	}
	return nil
}

func validateFirecrackerCheckpointMode(mode string) error {
	switch mode {
	// "" is the unset value: applyFirecrackerDefaults normalizes it to
	// full before validation runs, but accepting it here keeps the check
	// order-independent for direct callers.
	case "", firecrackerCheckpointModeFull, firecrackerCheckpointModeIncremental:
		return nil
	default:
		return fmt.Errorf(
			"invalid firecracker checkpoint_mode %q: want %q or %q",
			mode, firecrackerCheckpointModeFull, firecrackerCheckpointModeIncremental,
		)
	}
}

func firecrackerConfigPath(path string) string {
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return resolved
	}
	return path
}

func validateFirecrackerRegularFile(path, description string, executable bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s %s: %w", description, path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s %s is not a regular file", description, path)
	}
	if executable && info.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("%s %s is not executable", description, path)
	}
	return nil
}

func validateFirecrackerKVM(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("Firecracker KVM device %s: %w", path, err)
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return fmt.Errorf("Firecracker KVM path %s is not a character device", path)
	}
	device, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open Firecracker KVM device %s: %w", path, err)
	}
	return device.Close()
}

func (handler *Handler) Start(
	ctx context.Context,
	startConfig runtimecore.StartConfig,
) (retErr error) {
	unlock, err := handler.recovery.Acquire(ctx, startConfig.ID)
	if err != nil {
		return err
	}
	defer unlock()
	err = handler.startOnce(ctx, startConfig, handler.sealedHelper != "" && len(handler.daxImages) > 0)
	if retryableDAXFailure(err) && ctx.Err() == nil {
		logrus.WithError(err).Warn("read-only pmem unavailable; retrying new VM with block root")
		return handler.startOnce(ctx, startConfig, false)
	}
	return err
}

func (handler *Handler) startOnce(ctx context.Context, startConfig runtimecore.StartConfig, allowDAX bool) (retErr error) {
	if startConfig.DisableCgroup || startConfig.CgroupPath == "" {
		return errors.New("Firecracker requires a managed cgroup")
	}
	if startConfig.EnableKVM {
		return errors.New("Firecracker does not expose nested KVM to the guest")
	}
	if startConfig.SpecUpdates != nil {
		return errors.New("Firecracker does not support host device-provider OCI updates")
	}
	if startConfig.Network == nil {
		return errors.New("Firecracker requires a cached TAP network")
	}
	handler.mu.RLock()
	_, alreadyRunning := handler.instances[startConfig.ID]
	handler.mu.RUnlock()
	if alreadyRunning {
		return fmt.Errorf("Firecracker sandbox %s already exists", startConfig.ID)
	}

	bundlePath, spec, err := handler.ociLoader.GenerateOci(runtimecore.OciLoadOptions{
		SandboxID:  startConfig.ID,
		Config:     startConfig,
		CgroupPath: startConfig.CgroupPath,
	})
	if err != nil {
		return fmt.Errorf("generate Firecracker OCI metadata: %w", err)
	}
	plan, err := prepareFirecrackerStorage(spec, startConfig, handler.virtioFSEnabled)
	if err != nil {
		return err
	}
	var daxFile *os.File
	if allowDAX && plan.rootDrive.Path != "" && len(plan.virtioFSExports) == 0 {
		file, contract, err := openWarmDAXRoot(plan.rootDrive.Path, handler.daxImages)
		if err == nil {
			daxFile = file
			defer file.Close()
			plan.useDAX(contract)
		}
	}
	storageDir, err := createFirecrackerStorageDirectory(
		handler.storageRoot,
		startConfig.ID,
	)
	if err != nil {
		return err
	}
	keepStorage := false
	defer func() {
		if !keepStorage {
			retErr = errors.Join(
				retErr,
				cleanupFirecrackerOverlay(handler.storageRoot, startConfig.ID),
			)
		}
	}()
	overlaySize := startConfig.WritableLayerLimitBytes
	if overlaySize == 0 {
		overlaySize = handler.defaultDisk
	}
	overlayPath, err := createFirecrackerOverlay(
		handler.storageRoot,
		startConfig.ID,
		overlaySize,
	)
	if err != nil {
		return err
	}

	stateDir := filepath.Join(bundlePath, firecrackerArtifactsDir)
	if err := os.Mkdir(stateDir, 0700); err != nil {
		return fmt.Errorf("create Firecracker state directory: %w", err)
	}
	overlayLink := filepath.Join(stateDir, firecrackerCheckpointOverlayName)
	if err := os.Symlink(overlayPath, overlayLink); err != nil {
		return fmt.Errorf(
			"link Firecracker writable layer into runtime directory: %w",
			err,
		)
	}
	runtimeDir := handler.runtimeDirectory(startConfig.ID)
	runtimeCreated := false
	keepRuntimeArtifacts := false
	defer func() {
		if keepRuntimeArtifacts {
			return
		}
		retErr = errors.Join(retErr, os.RemoveAll(stateDir))
		if runtimeCreated {
			retErr = errors.Join(
				retErr,
				handler.cleanupRuntimeDirectory(startConfig.ID, filepath.Join(
					runtimeDir, firecrackerAPISocket,
				)),
			)
		}
	}()
	if err := os.Mkdir(runtimeDir, 0700); err != nil {
		return fmt.Errorf(
			"create Firecracker socket directory %s: %w", runtimeDir, err,
		)
	}
	runtimeCreated = true
	apiPath := filepath.Join(runtimeDir, firecrackerAPISocket)
	vsockPath := filepath.Join(runtimeDir, firecrackerVsock)
	virtioFSSocketPath := filepath.Join(runtimeDir, firecrackerVirtioFSSocket)
	if len(apiPath) >= 100 || len(vsockPath) >= 100 ||
		len(virtioFSSocketPath) >= 100 {
		return fmt.Errorf("Firecracker Unix socket path is too long under %s", runtimeDir)
	}
	if err := removeFirecrackerSocket(apiPath); err != nil {
		return err
	}
	if err := removeFirecrackerSocket(vsockPath); err != nil {
		return err
	}
	var virtioFSState *firecrackerVirtioFSState
	var virtioFSProcess *firecrackerVirtioFSProcess
	virtioFSOwned := false
	if len(plan.virtioFSExports) > 0 {
		virtioFSState = &firecrackerVirtioFSState{
			SocketPath: virtioFSSocketPath,
			SharedDir:  filepath.Join(storageDir, firecrackerVirtioFSSharedDir),
		}
		if err := prepareFirecrackerVirtioFSShared(
			virtioFSState.SharedDir,
			plan.virtioFSExports,
		); err != nil {
			return err
		}
		defer func() {
			if virtioFSOwned {
				return
			}
			retErr = errors.Join(
				retErr,
				cleanupFirecrackerVirtioFS(virtioFSState, handler.virtiofsdPath),
			)
			if virtioFSProcess != nil {
				_ = virtioFSProcess.wait()
			}
		}()
	}

	stdout, err := openFirecrackerOutput(startConfig.Stdout)
	if err != nil {
		return err
	}
	defer stdout.Close()
	stderr, err := openFirecrackerOutput(startConfig.Stderr)
	if err != nil {
		return err
	}
	defer stderr.Close()
	if virtioFSState != nil {
		virtioFSState, virtioFSProcess, err = startFirecrackerVirtioFS(
			ctx,
			handler.virtiofsdPath,
			virtioFSState.SharedDir,
			virtioFSState.SocketPath,
			plan.configure.VirtioFSWritable,
			stdout,
			stderr,
		)
		if err != nil {
			return err
		}
		if err := attachFirecrackerVirtioFSProcessGroup(
			startConfig.CgroupPath,
			virtioFSState.PID,
		); err != nil {
			return fmt.Errorf("attach virtiofsd to cgroup: %w", err)
		}
	}

	command := exec.Command(
		handler.binary,
		"--api-sock", apiPath,
		"--id", startConfig.ID,
	)
	if daxFile != nil {
		command.ExtraFiles = []*os.File{daxFile}
	}
	command.Env = sealedVMMEnv(false)
	command.Dir = stateDir
	command.Stdout = stdout
	command.Stderr = stderr
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start Firecracker VMM: %w", err)
	}
	instance := &firecrackerInstance{
		state: firecrackerPersistedState{
			DAXRoot:     plan.daxRoot,
			ID:          startConfig.ID,
			PID:         command.Process.Pid,
			BundlePath:  bundlePath,
			APIPath:     apiPath,
			VsockPath:   vsockPath,
			OverlayPath: overlayPath,
			VirtioFS:    virtioFSState,
			CreatedAt:   time.Now().Format(time.RFC3339Nano),
		},
		done:    make(chan struct{}),
		vmmExit: make(chan error, 1),
	}
	handler.mu.Lock()
	handler.instances[startConfig.ID] = instance
	handler.mu.Unlock()
	go handler.waitCommand(instance, command)
	if virtioFSProcess != nil {
		virtioFSOwned = true
		go handler.waitVirtioFS(instance, virtioFSProcess)
	}

	startSucceeded := false
	defer func() {
		if startSucceeded {
			return
		}
		instance.markDeleting()
		retErr = errors.Join(retErr, handler.stopInstance(instance))
		handler.mu.Lock()
		delete(handler.instances, startConfig.ID)
		handler.mu.Unlock()
	}()

	if err := attachFirecrackerProcess(startConfig.CgroupPath, command.Process.Pid); err != nil {
		return fmt.Errorf("attach Firecracker to cgroup: %w", err)
	}
	if err := handler.persistInstance(instance); err != nil {
		return err
	}

	tBootStart := time.Now()
	bootCtx, cancel := context.WithTimeout(ctx, firecrackerAgentTimeout)
	defer cancel()
	bootCtx, stopWatching := firecrackerStartupContext(bootCtx, instance.vmmExit)
	defer stopWatching()
	api := newFirecrackerAPI(apiPath)
	if err := api.waitReady(bootCtx); err != nil {
		return err
	}
	tAPIReady := time.Now()
	vcpus, memoryMiB, err := handler.machineSize(startConfig.Resources)
	if err != nil {
		return err
	}
	instance.setMemoryMiB(memoryMiB)
	instance.setVcpus(vcpus)
	drives := make([]firecrackerDrive, 0, 2+len(plan.mountDrives))
	if plan.rootDrive.Path != "" {
		drives = append(drives, plan.rootDrive)
	}
	drives = append(drives,
		firecrackerDrive{
			ID:        "overlay",
			IOEngine:  handler.writableIOEngine,
			CacheType: handler.writableCacheType,
			Path:      firecrackerCheckpointOverlayName,
			ReadOnly:  false,
		},
	)
	drives = append(drives, plan.mountDrives...)
	if err := configureFirecrackerVM(
		bootCtx,
		api,
		handler.kernelPath,
		handler.initrdPath,
		handler.kernelArgs,
		vcpus,
		memoryMiB,
		startConfig.Network.Interface.Name,
		startConfig.Network.GuestHardwareAddr().String(),
		vsockPath,
		virtioFSSocketPathIfConfigured(virtioFSState),
		drives,
	); err != nil {
		return err
	}
	tConfigured := time.Now()
	if err := waitForFirecrackerAgent(bootCtx, vsockPath); err != nil {
		// On a boot failure, preserve the guest serial console and
		// per-phase timing so the failure can be diagnosed from the
		// daemon log alone. The stdout/stderr files are still open and
		// will be closed (and potentially overwritten by the next VM)
		// after this handler returns, so this is the only chance to
		// capture what the guest kernel printed before the failure.
		logFirecrackerBootFailure(
			startConfig.ID, err,
			tBootStart, tAPIReady, tConfigured,
			stdout, stderr,
			command.Process.Pid,
		)
		return err
	}
	tAgentReady := time.Now()
	if err := requestFirecrackerAgent(
		bootCtx,
		vsockPath,
		firecrackerproto.MessageConfigure,
		plan.configure,
	); err != nil {
		if daxFile != nil && (strings.Contains(err.Error(), "EROFS DAX root unavailable") || strings.Contains(err.Error(), `unsupported root filesystem "erofs-dax"`)) {
			return fmt.Errorf("%w: %v", errDAXUnavailable, err)
		}
		return fmt.Errorf("configure Firecracker guest: %w", err)
	}
	tGuestConfigured := time.Now()
	instance.markConfigured()
	if err := handler.persistInstance(instance); err != nil {
		return err
	}
	go handler.waitGuest(instance)
	if err := runtimecommon.WriteSandboxRuntimeMarker(bundlePath, handler.runtimeName); err != nil {
		return fmt.Errorf("persist Firecracker runtime marker: %w", err)
	}
	startSucceeded = true
	keepStorage = true
	keepRuntimeArtifacts = true
	logrus.Infof(
		"firecracker: started sandbox %s pid=%d vcpus=%d memory=%dMiB "+
			"phases: api_ready=%s vm_config=%s agent_boot=%s agent_configure=%s total=%s",
		startConfig.ID,
		command.Process.Pid,
		vcpus,
		memoryMiB,
		tAPIReady.Sub(tBootStart).Round(time.Millisecond),
		tConfigured.Sub(tAPIReady).Round(time.Millisecond),
		tAgentReady.Sub(tConfigured).Round(time.Millisecond),
		tGuestConfigured.Sub(tAgentReady).Round(time.Millisecond),
		time.Since(tBootStart).Round(time.Millisecond),
	)
	return nil
}

// logFirecrackerBootFailure captures diagnostic evidence when a guest agent
// health check fails: the per-phase timing breakdown and the tail of the
// guest serial console. The stdout/stderr files are still open for writing
// by the VMM process; the read uses ReadAt on a /proc/self/fd clone so the
// VMM's file offset is never changed and no blocking can occur on non-
// regular outputs (FIFOs are rejected by the stat check before open).
func logFirecrackerBootFailure(
	sandboxID string,
	bootErr error,
	tStart, tAPIReady, tConfigured time.Time,
	stdout, stderr *os.File,
	vmmPid int,
) {
	logrus.Errorf(
		"firecracker: boot failed for %s (pid=%d): %v — "+
			"phases: api_ready=%s vm_config=%s agent_wait=%s (total budget %s)",
		sandboxID, vmmPid, bootErr,
		tAPIReady.Sub(tStart).Round(time.Millisecond),
		tConfigured.Sub(tAPIReady).Round(time.Millisecond),
		time.Since(tConfigured).Round(time.Millisecond),
		firecrackerAgentTimeout,
	)
	// Check whether the VMM is still alive; a crashed process produces a
	// different diagnosis than a slow guest boot.
	if syscall.Kill(vmmPid, 0) != nil {
		logrus.Errorf(
			"firecracker: VMM pid=%d for %s is no longer running at boot failure",
			vmmPid, sandboxID,
		)
	}
	for _, output := range []struct {
		label string
		file  *os.File
	}{
		{"stdout", stdout},
		{"stderr", stderr},
	} {
		tail := readTailFromWriter(output.file, 4096)
		if len(tail) == 0 {
			continue
		}
		logrus.Errorf(
			"firecracker: guest %s tail for %s (last %d bytes):\n%s",
			output.label, sandboxID, len(tail), string(tail),
		)
	}
}

// readTailFromWriter reads at most n bytes from the tail of a write-mode
// regular file, without changing the writer's offset or blocking on
// non-regular files (FIFOs, character devices). It opens a read-only clone
// via /proc/self/fd and uses ReadAt. Returns nil for empty, non-regular,
// or unreadable outputs — a diagnostic gap, not a failure.
func readTailFromWriter(writer *os.File, n int64) []byte {
	if writer == nil || n <= 0 {
		return nil
	}
	// Stat the writer's fd directly: a FIFO would block on open, so it
	// must be rejected before the /proc/self/fd open below.
	info, err := writer.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil
	}
	// Open a read-only clone of the same file description.
	path := fmt.Sprintf("/proc/self/fd/%d", writer.Fd())
	reader, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer reader.Close()
	size := info.Size()
	if size > n {
		size = n
	}
	buf := make([]byte, size)
	read, err := reader.ReadAt(buf, info.Size()-size)
	if err != nil && err != io.EOF && read == 0 {
		return nil
	}
	return buf[:read]
}

func openFirecrackerOutput(path string) (*os.File, error) {
	if path == "" {
		return os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
}

func (handler *Handler) machineSize(
	resources interface {
		GetCpuQuota() int64
		GetCpuPeriod() uint64
		GetCpuShares() uint64
		GetMemoryLimitInBytes() int64
	},
) (uint32, uint32, error) {
	vcpus := uint64(handler.defaultVCPUs)
	memoryMiB := uint64(handler.defaultMem)
	if resources != nil {
		switch {
		case resources.GetCpuQuota() > 0 && resources.GetCpuPeriod() > 0:
			quota := uint64(resources.GetCpuQuota())
			vcpus = (quota-1)/resources.GetCpuPeriod() + 1
		case resources.GetCpuShares() > 0:
			vcpus = (resources.GetCpuShares()-1)/1024 + 1
		}
		if resources.GetMemoryLimitInBytes() > 0 {
			const mebibyte = uint64(1024 * 1024)
			memoryBytes := uint64(resources.GetMemoryLimitInBytes())
			memoryMiB = (memoryBytes-1)/mebibyte + 1
		}
	}
	if vcpus == 0 || vcpus > uint64(firecrackerMaxVCPUs) {
		return 0, 0, fmt.Errorf(
			"Firecracker vCPU count %d is outside 1..%d",
			vcpus,
			firecrackerMaxVCPUs,
		)
	}
	if memoryMiB < uint64(firecrackerMinMemoryMiB) {
		return 0, 0, fmt.Errorf(
			"Firecracker requires at least %d MiB of memory, got %d MiB",
			firecrackerMinMemoryMiB,
			memoryMiB,
		)
	}
	if memoryMiB > uint64(^uint32(0)) {
		return 0, 0, fmt.Errorf(
			"Firecracker memory size %d MiB exceeds the API limit",
			memoryMiB,
		)
	}
	return uint32(vcpus), uint32(memoryMiB), nil
}

func (handler *Handler) Delete(ctx context.Context, sandboxID string) error {
	unlock, err := handler.recovery.Acquire(ctx, sandboxID)
	if err != nil {
		return err
	}
	defer unlock()
	instance, err := handler.lookupInstanceLocked(sandboxID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			handler.recovery.Forget(sandboxID)
			return nil
		}
		return err
	}
	instance.operationMu.Lock()
	defer instance.operationMu.Unlock()
	state := instance.snapshot()
	if running, _ := state.vmm(handler.binary).running(); running {
		shutdownCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx),
			500*time.Millisecond,
		)
		err := requestFirecrackerAgent(
			shutdownCtx,
			state.VsockPath,
			firecrackerproto.MessageShutdown,
			nil,
		)
		cancel()
		if err != nil {
			logrus.Debugf("firecracker: guest shutdown %s: %v", sandboxID, err)
		}
	}
	started := time.Now()
	if err := handler.stopVMM(ctx, instance, handler.shutdownGracePeriod); err != nil {
		return err
	}
	logrus.WithFields(logrus.Fields{"sandbox_id": sandboxID, "grace_ms": handler.shutdownGracePeriod.Milliseconds(), "elapsed_us": time.Since(started).Microseconds()}).Info("firecracker delete VMM stopped")
	instance.markDeleting()
	if err := cleanupFirecrackerVirtioFS(state.VirtioFS, handler.virtiofsdPath); err != nil {
		return err
	}
	if state.Sealed {
		if err := handler.cleanSealedScratch(filepath.Dir(state.OverlayPath)); err != nil {
			return err
		}
	}
	// Both external directories can be cleaned independently. A retry,
	// including after restart, still needs the validated instance record.
	if err := errors.Join(
		handler.cleanupRuntimeDirectory(sandboxID, state.APIPath),
		cleanupFirecrackerOverlay(handler.storageRoot, sandboxID),
	); err != nil {
		return err
	}
	if err := removeFirecrackerArtifacts(state.BundlePath); err != nil {
		return fmt.Errorf("remove Firecracker artifacts for %s: %w", sandboxID, err)
	}
	handler.mu.Lock()
	delete(handler.instances, sandboxID)
	handler.mu.Unlock()
	handler.recovery.Forget(sandboxID)
	return nil
}

// Keep the existing record outside the recursive removal. A restored bundle
// may contain checkpoint files, any one of which can fail to unlink after
// RemoveAll has already unlinked state.json.
func removeFirecrackerArtifacts(bundle string) error {
	root, err := os.OpenRoot(bundle)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	statePath := filepath.Join(firecrackerArtifactsDir, firecrackerStateFilename)
	if err := root.Rename(statePath, firecrackerDeletingState); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := root.RemoveAll(firecrackerArtifactsDir); err != nil {
		return err
	}
	if err := root.Remove(firecrackerDeletingState); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (handler *Handler) runtimeDirectory(sandboxID string) string {
	return firecrackerproto.HostRuntimeDirectory(
		handler.runtimeRoot,
		sandboxID,
	)
}

func (handler *Handler) cleanupRuntimeDirectory(
	sandboxID,
	apiPath string,
) error {
	expected := handler.runtimeDirectory(sandboxID)
	if filepath.Clean(filepath.Dir(apiPath)) != filepath.Clean(expected) {
		return fmt.Errorf(
			"refuse to remove inconsistent Firecracker socket directory %s for %s",
			filepath.Dir(apiPath),
			sandboxID,
		)
	}
	if err := os.RemoveAll(expected); err != nil {
		return fmt.Errorf(
			"remove Firecracker socket directory %s: %w",
			expected,
			err,
		)
	}
	return nil
}

func (handler *Handler) List(ctx context.Context) ([]*runtimecore.State, error) {
	result, err := handler.recoverInstances(ctx)
	if err != nil {
		return nil, err
	}
	handler.mu.RLock()
	result = slices.DeleteFunc(result, func(state *runtimecore.State) bool { return handler.instances[state.ID] != nil })
	instances := make([]*firecrackerInstance, 0, len(handler.instances))
	for _, instance := range handler.instances {
		instances = append(instances, instance)
	}
	handler.mu.RUnlock()
	for _, instance := range instances {
		state := instance.snapshot()
		status := runtimecore.SandboxStatusRunning
		if state.Exited {
			status = runtimecore.SandboxStatusExited
		} else {
			running, err := state.vmm(handler.binary).running()
			if err != nil {
				result = append(result, runtimecore.UnknownState(state.ID, err))
				continue
			}
			if !running {
				status = runtimecore.SandboxStatusExited
			}
		}
		result = append(result, &runtimecore.State{
			ID:             state.ID,
			InitProcessPid: state.PID,
			Status:         status,
			Created:        state.CreatedAt,
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func (handler *Handler) Wait(
	ctx context.Context,
	sandboxID string,
) (runtimecore.Exit, error) {
	instance, err := handler.lookupInstance(ctx, sandboxID)
	if err != nil {
		return runtimecore.Exit{}, err
	}
	select {
	case <-instance.done:
		return instance.result(), nil
	case <-ctx.Done():
		return runtimecore.Exit{}, ctx.Err()
	}
}

func (handler *Handler) lookupInstance(ctx context.Context, sandboxID string) (*firecrackerInstance, error) {
	unlock, err := handler.recovery.Acquire(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	return handler.lookupInstanceLocked(sandboxID)
}

// The ID lock covers recovery's side effects, including starting guest and VMM
// observers. List, Wait, Checkpoint and Delete must all see the same instance.
func (handler *Handler) lookupInstanceLocked(sandboxID string) (*firecrackerInstance, error) {
	handler.mu.RLock()
	instance := handler.instances[sandboxID]
	handler.mu.RUnlock()
	if instance != nil {
		return instance, nil
	}
	bundlePath, err := util.JoinWithinRoot(handler.sandboxRoot, sandboxID)
	if err != nil {
		return nil, err
	}
	owner, err := runtimecommon.ReadSandboxRuntimeMarker(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("read Firecracker runtime marker: %w", err)
	}
	// Only hardware Firecracker may adopt a legacy bundle without a marker.
	if owner != handler.runtimeName && !(owner == "" && handler.runtimeName == config.RuntimeNameFirecracker) {
		return nil, fmt.Errorf("sandbox %s belongs to runtime %q: %w", sandboxID, owner, os.ErrNotExist)
	}
	state, err := readFirecrackerState(filepath.Join(bundlePath, firecrackerArtifactsDir, firecrackerStateFilename))
	if errors.Is(err, os.ErrNotExist) {
		socket := filepath.Join(handler.runtimeDirectory(sandboxID), firecrackerAPISocket)
		if _, statErr := os.Stat(socket); statErr == nil {
			return nil, fmt.Errorf("Firecracker API socket exists but the state file is missing for %s", sandboxID)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, statErr
		}
		// The external directories were already removed before staging this
		// record. It cannot establish ownership of a newly appeared socket.
		pending, pendingErr := readFirecrackerState(filepath.Join(bundlePath, firecrackerDeletingState))
		if !errors.Is(pendingErr, os.ErrNotExist) {
			state, err = pending, pendingErr
		}
	}
	if err != nil {
		return nil, err
	}
	if err := handler.validatePersistedState(sandboxID, bundlePath, state); err != nil {
		return nil, err
	}
	instance, err = handler.recoverState(state)
	if err != nil {
		return nil, err
	}
	handler.mu.Lock()
	handler.instances[sandboxID] = instance
	handler.mu.Unlock()
	return instance, nil
}

func (handler *Handler) waitCommand(
	instance *firecrackerInstance,
	command *exec.Cmd,
) {
	err := command.Wait()
	if instance.vmmExit != nil {
		exitErr := fmt.Errorf("Firecracker VMM exited during startup (exit code %d)", firecrackerHostExitCode(err))
		if err != nil {
			exitErr = fmt.Errorf("%w: %w", exitErr, err)
		}
		// Notify startup before virtio-fs cleanup or guest-exit arbitration.
		instance.vmmExit <- exitErr
	}
	state := instance.snapshot()
	if cleanupErr := instance.withActiveArtifacts(func() error {
		return cleanupFirecrackerVirtioFS(state.VirtioFS, handler.virtiofsdPath)
	}); cleanupErr != nil {
		logrus.Warnf("firecracker: virtio-fs cleanup pending for stopped sandbox %s: %v", state.ID, cleanupErr)
	}
	select {
	case <-instance.done:
		return
	case <-time.After(250 * time.Millisecond):
	}
	exit := runtimecore.Exit{ExitedAt: time.Now(), ExitCode: firecrackerHostExitCode(err), Source: runtimecore.ExitFromRuntimeStop}
	if instance.finish(exit) {
		if persistErr := handler.persistInstance(instance); persistErr != nil {
			logrus.Warnf("firecracker: persist exit state: %v", persistErr)
		}
	}
}

func (handler *Handler) waitVirtioFS(
	instance *firecrackerInstance,
	process *firecrackerVirtioFSProcess,
) {
	err := process.wait()
	select {
	case <-instance.done:
		return
	default:
	}
	state := instance.snapshot()
	logrus.Errorf(
		"firecracker: virtiofsd for sandbox %s exited unexpectedly: %v",
		state.ID,
		err,
	)
	if err := state.vmm(handler.binary).waitForExit(context.Background(), syscall.SIGKILL, time.Second); err != nil {
		logrus.Warnf("firecracker: stop sandbox %s after virtiofsd exit: %v", state.ID, err)
	}
}

func (handler *Handler) waitGuest(
	instance *firecrackerInstance,
) {
	state := instance.snapshot()
	connection, err := firecrackerproto.DialAgent(
		state.VsockPath,
		5*time.Second,
	)
	if err != nil {
		logrus.Warnf("firecracker: wait guest %s: %v", state.ID, err)
		return
	}
	defer connection.Close()
	if err := firecrackerproto.WriteMessage(
		connection,
		firecrackerproto.MessageWait,
		nil,
	); err != nil {
		logrus.Warnf("firecracker: request guest wait %s: %v", state.ID, err)
		return
	}
	exitCode, err := firecrackerproto.ReadWaitResponse(connection)
	if err != nil {
		logrus.Warnf("firecracker: read guest exit %s: %v", state.ID, err)
		return
	}
	if !instance.finish(runtimecore.Exit{
		ExitedAt: time.Now(),
		ExitCode: exitCode,
		Source:   runtimecore.ExitFromProcess,
	}) {
		return
	}
	if err := handler.persistInstance(instance); err != nil {
		logrus.Warnf("firecracker: persist guest exit state: %v", err)
		return
	}
	// The agent remains guest PID 1 after the sandbox command exits. Stop the
	// VMM once its exit status is durable so it cannot retain guest resources.
	handler.stopAfterExit(instance)
}

func (handler *Handler) stopAfterExit(instance *firecrackerInstance) {
	if err := instance.withActiveArtifacts(func() error { return handler.stopInstance(instance) }); err != nil {
		logrus.Warnf("firecracker: stop exited sandbox %s: %v", instance.snapshot().ID, err)
	}
}

func (handler *Handler) stopVMM(ctx context.Context, instance *firecrackerInstance, grace time.Duration) error {
	state := instance.snapshot()
	vmm := state.vmm(handler.binary)
	if running, err := vmm.running(); err == nil && !running {
		instance.finish(runtimecore.Exit{ExitedAt: time.Now(), ExitCode: state.ExitCode, Source: runtimecore.ExitFromRuntimeStop})
		return nil
	}
	return vmm.stop(ctx, grace)
}

func (handler *Handler) stopInstance(instance *firecrackerInstance) error {
	if err := handler.stopVMM(context.Background(), instance, 0); err != nil {
		return err
	}
	return cleanupFirecrackerVirtioFS(instance.snapshot().VirtioFS, handler.virtiofsdPath)
}

func firecrackerHostExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitError *exec.ExitError
	if errors.As(err, &exitError) {
		if status, ok := exitError.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() {
				return 128 + int(status.Signal())
			}
			return status.ExitStatus()
		}
	}
	return 255
}

func (handler *Handler) persistInstance(
	instance *firecrackerInstance,
) error {
	return instance.withActiveArtifacts(func() error {
		return writeFirecrackerState(instance.snapshot())
	})
}

func writeFirecrackerState(state firecrackerPersistedState) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(
		state.BundlePath,
		firecrackerArtifactsDir,
		firecrackerStateFilename,
	)
	if err := util.AtomicWriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("persist Firecracker state %s: %w", path, err)
	}
	return nil
}

func readFirecrackerState(path string) (firecrackerPersistedState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return firecrackerPersistedState{}, err
	}
	var state firecrackerPersistedState
	if err := json.Unmarshal(data, &state); err != nil {
		return firecrackerPersistedState{}, fmt.Errorf("decode %s: %w", path, err)
	}
	return state, nil
}

func (handler *Handler) validatePersistedState(
	sandboxID,
	bundlePath string,
	state firecrackerPersistedState,
) error {
	if state.ID != sandboxID {
		return fmt.Errorf(
			"Firecracker state ID %q does not match sandbox %q",
			state.ID,
			sandboxID,
		)
	}
	runtimeDirectory := handler.runtimeDirectory(sandboxID)
	storageDirectory, err := util.JoinWithinRoot(handler.storageRoot, sandboxID)
	if err != nil {
		return err
	}
	expected := map[string][2]string{
		"bundle": {
			filepath.Clean(state.BundlePath),
			filepath.Clean(bundlePath),
		},
		"API socket": {
			filepath.Clean(state.APIPath),
			filepath.Join(runtimeDirectory, firecrackerAPISocket),
		},
		"vsock": {
			filepath.Clean(state.VsockPath),
			filepath.Join(runtimeDirectory, firecrackerVsock),
		},
		"overlay": {
			filepath.Clean(state.OverlayPath),
			filepath.Join(storageDirectory, "overlay.ext4"),
		},
	}
	if state.VirtioFS != nil {
		expected["virtio-fs socket"] = [2]string{
			filepath.Clean(state.VirtioFS.SocketPath),
			filepath.Join(runtimeDirectory, firecrackerVirtioFSSocket),
		}
		expected["virtio-fs shared directory"] = [2]string{
			filepath.Clean(state.VirtioFS.SharedDir),
			filepath.Join(storageDirectory, firecrackerVirtioFSSharedDir),
		}
		if state.VirtioFS.PID <= 1 {
			return errors.New("Firecracker state has an invalid virtiofsd PID")
		}
	}
	for description, paths := range expected {
		if paths[0] != paths[1] {
			return fmt.Errorf(
				"Firecracker state %s path %q does not match %q",
				description,
				paths[0],
				paths[1],
			)
		}
	}
	return nil
}

func (handler *Handler) recoverInstances(ctx context.Context) ([]*runtimecore.State, error) {
	return handler.recovery.Retry(ctx, handler.sandboxRoot, func(id string) error {
		if !config.IsValidSandboxID(id) {
			return nil
		}
		_, err := handler.lookupInstanceLocked(id)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	})
}

func (handler *Handler) recoverState(
	state firecrackerPersistedState,
) (*firecrackerInstance, error) {
	instance := &firecrackerInstance{state: state, done: make(chan struct{})}
	if state.Exited {
		exitTime, _ := time.Parse(time.RFC3339Nano, state.ExitedAt)
		if exitTime.IsZero() {
			exitTime = time.Now()
		}
		source := state.ExitSource
		if source == "" {
			// Historical VMM and guest exits used the same record format.
			source = runtimecore.ExitFromUnknown
		}
		instance.finish(runtimecore.Exit{ExitedAt: exitTime, ExitCode: state.ExitCode, Source: source})
		go handler.stopAfterExit(instance)
		return instance, nil
	}
	vmm := state.vmm(handler.binary)
	running, err := vmm.running()
	if err != nil {
		return nil, err
	}
	if !running {
		if err := cleanupFirecrackerVirtioFS(state.VirtioFS, handler.virtiofsdPath); err != nil {
			logrus.Warnf("firecracker: clean orphaned virtio-fs for %s: %v", state.ID, err)
		}
		exitTime, _ := time.Parse(time.RFC3339Nano, state.ExitedAt)
		if exitTime.IsZero() {
			exitTime = time.Now()
		}
		instance.finish(runtimecore.Exit{ExitedAt: exitTime, ExitCode: 255, Source: runtimecore.ExitFromRuntimeStop})
		return instance, nil
	}
	ready := state.Configured
	if ready && state.VirtioFS != nil {
		ready, err = state.VirtioFS.process(handler.virtiofsdPath).running()
		if err != nil {
			return nil, err
		}
	}
	if !ready {
		logrus.Warnf("firecracker: terminate incomplete sandbox %s pid=%d", state.ID, state.PID)
		if err := vmm.waitForExit(context.Background(), syscall.SIGKILL, time.Second); err != nil {
			return nil, err
		}
		if err := cleanupFirecrackerVirtioFS(state.VirtioFS, handler.virtiofsdPath); err != nil {
			logrus.Warnf("firecracker: clean incomplete virtio-fs for %s: %v", state.ID, err)
		}
		instance.finish(runtimecore.Exit{ExitedAt: time.Now(), ExitCode: 255, Source: runtimecore.ExitFromRuntimeStop})
		if err := handler.persistInstance(instance); err != nil {
			logrus.Warnf("firecracker: persist incomplete state: %v", err)
		}
		return instance, nil
	}
	// A daemon restart cannot know which generation the surviving VMM's
	// dirty-page ledger is armed against: a checkpoint may have completed in
	// the VMM (re-arming the window) without sandboxd persisting the new
	// base. Never trust a pre-restart incremental lineage — drop the base on
	// the recovered instance itself and force the next checkpoint to Full,
	// which ignores the ledger and safely restarts the chain. Persist the
	// reset so a second restart cannot resurrect the stale base. A sandbox
	// that never checkpointed also pays one Full snapshot here; its ledger
	// is disarmed, so that is only a completeness cost, never a correctness
	// one.
	instance.markBaseMemoryLineageLost()
	if err := handler.persistInstance(instance); err != nil {
		logrus.Warnf(
			"firecracker: persist lineage reset for recovered sandbox %s: %v",
			state.ID, err,
		)
	}
	go handler.waitGuest(instance)
	go handler.monitorRecovered(instance)
	logrus.Infof("firecracker: recovered sandbox %s pid=%d", state.ID, state.PID)
	return instance, nil
}

func (handler *Handler) monitorRecovered(
	instance *firecrackerInstance,
) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		state := instance.snapshot()
		vmm := state.vmm(handler.binary)
		running, err := vmm.running()
		if err != nil {
			continue
		}
		if running {
			if state.VirtioFS != nil {
				alive, err := state.VirtioFS.process(handler.virtiofsdPath).running()
				if err == nil && !alive {
					// Observe the VMM exit on the following poll.
					if err := vmm.waitForExit(context.Background(), syscall.SIGKILL, time.Second); err != nil {
						logrus.Warnf("firecracker: stop sandbox %s after virtiofsd exit: %v", state.ID, err)
					}
				}
			}
			continue
		}
		if instance.finish(runtimecore.Exit{ExitedAt: time.Now(), ExitCode: 255, Source: runtimecore.ExitFromRuntimeStop}) {
			if err := handler.persistInstance(instance); err != nil {
				logrus.Warnf("firecracker: persist recovered exit state: %v", err)
			}
		}
		if err := instance.withActiveArtifacts(func() error {
			return cleanupFirecrackerVirtioFS(state.VirtioFS, handler.virtiofsdPath)
		}); err != nil {
			logrus.Warnf("firecracker: virtio-fs cleanup pending for stopped sandbox %s: %v", state.ID, err)
		}
		return
	}
}

func attachFirecrackerProcess(cgroupPath string, pid int) error {
	if cgroupPath == "" || pid <= 1 {
		return errors.New("invalid Firecracker cgroup attachment")
	}
	switch mode := cgroups.Mode(); mode {
	case cgroups.Unified:
		group, err := cgroup2.Load(
			cgroupPath,
			cgroup2.WithMountpoint("/sys/fs/cgroup"),
		)
		if err != nil {
			return err
		}
		return group.AddProc(uint64(pid))
	case cgroups.Legacy, cgroups.Hybrid:
		group, err := cgroup1.Load(
			cgroup1.StaticPath(cgroupPath),
			cgroup1.WithHiearchy(cgroup1.Default),
		)
		if err != nil {
			return err
		}
		return group.AddProc(uint64(pid))
	default:
		return fmt.Errorf("cgroup mode %d is unavailable", mode)
	}
}

// firecrackerStartupContext stops all readiness/configuration I/O when the
// child exits. Canceling the returned watcher releases it after startup too.
func firecrackerStartupContext(ctx context.Context, exited <-chan error) (context.Context, context.CancelFunc) {
	startupCtx, cancel := context.WithCancelCause(ctx)
	go func() {
		select {
		case err := <-exited:
			cancel(err)
		case <-startupCtx.Done():
		}
	}()
	return startupCtx, func() { cancel(nil) }
}

func waitForFirecrackerAgent(ctx context.Context, vsockPath string) error {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	attempts := 0
	var lastErr error
	for {
		attempts++
		err := requestFirecrackerAgent(
			ctx,
			vsockPath,
			firecrackerproto.MessageHealth,
			nil,
		)
		if err == nil {
			if attempts > 1 {
				logrus.Debugf(
					"firecracker: guest agent ready after %d attempts",
					attempts,
				)
			}
			return nil
		}
		// A deadline may have passed before Done closes. Keep the last
		// connection or protocol failure instead of replacing it with
		// the terminal context error.
		cause := context.Cause(ctx)
		if cause != nil {
			err = cause
		}
		if cause != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return fmt.Errorf("wait for Firecracker guest agent: %w (attempts=%d, last error: %v)", err, attempts, lastErr)
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return fmt.Errorf(
				"wait for Firecracker guest agent: %w (attempts=%d, last error: %v)",
				context.Cause(ctx), attempts, lastErr,
			)
		case <-ticker.C:
		}
	}
}

func requestFirecrackerAgent(
	ctx context.Context,
	vsockPath string,
	messageType firecrackerproto.MessageType,
	value any,
) error {
	return requestFirecrackerAgentWaiting(ctx, vsockPath, messageType, value, time.Second)
}

// requestFirecrackerAgentWaiting is requestFirecrackerAgent with a caller-set
// cap on the dial timeout (used by the checkpoint flush, which may legitimately
// wait out a slow guest sync).
func requestFirecrackerAgentWaiting(
	ctx context.Context,
	vsockPath string,
	messageType firecrackerproto.MessageType,
	value any,
	maxWait time.Duration,
) (resultErr error) {
	defer func() {
		if ctx.Err() != nil {
			resultErr = context.Cause(ctx)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	timeout := maxWait
	if deadline, ok := ctx.Deadline(); ok {
		timeout = time.Until(deadline)
		if timeout <= 0 {
			// The deadline has elapsed but the context's timer may
			// not have fired yet (ctx.Err() returns nil in that
			// race window). Callers — especially the health-check
			// retry loop in waitForFirecrackerAgent — treat a nil
			// return as success, so this must never return nil.
			if err := ctx.Err(); err != nil {
				return err
			}
			return context.DeadlineExceeded
		}
		if timeout > maxWait {
			timeout = maxWait
		}
	}
	connection, err := firecrackerproto.DialAgentContext(ctx, vsockPath, timeout)
	if err != nil {
		return err
	}
	defer connection.Close()
	stopClosing := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stopClosing()
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	if err := firecrackerproto.WriteMessage(connection, messageType, value); err != nil {
		return err
	}
	return firecrackerproto.ReadResponse(connection)
}
