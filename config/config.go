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

//go:build !windows

package config

import (
	"fmt"
	"math"
	"runtime"
	"strings"

	"github.com/inclusionAI/sandboxd/pkg/imagemanager/conversion"
)

const (
	CPULimitModeShares     = "shares"
	CPULimitModeQuota      = "quota"
	DefaultCPUPeriodMicros = uint64(100000)
)

const (
	RunscPlatformSystrap = "systrap"
	RunscPlatformKVM     = "kvm"
)

// Config contains all configurations for sandbox server.
type Config struct {
	// PluginConfig is the config for sandbox plugin.
	PluginConfig `toml:"plugin" json:"plugin"`
	// RootDir is the root directory path for managing sandbox service files
	// (metadata checkpoint etc.)
	RootDir string `json:"rootDir" toml:"rootDir"`
	// StoreDir is the root directory path for storing all necessary metadata.
	StoreDir string `json:"stateDir" toml:"storeDir"`
}

type PluginConfig struct {
	NetworkConfig `toml:"network" json:"network"`

	RuntimeConfig `toml:"runtime" json:"runtime"`

	ResourceConfig `toml:"resource" json:"resource"`

	NodeResourceConfig `toml:"node_resource" json:"nodeResource"`

	XPUConfig `toml:"xpu" json:"xpu"`

	ImageManagerConfig   `toml:"image" json:"image"`
	ManagedRuntimeConfig `toml:"managed_runtime" json:"managedRuntime"`
}

// ManagedRuntimeConfig is deployment-owned. Guests select a profile name only.
type ManagedRuntimeConfig struct {
	ManagedRuntimeRoot     string                           `toml:"root" json:"root"`
	ManagedRuntimeProfiles map[string]ManagedRuntimeProfile `toml:"profiles" json:"profiles"`
}

type ManagedRuntimeProfile struct {
	Image            string `toml:"image" json:"image"`
	BootstrapRoot    string `toml:"bootstrap_root" json:"bootstrapRoot"`
	Registry         string `toml:"registry" json:"registry"`
	RepositoryPrefix string `toml:"repository_prefix" json:"repositoryPrefix"`
	RegistryAuthFile string `toml:"registry_auth_file" json:"registryAuthFile"`
	// SourceRegistryAuthFiles maps exact source Registry authorities to dedicated pull credential files.
	SourceRegistryAuthFiles map[string]string `toml:"source_registry_auth_files" json:"sourceRegistryAuthFiles,omitempty"`
	RegistryInsecure        bool              `toml:"registry_insecure" json:"registryInsecure"`
	BuildkitEndpoint        string            `toml:"buildkit_endpoint" json:"buildkitEndpoint"`
	ProviderURL             string            `toml:"provider_url" json:"providerURL"`
	AllowedTenants          []string          `toml:"allowed_tenants" json:"allowedTenants"`
	WritableMB              int               `toml:"writable_mb" json:"writableMB"`
	MinimumRootMB           int               `toml:"minimum_root_mb" json:"minimumRootMB"`
}

// MinimumStorageMB includes the private image upper and a usable root layer.
// Operators advertise this same floor to the scheduler through node labels.
func (p ManagedRuntimeProfile) MinimumStorageMB() (uint64, error) {
	root := p.MinimumRootMB
	if root == 0 {
		root = 4096
	}
	if p.WritableMB < 1 || root < 1 || uint64(root) > math.MaxUint64/(1<<20) || uint64(p.WritableMB) > math.MaxUint64/(1<<20)-uint64(root) {
		return 0, fmt.Errorf("invalid managed runtime storage geometry")
	}
	return uint64(p.WritableMB) + uint64(root), nil
}

// XPUConfig contains optional vendor accelerator providers.
type XPUConfig struct {
	Ascend AscendConfig `toml:"ascend" json:"ascend"`
}

// AscendConfig enables the external Ascend OCI adapter for runc sandboxes.
type AscendConfig struct {
	Enabled      bool   `toml:"enabled" json:"enabled"`
	Adapter      string `toml:"adapter" json:"adapter"`
	MountProfile string `toml:"mount_profile" json:"mountProfile"`
}

// ImageManagerConfig configures image and mount lifecycle management.
type ImageManagerConfig struct {
	Conversion conversion.Config `toml:"conversion" json:"conversion"`

	// OCIZeroRefTTL controls time-based GC of unreferenced OCI layers and lowerdirs.
	// Empty uses 30m; zero disables TTL GC without disabling disk-pressure GC.
	OCIZeroRefTTL     string `toml:"oci_zero_ref_ttl" json:"ociZeroRefTTL"`
	ManagementSocket  string `toml:"management_socket" json:"managementSocket"`
	ChunkDBSize       string `toml:"chunk_db_size" json:"chunkDbSize"`
	ImageManagerRoot  string `toml:"root" json:"root"`
	DistillFsBin      string `toml:"distill_fs_bin" json:"distillFsBin"`
	OSSTemplate       string `toml:"oss_template" json:"ossTemplate"`
	NydusTemplate     string `toml:"nydus_template" json:"nydusTemplate"`
	NydusSuffix       string `toml:"nydus_suffix" json:"nydusSuffix"`
	OSSAuthsPath      string `toml:"oss_auths_path" json:"ossAuthsPath"`
	RegistryAuthsPath string `toml:"registry_auths_path" json:"registryAuthsPath"`
	CgroupMemoryLimit string `toml:"cgroup_memory_limit" json:"cgroupMemoryLimit"`
}

// NodeResourceConfig configures optional node-resource reporting. Provider
// selects the CPU and memory capacity source; an empty value preserves the
// historical Kubernetes behavior. OnlineCfgPath is required only by the
// online_cgroup provider. SockPath exposes capacity over a Unix socket for an
// external scheduler or resource collector.
type NodeResourceConfig struct {
	Provider      string `toml:"provider" json:"provider"`
	OnlineCfgPath string `toml:"online_cfg_path" json:"onlineCfgPath"`
	SockPath      string `toml:"sock_path" json:"sockPath"`
}

// RuntimeConfig binary path of the runtime
type RuntimeConfig struct {
	RuntimeBinary map[string]string `toml:"runtime_binary" json:"runtimeBinary"`

	// ResolvConfPath supplies managed DNS upstreams and search/options, and is
	// the default resolver file for sandboxes that do not use managed DNS.
	ResolvConfPath string `toml:"resolv_conf_path" json:"resolvConfPath"`
	// DirectResolvConfPath overrides the resolver file only for sandboxes that
	// do not use managed DNS. Empty inherits ResolvConfPath. Existing runtime
	// or explicit resolver mounts take precedence over this default injection.
	DirectResolvConfPath string `toml:"direct_resolv_conf_path" json:"directResolvConfPath"`

	// Runsc configures the gVisor runtime adapter.
	Runsc RunscConfig `toml:"runsc" json:"runsc"`

	// CheckpointSync optionally synchronizes completed checkpoint output.
	CheckpointSync CheckpointSyncConfig `toml:"checkpoint_sync" json:"checkpointSync"`

	// Kata configures the optional Kata Containers runtime adapter. Kata is
	// loaded only when runtime_binary contains a "kata" entry.
	Kata KataConfig `toml:"kata" json:"kata"`

	// Runc configures the optional host-kernel OCI runtime adapter. Runc is
	// loaded only when runtime_binary contains a "runc" entry.
	Runc RuncConfig `toml:"runc" json:"runc"`

	// Firecracker configures the optional microVM runtime adapter. It is loaded
	// only when runtime_binary contains a "firecracker" entry.
	Firecracker FirecrackerConfig `toml:"firecracker" json:"firecracker"`

	// FirecrackerPVM configures the optional Firecracker microVM runtime for
	// the kvm-pvm backend. It shares the FirecrackerConfig structure because
	// the VMM binary and device model are identical; the section exists so a
	// PVM node can pin different guest boot artifacts (PVM guest kernel and
	// initrd) without affecting hardware-KVM nodes. It is loaded only when
	// runtime_binary contains a "firecracker-pvm" entry, and the handler
	// refuses to start unless the kvm-pvm module is behind /dev/kvm.
	FirecrackerPVM FirecrackerConfig `toml:"firecracker_pvm" json:"firecrackerPVM"`

	// BasicSpec is the basic spec file for different runtime type.
	BasicSpec map[string]string `toml:"basic_spec" json:"basicSpec"`

	// ImageLibDir is retained for configuration compatibility and is not used.
	ImageLibDir string `toml:"image_lib_dir" json:"imageLibDir"`

	// FilestoreDir specifies a directory for writable overlay backing files.
	// With no size configured, sandboxd uses it as an ordinary directory.
	FilestoreDir string `toml:"filestore_dir" json:"filestoreDir"`

	// FilestoreDirSize optionally bounds the shared filestore with a loop-backed
	// filesystem. ext4 is used by default; XFS is selected explicitly below.
	FilestoreDirSize string `toml:"filestore_dir_size" json:"filestoreDirSize"`

	// FilestoreOvercommitRatio converts physical filestore capacity into the
	// logical capacity advertised to and enforced for schedulers. It does not
	// change the size of the underlying ext4 or XFS filesystem.
	FilestoreOvercommitRatio float64 `toml:"filestore_overcommit_ratio" json:"filestoreOvercommitRatio"`

	// FilestoreXFSEnabled selects XFS for a bounded filestore.
	FilestoreXFSEnabled bool `toml:"filestore_xfs_enabled" json:"filestoreXFSEnabled"`

	// LoopDeviceDir contains loop-control and loopN device nodes for bounded
	// filestores and read-only EROFS images. The default is /dev; deployments
	// may point it at another mounted device namespace.
	LoopDeviceDir string `toml:"loop_device_dir" json:"loopDeviceDir"`

	// OverlayTmpfsSize specifies the size limit for the gVisor writable overlay
	// (e.g. "256M", "1G"). The name is retained for configuration compatibility.
	// When empty, no size limit is applied.
	OverlayTmpfsSize string `toml:"overlay_tmpfs_size" json:"overlayTmpfsSize"`
}

// RunscConfig contains options passed to the gVisor runsc adapter.
type RunscConfig struct {
	// RestoreConcurrency bounds simultaneous restore Start RPCs, including
	// filesystem preparation. Omitted or zero disables throttling; valid
	// positive values are 1..1024.
	RestoreConcurrency int `toml:"restore_concurrency" json:"restoreConcurrency"`
	// Platform selects gVisor's syscall interception platform.
	Platform string `toml:"platform" json:"platform"`
	// ExtraArgs supplies operator-owned runsc flags. Nil preserves --net-raw;
	// an explicitly empty list disables that default.
	ExtraArgs []string `toml:"extra_args" json:"extraArgs"`
	// CheckpointMode selects full (default), reflink, or incremental root filestore publication.
	CheckpointMode string `toml:"checkpoint_mode" json:"checkpointMode"`
	// CheckpointRWRoot and CheckpointRORoot optionally pair the publication
	// and independent read-only views of one incremental checkpoint tree.
	CheckpointRWRoot string `toml:"checkpoint_rw_root" json:"checkpointRWRoot"`
	CheckpointRORoot string `toml:"checkpoint_ro_root" json:"checkpointRORoot"`
	// CheckpointDirectIO uses direct I/O for uncompressed checkpoint pages.
	CheckpointDirectIO bool `toml:"checkpoint_direct_io" json:"checkpointDirectIO"`
	// BackgroundRestore lets runsc load remaining memory pages after restore
	// returns. False preserves synchronous loading.
	BackgroundRestore bool `toml:"background_restore" json:"backgroundRestore"`
	// LazyDemandOnly disables eager background page prefetching during restore
	// so cold memory pages are only faulted on demand. Implies BackgroundRestore.
	LazyDemandOnly bool `toml:"lazy_demand_only" json:"lazyDemandOnly"`
	// RestoreMapUnit bounds asynchronous restore mappings in bytes. Zero
	// leaves runsc's demand or prefetch default unchanged.
	RestoreMapUnit uint64 `toml:"restore_map_unit" json:"restoreMapUnit"`
	// ExcludeCommittedZeroPages passes --exclude-committed-zero-pages to runsc
	// checkpoint to omit committed all-zero pages from pages.img.
	ExcludeCommittedZeroPages bool `toml:"exclude_committed_zero_pages" json:"excludeCommittedZeroPages"`
	// CASPoolDir is the absolute shared directory storing tenant-scoped immutable
	// CAS page packs (under tenants/<tenant_hash>/packs/).
	CASPoolDir string `toml:"cas_pool_dir" json:"casPoolDir"`
	// MemoryDirtyTracking captures changed application pages for incremental checkpoints.
	MemoryDirtyTracking bool `toml:"memory_dirty_tracking" json:"memoryDirtyTracking"`
	// MemoryCASMode selects off (default) or tenant_cas for 4 KiB page-level
	// deduplication into CASPoolDir.
	MemoryCASMode string `toml:"memory_cas_mode" json:"memoryCASMode"`
	// MemoryCASCompression selects lz4 (default) or none for CAS page packs.
	MemoryCASCompression string `toml:"memory_cas_compression" json:"memoryCASCompression"`
	// MaxPacksPerSnapshot bounds how many immutable packs a single snapshot may
	// reference before compacting older low-utilization packs (default 16).
	MaxPacksPerSnapshot int `toml:"max_packs_per_snapshot" json:"maxPacksPerSnapshot"`
	// FilestoreFormat selects complete (default, composed filestore-0) or
	// cas-indexed (immutable tenant CAS extent packs under rwfs_packs/ + filestore_index.bin,
	// eliminating JuiceFS chunk compaction write amplification).
	FilestoreFormat string `toml:"filestore_format" json:"filestoreFormat"`
}

// CheckpointSyncConfig controls the final filesystem persistence barrier.
type CheckpointSyncConfig struct {
	// SyncOutput fsyncs regular files and directories before acknowledging a
	// completed checkpoint. False preserves the existing page-cache contract.
	SyncOutput bool `toml:"sync_output" json:"syncOutput"`
}

// KataConfig contains the host paths and storage settings used by Kata.
type KataConfig struct {
	ConfigPath   string `toml:"config_path" json:"configPath"`
	KVMDevice    string `toml:"kvm_device" json:"kvmDevice"`
	DANConfigDir string `toml:"dan_config_dir" json:"danConfigDir"`
	LoggerBinary string `toml:"logger_binary" json:"loggerBinary"`
}

// RuncConfig contains host paths owned by the runc adapter.
type RuncConfig struct {
	StateRoot  string `toml:"state_root" json:"stateRoot"`
	ShimBinary string `toml:"shim_binary" json:"shimBinary"`
	KVMDevice  string `toml:"kvm_device" json:"kvmDevice"`
}

// FirecrackerConfig contains immutable guest boot artifacts and VM defaults.
type FirecrackerConfig struct {
	// ShutdownGracePeriodMillis controls the wait after requesting guest
	// shutdown, before escalating to host signals. Zero preserves 2000ms;
	// explicit positive values are 1..10000ms.
	ShutdownGracePeriodMillis int `toml:"shutdown_grace_period_ms" json:"shutdownGracePeriodMs"`
	// SealedCheckpointHelper and SealedCheckpointScratch enable sealed disk generations
	// on restore with the matching runtime helper and a private shared directory.
	SealedCheckpointHelper  string `toml:"sealed_checkpoint_helper" json:"sealedCheckpointHelper"`
	SealedCheckpointScratch string `toml:"sealed_checkpoint_scratch" json:"sealedCheckpointScratch"`
	// SealedCheckpointReadonlyScratch is the same scratch directory on a read-only mount.
	SealedCheckpointReadonlyScratch string `toml:"sealed_checkpoint_readonly_scratch" json:"sealedCheckpointReadonlyScratch"`

	// WritableIOEngine selects Sync, Async, SyncDirect, or AsyncDirect for
	// the private ext4 disk. Direct engines require a compatible VMM.
	// The host must provide STATX_DIOALIGN for direct engines and io_uring
	// for async engines. Unsupported hosts must explicitly select a supported
	// engine; there is no automatic buffered fallback.
	// Empty selects AsyncDirect. WritableCacheType defaults to Writeback.
	WritableIOEngine        string `toml:"writable_io_engine" json:"writableIOEngine"`
	WritableCacheType       string `toml:"writable_cache_type" json:"writableCacheType"`
	KernelImagePath         string `toml:"kernel_image_path" json:"kernelImagePath"`
	InitrdPath              string `toml:"initrd_path" json:"initrdPath"`
	KernelArgs              string `toml:"kernel_args" json:"kernelArgs"`
	KVMDevice               string `toml:"kvm_device" json:"kvmDevice"`
	DefaultVCPUCount        uint32 `toml:"default_vcpu_count" json:"defaultVCPUCount"`
	DefaultMemoryMiB        uint32 `toml:"default_memory_mib" json:"defaultMemoryMiB"`
	DefaultOverlaySizeBytes uint64 `toml:"default_overlay_size_bytes" json:"defaultOverlaySizeBytes"`
	// ShrinkBeforeCheckpoint asks the guest agent to drop its page caches
	// right before the checkpoint pause. Measured net-negative for read-hot
	// workloads (dropped caches are re-materialized by block DMA and re-dirty
	// the next window: snapshot phase 23-72ms without vs 130-143ms with on a
	// continuous 512MiB re-read loop), and only helps long parks of
	// cold-cache sandboxes. Default false.
	ShrinkBeforeCheckpoint bool `toml:"shrink_before_checkpoint" json:"shrinkBeforeCheckpoint"`
	// CheckpointMode selects the checkpoint algorithm Firecracker uses.
	// "full" (the default, and the meaning of an unset value) writes every
	// generation as a Full snapshot. "incremental" enables the three-tier
	// chain against a VMM that supports Incremental and SoftDirty snapshots.
	CheckpointMode string `toml:"checkpoint_mode" json:"checkpointMode"`
	// VirtioFSEnabled allows directory-backed root filesystems and read-only
	// directory mounts to be exported through one sandbox-scoped virtiofsd.
	// It requires the migration-capable Firecracker build and guest kernel.
	VirtioFSEnabled bool `toml:"virtiofs_enabled" json:"virtiofsEnabled"`
	// VirtioFSDPath selects the upstream virtiofsd executable. The runtime
	// requires vhost-user DEVICE_STATE and LOG_SHMFD support.
	VirtioFSDPath string `toml:"virtiofsd_path" json:"virtiofsdPath"`
}

// FirecrackerRestoreAuto scales private file restores independently while
// keeping other restores in the checkpoint pool.
const FirecrackerRestoreAuto = -1
const FirecrackerRestoreLegacy = "legacy"
const FirecrackerRestorePrivateFile = "private_file"

type ResourceConfig struct {
	// FirecrackerCheckpointConcurrency bounds checkpoints and any restores
	// sharing their pool. Zero keeps one permit.
	FirecrackerCheckpointConcurrency int `toml:"firecracker_checkpoint_concurrency" json:"firecrackerCheckpointConcurrency"`
	// Omission or zero shares the checkpoint pool. Values 1..1024 bound all
	// restores independently. -1 takes min(GOMAXPROCS,128) at first use,
	// with a checkpoint permit also required for conservative restores.
	FirecrackerRestoreConcurrency int `toml:"firecracker_restore_concurrency" json:"firecrackerRestoreConcurrency"`
	// Legacy (default) reserves max(512 MiB, 1.5 times the host limit).
	// private_file opts eligible v2 File mappings into the 32 MiB estimate
	// independently of concurrency. Operators must budget resident working sets.
	FirecrackerRestoreMemoryMode string `toml:"firecracker_restore_memory_mode" json:"firecrackerRestoreMemoryMode"`

	MaxInstanceNum int `toml:"max_instance_num" json:"maxInstanceNum"`
	// FirecrackerCheckpointMemoryMaxBytes optionally caps native snapshot
	// cgroup charges on cgroup v2. Zero retains an existing scoped limit or
	// preserves the historical shared group when no scoped group exists.
	FirecrackerCheckpointMemoryMaxBytes int64 `toml:"firecracker_checkpoint_memory_max_bytes" json:"firecrackerCheckpointMemoryMaxBytes"`

	// MemoryLimit optionally budgets and caps the sandbox parent on cgroup v2.
	MemoryLimit MemoryLimitConfig `toml:"memory_limit" json:"memoryLimit"`

	// CPULimitMode controls how requested CPU millicores are enforced. Shares
	// preserves the historical relative-weight behavior, while quota applies a
	// CFS bandwidth limit that runtimes can use to size their CPU topology.
	CPULimitMode string `toml:"cpu_limit_mode" json:"cpuLimitMode"`

	// DisableCgroup enables an experimental/debug compatibility mode that
	// prevents sandboxd and its runtimes from writing cgroups. Sandboxes
	// inherit sandboxd's current cgroup, and per-sandbox resource limits are
	// accepted for API compatibility but are not enforced. Only runsc is
	// available in this mode.
	DisableCgroup bool `toml:"disable_cgroup" json:"disableCgroup"`

	// CgroupRootName is the path of cgroup. Default is sandbox.
	CgroupRootName string `toml:"cgroup_root_name" json:"cgroupRootName"`
	// CgroupCacheSize limits idle children. Zero disables the manager.
	CgroupCacheSize int `toml:"cgroup_cache_size" json:"cgroupCacheSize"`
	// Zero selects automatic creation concurrency. A nil prewarm target
	// inherits the effective cache size. Refilling is opt-in.
	CgroupCreateConcurrency  int  `toml:"cgroup_create_concurrency" json:"cgroupCreateConcurrency"`
	CgroupPrewarmSize        *int `toml:"cgroup_prewarm_size" json:"cgroupPrewarmSize,omitempty"`
	CgroupRefillLowWatermark int  `toml:"cgroup_refill_low_watermark" json:"cgroupRefillLowWatermark"`
	// PidsMax bounds host tasks (processes and threads), including runtime
	// helpers, in each sandbox cgroup. It is not a guest process count.
	// Zero leaves the kernel default of unlimited processes unchanged.
	PidsMax int64 `toml:"pids_max" json:"pidsMax"`
	// InterfaceCacheSize sets the CPU-capped idle target. Zero disables the service pool.
	InterfaceCacheSize          int  `toml:"interface_cache_size" json:"interfaceCacheSize"`
	InterfaceCreateConcurrency  int  `toml:"interface_create_concurrency" json:"interfaceCreateConcurrency"`
	InterfacePrewarmSize        *int `toml:"interface_prewarm_size" json:"interfacePrewarmSize,omitempty"`
	InterfaceRefillLowWatermark int  `toml:"interface_refill_low_watermark" json:"interfaceRefillLowWatermark"`
}

type InterfacePoolOptions struct {
	CPUHigh, High, Prewarm, Low, Workers int
}

// InterfacePool preserves an explicit prewarm target even above the CPU cap.
func (r ResourceConfig) InterfacePool(limit, cpuHigh int) (InterfacePoolOptions, error) {
	o := InterfacePoolOptions{CPUHigh: cpuHigh, High: cpuHigh, Prewarm: cpuHigh, Low: r.InterfaceRefillLowWatermark, Workers: r.InterfaceCreateConcurrency}
	if p := r.InterfacePrewarmSize; p != nil {
		if *p < 0 || *p > limit {
			return o, fmt.Errorf("interface_prewarm_size must be in 0..%d", limit)
		}
		o.Prewarm = *p
		o.High = max(o.High, *p)
	}
	if r.InterfaceCacheSize <= 0 && (o.Prewarm > 0 || o.Low > 0 || o.Workers > 0) {
		return o, fmt.Errorf("interface prewarm, refill and concurrency require positive interface_cache_size")
	}
	if o.Low < 0 || o.Low > o.High {
		return o, fmt.Errorf("interface_refill_low_watermark must be in 0..%d", o.High)
	}
	if o.Workers < 0 || o.Workers > 32 {
		return o, fmt.Errorf("interface_create_concurrency must be in 0..32")
	}
	if o.Workers == 0 {
		o.Workers = min(8, runtime.GOMAXPROCS(0))
	}
	o.Workers = min(limit, o.Workers)
	return o, nil
}

// CgroupPool resolves both default and decoded configurations against
// the same admission limit. Preserve nil vs explicit zero across decoding.
func (r ResourceConfig) CgroupPool(limit int, unified bool) (workers, prewarm int, err error) {
	if limit <= 0 {
		return 0, 0, fmt.Errorf("invalid cgroup pool limit %d", limit)
	}
	high := min(limit, max(0, r.CgroupCacheSize))
	workers = r.CgroupCreateConcurrency
	if workers < 0 || workers > 32 {
		return 0, 0, fmt.Errorf("cgroup_create_concurrency must be in 0..32")
	}
	if workers == 0 {
		workers = min(8, max(1, runtime.GOMAXPROCS(0)))
	}
	if !unified {
		workers = 1
	}
	prewarm = high
	if n := r.CgroupPrewarmSize; n != nil {
		if *n < 0 || *n > r.CgroupCacheSize {
			return 0, 0, fmt.Errorf("cgroup_prewarm_size must be between zero and cgroup_cache_size")
		}
		prewarm = min(high, *n)
	}
	if n := r.CgroupRefillLowWatermark; n < 0 || n > high {
		return 0, 0, fmt.Errorf("cgroup_refill_low_watermark must be in 0..%d", high)
	}
	return min(limit, workers), prewarm, nil
}

// MemoryLimitConfig reserves a deployment-selected total outside the sandbox
// parent. TotalReserve is integer bytes or B/KiB/MiB/GiB/TiB; it does not set
// component limits or automatically include the independent distill-fs limit.
type MemoryLimitConfig struct {
	Enabled      bool   `toml:"enabled" json:"enabled"`
	TotalReserve string `toml:"total_reserve" json:"totalReserve"`
}

// UnmarshalTOML rejects removed budget fields instead of silently changing the
// parent limit or scheduling capacity when an old configuration is upgraded.
func (c *MemoryLimitConfig) UnmarshalTOML(value interface{}) error {
	table, ok := value.(map[string]interface{})
	if !ok {
		return fmt.Errorf("memory_limit must be a table")
	}
	decoded := *c
	for key, value := range table {
		switch key {
		case "enabled":
			enabled, ok := value.(bool)
			if !ok {
				return fmt.Errorf("memory_limit.enabled must be a boolean")
			}
			decoded.Enabled = enabled
		case "total_reserve":
			reserve, ok := value.(string)
			if !ok {
				return fmt.Errorf("memory_limit.total_reserve must be a byte-size string")
			}
			decoded.TotalReserve = reserve
		case "system_reserve", "control_reserve", "other_reserve", "safety_buffer", "runtime_headroom":
			return fmt.Errorf("memory_limit.%s was removed; migrate to total_reserve (see doc/node-memory-limit.md)", key)
		default:
			return fmt.Errorf("unknown memory_limit field %q; only enabled and total_reserve are supported", key)
		}
	}
	*c = decoded
	return nil
}

// NormalizeRunscPlatform validates the configured gVisor platform. An empty
// value preserves the historical and upstream default of systrap.
func NormalizeRunscPlatform(value string) (string, error) {
	switch normalized := strings.ToLower(strings.TrimSpace(value)); normalized {
	case "", RunscPlatformSystrap:
		return RunscPlatformSystrap, nil
	case RunscPlatformKVM:
		return RunscPlatformKVM, nil
	default:
		return "", fmt.Errorf(
			"runsc platform must be %q or %q, got %q",
			RunscPlatformSystrap,
			RunscPlatformKVM,
			value,
		)
	}
}

// NormalizeRunscCheckpointMode validates the node-owned checkpoint policy.
func NormalizeRunscCheckpointMode(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", "full":
		return "full", nil
	case "reflink", "incremental":
		return mode, nil
	default:
		return "", fmt.Errorf("runsc checkpoint_mode must be full, reflink, or incremental, got %q", value)
	}
}

// NormalizeRunscMemoryCASMode validates the memory CAS deduplication mode.
func NormalizeRunscMemoryCASMode(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", "off":
		return "off", nil
	case "tenant_cas":
		return mode, nil
	default:
		return "", fmt.Errorf("runsc memory_cas_mode must be off or tenant_cas, got %q", value)
	}
}

// NormalizeRunscMemoryCASCompression validates the CAS pack compression mode.
func NormalizeRunscMemoryCASCompression(value string) (string, error) {
	switch comp := strings.ToLower(strings.TrimSpace(value)); comp {
	case "", "lz4":
		return "lz4", nil
	case "none":
		return comp, nil
	default:
		return "", fmt.Errorf("runsc memory_cas_compression must be lz4 or none, got %q", value)
	}
}

// NormalizeRunscFilestoreFormat validates the RWFS checkpoint publication format.
func NormalizeRunscFilestoreFormat(value string) (string, error) {
	switch format := strings.ToLower(strings.TrimSpace(value)); format {
	case "", "complete":
		return "complete", nil
	case "cas-indexed":
		return format, nil
	default:
		return "", fmt.Errorf("runsc filestore_format must be complete or cas-indexed, got %q", value)
	}
}

// NormalizeCPULimitMode validates the configured CPU control mode. An empty
// value selects quota, the default enforcement mode.
func NormalizeCPULimitMode(value string) (string, error) {
	switch normalized := strings.ToLower(strings.TrimSpace(value)); normalized {
	case "", CPULimitModeQuota:
		return CPULimitModeQuota, nil
	case CPULimitModeShares:
		return CPULimitModeShares, nil
	default:
		return "", fmt.Errorf(
			"cpu_limit_mode must be %q or %q, got %q",
			CPULimitModeShares,
			CPULimitModeQuota,
			value,
		)
	}
}

// ValidateFilestoreOvercommitRatio checks the physical-to-logical storage
// multiplier. The caller supplies the default before decoding configuration so
// an explicitly configured zero is rejected rather than treated as omitted.
func ValidateFilestoreOvercommitRatio(value float64) error {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 1 {
		return fmt.Errorf("filestore_overcommit_ratio must be finite and at least 1.0, got %g", value)
	}
	return nil
}

// NetworkConfig contains network-related configuration for sandboxd.
type NetworkConfig struct {
	IPRange string `toml:"ip_range" json:"ipRange"`

	// NatBackend selects the registered NAT implementation used for SNAT/DNAT
	// rules. Empty defaults to "iptables" for backward compatibility.
	NatBackend string `toml:"nat_backend" json:"natBackend"`

	// EnableLocalDNAT forwards connections made to local addresses in
	// sandboxd's network namespace. It is intended for standalone deployments
	// whose frontend shares that namespace and is disabled by default.
	EnableLocalDNAT bool `toml:"enable_local_dnat" json:"enableLocalDNAT"`

	// BpfnatDevice overrides the IPv4 default-route interface selected by the
	// bpfnat backend. It is useful on hosts with more than one default route.
	BpfnatDevice string `toml:"bpfnat_device" json:"bpfnatDevice"`

	// EnableNetworkACL enables per-sandbox packet ACLs and the managed DNS
	// proxy. It is disabled by default so existing nodes keep their current
	// networking and resolver behavior.
	EnableNetworkACL bool `toml:"enable_network_acl" json:"enableNetworkACL"`

	// DNSProxyConcurrencyLimit bounds DNS requests and TCP connections handled
	// concurrently across all sandboxes. Zero selects the safe default.
	DNSProxyConcurrencyLimit int `toml:"dns_proxy_concurrency_limit" json:"dnsProxyConcurrencyLimit"`

	// DNSProxyPerSandboxConcurrencyLimit bounds one sandbox's share of the DNS
	// proxy. Zero selects the safe default.
	DNSProxyPerSandboxConcurrencyLimit int `toml:"dns_proxy_per_sandbox_concurrency_limit" json:"dnsProxyPerSandboxConcurrencyLimit"`
}

// DefaultConfig returns the programmatic default sandboxd configuration.
func DefaultConfig() Config {
	return Config{
		PluginConfig: PluginConfig{
			NetworkConfig: NetworkConfig{
				NatBackend:                         "iptables",
				IPRange:                            DefaultIPRange,
				DNSProxyConcurrencyLimit:           256,
				DNSProxyPerSandboxConcurrencyLimit: 16,
			},
			RuntimeConfig: RuntimeConfig{
				RuntimeBinary: map[string]string{
					RuntimeNameRunsc: DefaultRunscBinary,
				},
				ResolvConfPath: "/etc/resolv.conf",
				BasicSpec: map[string]string{
					RuntimeNameRunsc: "/home/akernel/images/config.json",
				},
				Runsc: RunscConfig{
					Platform: DefaultRunscPlatform,
				},
				Runc: RuncConfig{
					StateRoot:  DefaultRuncStateRoot,
					ShimBinary: DefaultRuncShimBinary,
					KVMDevice:  DefaultKVMDevice,
				},
				Firecracker: FirecrackerConfig{
					KernelImagePath:         DefaultFirecrackerKernel,
					InitrdPath:              DefaultFirecrackerInitrd,
					KernelArgs:              DefaultFirecrackerKernelArgs,
					KVMDevice:               DefaultKVMDevice,
					DefaultVCPUCount:        DefaultFirecrackerVCPUs,
					DefaultMemoryMiB:        DefaultFirecrackerMemoryMiB,
					DefaultOverlaySizeBytes: DefaultFirecrackerOverlayBytes,
					VirtioFSDPath:           DefaultFirecrackerVirtioFSD,
				},
				ImageLibDir:              DefaultImageLibDir,
				FilestoreDir:             DefaultFilestoreDir,
				FilestoreOvercommitRatio: DefaultFilestoreOvercommitRatio,
				LoopDeviceDir:            DefaultLoopDeviceDir,
			},
			ResourceConfig: ResourceConfig{
				FirecrackerRestoreMemoryMode: FirecrackerRestoreLegacy,
				MaxInstanceNum:               DefaultMaxSandboxNum,
				CPULimitMode:                 CPULimitModeQuota,
				CgroupRootName:               DefaultCgroupRoot,
				CgroupCacheSize:              DefaultMaxSandboxNum,
				InterfaceCacheSize:           DefaultMaxSandboxNum,
			},
		},
		RootDir:  DefaultSandboxRootDir,
		StoreDir: DefaultStoreDir,
	}
}
