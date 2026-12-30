# sandboxd

**sandboxd** is the Linux sandbox lifecycle service used by [AKernel](https://github.com/akernel-dev/akernel). It exposes a small gRPC API, manages sandbox resources, and runs sandboxes with [gVisor](https://github.com/google/gvisor), [Kata Containers](https://github.com/kata-containers/kata-containers), [Firecracker](https://github.com/firecracker-microvm/firecracker), or the optional host-kernel [runc](https://github.com/opencontainers/runc) adapter.

## Responsibilities

- Start, wait for, inspect, measure, and delete sandboxes.
- Prepare local, OCI, Nydus, and S3-backed rootfs and mounts.
- Extract and inject OCI image startup metadata for in-sandbox runtimes.
- Allocate cgroups and pooled TAP or ephemeral veth endpoints, and configure iptables or eBPF for NAT.
- Discover, validate, and lease scheduler-selected accelerator devices.

## Architecture

```text
gRPC service
    |
sandbox lifecycle manager
    ├── sandbox runtime adapter ──> gVisor / Kata / Firecracker / runc
    ├── image manager ────────────> distill-fs / OCI
    └── resource managers ────────> cgroup / TAP or veth / iptables or eBPF
```

## API / CLI

The public protobuf contract is [api/runtime/v1/sandbox-api.proto](api/runtime/v1/sandbox-api.proto).
Runtime isolation, host requirements, and lifecycle differences are summarized
in [doc/runtime.md](doc/runtime.md).
The inherited OCI startup contract is documented in
[doc/image-process.md](doc/image-process.md).

The `sbox` binary is an administrative CLI for managing sandboxes.

`sbox list` shows the runtime creation timestamp in `CREATED` and the elapsed time in `AGE`. For runsc, sandboxd reads creation time from its persisted container metadata because OCI state output does not include it. Unknown timestamps are shown as `-` rather than the Unix epoch; a future timestamp keeps its date but shows `-` for age.

### NVIDIA GPU sandboxes

GPU allocations cannot be combined with [DinD image access](doc/checkpoint-restore.md#on-demand-docker-image-access) on start or restore.

GPU support is experimental. It supports gVisor runsc through nvproxy and
native runc through the NVIDIA OCI prestart hook. The scheduler passes concrete
node-local device IDs through
`StartRequest.xpu_allocations`; sandboxd resolves them to NVIDIA UUIDs and
maintains a local exclusive lease:

```bash
sbox start \
  --runtime runc \
  --rootfs /path/to/directory-rootfs \
  --xpu-allocation gpu:0,2 \
  /bin/sleep 300
```

When `[plugin.node_resource]` is enabled, `/resource` includes the stable XPU
inventory:

```json
{"cpu":32,"mem":68719476736,"xpu":[{"type":"gpu","product_model":"l20","device_ids":[0,1]}]}
```

Kubernetes remains the default CPU and memory provider. A standalone process
can report the effective limits of its own cgroup without Kubernetes access:

```toml
[plugin.node_resource]
provider = "cgroup"
sock_path = "/run/sandboxd/resource.sock"
```

The cgroup provider is read-only and works with both cgroup v1 and v2. It does
not enable controllers or create child cgroups, including when experimental
cgroup-disabled execution is selected.

See [test/e2e/README.md](test/e2e/README.md#gpu-debug-image) for the validated
GPU debug image and manual CUDA test.

## Daemon log rotation

The optional `[logging]` table in [sandboxd.toml](configs/sandboxd.toml) controls the daemon log selected by `--log-file` (default `./sandboxd.log`). Restart sandboxd after changing the file. The log level still comes from `--log-level`. Sandbox stdout and stderr are independent.

By default, sandboxd rotates before a write would exceed 256 MiB (`max_size_mb`), compresses backups with gzip (`compress = true`) and keeps up to 5 backups (`max_backups`) for up to 30 days (`max_age_days`). Omitted fields keep these defaults. Set either retention limit to 0 to disable that limit. With both limits at 0, backups accumulate indefinitely. File size must be positive and retention limits must be non-negative.

## OCI image cache

`[plugin.image].oci_zero_ref_ttl` configures node-wide retention of unreferenced OCI layers and lowerdirs. Omit it for the existing 30-minute TTL, or set it to `"0s"` to retain idle cache until disk-pressure GC needs the space. See [OCI cache retention](doc/oci-cache.md) for configuration and cleanup semantics.

## Network backends

Sandboxd supports two NAT backends:

- `iptables` is the default backend.
- `bpfnat` is an experimental embedded TC eBPF backend for Linux 5.10 or
  newer.

Select the backend with `plugin.network.nat_backend`. See the
[bpfnat implementation notes](bpf/bpfnat/README.md) for its host prerequisites
and build workflow.

Sandboxd owns TAP devices in the host network namespace whose names use its
`tap.<encoded-ip>` format and decode to an address within
`plugin.network.ip_range`. Startup recovery may reattach, reconfigure, and
reuse those devices. Other software must not create TAP devices in this
reserved namespace.

Sandboxd records the Linux boot ID alongside its metadata. A service restart in the same boot preserves active cgroup and TAP leases; missing or replaced active TAP devices still fail startup. When the boot ID changes, only the previous kernel's persisted cgroup and network lease caches are retired. Sandbox metadata, image-manager state, and checkpoint files remain available for normal reconciliation. An unstamped legacy store is adopted without discarding leases because a missing stamp does not prove a host reboot. This allows a worker's Pod to retain its identity across a reboot without treating vanished kernel resources as live; it does not restore sandbox processes or select a checkpoint automatically.

Before accepting RPCs, startup recovery also asks runsc to delete untracked records that explicitly report stopped with no positive process ID. This covers crashes that leave runtime state but no readable sandbox metadata. It uses the runtime's deletion boundary, preserves tracked records and live or ambiguous states, and fails startup on runtime inspection or cleanup errors. Other runtime adapters are unchanged.

Network ACL recovery also checks current runsc state. A tracked instance confirmed stopped without a positive PID no longer needs its old TAP binding restored; its metadata remains available for normal deletion. Persisted Running status alone is insufficient after a reboot. Live, missing, and ambiguous runtime states retain strict endpoint recovery, and an inspection error fails startup.

An optional per-sandbox ACL uses native netfilter and ipset with the `iptables`
backend and TC eBPF with the `bpfnat` backend. Both support prioritized
stateful IPv4 CIDR, domain, protocol, and port rules, fragments, and managed
DNS policies. See
[the network ACL guide](doc/network-acl.md) for its API, host requirements,
limitations, and recovery behavior.

## Build and test

```bash
make
make test
make vet
make networkacl-test
make bpfnat-test
```

The Ascend OCI adapter is an optional external process and is not linked into
the default sandboxd binary. Build or download it from
[openYuanrong-mirror/ascend-oci-adapter](https://github.com/openYuanrong-mirror/ascend-oci-adapter).
Use an adapter build that reports `device_node_id` in schema-1 discovery.
sandboxd requires the discovered node identity to validate the OCI edits;
packaging and checksum pinning remain deployment responsibilities.
The default trusted read-only driver mount profile remains
`configs/ascend/mounts.json`; deployments install it alongside the adapter.
The runc admission whitelist allows Ascend 310P3 (`ascend310p3`) and NVIDIA
Tesla T4 (`tesla-t4`). See [Sandbox runtimes](doc/runtime.md) for model
selection and library-path handling.

`networkacl-test` runs one backend-neutral conformance suite against native
iptables and TC eBPF enforcement in isolated network namespaces. It covers
allow and deny precedence, exact and wildcard peers, peer and sandbox ports,
stateful TCP, UDP, ICMP and related errors, IPv4 fragments, DNS redirection,
policy replacement, restart recovery, and policy removal. `bpfnat-test` adds
backend-specific NAT, map lifecycle, and garbage-collection coverage.

The privileged E2E suite covers runsc, runc, Kata Containers, and
Firecracker. Runsc and runc use the default image; the two VM runtimes are
selected separately with their KVM artifacts:

```bash
RUNSC_BINARY=/usr/local/bin/runsc \
RUNC_BINARY=/usr/local/bin/runc \
make e2e

E2E_RUNTIME=firecracker \
FIRECRACKER_BINARY=/usr/local/bin/firecracker \
FIRECRACKER_KERNEL=/opt/firecracker/vmlinux \
FIRECRACKER_INITRD=/opt/firecracker/initrd.img \
make e2e
```

See [test/e2e/README.md](test/e2e/README.md) for all runtime commands and
coverage, including the complete adjacent gVisor bundle required by `RUNSC_BINARY`. AKernel integration is validated through its all-in-one node image
and standalone deployment.

## Protobuf development

Protobuf generation uses a pinned Docker image defined by the Makefile and `tools/protobuf.Dockerfile`, independent of host-installed protobuf tools:

```bash
make protos
make check-protos
```

Commit the generated Go bindings with the corresponding protobuf change.

## Project layout

```text
api/                 public protobuf API and generated Go code
cmd/sandboxd/        sandboxd daemon
cmd/sbox/            administrative CLI
config/              configuration types and defaults
configs/             AKernel integration configuration templates
internal/server/     gRPC service and daemon orchestration
pkg/runtime/         sandbox runtime abstraction and runtime adapters
pkg/imagemanager/    rootfs and mount integration
pkg/networkmanager/  TAP/veth, iptables, and eBPF network integration
pkg/cgroupmanager/   transparent cgroup v1/v2 integration and cache
pkg/xpumanager/      accelerator discovery, inventory, and local leases
test/e2e/            privileged runtime E2E
tools/               pinned protobuf code-generation image
```

## Known limitations

- Optional aggregate sandbox memory limits and matching scheduler capacity are configured through `[plugin.resource.memory_limit]`; see [node memory limit](doc/node-memory-limit.md).
- Node memory pressure uses host `MemTotal - MemAvailable`; schedulable capacity and per-sandbox cgroup accounting remain separate. See [node memory metrics](doc/node-memory-metrics.md) for metric names, scope, and dashboard denominators.
- Kata Containers and Firecracker require a usable `/dev/kvm`; nodes without KVM continue to support gVisor. Firecracker additionally requires a compatible guest kernel/initrd and the ext4 image tool. Its root filesystem may be an immutable EROFS image or a directory exported through virtio-fs; directory-backed OCI/Nydus roots require `virtiofs_enabled` and a compatible virtiofsd.
- NVIDIA GPU sandboxes require `nvidia-container-cli`, the executable NVIDIA OCI runtime hook, accessible NVIDIA devices and userspace driver libraries. Runsc additionally requires a host driver supported by its pinned nvproxy compatibility gate and a directory/lisafs-backed rootfs. Runc accepts the normal directory or EROFS rootfs through its writable host overlay. Kata, Firecracker, MIG, and fractional GPUs are not supported.
- sandboxd detects the local cgroup mode at startup. Legacy and hybrid hosts use cgroup v1; unified hosts use cgroup v2. The gRPC API and resource-cache behavior are identical in both modes.
- `[plugin.resource].disable_cgroup = true` enables an experimental/debug
  compatibility mode for environments where sandboxd cannot write the
  delegated hierarchy. sandboxd, distill-fs, and runsc then perform no cgroup
  writes; runsc sandboxes inherit the sandboxd process cgroup. Per-sandbox
  CPU, memory, and pids requests are accepted but not enforced, per-sandbox
  Stats returns `FailedPrecondition`, and non-runsc runtimes are not
  advertised. Do not use this mode when per-sandbox resource isolation is
  required.
- To minimize sandbox startup latency, sandboxd caches and reuses physical cgroups across sandbox leases. Cumulative CPU accounting and peak-memory statistics therefore cover the physical cgroup lifetime, and reclaimable charges such as page cache may remain until kernel pressure reclaims them; CPU utilization calculated from sampling deltas and configured resource limits remain correct for the active sandbox.
- The direct OCI registry client currently skips TLS certificate verification and should only be used with trusted registries.

## License

Copyright (c) 2026 Ant Group Corporation.

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE). Third-party Go modules are declared in `go.mod` and retain their respective licenses.
