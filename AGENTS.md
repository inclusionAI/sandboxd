# sandboxd

## Validation

| Change | Checks |
| --- | --- |
| Routine gVisor pin | [Verify both published archives](#gvisor), open the PR and check GitHub CI before merge. |
| Implementation | Run `make check-fmt`, `make vet` and `make test`. |
| Protobuf | Also run `make check-protos`. |
| `bpf/bpfnat` or `pkg/networkmanager/bpfnat` | Also run `make check-bpf` and `make bpfnat-test`. Cover parsing and policy in unit tests and kernel behavior and boundary cases in tagged integration tests. |

For routine gVisor pins, sandboxd CI runs formatting, vet, unit tests and the full runtime matrix. AKernel CI runs standalone E2E on the submodule update PR. Do not repeat either suite locally or on a test host. Use targeted tests for failures or gaps in CI coverage.

To reproduce the runtime suite manually, follow the [E2E commands](test/e2e/README.md#commands) and [host requirements](test/e2e/README.md#host-requirements). The full suite requires KVM. For `runsc-full` and `runsc-incremental`, set `E2E_HOME_FIXTURE_PARENT` to a reflink-enabled XFS directory shared by filestores and checkpoints.

## Runtime releases

Keep versions, URLs and checksums together in `third_party/runtime-versions.env`. Sandboxd E2E and AKernel packaging share this manifest. Do not duplicate pins in CI or Dockerfiles. Select gVisor and runc artifacts for the target architecture.

### gVisor

1. Build the candidate in `akernel-dev/gvisor` with `akernel-candidate.yml`. Once checks pass, promote that run with `akernel-promote.yml` without rebuilding.
2. Verify the published AMD64 and ARM64 archives against the candidate SHA-512 digests. Update the release, both URLs and checksums, candidate run ID and source commit in the manifest.
3. Open the pin update directly against `inclusionAI/sandboxd:main` and check CI. Leave the AKernel submodule update for a separate PR against `inclusionAI/AKernel:develop`.

**Bundle changes.** Use `third_party/install-gvisor.sh` to verify the whole archive and install runsc, its shim and adjacent `gvisor-bin/` helpers together. Never mix releases or fetch helpers at runtime. Keep local staging, the Dockerfile and the context allowlist aligned. Reject incomplete `RUNSC_BINARY` installations before compiling or invoking Docker.

**Upstream rebases in the gVisor fork.** Drop patches already included upstream. Check direct TAP, KVM address width on hosts without LA57, and Docker bridge checkpoint/restore. Retain upstream Docker networking constraints.

### Firecracker and PVM

Qualify each `akernel-dev/firecracker` candidate with sandboxd and AKernel before promoting the exact tested bytes. Verify the archive and provenance before updating the release URL and SHA-256. Keep the `firecracker-agent` initrd built from the consuming sandboxd revision.

Keep hardware KVM pins separate from `third_party/firecracker-pvm.json`. Follow [PVM prerequisites](doc/runtime.md#firecracker-pvm-prerequisites) and [isolated qualification](test/e2e/README.md#independent-pvm-candidate-qualification). AKernel's `deploy/pvm/host-profile.json` owns the host pins. Require a verified module pair and checksum-bound build receipt on an owned, resource-bounded ephemeral L1 with a private Docker socket and MSR/TSC probes. Never install the pair on a physical runner or replace a live server's kernel or KVM modules.

## Runtime contracts

### Checkpoint and restore

Update [the checkpoint contract](doc/checkpoint-restore.md) with any API, runtime support, ownership, compatibility or failure semantics change. Preserve PVM backend, frequency, software digest and kernel argument checks, including the same-host/boot restriction for older guests.

- **DinD capture.** Serialize metadata capture with guest prepares. Keep local ownership out of `extra_images.json`. Restore pinned backends into a new collection before resuming runsc.
- **Ownership.** Preserve per-attempt hard-link leases for live and starting sandboxes, collection flock and ordinary rootfs references. Drain operations before unmounting. Reclaim only versioned collections after the last reference and retain retryable failures. Never infer ownership by walking mounted ROFS or delete registry artifacts on local release.
- **Recovery.** Same-Pod recovery requires current records and verified attempt ownership in sandbox metadata. After confirmed Pod replacement and unmount, only sandboxd-managed DinD subdirectories may be cleared. Preserve unrelated files.

### Firecracker storage

Follow the [storage model](doc/runtime.md#firecracker-storage-model). Default to regular EROFS files. OCI and Nydus roots require virtio-fs directly from the image manager. Keep staging and root exports recursively read-only with `mount_setattr`, disable writeback caching and reject OCI image mounts.

Use one virtiofsd per sandbox for directory roots and explicit `ro` or `rw` host directories. Exclude caller-owned binds from `storage_mb`, sandbox deletion and snapshot rollback. Writable binds require the original directories and files for local restore. Never recreate missing files. Keep bounded read-only metadata injection separate.

### Runtime inventory and readiness

[Isolate failures per handler](doc/runtime.md#runtime-inventory-failures-and-readiness). Stop advertising and admitting a failed class until a bounded poll succeeds. Preserve tracked sandboxes, cleanup and healthy backends. Readiness still covers local reconciliation and core modules.

### ChunkDB

Pass node-wide `[plugin.image].chunk_db_size` consistently to every distill-fs mount, stats and GC call, including recovery. Omit the flag when unset. Existing databases cannot resize. Clear the image-manager root on Pod hostname changes and preserve it across same-Pod restarts.

Explicit `make distillfs-test` runs require sudo, `/dev/fuse`, `mkfs.erofs` and the pinned distill-fs binary. Fail if prerequisites are missing.

### Parent memory metrics

Keep [parent cgroup metrics](doc/node-memory-limit.md#parent-memory-metrics) read-only and separate from budgets, scheduling, host pressure and per-sandbox usage. Read `memory.current` and finite `memory.max` from the same configured cgroup v2 source. Never report unavailable data as zero.

## Writing

Keep each Markdown or GitHub prose paragraph and list item on one logical line. Preserve structural line breaks. Wrap Git commit bodies at about 72 characters.
