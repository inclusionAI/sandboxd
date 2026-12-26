# CI Checks

For gVisor pin updates, follow the GitHub CI process under Runtime Artifact Pins. For other changes, run the relevant checks before completing the change.

```sh
make check-fmt
make vet
make test
```

For protobuf changes, also run:

```sh
make check-protos
```

For changes under `bpf/bpfnat` or `pkg/networkmanager/bpfnat`, also run:

```sh
make check-bpf
make bpfnat-test
```

`make bpfnat-test` runs privileged dataplane, map, garbage-collection,
restart, and lifecycle tests in an isolated container network namespace and
bpffs mount. The default GitHub CI workflow runs it in the network dataplane
job.

When changing bpfnat behavior, extend the regular unit tests for pure parsing
and policy logic and add or update the tagged integration tests for
kernel-visible behavior and relevant boundary cases.

# Markdown and GitHub Text Formatting

Do not hard-wrap prose in Markdown documentation, GitHub pull request bodies, release descriptions, issue comments, or pull request review comments. Keep each paragraph and list item on a single logical line and let the renderer handle visual wrapping. Preserve line breaks that carry Markdown meaning, such as paragraph boundaries, lists, tables, blockquotes, and code blocks.

Git commit message bodies are the exception and should remain wrapped at approximately 72 characters as required by the repository commit rules.

# Runtime Artifact Pins

`third_party/runtime-versions.env` is the single source of truth for runtime
artifacts used by sandboxd E2E and packaged by AKernel. Keep each release,
download URL, and checksum synchronized. Do not duplicate runtime versions in
CI workflow environment variables or Dockerfiles.

gVisor is installed from the complete architecture-specific `gvisor-amd64.tar.bz2` or `gvisor-arm64.tar.bz2` release archive. Its SHA-512 pin covers the archive, not the individual runsc binary. Use `third_party/install-gvisor.sh` to validate and install runsc, the containerd shim and all `gvisor-bin/` sidecars together, preserving the adjacent directory layout. Do not mix sidecars from different releases or fall back to downloading them at runtime. The manifest also pins runc for both architectures; consumers must select the artifact matching their target architecture.

The local `RUNSC_BINARY=... make e2e` path also requires the complete adjacent installation. Keep its staging helper, Dockerfile and Docker context allowlist synchronized with the release bundle layout; validate missing helpers before compiling or invoking Docker.

The AKernel gVisor release is a temporary compatibility build based on an upstream release tag. It carries direct-TAP compatibility fixes, the KVM address-width fix for hosts without LA57, and Docker bridge checkpoint/restore support. When updating gVisor, check which fixes upstream already includes and remove downstream patches that are no longer required. Docker bridge support does not imply support for every Docker networking mode; retain the upstream Docker-in-gVisor constraints.

Build a gVisor candidate through the gated workflow in `akernel-dev/gvisor`. Once the candidate checks pass, promote that exact candidate without rebuilding it. Verify the published AMD64 and ARM64 archives against the candidate SHA-512 digests, then update the release, URLs, checksums, and candidate provenance in `third_party/runtime-versions.env`.

Open the sandboxd PR directly and use GitHub CI for formatting, vet, unit tests, and the full Runtime E2E matrix. Check the results before merging. AKernel CI runs standalone E2E on the PR that updates the sandboxd submodule. Do not repeat either full suite locally or on a test host for routine gVisor pin updates. Use targeted tests when investigating a failure or verifying behavior outside CI coverage.

The default AKernel Firecracker release is a checksum-pinned runtime bundle from `akernel-dev/firecracker` that packages its fork-built VMM. The independent PVM bundle also packages its fork-built VMM. Both bundles include the tested guest kernel, resolved configuration, licenses, checksums, and provenance. Build and test an expiring candidate with sandboxd and AKernel, then promote those exact bytes without rebuilding them. Only after promotion should this repository update the bundle release, URL, and SHA-256 pin. The sandboxd-built `firecracker-agent` initrd deliberately remains outside that bundle so its guest protocol always matches the consuming sandboxd revision.

The opt-in `firecracker-pvm` profile uses paired OOT `kvm.ko`/`kvm-pvm.ko` modules built against an unchanged distribution host kernel. The host-only `pvm-6.12-host-oot` source and its target-version compatibility changes are distinct from the pinned PVM guest source. VMX/SVM need not be exposed to the host/L1; other PVM CPU features, `nokaslr pti=off`, disabled FRED and the module-loading policy still apply. Keep backend probing and same-backend/TSC-frequency restore gates intact. See `doc/runtime.md` and the AKernel deployment companion for module preparation; never replace a live test server's host kernel or KVM modules to run the PVM suite.

PVM runtime changes target `inclusionAI/sandboxd:main`; the AKernel consumer targets `inclusionAI/AKernel:develop`. Fork feature branches provide isolated qualification before upstream review. The AKernel host profile owns the OSPKE-fixed OOT source pin; a guest update does not replace that fix. The companion Firecracker fork pins a strict-TSC guest candidate; the default release manifest still selects ordinary KVM, while existing PVM bundles built from older guest source remain limited to the same-host/L1-boot restore boundary. Keep backend/frequency/software-digest and kernel-argument gates when qualifying that candidate. The independent PVM descriptor `third_party/firecracker-pvm.json` supports either a locked Actions candidate or its promoted public release, without changing ordinary KVM pins. Release downloads retain the same archive/provenance checks and need no token or live Actions artifact. Only switch to the published release URL after exact-byte qualification and promotion. The independent `pvm-e2e.yml` workflow uses a maintainer dispatch and an unprivileged allowed-ref resolver before assigning an ephemeral L1 runner. Its caller selects AKernel's single versioned `deploy/pvm/host-profile.json`; the L1 marker is an ownership proof, not the authority for source/target pins. Require the checksum-bound module build receipt and complete pair before loading modules; cleanup may use the explicit boundary-only mode. The workflow runs the locked PVM bundle; the ordinary hardware-KVM matrix remains unchanged. The L1 owner marker, bounded resources, private Docker socket and actual PVM MSR/TSC probes are mandatory; never install the OOT pair on a physical runner. See `test/e2e/README.md` for the runner contract. DEBUGCTL remains an optional module-source patch.

For optional manual reproduction of the complete runtime compatibility suite on a nested-KVM host, use the following command.

```sh
make e2e-runtime-suite
```

The suite builds the project binaries once, assembles targeted runtime images, and tests runsc with systrap, runsc with KVM, runsc filestore reflinks, Kata, Firecracker, and runc. CI passes those binaries to eight independent matrix jobs. Both runsc platforms run the shared writable host-mount C/R regression. The separate runsc-reflink job uses Ubuntu 24.04 and an XFS fixture to test immutable filestore artifacts and independent restored targets. The Firecracker virtio-fs job runs it with EROFS and directory roots, using the manifest-pinned virtiofsd source; the full and incremental non-virtio-fs jobs remain separate. Keep the gVisor TAP contract, network ACL cases, and AKernel's shared manifest consumer in sync when changing this path.

# Checkpoint and Restore Contract

When changing the checkpoint/restore API, runtime support, artifact ownership,
compatibility requirements, or failure semantics, update
`doc/checkpoint-restore.md` in the same change so the public design contract
stays synchronized with the implementation.

Native DinD collections use node-local hard-link leases for live attempts and in-flight starts. Serialize checkpoint metadata capture with guest prepares. Keep `extra_images.json` independent of local ownership and restore pinned backends into a new collection before resuming runsc. Retain per-attempt owner identities, the collection flock protocol and ordinary-rootfs reference counting. Reclaim only versioned collections after their last reference disappears, drain operations before unmounting and preserve retryable cleanup failures. Same-Pod recovery requires current records and verified attempt ownership in sandbox metadata. A confirmed Pod replacement may clear sandboxd-managed local DinD subdirectories once no mounts remain, preserving unrelated files in a custom root. Never walk a mounted ROFS to determine ownership or infer that Registry artifacts can be deleted when a local mount is released.

# Firecracker Storage Contract

The Firecracker adapter uses local or image-provider-backed regular EROFS files by default. An operator may enable virtio-fs with `plugin.runtime.firecracker.virtiofs_enabled`; that path accepts directory root filesystems and explicitly `ro` or `rw` host directory mounts through one sandbox-scoped virtiofsd. Root image exports always remain read-only, enforced recursively on host staging mounts with `mount_setattr` (Linux 5.12+). The staging root is read-only and virtiofsd writeback caching remains disabled. OCI and Nydus root filesystems require virtio-fs and are consumed directly from the image manager; never eagerly materialize them as EROFS. OCI image mounts remain unsupported.

Per-sandbox managed storage comprises the private ext4 writable layer, virtio-fs staging and restored live-memory files, and runtime state. Host directory binds remain caller-owned: deleting a sandbox never deletes their contents, and `storage_mb` does not bound them. Writable host mounts support local checkpoint/restore only while the original backing directories and referenced files remain available; their contents are not snapshotted or rolled back. Do not recreate missing files or imply cross-node portability or automatic new log segments. Bounded read-only regular-file injection remains a separate startup-metadata mechanism for files such as `resolv.conf`.

# ChunkDB Capacity Contract

The optional `[plugin.image].chunk_db_size` is node-wide and must reach every distill-fs mount, stats, and GC invocation, including daemon recovery. Sandboxd owns capacity consistency; distill-fs does not coordinate or validate agreement across processes. Empty configuration must omit the new flag for compatibility with older binaries. Existing databases cannot resize; Pod hostname changes clear the image-manager root, while same-Pod service restarts preserve it.

`make distillfs-test` runs real FUSE mount, read, stats, GC, and daemon recovery checks in a private mount namespace. It requires sudo, `/dev/fuse`, and `mkfs.erofs`; `DISTILL_FS_BINARY` selects the production executable (default `output/distill-fs/distill_fs`). The storage CI job downloads and verifies the formal release pinned in `third_party/runtime-versions.env` before running it. Explicitly enabled integration must fail when prerequisites are missing, never silently skip.

Runtime inventory failures are isolated per handler: failed classes leave advertisements and new admission until a successful bounded poll; cleanup and other backends remain available. Preserve that isolation and tracked sandbox state when changing housekeeping or runtime availability. Process readiness continues to cover local reconciliation and core modules.

# Parent Memory Metrics Contract

The configured sandbox parent's live cgroup v2 `memory.current` and finite `memory.max` are exported as `sandbox.parent.memory.current` and `sandbox.parent.memory.max` through the existing OTel pipeline. Keep this read-only observation separate from budget configuration, schedulable capacity, host pressure and individual sandbox usage. Use the configured root and backend mountpoint, preserve paired source identity, and never turn unavailable data into idle zero. See `doc/node-memory-limit.md#parent-memory-metrics` for unsupported/unlimited limits and consumer freshness requirements.
