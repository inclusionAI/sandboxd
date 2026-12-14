# OCI cache retention

Multi-layer OCI root filesystems use a read-only OverlayFS mount. Sandboxd checks the serialized options against the running kernel's legacy `mount(2)` limit of one page minus one byte. Larger lists use the kernel's `fsconfig` `lowerdir+` interface with one path per layer in priority order. The kernel and the sandboxd mountinfo reader must be able to represent the full list. If they cannot, preparation fails with the applicable limit. Sandboxd verifies the mounted layer order before publishing the mount or adopting it on restart.

Single-layer images use read-only bind mounts. Sandboxd verifies the mount's read-only flag before publishing or reusing it, including when recovering a mount interrupted during its initial setup.

If cleanup of an unpublished mount fails, sandboxd retains its transaction and holds its layer references. A later request for that image retries cleanup before allocating another mount. Teardown leaves stacked mount targets and their records in place until the stack is resolved, and removes only empty mount directories. Sandboxd releases the mount record and its layer references together after detaching the mount. If the metadata update fails, teardown can retry while the detached path remains unavailable for reuse.

The sandboxd startup configuration controls the node-wide zero-reference TTL for extracted OCI layers and lowerdir chains:

```toml
[plugin.image]
oci_zero_ref_ttl = "0s"
```

An omitted or empty value keeps the default `30m` TTL. A positive Go duration such as `"2h"` changes the TTL. Zero disables time-based eviction. Negative, malformed, and overflowing durations are rejected during startup before image managers are initialized. The configuration is read at startup; changes require restarting sandboxd.

The TTL starts when the last reference is released. A new reference clears that timestamp; the next transition to zero references starts a new retention interval. Both layers and lowerdir chains use the same configured TTL. Referenced cache entries are protected from TTL and disk-pressure GC.

Background GC checks run every two minutes. With a positive TTL, zero-reference entries become eligible after that interval and are removed by a later check. With `"0s"`, disk-pressure GC remains enabled: at 85% filesystem usage it removes unreferenced entries in least-recently-used order, aiming for 75% usage or until no eligible entries remain. Disk pressure can evict an entry before a positive TTL has elapsed.

This setting does not change checkpoint retention, Nydus or distill-fs cache policies, or persistence when the image-manager root is replaced or deleted. It does not prefetch images or synchronize cache between nodes.

## Nydus format probe

When sandboxd initializes the Registry client from a credentials file or a managed Registry transport policy, it probes the image manifest on a format cache miss before choosing OCI or Nydus. The probe uses the `registry.proxy.url` from the `[plugin.image].nydus_template` file. With an empty Registry proxy address, the probe queries the registry directly. The proxy attempt has a 15-second limit and uses at most half of the caller's remaining time when a deadline is set. If the proxy attempt fails while the caller is still active, sandboxd tries the origin with the caller's context. Both attempts use the configured Registry transport policy.

## Lazy Nydus conversion

For new sandbox roots using a mutable tag, sandboxd probes the source and its `_nydus_v3` sibling before sharing a mount. A missing sibling selects the digest-pinned OCI source immediately after the probe. Only the background worker contacts BuildKit. A later request can select the published Nydus digest while existing sandboxes keep their original mounts. Explicit digests, additional mounts and checkpoint restores bypass conversion submission. New image volumes and checkpoint starts still use the same read-only selection rules. An explicit suffixed tag is pinned to its own digest. Roots and volumes sharing that digest count one physical mount. Repeated identical references in a start use the same selection.

```toml
[plugin.image]
nydus_suffix = "_nydus_v3"
stage_nydus_blobs = false

[plugin.image.conversion]
enabled = true
buildkit_endpoint = "https://buildctl.example.com"
buildkit_token_file = "/etc/sandboxd/buildkit/token"
lease_namespace = "sandboxd-conversions"
```

Submission and full blob staging are independently opt-in. Set the same Lease namespace and BuildKit endpoint on all participating workers. See the [permissions, token mount and Registry configuration](../deploy/nydus-conversion/README.md) before enabling the example. Use a BuildKit Service with task list and detail APIs and routing disabled for `default_mode`. Sandboxd reopens the bearer token file on every HTTP request. BuildKit publishes only the suffixed tag in the original repository.

### Selection and refresh

Sandboxd resolves the mutable source and sibling tags at the origin, even when a Registry proxy is configured. The worker must be able to read the origin. A proxy may still serve downloads by digest. If the origin cannot identify the source, startup fails to avoid selecting a stale cached tag. A custom nonempty sibling suffix also uses digest-pinned selection for new roots and volumes. Only `_nydus_v3` can enable automatic publication. Source resolution has a 30-second limit. The sibling probe takes at most five seconds or half of the remaining start deadline. Only a Registry `MANIFEST_UNKNOWN` for the exact tag or an outdated, marked Nydus sibling permits a conversion. A plain 404, authentication failure, timeout, malformed source label, occupied OCI destination or source with ONBUILD triggers does not authorize a write.

Sandboxd pins the Dockerfile FROM manifest and sets `io.akernel.nydus.source-digest`. When the source moves, the old marked image is skipped and the worker queues a refresh. Before each POST the worker rechecks the source and destination at the origin. A tag can still move during the build. Readers compare the label again on each selection. An externally published sibling without a label requires an immutable source tag to remain reliable. The reader compares the platform metadata of the two images, including OS, architecture and variant. A mismatch selects OCI. Both images missing platform metadata remain compatible. The worker checks the top-level descriptor and the manifest body at selection and immediately before submission. A bootstrap annotation must have the value `true`. OCI artifacts, referrers and malformed image descriptors cannot authorize replacement. It skips automatic conversion when either tag is an OCI index, Docker manifest list or unsupported artifact. An independently published compatible index can still be read. The Registry has no conditional write in this flow, so reserve the suffixed tag for a single publisher during a build.

### Submission and recovery

Each worker has one submitter, 64 queue slots and up to 1,024 recent jobs. A saturated queue leaves submission for a later miss. With `lease_namespace` set, a 60-second Kubernetes Lease coordinates submissions for the destination tag across nodes. Workers hash tags into 4,096 slots, so a collision can delay an unrelated submission. A busy Lease defers work for 90–105 seconds. Before competing again, delayed workers discard requests for obsolete digests. A worker that confirms no conversion is needed before reserving a write can relinquish its own unused claim by resource version. An unreachable API server or denied Lease blocks submission while OCI remains available. Leaving the namespace empty disables cross-node locking.

When Lease coordination is enabled, an annotation stores up to six submission reservations per source digest, destination and recipe in a rolling hour. Workers reserve an attempt using the Lease resource version before each POST. A lost reply consumes a reservation. Workers also share a retry delay for the most recently observed failed task. Registry probes, list lookups and task polls do not debit this budget. Keep worker clocks synchronized and use the same Lease namespace on all workers. Configure explicit Registry authority aliases when VPC and public hostnames address the same instance. Coordination compares registry hostnames in lowercase before resolving aliases and preserves tag case. Alias mapping affects the coordination identity only. Requests continue using the original Registry authority and its credentials.

Before posting, the worker lists retained builds and checks the physical destination. A running build for another digest delays publication to the same tag. An exact match uses a deterministic Dockerfile stage derived from the pinned source, destination and conversion profile. This lets the worker find a task even if its POST response was lost. A streaming decoder requires a complete list of at most 16 MiB. Unknown task state, a truncated or oversized list, and lookup errors defer writes. Use one shared task history. Expired history, service restarts or independent daemon replicas can still allow duplicate work.

Terminal states in the POST response take effect immediately. Pending tasks are checked every 90 seconds. If a known task detail exceeds 64 KiB, the worker consults the bounded task list and requires a unique match by ID, output and recipe before accepting a result. The build timeout is 30 minutes. The worker schedules up to five automatic retries after errors with delays of 30, 60, 120, 240 and 480 seconds. Polling expires after one hour. A later miss can resume the work. A recognized push authorization failure pauses new submissions to that repository for 30 minutes. Other workers can learn about the refusal from the retained task list while it remains available. Correct the BuildKit Registry credentials before retrying. Sandboxd only logs a sanitized reason.

### Protecting reads after startup

The default uses lazy remote reads. For long-running workloads set `stage_nydus_blobs = true` under `[plugin.image]`. Before mounting a derived root, sandboxd checks the RAFS v5 bootstrap against the pinned manifest, reserves disk space with a 10% free-space margin, and verifies every referenced blob by size and SHA-256. Only a complete directory becomes the localfs backend. A malformed RAFS v5 bootstrap on an inactive staged mount is discarded and fetched once by digest. Other hard links keep their original contents. Staging increases cold start time and disk use. Unsupported images, insufficient space, failed downloads or a failed optional mount trigger one OCI attempt within the original start deadline. Explicit Nydus roots have no inferred fallback.

Live sandboxes keep their current filesystem and open handles. New derived requests check the backend again when taking a shared reference. If an explicit lazy digest mount won a race with a staged request, the new derived request falls back to OCI. Cache hits require a live daemon and the expected FUSE mount at the saved path. A same-Pod restart reclaims the actual provider and physical URL from legacy tag records, even if the `_nydus_v3` suffix has since been disabled. The durable filesystem state migrates to the verified physical references. The private management socket returns HTTP 503 for new mount requests until recovery is complete. It does not apply a new staging policy to a running filesystem. The policy protects new staged mounts against remote outages. It cannot recover a failed local disk or switch a live process to a different root. Restart recovery uses the selected digest and saved mount type. After a failed final release, pending cleanup must finish before a cached path can be reused. Cleanup retries must not release a newly acquired mount.

On an inactive staged mount, missing or corrupt blobs can be downloaded again from the pinned image. Verified local files are hard-linked into the replacement directory. The old cache stays in place until the completed directory is exchanged atomically. Linux requires filesystem support for RENAME_EXCHANGE. An active or ambiguous mount, a failed download or an unsupported exchange prevents replacement. Recovery reports failure if the original filesystem of a running sandbox cannot be verified.

To exercise the real RAFS v5 and OCI paths on Linux, use a private mount and network namespace with FUSE, overlayfs, loopback and sufficient free space. Set `DISTILL_FS_BINARY` and `NYDUS_IMAGE_BINARY` to absolute binary paths. The test uses a loopback Registry, disables it before the first file read and separately denies the blob download to verify OCI fallback. It also reopens a legacy tag record for a real lazy FUSE mount with staging enabled and verifies the second owner can still read after the first owner exits.

```sh
testdir=$(mktemp -d)
trap 'rm -rf "$testdir"' EXIT
go test -c -o "$testdir/staging.test" ./internal/server
sudo unshare --mount --net --propagation private env \
  SANDBOXD_RUN_STAGED_NYDUS_INTEGRATION=1 \
  DISTILL_FS_BINARY="$DISTILL_FS_BINARY" NYDUS_IMAGE_BINARY="$NYDUS_IMAGE_BINARY" \
  sh -ec 'ip link set lo up && "$1" -test.run "^TestStagedNydusIntegration$" -test.v' sh "$testdir/staging.test"
```
