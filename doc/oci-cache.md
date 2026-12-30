# OCI cache retention

Multi-layer OCI root filesystems use a read-only OverlayFS mount. Sandboxd checks the serialized options against the running kernel's legacy `mount(2)` limit of one page minus one byte. Larger lists use the kernel's `fsconfig` `lowerdir+` interface with one path per layer in priority order. The kernel and the sandboxd mountinfo reader must be able to represent the full list. If they cannot, preparation fails with the applicable limit. Sandboxd verifies the mounted layer order before publishing the mount or adopting it on restart.

Single-layer images normally use read-only bind mounts. When a layer contains whiteout nodes, Sandboxd adds a shared empty lowerdir so OverlayFS consumes those nodes. An opaque root excludes all earlier layers from the mount while preserving root attribute inheritance. Sandboxd verifies the mount's read-only flag before publishing or reusing it, including when recovering a mount interrupted during its initial setup.

If cleanup of an unpublished mount fails, sandboxd retains its transaction and holds its layer references. A later request for that image retries cleanup before allocating another mount. Teardown leaves stacked mount targets and their records in place until the stack is resolved, and removes only empty mount directories. Sandboxd releases the mount record and its layer references together after detaching the mount. If the metadata update fails, teardown can retry while the detached path remains unavailable for reuse.

## Layer sharing and upgrades

Sandboxd shares each extracted layer across images. OverlayFS requires distinct paths when a layer repeats within an image. The second and later occurrences use separate trees keyed by layer digest and occurrence number. For example, images with layers A/B/A and A/C/A can share the same two instances of A. Sandboxd tries a reflink for each regular file and falls back to copying its contents. Hard links connect names within one tree only.

Sandboxd restores explicit directory entries, including the root, after extracting all children. This preserves ownership, sticky and set-ID bits and modification times independently of archive order. Regular files keep permissions and the sticky bit. Sandboxd continues to clear setuid and setgid on regular files in the host cache.

A file or whiteout can require a parent directory without specifying that directory's attributes. The cache records these implicit directories and opaque boundaries in a checksummed index outside the mounted tree. New reservations validate the index. A missing or damaged index triggers re-extraction only after existing references drain. An implicit directory inherits the nearest visible declaration in the ordered layers. A whiteout or non-directory stops inheritance at that path. An opaque directory hides older children but can inherit its own attributes. Whiteouts affect only earlier layers. When a file or symlink replaces a directory in the same layer, Sandboxd ignores deletion markers beneath that path. A directory recreated alongside its whiteout hides the old children and starts with new attributes regardless of tar order.

When inheritance requires an override, Sandboxd normally adds a small directory-only lowerdir keyed by the ordered layer digests. It contains no image files and does not change the shared layers. At the 500-layer limit or near the legacy mount option byte limit, Sandboxd can instead apply the overrides to a private copy of the top layer. Allow space for that copy on filesystems without reflinks.

The mount details API reports the original ordered OCI blob digests and chain IDs, including repeated layers. Sandboxd saves these identifiers and the image process configuration at mount preparation so recovery does not need to resolve a moved tag. For older development builds that saved only storage keys, unavailable chain IDs are omitted unless the immutable image index matches the ordered blobs. Mounts and pending transactions persist the exact versioned storage keys they own, with one layer reference per occurrence and one lowerdir reference per additional tree. The full ordered list of paths determines mount verification.

The v8 cache confines both paths of each hard link to the layer root during extraction. New mounts use v8 keys for layers and derived lowerdirs. Even for images pinned by digest, sandboxd rebuilds layers cached only under v7 or earlier keys. The first new mount may require registry access and enough disk space for both versions until garbage collection removes the old trees. No database reset is required.

An existing verified mount keeps its original storage keys across service restarts. Requests for the same image continue to share that mount until its last user releases it. To apply the hard-link checks immediately, drain the image's users and remount it after the upgrade.

Before switching writers, deploy a rollback version that reads the optional `oci_identity` field and preserves the full pending transaction. An older manager can expose storage keys through the mount details API and drop process settings when recovering an unpublished mount. To roll back to such a version, stop new admissions, finish any pending mount transactions and drain all mounts created with the new layout first. Keep the registry accessible for cold mounts.

Run `make oci-mount-test` on Linux with sudo, loop devices, OverlayFS, ext4 and XFS tools to test real mounts on both filesystems in a private mount namespace.

## Retention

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

While a mount is shared, sandboxd keeps its current provider. For a fresh mount, it checks for a running Nydus daemon under the original and suffixed names before consulting the format cache. If neither name has a running daemon and the format cache misses, sandboxd probes the image manifest using the Registry client configured by the credentials file or managed Registry transport policy. The probe uses the `registry.proxy.url` from the `[plugin.image].nydus_template` file. With an empty Registry proxy address, the probe queries the registry directly. The proxy attempt has a 15-second limit and uses at most half of the caller's remaining time when a deadline is set. If the proxy attempt fails while the caller is still active, sandboxd tries the origin with the caller's context. Both attempts use the configured Registry transport policy.

## Optional asynchronous Nydus conversion

**Immutable source tags are required when conversion is enabled.** Publish each new version under a new tag, such as `app:v2`. If you repoint `app:v1` after conversion, even a fresh mount can run the previous version from `app:v1_nydus_v3`. At mount time, sandboxd selects the existing Nydus image without comparing its `io.akernel.nydus.source-digest` label with the current source digest.

Keep `nydus_suffix = "_nydus_v3"` in `[plugin.image]`. To enable submissions, configure the BuildKit Service root URL and mount its raw bearer token as a read-only file.

```toml
[plugin.image.conversion]
enabled = true
buildkit_endpoint = "https://buildctl.example.com"
buildkit_token_file = "/etc/sandboxd/buildkit/token"
```

The default is disabled. Enabling submission leaves the existing mount and cache order intact. A fresh sandbox image root using an explicit tag can enqueue a build when the source probes as OCI and the registry reports `MANIFEST_UNKNOWN` for the exact sibling tag. The sandbox continues with OCI. Volumes, recovery of pinned mounts and managed builds cannot enqueue conversions. A live shared mount stays in use until released. The next fresh mount can discover the published image.

The default API version uses `POST /v1/conversions` for tagged sources. A durable entry with `buildkit_api_version = "v2"` uses `POST /v2/conversions` for both tags and eligible digests. The worker submits JSON such as `{"image":"registry.example.com/team/app:v1","image_type":"nydus"}`. HTTP 202 acknowledges submission. The service checks the source and destination, pins the source digest and publishes the suffixed image in the same repository. It needs pull and push access, an unrouted default mode and registry host rules covering the registry, token service and any config blob storage host.

Each process has one worker and 4,096 queue slots. Duplicate source references are suppressed while pending and for one minute after an attempt, subject to a 1,024-entry cache. A full queue drops new work. A later miss can retry. Sandboxd does not poll build status or fall back to the ZIP upload API. A failed submission leaves the current OCI startup unaffected.


### Private DinD digest pulls

Add `digest_referrer_repositories = ["registry.example.com/team/app"]` to `[plugin.image.conversion]` to opt in a trusted repository on the configured private registry. Use an array of exact repository names. Limit write access to trusted publishers. An OCI subject identifies an image but cannot authenticate the publisher. The registry must support the native OCI 1.1 Referrers API.

For a new chain, sandboxd queries the resolved platform manifest digest. The first `application/vnd.akernel.nydus.v1` artifact that passes subject, source label, platform and RAFS v5 bootstrap checks is used, even if other conversions exist. A complete listing without Nydus candidates selects OCI and can submit the pinned source if conversion is enabled with v2. Discovery also works with submissions disabled. Incomplete or failed lookups and listings with only invalid Nydus candidates follow `oci_fallback_on_nydus_error` and never submit work. The first successful bind pins the backend for that collection. A fresh collection can pick up the converted image.
