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

Set `[plugin.image].nydus_suffix = "_nydus_v3"` and configure the HTTP root of a BuildKit Service running in its default, same-repository routing mode. Mount a file containing just the bearer token where only sandboxd can read it. The daemon reads this file on every submission. BuildKit Service needs registry pull and push permissions for the intended repositories.

```toml
[plugin.image.conversion]
enabled = true
buildkit_endpoint = "https://buildctl.example.com"
buildkit_token_file = "/etc/sandboxd/buildkit/token"
```

Automatic submission defaults to disabled. Prebuilt Nydus images and fallback from a failed suffix mount work independently of submission. With the standard `_nydus_v3` suffix, new tagged sandbox roots resolve the source and sibling before sharing a mount, including when submission is disabled. Concurrent requests on a node share in-flight probes and can cancel independently. Source lookup requires Registry access and has a 30-second limit. The optional sibling probe uses up to five seconds or half the remaining start deadline, whichever is shorter. A confirmed missing sibling queues a digest-pinned BuildKit job while the sandbox starts on OCI. Permission errors, timeouts, ambiguous 404 responses, occupied tags and images with ONBUILD triggers skip conversion. Explicit digests, additional mounts and checkpoint restores bypass submission.

The node submits one job at a time and buffers up to 64. Concurrent requests for the same source digest and tag share a submission on that node. On a new miss after ten minutes, the node checks the accepted BuildKit task ID before resubmitting. A queued or running task keeps its ID. A failed, canceled or expired task permits a retry. A query failure keeps the ID and backs off for 30 seconds. Duplicate builds are possible across nodes, after a node restart or cache eviction, or when the submission response is lost. The registry determines readiness. A new sandbox can acquire the Nydus digest while an earlier sandbox keeps its OCI mount. Restart recovery uses the selected digest and the persisted mount type. A failed final root release must finish cleanup before its mount can be reused.

Generated images carry the `io.akernel.nydus.source-digest` label. A mismatch selects the source OCI image and leaves the existing tag in place. Use immutable tags for externally generated siblings without this label. If an optional Nydus mount fails during preparation, sandboxd retries the original OCI root once within the caller's deadline. Explicit Nydus sources have no inferred fallback.
