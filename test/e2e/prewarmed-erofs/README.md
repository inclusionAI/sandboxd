# Read-only pmem regression

The performance screen uses five complete A/B pairs of 100 restored instances for each temperature. For both warm settings, every paired memory saving must exceed the baseline median absolute deviation. For every temperature, the median paired P95 latency increase must stay within the larger of 20% of the baseline, 3 baseline MADs and 2 ms. Throughput loss is screened at the larger of 15% and 3 baseline MADs. These are descriptive regression screens for this test. Service SLOs require deployment-specific thresholds. Report every failure, preparation time, KVM diff allocation, pause and post-resume publication even if a screen fails.


## Prepare the nodes

Use a dedicated Linux KVM test host with cgroup v2, Python 3.11+, mkfs.erofs, a filesystem supporting fs-verity and mount/namespace isolation. Reserve CPU, memory, PIDs and storage before scaling. Place both daemons in independent bounded cgroups with identical effective limits. Include their VMMs, checkpoint helpers and active disks in their accounting. The driver and daemon share a PID namespace and test paths inside each node. Run one wave at a time under the host's benchmark lock. The image and checkpoint inputs must be disposable private copies: the temperature controls issue per-file fadvise. Leave global caches and other nodes alone.

Build the same candidate sandboxd and guest agent for both nodes. Use the unmodified Firecracker commit `d5c7d4f38799ee0abe77d4a9a4ad1d4cfe378ca4` and its corresponding sealed helper. Build the RPC client from `./test/e2e/checkpoint-restore`. Set up the sealed Async, Writeback and incremental settings documented in [checkpoint and restore](../../../doc/checkpoint-restore.md). The test needs a working daemon, a private writable checkpoint directory on the publisher filesystem, a local live disk store, a dedicated parent cgroup and a daemon log with INFO timing events. The default synthetic fixture needs /bin/sh, sleep, cp, cmp, cat and sync. A trusted operator may pass a local workload with its own verifier via `--command` and `--expected`.

```sh
python3 pool.py prepare "$ROOT_TREE" "$POOL/root.erofs"
python3 pool.py warm "$POOL/root.erofs"
```

Provision a plain uncompressed image with no inline data once per content version. Prepare emits its fs-verity digest, size, residency and elapsed time. Replicate the sealed bytes and enable fs-verity with the same parameters on other nodes. For A leave the allowlist empty. For B place the returned digest in `prewarmed_erofs_verity = ["<digest>"]` and start its daemon with that configuration. Use the same content, image path inside each node, checkpoint mode, hard budgets and workload. Use the serving binaries' SHA-256 values, kernel and initrd checksums, and the commit of the compiled daemon in the input.

## Run and compare

Configure the trusted local command arguments in a private JSON file. The A and B arrays select an isolated daemon node, invoke the delivered bench.py there and provide any node-specific paths. The common array supplies the remaining identical arguments. For example, with two existing disposable containers that expose the same paths:

```json
{
  "A": ["runc", "exec", "test-a", "python3", "/src/test/e2e/prewarmed-erofs/bench.py"],
  "B": ["runc", "exec", "test-b", "python3", "/src/test/e2e/prewarmed-erofs/bench.py"],
  "common": ["--rpc", "/tools/checkpoint-rpc", "--socket", "/rpc/sandboxd.sock", "--bundles", "/test/containers", "--checkpoints", "/test/checkpoints", "--image", "/pool/root.erofs", "--cgroup", "/sys/fs/cgroup", "--log", "/test/sandboxd.log", "--candidate", "<40-hex-source-commit>", "--vmm-sha256", "<64-hex>", "--daemon-sha256", "<64-hex>", "--kernel-sha256", "<64-hex>", "--initrd-sha256", "<64-hex>"]
}
```

```sh
for size in 1 8 32 100; do
  python3 paired.py --config nodes.json --lock "$BENCH_LOCK" --instances "$size" --output "runs-$size.jsonl" || break
done
python3 analyze.py --jsonl runs-100.jsonl --export summary.json
sha256sum summary.json
python3 analyze.py --summary summary.json --sha256 "$(sha256sum summary.json | cut -d' ' -f1)"
```

The 100-instance schedule alternates order across five pairs in each temperature. Cold drops the private image, G0 RAM and disk pages. Lower-hot warms the image alone. Hot warms all three. Cold B must create on block; a warm v3 checkpoint with a cold restore target is a separate rejection case. Each run creates G0, restores its cohort, immediately executes the first guest tool after each individual Ready, verifies the workload, publishes G1 and checks its disk and RAM in a child. Restore concurrency is 16. Workload throughput is completions divided by elapsed concurrent workload time. Pause and publication measurements cover one G1 capture per cohort. Parent memory delta divides the change after preparation by instance count; absolute parent memory per instance is also reported. Keep raw per-instance samples and failed attempts locally. A failed attempt stops the schedule and makes the dataset incomplete. Inspect and reclaim the dedicated nodes before a separate new run.

For negative coverage on B, configure a second independently qualified image with different content. Run `negative.py --rpc ... --socket ... --bundles ... --checkpoints ... --image ... --alternative-image ...` in the same isolated node. With the legacy guest agent add `--unsupported-guest` to check fresh-start fallback. For cross-daemon verification, run real restores against independent clients of the same checkpoint volume and supply a separately sealed replica of the same lower at the target. Record file statx on a guest lower file, disk and RAM tokens, sibling isolation and parent generation hashes.

The manual `prewarmed-erofs.yml` workflow performs the same summary analysis on a GitHub-hosted runner. It accepts the exact compact JSON bytes and checksum plus the independently recorded daemon source commit on the repository default branch once that branch contains the workflow. No private host is contacted. Dispatch inputs are visible to repository users. Submit only measurements and artifact identifiers approved for disclosure, or run the same analysis locally on the isolated test host.

Run the versioned two-node check using one source and one target daemon. Expose the same private checkpoint volume at the same logical path in both daemons, with independent publisher and read-only reader clients. Give the target its own verified replica of the same EROFS file at the requested path. On each daemon supply its own RPC socket, bundle root and client binary. Pick a new directory under the shared checkpoint root for each A/B test.

```sh
# On the source, then on the target with role=target.
python3 cross.py "$role" --arm "$arm" --rpc "$RPC" --socket "$SOCKET" --image "$IMAGE" --bundles "$BUNDLES" --run "$CHECKPOINT_ROOT/$RUN_ID"
```

The source creates the run directory and publishes G0, G1 and G2. The target checks four concurrent siblings and all published parent-file hashes. Each role deletes its sandboxes. The operator owns the shared checkpoint directory and removes it after both roles finish.

The summary checks validate the supplied evidence and version pins. Provenance of the offline build and measurements remains the responsibility of the trusted operator.
