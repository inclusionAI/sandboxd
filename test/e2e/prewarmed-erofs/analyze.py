#!/usr/bin/env python3
"""Validate and compare bounded, sanitized summaries from the paired KVM run."""

import argparse
from collections import defaultdict
import hashlib
import json
import math
from pathlib import Path
import re
from statistics import median

BASE = "b00c50769e7748ffd186051bece29a4d9f4ec4de"
FC = "d5c7d4f38799ee0abe77d4a9a4ad1d4cfe378ca4"
METRICS = (
    "memory_mib",
    "total_memory_mib",
    "ready_p95",
    "first_p95",
    "total_p95",
    "throughput",
    "ram_diff_allocated",
    "pause_us",
    "publish_us",
    "prepare_ms",
)
KEYS = (
    "schema",
    "base",
    "candidate",
    "firecracker",
    "vmm_sha256",
    "daemon_sha256",
    "kernel_sha256",
    "initrd_sha256",
    "verity",
    "arm",
    "cache",
    "round",
    "n",
    "attempted",
    "completed",
    "ok",
    "cleanup",
    "verified_vmm",
    "oom_kill",
    *METRICS,
)


def compact(records):
    for row in records:
        samples = row.get("rows", [])
        if len(samples) != row.get("completed"):
            raise ValueError("missing individual observations")
        for metric in ("ready", "first", "total"):
            vals = sorted(sample[metric + "_ms"] for sample in samples)
            if not vals or any(
                type(v) not in (float, int) or not math.isfinite(v) or v <= 0
                for v in vals
            ):
                raise ValueError("invalid individual latency")
            pos = (len(vals) - 1) * 0.95
            expected = vals[int(pos)] + (vals[math.ceil(pos)] - vals[int(pos)]) * (
                pos - int(pos)
            )
            if not math.isclose(expected, row[metric + "_p95"]):
                raise ValueError("P95 does not match individual observations")
    return [{k: r.get(k) for k in KEYS} for r in records]


def validate(data):
    if not isinstance(data, list) or len(data) != 30:
        raise ValueError("require exactly 30 arm runs")
    pairs = defaultdict(dict)
    identity = set()
    for row in data:
        if not isinstance(row, dict) or set(row) != set(KEYS):
            raise ValueError("invalid record fields")
        if (
            row["base"] != BASE
            or row["firecracker"] != FC
            or type(row["schema"]) != int
            or row["schema"] != 1
        ):
            raise ValueError("unexpected versions")
        for key, n in (
            ("candidate", 40),
            ("verity", 64),
            ("vmm_sha256", 64),
            ("daemon_sha256", 64),
            ("kernel_sha256", 64),
            ("initrd_sha256", 64),
        ):
            if not isinstance(row[key], str) or not re.fullmatch(
                "[0-9a-f]{" + str(n) + "}", row[key]
            ):
                raise ValueError("invalid content or source identity")
        identity.add(
            tuple(
                row[k]
                for k in (
                    "candidate",
                    "verity",
                    "vmm_sha256",
                    "daemon_sha256",
                    "kernel_sha256",
                    "initrd_sha256",
                )
            )
        )
        arm = row["arm"]
        cache = row["cache"]
        i = row["round"]
        if (
            arm not in ("A", "B")
            or cache not in ("cold", "lower-hot", "hot")
            or type(i) != int
            or i not in range(1, 6)
            or arm in pairs[cache, i]
        ):
            raise ValueError("unexpected or duplicate pair")
        if (
            any(row[k] is not True for k in ("ok", "cleanup", "verified_vmm"))
            or type(row["oom_kill"]) != int
            or row["oom_kill"] != 0
            or any(
                type(row[k]) != int or row[k] != 100
                for k in ("attempted", "completed", "n")
            )
        ):
            raise ValueError("failed, missing, or unclean samples")
        if any(
            type(row[k]) not in (int, float) or not math.isfinite(row[k]) or row[k] < 0
            for k in METRICS
        ):
            raise ValueError("invalid metric")
        if any(
            row[k] <= 0
            for k in (
                "total_memory_mib",
                "first_p95",
                "total_p95",
                "throughput",
                "pause_us",
                "publish_us",
                "ram_diff_allocated",
            )
        ):
            raise ValueError("missing observation")
        pairs[cache, i][arm] = row
    if len(identity) != 1:
        raise ValueError("mixed artifact identities")
    return pairs


def analyze(data):
    pairs = validate(data)
    output = {}
    passes = True
    for cache in ("hot", "lower-hot", "cold"):
        group = [pairs[cache, i] for i in range(1, 6)]
        summary = {}
        for k in METRICS:
            a = [r["A"][k] for r in group]
            b = [r["B"][k] for r in group]
            delta = [y - x for x, y in zip(a, b)]
            mad = median(abs(x - median(a)) for x in a)
            summary[k] = {
                "A": median(a),
                "B": median(b),
                "paired_B_minus_A": median(delta),
                "range": [min(delta), max(delta)],
                "baseline_mad": mad,
            }
            if cache != "cold" and k == "memory_mib":
                passes &= max(delta) < -mad
            if k in ("first_p95", "total_p95", "ready_p95"):
                passes &= median(delta) <= max(0.20 * median(a), 3 * mad, 2.0)
            if k == "throughput":
                passes &= -median(delta) <= max(0.15 * median(a), 3 * mad)
        output[cache] = summary
    return {"screen_pass": bool(passes), "instances": 3000, "by_temperature": output}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    inputs = p.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--jsonl", type=Path)
    inputs.add_argument("--summary", type=Path)
    p.add_argument("--export", type=Path)
    p.add_argument("--sha256")
    p.add_argument("--candidate", help="expected 40-hex daemon source commit")
    args = p.parse_args()
    data = args.jsonl or args.summary
    if data.stat().st_size > (32 << 20 if args.jsonl else 65535):
        raise ValueError("input too large")
    source = data.read_bytes()
    if args.sha256 is not None and hashlib.sha256(source).hexdigest() != args.sha256:
        raise ValueError("summary checksum mismatch")
    if args.jsonl:
        records = compact([json.loads(l) for l in source.splitlines() if l.strip()])
    else:
        records = json.loads(source)
    result = analyze(records)
    if args.candidate is not None and records[0]["candidate"] != args.candidate:
        raise ValueError("unexpected daemon source commit")
    if args.export:
        args.export.write_bytes(
            json.dumps(records, separators=(",", ":"), allow_nan=False).encode()
        )
    print(json.dumps(result, indent=2, allow_nan=False))
    return not result["screen_pass"]


if __name__ == "__main__":
    raise SystemExit(main())
