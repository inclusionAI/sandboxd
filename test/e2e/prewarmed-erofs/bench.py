#!/usr/bin/env python3
"""Run one real sealed Firecracker cohort inside a dedicated sandboxd node."""

import argparse
import hashlib
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time
from uuid import uuid4

from pool import MIB, cool, identity, resident, warm

BASE = "b00c50769e7748ffd186051bece29a4d9f4ec4de"
FC = "d5c7d4f38799ee0abe77d4a9a4ad1d4cfe378ca4"


def quantile(samples, p):
    vals = sorted(samples)
    k = (len(vals) - 1) * p
    return vals[int(k)] + (vals[math.ceil(k)] - vals[int(k)]) * (k - int(k))


def guest(uds, command):
    # Version 3 guest-agent Exec framing, matching internal/firecrackerproto.
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(90)
        s.connect(uds)
        with s.makefile("rb") as f:

            def exact(n):
                data = f.read(n)
                if len(data) != n:
                    raise EOFError("short guest-agent response")
                return data

            s.sendall(b"CONNECT 52\n")
            if not f.readline(80).startswith(b"OK "):
                raise RuntimeError("vsock unavailable")
            data = json.dumps(
                dict(command="/bin/sh", args=["-ec", command], cwd="/")
            ).encode()
            s.sendall(struct.pack(">4sHHI", b"AKFC", 3, 4, len(data)) + data)
            magic, ver, kind, length = struct.unpack(">4sHHI", exact(12))
            if (magic, ver, kind) != (b"AKFC", 3, 100) or length > 1 << 20:
                raise RuntimeError("unexpected agent response")
            if not json.loads(exact(length))["ok"]:
                raise RuntimeError("guest exec rejected")
            s.sendall(struct.pack(">BI", 4, 0))
            out = bytearray()
            while True:
                kind, length = struct.unpack(">BI", exact(5))
                if length > 1 << 20:
                    raise RuntimeError("oversize guest frame")
                data = exact(length)
                if kind == 2:
                    if struct.unpack(">i", data) != (0,):
                        raise RuntimeError("guest command failed")
                    return out.decode()
                if len(out) + len(data) > 1 << 20:
                    raise RuntimeError("oversize guest output")
                out.extend(data)


def read_state(a, ident):
    return json.loads((a.bundles / ident / "firecracker/state.json").read_text())


def read_cgroup(cg):
    def count(name):
        return int((cg / name).read_text())

    def pairs(name):
        return {
            k: int(v)
            for k, v in (l.split() for l in (cg / name).read_text().splitlines())
        }

    return dict(
        current=count("memory.current"),
        peak=count("memory.peak"),
        events=pairs("memory.events"),
        cpu=pairs("cpu.stat")["usage_usec"],
    )


def run(a):
    t = time.monotonic
    if (
        a.cgroup.resolve() == Path("/sys/fs/cgroup")
        and (a.cgroup / "memory.max").read_text().strip() == "max"
    ):
        raise ValueError("a bounded dedicated node cgroup is required")
    if (a.cgroup / "cpu.max").read_text().split()[0] == "max":
        raise ValueError("finite CPU quota required")
    if (a.cgroup / "memory.max").read_text().strip() == "max" or (
        a.cgroup / "pids.max"
    ).read_text().strip() == "max":
        raise ValueError("finite memory and task limits required")
    base = a.checkpoints
    digest = identity(a.image)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(str(a.socket))
        pid, _, _ = struct.unpack(
            "3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
    with open(f"/proc/{pid}/exe", "rb") as executable:
        daemon_sha = hashlib.file_digest(executable, "sha256").hexdigest()
    if daemon_sha != a.daemon_sha256:
        raise ValueError("unexpected serving daemon")
    record = dict(
        schema=1,
        base=BASE,
        firecracker=FC,
        arm=a.arm,
        cache=a.cache,
        round=a.round,
        n=a.instances,
        candidate=a.candidate,
        daemon_sha256=daemon_sha,
        vmm_sha256=a.vmm_sha256,
        verity=digest,
        attempted=0,
        completed=0,
        cleanup=False,
        ok=False,
        rows=[],
    )

    def rpc(action, ident, *extra):
        return subprocess.check_output(
            [
                str(a.rpc),
                "--socket",
                str(a.socket),
                "--action",
                action,
                "--sandbox-id",
                ident,
                *map(str, extra),
            ],
            stderr=subprocess.STDOUT,
            timeout=180,
        )

    prefix = "sbox-dax-" + uuid4().hex[:12]
    live = set()

    def drop(ident):
        rpc("delete", ident)
        live.discard(ident)

    def cmd(ident, command):
        return guest(read_state(a, ident)["vsock_path"], command)

    def verify_state(ident):
        st = read_state(a, ident)
        contract = st.get("dax_root")
        if expect:
            if (
                not contract
                or contract["fsverity_sha256"] != digest
                or not contract["read_only"]
            ):
                raise ValueError("incorrect DAX root")
            if not os.path.samefile(f"/proc/{st['pid']}/fd/3", a.image):
                raise ValueError("backing FD changed")
        elif contract:
            raise ValueError("expected block root")
        return st

    expect = a.arm == "B" and a.cache != "cold"
    binary_checked = False
    with tempfile.TemporaryDirectory(prefix="dax-", dir=base) as directory:
        try:
            root = Path(directory)
            req = root / "request.json"
            g0 = root / "g0"
            src = prefix + "-src"
            live.add(src)
            if a.cache == "cold":
                cool(a.image)
            else:
                warm(a.image)
            rpc(
                "start",
                src,
                "--runtime",
                "firecracker",
                "--cpu",
                1000,
                "--memory-mb",
                512,
                "--storage-mb",
                a.disk_mib,
                "--rootfs",
                a.image,
                "--workload-cmd",
                "exec /bin/sleep infinity",
                "--request-file",
                req,
            )
            st = verify_state(src)
            with open(f"/proc/{st['pid']}/exe", "rb") as exe:
                if hashlib.file_digest(exe, "sha256").hexdigest() != a.vmm_sha256:
                    raise ValueError("live VMM mismatch")
            binary_checked = True
            cmd(src, "printf ram >/dev/shm/dax-token; printf disk >/tmp/dax-disk; sync")
            rpc(
                "checkpoint",
                src,
                "--checkpoint-dir",
                g0,
                "--leave-running=true",
                "--compress=false",
            )
            drop(src)
            manifest = json.loads((g0 / "manifest.json").read_text())
            compat = manifest["compat"]
            if (compat["firecracker"], compat["kernel"], compat["initrd"]) != (
                a.vmm_sha256,
                a.kernel_sha256,
                a.initrd_sha256,
            ):
                raise ValueError("checkpoint runtime identities changed")
            record.update(
                kernel_sha256=compat["kernel"], initrd_sha256=compat["initrd"]
            )
            if manifest["version"] != (3 if expect else 2):
                raise ValueError("unexpected snapshot layout")
            inputs = [a.image, g0 / "memory", g0 / "overlay.ext4"]
            for p in inputs:
                cool(p)
            prep = t()
            if a.cache != "cold":
                warm(a.image)
            if a.cache == "hot":
                for path in inputs[1:]:
                    warm(path)
            record["prepare_ms"] = (t() - prep) * 1000
            record["resident_before"] = [resident(p) for p in inputs]
            if (record["resident_before"][0] == a.image.stat().st_size) != (
                a.cache != "cold"
            ):
                raise ValueError("incorrect lower residency")
            begin = read_cgroup(a.cgroup)
            ids = [f"{prefix}-{i}" for i in range(a.instances)]
            live.update(ids)

            def start(ident):
                s = t()
                rpc(
                    "restore",
                    ident,
                    "--target-id",
                    ident,
                    "--checkpoint-dir",
                    g0,
                    "--request-file",
                    req,
                )
                ready = t()
                st = read_state(a, ident)
                if (
                    guest(st["vsock_path"], "cat /dev/shm/dax-token /tmp/dax-disk")
                    != "ramdisk"
                ):
                    raise ValueError("wrong restored tokens")
                end = t()
                return dict(
                    ready_ms=(ready - s) * 1000,
                    first_ms=(end - ready) * 1000,
                    total_ms=(end - s) * 1000,
                )

            record["attempted"] = len(ids)
            with ThreadPoolExecutor(min(16, len(ids))) as ex:
                futures = [ex.submit(start, i) for i in ids]
                errors = []
                for f in futures:
                    try:
                        record["rows"].append(f.result())
                    except Exception as e:
                        errors.append(type(e).__name__)
                if errors:
                    raise RuntimeError(f"{len(errors)} restore/first-tool failures")
            verify_state(ids[0])
            if not read_state(a, ids[0]).get("sealed"):
                raise ValueError("expected sealed restore")
            before = t()
            with ThreadPoolExecutor(min(100, len(ids))) as ex:
                jobs = [ex.submit(cmd, i, a.command) for i in ids]
                for f in jobs:
                    if f.result().strip() != a.expected:
                        raise ValueError("workload verifier mismatch")
                    record["completed"] += 1
            duration = t() - before
            end = read_cgroup(a.cgroup)
            record.update(
                memory_mib=(end["current"] - begin["current"]) / MIB / a.instances,
                total_memory_mib=end["current"] / MIB / a.instances,
                throughput=a.instances / duration,
                oom_kill=end["events"]["oom_kill"] - begin["events"]["oom_kill"],
                ready_p95=quantile([r["ready_ms"] for r in record["rows"]], 0.95),
                first_p95=quantile([r["first_ms"] for r in record["rows"]], 0.95),
                total_p95=quantile([r["total_ms"] for r in record["rows"]], 0.95),
            )
            ident = ids[0]
            g1 = root / "g1"
            cmd(
                ident,
                "printf next >/dev/shm/dax-token; printf child >/tmp/dax-disk; sync",
            )
            rpc(
                "checkpoint",
                ident,
                "--checkpoint-dir",
                g1,
                "--leave-running=true",
                "--compress=false",
            )
            lines = [
                l
                for l in a.log.read_text().splitlines()
                if ident in l and "sealed checkpoint published" in l
            ]
            if len(lines) != 1:
                raise ValueError("missing unique checkpoint timing")
            for key in ("ram_diff_allocated", "pause_us", "publish_us"):
                match = re.search(r'"?' + key + r'"?[:=]\s*"?(-?\d+)', lines[0])
                if not match or int(match[1]) < 0:
                    raise ValueError("missing checkpoint measurement " + key)
                record[key] = int(match[1])
            child = prefix + "-check"
            live.add(child)
            rpc(
                "restore",
                child,
                "--target-id",
                child,
                "--checkpoint-dir",
                g1,
                "--request-file",
                req,
            )
            if cmd(child, "cat /dev/shm/dax-token /tmp/dax-disk") != "nextchild":
                raise ValueError("wrong child state")
            for i in [child, *ids]:
                drop(i)
            record["ok"] = record["oom_kill"] == 0
        except Exception as err:
            print(str(err), file=__import__("sys").stderr)
            if isinstance(err, subprocess.CalledProcessError):
                print(
                    err.output.decode(errors="replace")[-900:],
                    file=__import__("sys").stderr,
                )
            record["error"] = type(err).__name__
        finally:
            for i in tuple(live):
                try:
                    drop(i)
                except Exception:
                    pass
            record["cleanup"] = (
                not live
                and not any(
                    (a.bundles / i / "firecracker/state.json").exists() for i in live
                )
                and not any(a.bundles.glob(prefix + "*/firecracker/state.json"))
            )
            record["verified_vmm"] = binary_checked
            encoded = json.dumps(record, separators=(",", ":"))
            if str(a.output) == "-":
                print(encoded)
            else:
                with a.output.open("a") as f:
                    print(encoded, file=f)
    return record["ok"] and record["cleanup"]


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for flag in (
        "rpc",
        "socket",
        "bundles",
        "checkpoints",
        "image",
        "cgroup",
        "log",
        "output",
    ):
        p.add_argument("--" + flag, type=Path, required=True)
    p.add_argument("--arm", choices=["A", "B"], required=True)
    p.add_argument("--cache", choices=["cold", "lower-hot", "hot"], required=True)
    p.add_argument("--instances", type=int, choices=[1, 8, 32, 100], required=True)
    p.add_argument("--round", type=int, choices=range(1, 101), required=True)
    p.add_argument("--candidate", required=True)
    for artifact in ("vmm", "daemon", "initrd", "kernel"):
        p.add_argument("--" + artifact + "-sha256", required=True)
    p.add_argument("--disk-mib", type=int, choices=range(64, 4097), default=385)
    p.add_argument(
        "--command",
        default="cp /bin/sh /tmp/dax-copy && cmp /bin/sh /tmp/dax-copy && sync && printf PASS",
    )
    p.add_argument("--expected", default="PASS")
    a = p.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", a.candidate) or not all(
        re.fullmatch("[0-9a-f]{64}", v)
        for v in (a.vmm_sha256, a.daemon_sha256, a.kernel_sha256, a.initrd_sha256)
    ):
        p.error("invalid artifact identity")
    raise SystemExit(not run(a))
