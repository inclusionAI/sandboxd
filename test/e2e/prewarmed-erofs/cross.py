#!/usr/bin/env python3
"""Exercise sealed generations across two daemons sharing a checkpoint volume."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
from uuid import uuid4

from bench import guest, read_state
from negative import hashes
from pool import identity, warm


def main(a):
    live = set()
    prefix = "sbox-cross-" + uuid4().hex[:10]
    req = a.run / "request.json"
    digest = identity(a.image)
    warm(a.image)

    def rpc(action, ident, *extra):
        subprocess.run(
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
            timeout=180,
            check=True,
            stdout=subprocess.DEVNULL,
        )

    def restore(ident, gen):
        rpc(
            "restore",
            ident,
            "--target-id",
            ident,
            "--request-file",
            req,
            "--checkpoint-dir",
            a.run / f"G{gen}",
        )

    def state(ident):
        s = read_state(a, ident)
        if a.arm == "B":
            if (
                s["dax_root"]["fsverity_sha256"] != digest
                or not s["dax_root"]["read_only"]
            ):
                raise ValueError("different root contract")
            if not os.path.samefile(a.image, f"/proc/{s['pid']}/fd/3"):
                raise ValueError("unexpected VMM root descriptor")
        elif s.get("dax_root"):
            raise ValueError("unexpected pmem device")
        return s

    def cmd(ident, command):
        return guest(state(ident)["vsock_path"], command)

    def tokens(ident, expected):
        if cmd(ident, "cat /dev/shm/dax-memory /tmp/dax-disk") != expected:
            raise ValueError("RAM or disk generation mismatch")

    def write(ident, tag):
        cmd(
            ident,
            f"printf m{tag} >/dev/shm/dax-memory; printf d{tag} >/tmp/dax-disk; sync",
        )

    def drop(ident):
        rpc("delete", ident)
        live.discard(ident)

    def check_parents(saved):
        for g, expected in saved.items():
            if hashes(a.run / g) != expected:
                raise ValueError("changed published generation " + g)

    try:
        if a.role == "source":
            a.run.mkdir(mode=0o700)
            ident = prefix
            live.add(ident)
            rpc(
                "start",
                ident,
                "--runtime",
                "firecracker",
                "--cpu",
                1000,
                "--memory-mb",
                512,
                "--storage-mb",
                385,
                "--rootfs",
                a.image,
                "--workload-cmd",
                "exec /bin/sleep infinity",
                "--request-file",
                req,
            )
            saved = {}
            for g in range(3):
                write(ident, g)
                path = a.run / f"G{g}"
                rpc(
                    "checkpoint",
                    ident,
                    "--checkpoint-dir",
                    path,
                    "--leave-running=true",
                    "--compress=false",
                )
                check_parents(saved)
                saved[path.name] = hashes(path)
                if g == 0:
                    drop(ident)
                    live.add(ident)
                    restore(ident, 0)
                    if not state(ident).get("sealed"):
                        raise ValueError("expected sealed restore")
                    tokens(ident, "m0d0")
            (a.run / "parents.json").write_text(json.dumps(saved))
        else:
            saved = json.loads((a.run / "parents.json").read_text())
            if set(saved) != {"G0", "G1", "G2"}:
                raise ValueError("incomplete generation set")
            check_parents(saved)
            ids = [prefix + str(i) for i in range(4)]
            live.update(ids)

            def child(item):
                i, ident = item
                restore(ident, 2)
                tokens(ident, "m2d2")
                write(ident, f"child{i}")

            with ThreadPoolExecutor(4) as ex:
                list(ex.map(child, enumerate(ids)))
            for i, ident in enumerate(ids):
                tokens(ident, f"mchild{i}dchild{i}")
            check_parents(saved)
    finally:
        failures = []
        for ident in tuple(live):
            try:
                drop(ident)
            except subprocess.SubprocessError:
                failures.append(ident)
        if failures or any(a.bundles.glob(prefix + "*/firecracker/state.json")):
            raise RuntimeError("incomplete sandbox cleanup")
    print("PASS", a.role, a.arm, "G0 G1 G2")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("role", choices=["source", "target"])
    p.add_argument("--arm", choices=["A", "B"], required=True)
    for flag in ("rpc", "socket", "image", "bundles", "run"):
        p.add_argument("--" + flag, required=True, type=Path)
    main(p.parse_args())
