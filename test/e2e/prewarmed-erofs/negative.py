#!/usr/bin/env python3
"""Exercise cold fallback, immutable backing identity and legacy restore on an isolated node."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from uuid import uuid4

from bench import guest, read_state
from pool import cool, identity, resident, warm


def hashes(snap):
    result = {}
    for p in snap.iterdir():
        if p.is_file():
            with p.open("rb") as f:
                result[p.name] = hashlib.file_digest(f, "sha256").hexdigest()
    return result


def main(a):
    src = "sbox-neg-" + uuid4().hex[:10]
    live = set()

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
            timeout=120,
        )

    def create(ident, image, req):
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
            image,
            "--workload-cmd",
            "exec /bin/sleep infinity",
            "--request-file",
            req,
        )

    def drop(ident):
        rpc("delete", ident)
        live.remove(ident)

    def restore(ident, req, snap):
        live.add(ident)
        rpc(
            "restore",
            ident,
            "--target-id",
            ident,
            "--request-file",
            req,
            "--checkpoint-dir",
            snap,
        )

    def reject(name, req, snap, reason):
        ident = src + "-" + name
        try:
            restore(ident, req, snap)
        except subprocess.CalledProcessError as exc:
            if reason not in exc.output.decode(errors="replace"):
                raise
        else:
            raise AssertionError("unexpected successful restore: " + name)
        if (a.bundles / ident / "firecracker/state.json").exists():
            raise AssertionError("partial restore remained")
        # The service may have an admission record even if no VMM was created.
        rpc("delete", ident)
        live.discard(ident)

    with tempfile.TemporaryDirectory(
        dir=a.checkpoints, prefix="negative-"
    ) as directory:
        d = Path(directory)
        req = d / "req"
        altreq = d / "altreq"
        snap = d / "warm"
        old = d / "block"
        try:
            if identity(a.image) == identity(a.alternative_image):
                raise ValueError("distinct qualified images required")
            warm(a.image)
            warm(a.alternative_image)
            create(src, a.image, req)
            s = read_state(a, src)
            if a.unsupported_guest:
                assert not s.get("dax_root")
                assert guest(s["vsock_path"], "printf fallback") == "fallback"
                print("PASS unsupported guest fallback")
                return
            assert s["dax_root"]["fsverity_sha256"] == identity(a.image)
            guest(
                s["vsock_path"], "printf ram >/dev/shm/neg; printf disk >/tmp/neg; sync"
            )
            rpc(
                "checkpoint",
                src,
                "--checkpoint-dir",
                snap,
                "--compress=false",
                "--leave-running=true",
            )
            drop(src)
            parent = hashes(snap)
            create(src, a.alternative_image, altreq)
            assert read_state(a, src)["dax_root"]["fsverity_sha256"] == identity(
                a.alternative_image
            )
            drop(src)
            reject("changed", altreq, snap, "identity mismatch")
            cool(a.image)
            if resident(a.image) == a.image.stat().st_size:
                raise RuntimeError("fixture did not cool")
            reject("cold", req, snap, "not fully resident")
            create(src, a.image, req)
            assert not read_state(a, src).get("dax_root")
            rpc(
                "checkpoint",
                src,
                "--checkpoint-dir",
                old,
                "--compress=false",
                "--leave-running=true",
            )
            assert json.loads((old / "manifest.json").read_text())["version"] == 2
            drop(src)
            warm(a.image)
            restore(src, req, old)
            assert not read_state(a, src).get("dax_root")
            drop(src)
            restore(src, req, snap)
            assert (
                guest(read_state(a, src)["vsock_path"], "cat /dev/shm/neg /tmp/neg")
                == "ramdisk"
            )
            assert parent == hashes(snap)
            print(
                "PASS approved different content rejected, cold v3 rejected, cold new VM uses block, warm v2 stays block, warm v3 recovered"
            )
        finally:
            for ident in tuple(live):
                drop(ident)
            if any(a.bundles.glob(src + "*/firecracker/state.json")):
                raise RuntimeError("residual sandbox state")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for flag in (
        "rpc",
        "socket",
        "bundles",
        "checkpoints",
        "image",
        "alternative-image",
    ):
        p.add_argument("--" + flag, type=Path, required=True)
    p.add_argument("--unsupported-guest", action="store_true")
    main(p.parse_args())
