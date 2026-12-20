#!/usr/bin/env python3
"""Prepare a private fs-verity image on Linux, outside the VM request path."""

import argparse
import ctypes
import fcntl
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time

MIB = 1 << 20


def identity(path):
    with path.open("rb") as f:
        buf = bytearray(struct.pack("=HH", 0, 32) + bytes(32))
        fcntl.ioctl(f.fileno(), 0xC0046686, buf)
        if struct.unpack_from("=HH", buf) != (1, 32):
            raise ValueError("expected SHA-256 fs-verity")
        return buf[4:].hex()


def warm(path):
    with path.open("rb") as f:
        while f.read(2 * MIB):
            pass


def cool(path):
    with path.open("rb") as f:
        os.fsync(f.fileno())
        os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)


def resident(path):
    with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_COPY) as mm:
        pages = (len(mm) + mmap.PAGESIZE - 1) // mmap.PAGESIZE
        vec = (ctypes.c_ubyte * pages)()
        addr = ctypes.addressof(ctypes.c_char.from_buffer(mm))
        if ctypes.CDLL(None, use_errno=True).mincore(
            ctypes.c_void_p(addr), ctypes.c_size_t(len(mm)), vec
        ):
            raise OSError(ctypes.get_errno(), "mincore")
        return sum(v & 1 for v in vec) * mmap.PAGESIZE


def prepare(root, output):
    # Build and seal under a private name; publish without replacing an image.
    with tempfile.TemporaryDirectory(dir=output.parent) as d:
        tmp = Path(d) / "root.erofs"
        subprocess.run(
            ["mkfs.erofs", "-E", "noinline_data", str(tmp), str(root)], check=True
        )
        size = tmp.stat().st_size
        with tmp.open("r+b") as f:
            f.truncate((size + 2 * MIB - 1) // (2 * MIB) * (2 * MIB))
        with tmp.open("rb") as f:
            fcntl.ioctl(
                f.fileno(), 0x40806685, struct.pack("=III", 1, 1, 4096) + bytes(116)
            )
        os.link(tmp, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="op", required=True)
    build = sub.add_parser("prepare")
    build.add_argument("root", type=Path)
    build.add_argument("image", type=Path)
    sub.add_parser("warm").add_argument("image", type=Path)
    args = parser.parse_args()
    t = time.monotonic()
    if args.op == "prepare":
        prepare(args.root, args.image)
    digest = identity(args.image)
    warm(args.image)
    print(
        json.dumps(
            dict(
                fsverity_sha256=digest,
                bytes=args.image.stat().st_size,
                resident=resident(args.image),
                elapsed_ms=1000 * (time.monotonic() - t),
            )
        )
    )
