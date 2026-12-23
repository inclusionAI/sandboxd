# FIEMAP planning and runsc capture verification adapted from akernel-dev/gvisor
# tools/filestore-poc, licensed under the Apache License, Version 2.0.
"""Compose a complete runsc checkpoint in an ADX-owned private capture directory."""

import argparse
import bisect
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import time
import struct
from typing import NamedTuple
import uuid

PAGE = 4096


@contextlib.contextmanager
def create(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        yield fd
    finally:
        os.close(fd)


def fingerprint(fd):
    result = hashlib.sha256()
    size = os.fstat(fd).st_size
    result.update(os.pread(fd, PAGE, 0))
    if size > PAGE:
        result.update(os.pread(fd, PAGE, size - PAGE))
    return result.hexdigest()


def write_range(src, dst, offset, length, dest):
    while length:
        data = os.pread(src, min(length, 4 << 20), offset)
        if not data:
            raise OSError("short frozen capture")
        written = os.pwrite(dst, data, dest)
        if written <= 0:
            raise OSError("short write")
        offset += written
        dest += written
        length -= written


def elapsed(start):
    return round((time.monotonic() - start) * 1000, 3)


def range_copy(source, dest, length, source_offset, dest_offset):
    while length:
        copied = os.copy_file_range(
            source, dest, min(length, 1 << 30), source_offset, dest_offset
        )
        if copied <= 0:
            raise RuntimeError(f"short copy_file_range at offset {source_offset}")
        length -= copied
        source_offset += copied
        dest_offset += copied


def punch(fd, offset, length):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fallocate.argtypes = (
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_longlong,
        ctypes.c_longlong,
    )
    if libc.fallocate(fd, 3, offset, length):  # PUNCH_HOLE | KEEP_SIZE
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def publish_images(image, names, expected, destination, skip_copy):
    """Verify runsc-provided digests, including the compact stream before composition."""
    if expected is not None and names != set(expected):
        raise ValueError("process image file set differs from the capture")
    destination.mkdir()
    hashes = {}
    for name in names:
        path = image / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"invalid process image artifact {name}")
        # Fresh sandboxes have no independent capture digest. Do not hash a
        # potentially multi-GiB stream against itself.
        if name == "pages.img":
            with path.open("rb", buffering=0) as src:
                if expected is not None:
                    hashes[name] = hashlib.file_digest(src, "sha256").hexdigest()
                    if hashes[name] != expected[name]:
                        raise ValueError(f"process image digest mismatch for {name}")
                if name not in skip_copy:
                    with create(destination / name) as dst:
                        write_range(src.fileno(), dst, 0, os.fstat(src.fileno()).st_size, 0)
            continue
        hasher = hashlib.sha256()
        with contextlib.ExitStack() as stack:
            src = stack.enter_context(path.open("rb"))
            dst = None
            if name not in skip_copy:
                dst = stack.enter_context((destination / name).open("xb"))
            for block in iter(lambda: src.read(1 << 20), b""):
                hasher.update(block)
                if dst is not None:
                    dst.write(block)
        hashes[name] = hasher.hexdigest()
        if expected is not None and hashes[name] != expected[name]:
            raise ValueError(f"process image digest mismatch for {name}")
    return hashes


def is_xfs(fd):
    # Linux struct statfs begins with a native word f_type. Reserve ample
    # aligned space for the remaining fields on both supported 64-bit ABIs.
    buf = (ctypes.c_long * 32)()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.fstatfs(fd, buf):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return buf[0] == 0x58465342


FIEMAP = 0xC020660B
HEADER = struct.Struct("=QQIIII")
EXTENT = struct.Struct("=QQQQQIIII")
LAST, UNWRITTEN, SHARED = 1, 0x800, 0x2000
KNOWN = LAST | UNWRITTEN | SHARED
MAX_OFFSET = (1 << 64) - 1


def mappings(file):
    """Enumerate allocated ranges. Unknown flags force a file read for that range."""
    start = 0
    batch = 512
    while True:
        buf = bytearray(HEADER.size + batch * EXTENT.size)
        HEADER.pack_into(buf, 0, start, MAX_OFFSET - start, 1, 0, batch, 0)
        fcntl.ioctl(file.fileno(), FIEMAP, buf, True)
        count = HEADER.unpack_from(buf)[3]
        if not count:
            return
        for index in range(count):
            off, phys, length, _, _, flags, _, _, _ = EXTENT.unpack_from(
                buf, HEADER.size + index * EXTENT.size
            )
            if off < start or not length:
                raise ValueError("invalid FIEMAP extent")
            yield off, off + length, phys, flags
            start = off + length
        if flags & LAST:
            return


class LocalSnapshot:
    def __init__(self, directory, origin, stack):
        (entry,) = json.loads((directory / "filestores.json").read_text())["filestores"]
        if entry["file"] != "filestore-0":
            raise ValueError("expected one root filestore")
        self.entry = entry
        self.layer = (entry.get("delta") or {}).get("frozen")
        if not self.layer:
            raise ValueError("expected a frozen layer from --filestore-extent-snapshot")
        self.size = entry["size_bytes"]
        self.file = stack.enter_context(
            (directory / entry["file"]).open("rb", buffering=0)
        )
        st = os.fstat(self.file.fileno())
        if st.st_size != self.size:
            raise ValueError("truncated local snapshot")
        origin_stat = os.fstat(origin)
        if (
            self.layer["base_inode"],
            self.layer["base_size"],
            self.layer["base_fingerprint"],
        ) != (origin_stat.st_ino, origin_stat.st_size, fingerprint(origin)):
            raise ValueError("snapshot does not belong to this immutable origin")
        self.identity = dict(
            id=self.layer["snapshot_id"],
            manifest=hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode()
            ).hexdigest(),
            inode=st.st_ino,
            device=st.st_dev,
        )
        if not self.identity["id"]:
            raise ValueError("missing snapshot ID")
        self.local = []
        for r in self.layer["local_ranges"] or []:
            lo, end = r["offset"], r["offset"] + r["length"]
            if (
                not (0 <= lo < end <= self.size)
                or self.local
                and lo < self.local[-1][1]
            ):
                raise ValueError("invalid frozen ownership ranges")
            self.local.append((lo, end))
        self.index_extents()

    def index_extents(self):
        self.map = []
        self.mapped = False
        if is_xfs(self.file.fileno()):
            try:
                self.map = list(mappings(self.file))
                self.mapped = True
            except OSError as e:
                # EBADR is FIEMAP's response to an unsupported input flag.
                # A partial extent list also has to be discarded on fallback.
                if e.errno not in (
                    errno.ENOTTY,
                    errno.EOPNOTSUPP,
                    errno.ENOSYS,
                    errno.EBADR,
                ):
                    raise
        self.local_starts = [r[0] for r in self.local]
        self.map_starts = [r[0] for r in self.map]

    def boundaries(self):
        yield self.size
        yield self.layer["base_size"]
        for ranges in (self.local, self.map):
            for r in ranges:
                yield r[0]
                yield r[1]

    def at(self, pos):
        if pos >= self.size:
            return "zero", None
        i = bisect.bisect_right(self.local_starts, pos) - 1
        if pos < self.layer["base_size"] and (i < 0 or self.local[i][1] <= pos):
            return "origin", None
        if not self.mapped:
            return "data", None
        i = bisect.bisect_right(self.map_starts, pos) - 1
        if i < 0 or self.map[i][1] <= pos:
            return "zero", None
        lo, _, phys, flags = self.map[i]
        if flags & ~KNOWN:
            return "data", None
        if flags & UNWRITTEN:
            return "zero", None
        address = (
            (self.identity["device"], phys + pos - lo)
            if phys and flags & SHARED
            else None
        )
        return "data", address


def plan(origin_size, previous, current):
    bounds = {0, current.size, origin_size, *current.boundaries()}
    if previous:
        bounds.update(previous.boundaries())
    points = sorted(x for x in bounds if 0 <= x <= current.size)
    changes = []
    shared = 0
    for start, end in zip(points, points[1:]):
        old = (
            previous.at(start)
            if previous
            else ("origin" if start < origin_size else "zero", None)
        )
        new = current.at(start)
        if new == old and (new[0] != "data" or new[1] is not None):
            if new[0] == "data":
                shared += end - start
            continue
        kind = new[0]
        if (
            changes
            and changes[-1]["kind"] == kind
            and changes[-1]["offset"] + changes[-1]["length"] == start
        ):
            changes[-1]["length"] += end - start
        else:
            changes.append(dict(offset=start, length=end - start, kind=kind))
    return changes, shared


def valid_image_names(names, delta_allowed):
    split = {"checkpoint.img", "pages_meta.img", "pages.img"}
    return names in ({"checkpoint.img"}, split) or (
        delta_allowed and names == split | {"memory-delta.json"}
    )


def capture_digests(snapshot, snapshot_id, delta_allowed):
    capture = json.loads((snapshot / "capture.json").read_text())
    if capture["snapshot_id"] != snapshot_id:
        raise ValueError("wrong process image capture ID")
    images = capture["images"]
    if not valid_image_names(set(images), delta_allowed):
        raise ValueError("unknown capture image set")
    return images


class FullSnapshot(LocalSnapshot):
    """A fresh sandbox's frozen file is a complete XFS inode, with no origin."""

    def __init__(self, directory, stack):
        (self.entry,) = json.loads((directory / "filestores.json").read_text())[
            "filestores"
        ]
        if self.entry["file"] != "filestore-0" or "delta" in self.entry:
            raise ValueError("expected one complete root filestore")
        self.file = stack.enter_context(
            (directory / "filestore-0").open("rb", buffering=0)
        )
        st = os.fstat(self.file.fileno())
        self.size = self.entry["size_bytes"]
        if st.st_size != self.size:
            raise ValueError("truncated complete filestore")
        self.layer = {"base_size": 0}
        self.local = self.local_starts = []
        self.index_extents()
        self.identity = {"device": st.st_dev, "inode": st.st_ino}


class MemoryParent(NamedTuple):
    generation: str
    main_bytes: int
    fd: int


def compose_pages(image, target, generation, parent, stats=None):
    """Copy inherited ranges before issuing any writes to the destination."""
    delta = json.loads((image / "memory-delta.json").read_text())
    if delta["generation"] != generation or (
        delta.get("parent") and (not parent or delta["parent"] != parent.generation)
    ):
        raise ValueError("wrong memory delta generation")
    main = delta["main_logical_bytes"]
    if main < 0 or main % PAGE:
        raise ValueError("invalid main memory size")
    if stats is None:
        stats = {}
    if delta.get("parent") and not 0 <= parent.main_bytes <= os.fstat(parent.fd).st_size:
        raise ValueError("truncated memory parent")
    with (image / "pages.img").open("rb", buffering=0) as src, create(target) as dst:
        inherited = delta.get("inherited") or []
        gaps = []
        size = os.fstat(src.fileno()).st_size
        if size % PAGE:
            raise ValueError("unaligned capture")
        # Cursor in the compact capture and cursor in the composed stream.
        captured = logical = 0
        for r in inherited:
            out, old, length = r["out_logical_off"], r["parent_pages_off"], r["length"]
            if (
                not delta.get("parent")
                or out < logical
                or old < 0
                or length <= 0
                or out % PAGE or old % PAGE or length % PAGE
                or out + length > main
                or old + length > parent.main_bytes
            ):
                raise ValueError("invalid inherited memory range")
            gap = out - logical
            if gap:
                gaps.append((captured, gap, logical))
            captured += gap
            logical = out + length
        if size - captured < main - logical:
            raise ValueError("truncated memory capture")
        # Includes the trailing pages of private MemoryFiles after the main stream.
        gaps.append((captured, size - captured, logical))
        start = time.monotonic()
        os.ftruncate(dst, size + logical - captured)
        for r in inherited:
            range_copy(parent.fd, dst, r["length"], r["parent_pages_off"], r["out_logical_off"])
        stats.update(inherited_segments=len(inherited), ram_copy_ms=elapsed(start))
        start = time.monotonic()
        for offset, length, dest in gaps:
            write_range(src.fileno(), dst, offset, length, dest)
        stats["ram_write_ms"] = elapsed(start)
    return dict(mainBytes=main, capturedBytes=size, inheritedBytes=logical - captured)


def publish(cache, frozen, image, output, origin=None, memory_generation=None, memory_parent=None, stats=None):
    if stats is None:
        stats = {}
    stats.update(inherited_segments=0, ram_copy_ms=0, ram_write_ms=0)
    latest = cache / "latest.json"
    prior = json.loads(latest.read_text()) if latest.exists() else None
    with contextlib.ExitStack() as stack:

        def load(directory):
            return (
                LocalSnapshot(directory, origin, stack)
                if origin is not None
                else FullSnapshot(directory, stack)
            )

        current = load(frozen)
        previous = parent = None
        if prior:
            remote = Path(prior["remote"])
            try:
                receipt = json.loads((remote / "incremental.json").read_text())
                if receipt["generation"] != prior["generation"]:
                    raise ValueError("parent generation does not match local freeze")
                previous = load(cache / prior["frozen"])
                if previous.identity != receipt["local"]:
                    raise ValueError("parent filestore identity mismatch")
                parent = stack.enter_context(
                    (remote / "filestores/filestore-0").open("rb", buffering=0)
                )
            except FileNotFoundError:
                # Public snapshot deletion can race a subsequent checkpoint. The
                # open parent FD pins any selected inode through the composition.
                previous = parent = None
        if parent and os.fstat(parent.fileno()).st_size != previous.size:
            raise ValueError("truncated parent filestore")
        base_size = os.fstat(origin).st_size if origin is not None else 0
        changes, shared = plan(base_size, previous, current)
        directory = output / "filestores"
        directory.mkdir()
        target = directory / "filestore-0"
        with create(target) as dst:
            start = time.monotonic()
            inherited = parent.fileno() if parent else origin
            if inherited is not None:
                range_copy(inherited, dst, min(current.size, os.fstat(inherited).st_size), 0, 0)
            os.ftruncate(dst, current.size)
            for r in changes:
                if r["kind"] == "origin":
                    range_copy(origin, dst, r["length"], r["offset"], r["offset"])
            stats["rwfs_copy_ms"] = elapsed(start)
            start = time.monotonic()
            for r in changes:
                if r["kind"] == "zero":
                    punch(dst, r["offset"], r["length"])
            stats["rwfs_punch_ms"] = elapsed(start)
            start = time.monotonic()
            for r in changes:
                if r["kind"] == "data":
                    write_range(current.file.fileno(), dst, r["offset"], r["length"], r["offset"])
                elif r["kind"] not in ("origin", "zero"):
                    raise ValueError("unsupported frozen range")
            stats["rwfs_write_ms"] = elapsed(start)
        with target.open("rb", buffering=0) as result:
            if os.fstat(result.fileno()).st_size != current.size or fingerprint(result.fileno()) != current.entry["fingerprint"]:
                raise ValueError("composed filestore differs from frozen capture")
        entry = {k: v for k, v in current.entry.items() if k != "delta"}
        (directory / "filestores.json").write_text(json.dumps({"filestores": [entry]}))
        external_pages = bool(memory_generation)
        names = {p.name for p in image.iterdir()}
        if not valid_image_names(names, external_pages):
            raise ValueError("unexpected process image set")
        expected = capture_digests(frozen, current.identity["id"], external_pages) if origin else None
        skip_copy = ("pages.img", "memory-delta.json") if external_pages else ()
        image_dest = output / ".process-images"
        start = time.monotonic()
        hashes = publish_images(image, names, expected, image_dest, skip_copy)
        stats["image_hash_ms"] = elapsed(start)
        memory = None
        if memory_generation:
            memory = compose_pages(image, image_dest / "pages.img", memory_generation, memory_parent, stats)
            (image_dest / "pages.img").rename(output / "pages.img")
        for name in names:
            if name in skip_copy:
                continue
            (image_dest / name).rename(output / name)
        image_dest.rmdir()
        generation = memory_generation or str(uuid.uuid4())
        receipt = {
            "generation": generation,
            "local": current.identity,
            "sharedLocalBytes": shared,
            "rwfsUploadBytes": sum(r["length"] for r in changes if r["kind"] == "data"),
            "parentGeneration": prior["generation"] if previous else None,
            "fromPrevious": previous is not None,
            "images": hashes,
        }
        receipt["zeroBytes"] = sum(r["length"] for r in changes if r["kind"] == "zero")
        if memory is not None:
            receipt["memory"] = memory
        tmp_receipt = output / ".incremental.tmp"
        with tmp_receipt.open("x") as f:
            json.dump(receipt, f)
        tmp_receipt.replace(output / "incremental.json")
        return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("cache", "frozen", "image", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--flock-fd", type=int, required=True)
    parser.add_argument("--origin-fd", type=int)
    parser.add_argument("--memory-generation")
    parser.add_argument("--memory-parent", nargs=3, metavar=("GENERATION", "MAIN_BYTES", "FD"))
    args = parser.parse_args()
    parent = args.memory_parent
    if parent:
        parent = MemoryParent(parent[0], int(parent[1]), int(parent[2]))
    fcntl.flock(args.flock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    stats = {}
    publish(args.cache, args.frozen, args.image, args.output, args.origin_fd, args.memory_generation, parent, stats)
    print(json.dumps(stats))
