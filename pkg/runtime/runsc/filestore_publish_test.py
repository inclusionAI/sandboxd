import errno
import json
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import filestore_publish as fp

from filestore_publish import MemoryParent, compose_pages, fingerprint, punch, publish

PAGE = 4096


class Generations(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cache = self.root / "cache"
        self.cache.mkdir()
        self.images = self.root / "images"
        self.images.mkdir()
        (self.images / "checkpoint.img").write_bytes(b"process-memory")
        self.want = bytearray(os.urandom(64 * PAGE))

    def capture(self, idx, previous=None):
        current = self.cache / f"frozen-{idx}"
        current.mkdir()
        target = current / "filestore-0"
        if previous:
            subprocess.run(
                ["cp", "--reflink=always", previous / "filestore-0", target], check=True
            )
            with target.open("r+b", buffering=0) as f:
                f.seek(PAGE)
                f.write(bytes([idx]) * PAGE)
                self.want[PAGE : 2 * PAGE] = bytes([idx]) * PAGE
                punch(f.fileno(), 3 * PAGE, PAGE)
                self.want[3 * PAGE : 4 * PAGE] = bytes(PAGE)
        else:
            target.write_bytes(self.want)
        entry = dict(
            file="filestore-0",
            size_bytes=len(self.want),
            fingerprint=fingerprint(target),
        )
        (current / "filestores.json").write_text(json.dumps({"filestores": [entry]}))
        remote = self.root / f"output-{idx}"
        remote.mkdir()
        receipt = publish(self.cache, current, self.images, remote)
        self.assertEqual((remote / "filestores/filestore-0").read_bytes(), self.want)
        self.assertEqual((remote / "checkpoint.img").read_bytes(), b"process-memory")
        return current, remote, receipt

    def test_fresh_split_copy_and_cache_barriers(self):
        pages = os.urandom(3 * PAGE)
        (self.images / "pages.img").write_bytes(pages)
        (self.images / "pages_meta.img").write_bytes(b"meta")
        synced = []
        real_sync = os.fsync

        def sync(fd):
            synced.append(Path(os.readlink(f"/proc/self/fd/{fd}")))
            real_sync(fd)

        with patch.object(os, "fsync", side_effect=sync), patch.object(
            os, "copy_file_range", wraps=os.copy_file_range
        ) as copy:
            frozen, output, receipt = self.capture(1)
        self.assertGreaterEqual(copy.call_count, 2)
        self.assertEqual(synced, [self.cache / "latest.tmp", self.cache])
        self.assertEqual((output / "pages.img").read_bytes(), pages)
        self.assertNotIn("pages.img", receipt["images"])
        self.assertEqual(receipt["images"]["pages_meta.img"], hashlib.sha256(b"meta").hexdigest())
        self.assertEqual(json.loads((output / "incremental.json").read_text()), receipt)
        self.assertFalse((output / ".incremental.tmp").exists())
        head = self.cache / "latest.json"
        old = head.read_bytes()
        with patch.object(os, "fsync", side_effect=OSError(errno.EIO, "head")):
            with self.assertRaises(OSError):
                self.capture(2)
        self.assertEqual(head.read_bytes(), old)
        self.assertTrue(frozen.exists())

    def test_local_copy_fallback_and_error(self):
        source = self.root / "src"
        source.write_bytes(b"abcd" * PAGE)
        dest = self.root / "dst"
        with source.open("rb") as src, dest.open("wb") as dst:
            with patch.object(os, "copy_file_range", side_effect=[1, OSError(errno.EXDEV, "cross mount")]):
                fp.copy_extent(src, dst, 1, 5, 3)
            with patch.object(os, "copy_file_range", side_effect=OSError(errno.EIO, "disk")):
                with self.assertRaises(OSError):
                    fp.copy_extent(src, dst, 0, 3)
        self.assertEqual(dest.read_bytes(), bytes(3) + b"bcdab")

    def test_inherited_pages_require_range_copy(self):
        # A cross-device inherited copy must propagate EXDEV. Only the local
        # stream has the userspace fallback tested above.
        src = self.root / "rw-parent"
        src.write_bytes(b"P" * PAGE)
        (self.images / "pages.img").write_bytes(b"")
        delta = dict(generation="child", parent="base", main_logical_bytes=PAGE,
                     inherited=[dict(out_logical_off=0, parent_pages_off=0, length=PAGE)])
        (self.images / "memory-delta.json").write_text(json.dumps(delta))
        with src.open("rb") as f:
            parent = MemoryParent("base", PAGE, f.fileno())
            with patch.object(os, "copy_file_range", side_effect=OSError(errno.EXDEV, "cross mount")):
                with self.assertRaises(OSError) as failure:
                    compose_pages(self.images, self.root / "cross", "child", parent)
                self.assertEqual(failure.exception.errno, errno.EXDEV)
            with patch.object(os, "copy_file_range", wraps=os.copy_file_range) as copy:
                result = compose_pages(self.images, self.root / "same", "child", parent)
                copy.assert_called_once()
                self.assertEqual(copy.call_args.args[0], parent.fd)
                self.assertEqual(result["inheritedBytes"], PAGE)
                self.assertEqual((self.root / "same").read_bytes(), src.read_bytes())

    def test_failed_composition_keeps_parent(self):
        frozen, _, _ = self.capture(1)
        head = self.cache / "latest.json"
        old = head.read_bytes()
        (self.images / "pages.img").write_bytes(b"x" * PAGE)
        (self.images / "pages_meta.img").write_bytes(b"meta")
        delta = dict(generation="next", main_logical_bytes=2 * PAGE)
        (self.images / "memory-delta.json").write_text(json.dumps(delta))
        next_frozen = self.cache / "frozen-next"
        shutil.copytree(frozen, next_frozen)
        output = self.root / "next"
        output.mkdir()
        with self.assertRaisesRegex(ValueError, "truncated memory"):
            publish(self.cache, next_frozen, self.images, output, memory_generation="next")
        self.assertFalse((output / "incremental.json").exists())
        self.assertEqual(head.read_bytes(), old)
        self.assertTrue(frozen.exists())

    def test_adjacent_and_deleted_parent(self):
        a, parent, _ = self.capture(1)
        b, remote, receipt = self.capture(2, a)
        self.assertTrue(receipt["fromPrevious"])
        self.assertEqual(receipt["rwfsUploadBytes"], PAGE)
        self.assertEqual(
            (parent / "filestores/filestore-0").stat().st_size, len(self.want)
        )
        shutil.rmtree(remote)
        _, _, third = self.capture(3, b)
        self.assertFalse(third["fromPrevious"])
        self.assertGreater(third["rwfsUploadBytes"], PAGE)

    def test_lazy_origin_and_hole(self):
        origin = self.root / "base"
        origin.mkdir()
        base = origin / "filestore-0"
        base.write_bytes(self.want)
        (self.cache / "origin").write_text(str(origin))
        local = self.cache / "frozen-a"
        local.mkdir()
        backing = local / "filestore-0"
        with backing.open("wb") as f:
            f.truncate(len(self.want))
            f.seek(4 * PAGE)
            f.write(b"W" * PAGE)
        self.want[4 * PAGE : 5 * PAGE] = b"W" * PAGE
        self.want[5 * PAGE : 6 * PAGE] = bytes(PAGE)
        complete = self.root / "expected"
        complete.write_bytes(self.want)
        layer = dict(
            snapshot_id="capture-a",
            base_inode=base.stat().st_ino,
            base_size=len(self.want),
            base_fingerprint=fingerprint(base),
            local_ranges=[dict(offset=4 * PAGE, length=2 * PAGE)],
        )
        entry = dict(
            file="filestore-0",
            size_bytes=len(self.want),
            fingerprint=fingerprint(complete),
            delta={"frozen": layer},
        )
        (local / "filestores.json").write_text(json.dumps({"filestores": [entry]}))
        digest = hashlib.sha256(
            (self.images / "checkpoint.img").read_bytes()
        ).hexdigest()
        (local / "capture.json").write_text(
            json.dumps(
                {"snapshot_id": "capture-a", "images": {"checkpoint.img": digest}}
            )
        )
        target = self.root / "restorable"
        target.mkdir()
        inherited = []
        real_copy = os.copy_file_range

        def trace_copy(src, dst, *args, **kwargs):
            if os.path.samefile(src, base):
                self.assertEqual(os.fstat(src).st_dev, os.fstat(dst).st_dev)
                inherited.append(args[0])
            return real_copy(src, dst, *args, **kwargs)

        with patch.object(os, "copy_file_range", side_effect=trace_copy):
            result = publish(self.cache, local, self.images, target)
        self.assertEqual(inherited, [len(self.want)])
        self.assertEqual((target / "filestores/filestore-0").read_bytes(), self.want)
        self.assertEqual(result["rwfsUploadBytes"], PAGE)

        # An independently bound compact stream must be checked even when
        # the memory publisher consumes it separately.
        head = (self.cache / "latest.json").read_bytes()
        (self.images / "pages.img").write_bytes(bytes(PAGE))
        (self.images / "pages_meta.img").write_bytes(b"metadata")
        hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in self.images.iterdir()}
        (local / "capture.json").write_text(json.dumps({"snapshot_id": "capture-a", "images": hashes}))
        (self.images / "pages.img").write_bytes(b"x" * PAGE)
        bad = self.root / "bad"
        bad.mkdir()
        with self.assertRaisesRegex(ValueError, "digest mismatch for pages.img"):
            publish(self.cache, local, self.images, bad, skip_pages_img=True)
        self.assertEqual((self.cache / "latest.json").read_bytes(), head)
        self.assertFalse((bad / "incremental.json").exists())

    def test_complete_memory_remap_and_private_tail(self):
        source = self.root / "parent.img"
        source.write_bytes(b"A" * PAGE + b"B" * PAGE)
        (self.images / "pages.img").write_bytes(b"X" * PAGE + b"T" * PAGE)
        ranges = [
            dict(out_logical_off=0, parent_pages_off=PAGE, length=PAGE),
            dict(out_logical_off=2 * PAGE, parent_pages_off=0, length=PAGE),
        ]
        delta = dict(generation="child", parent="parent", main_logical_bytes=3 * PAGE, inherited=ranges)
        manifest = self.images / "memory-delta.json"
        manifest.write_text(json.dumps(delta))
        output = self.root / "child.img"
        with source.open("rb") as f:
            source.unlink()  # The FD pinned before capture must suffice.
            parent = MemoryParent("parent", 2 * PAGE, f.fileno())
            receipt = compose_pages(self.images, output, "child", parent)
            self.assertEqual(output.read_bytes(), b"B" * PAGE + b"X" * PAGE + b"A" * PAGE + b"T" * PAGE)
            self.assertEqual(receipt["inheritedBytes"], 2 * PAGE)
            for field, value in (("parent", "other"), ("inherited", ranges[::-1]), ("main_logical_bytes", 5 * PAGE)):
                with self.subTest(field=field):
                    manifest.write_text(json.dumps({**delta, field: value}))
                    with self.assertRaises(ValueError):
                        compose_pages(self.images, self.root / field, "child", parent)


if __name__ == "__main__":
    unittest.main()
