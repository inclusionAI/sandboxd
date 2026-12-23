import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).parent))
import filestore_publish as fp

from filestore_publish import MemoryParent, compose_pages, punch, publish

def fingerprint(path):
    with path.open("rb") as src:
        return fp.fingerprint(src.fileno())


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
        (self.cache / "latest.json").write_text(json.dumps(dict(generation=receipt["generation"], remote=str(remote), frozen=current.name)))
        return current, remote, receipt

    def test_fresh_split_copy_and_cache_barriers(self):
        pages = os.urandom(3 * PAGE)
        (self.images / "pages.img").write_bytes(pages)
        (self.images / "pages_meta.img").write_bytes(b"meta")
        frozen, output, receipt = self.capture(1)
        self.assertEqual((output / "pages.img").read_bytes(), pages)
        self.assertNotIn("pages.img", receipt["images"])
        self.assertEqual(receipt["images"]["pages_meta.img"], hashlib.sha256(b"meta").hexdigest())
        self.assertEqual(json.loads((output / "incremental.json").read_text()), receipt)
        self.assertFalse((output / ".incremental.tmp").exists())

    def test_truncated_parent(self):
        frozen, remote, _ = self.capture(1)
        (remote / "filestores/filestore-0").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "truncated parent"):
            self.capture(2, frozen)

    def test_inherited_pages_require_range_copy(self):
        # A cross-device inherited copy must propagate EXDEV.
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

        with patch.object(os, "copy_file_range", side_effect=trace_copy), base.open("rb") as src:
            result = publish(self.cache, local, self.images, target, src.fileno())
        self.assertEqual(inherited, [len(self.want)])
        self.assertEqual((target / "filestores/filestore-0").read_bytes(), self.want)
        self.assertEqual(result["rwfsUploadBytes"], PAGE)

        self.assertFalse((self.cache / "latest.json").exists())
        # Shrink the previous generation, then restore the missing suffix
        # inside the immutable base. No current dirty extent covers it.
        small = self.cache / "frozen-small"
        shutil.copytree(local, small)
        short = self.root / "short"
        short.mkdir()
        with (small / "filestore-0").open("r+b") as f:
            f.truncate(16 * PAGE)
        complete.write_bytes(self.want[:16 * PAGE])
        entry.update(size_bytes=16 * PAGE, fingerprint=fingerprint(complete))
        (small / "filestores.json").write_text(json.dumps({"filestores": [entry]}))
        grown = self.root / "grown"
        grown.mkdir()
        with base.open("rb") as src:
            prior = publish(self.cache, small, self.images, short, src.fileno())
            (self.cache / "latest.json").write_text(json.dumps(dict(generation=prior["generation"], remote=str(short), frozen=small.name)))
            publish(self.cache, local, self.images, grown, src.fileno())
        self.assertEqual((grown / "filestores/filestore-0").read_bytes(), self.want)

    def test_head_middle_tail_and_full_fallback(self):
        original = self.root / "old"
        original.write_bytes(b"A" * PAGE + b"B" * PAGE)
        compact = b"h" * PAGE + b"m" * PAGE + b"t" * PAGE + b"p" * PAGE
        (self.images / "pages.img").write_bytes(compact)
        delta = dict(generation="g", parent="old", main_logical_bytes=5 * PAGE, inherited=[
            dict(out_logical_off=PAGE, parent_pages_off=PAGE, length=PAGE),
            dict(out_logical_off=3 * PAGE, parent_pages_off=0, length=PAGE)])
        marker = self.images / "memory-delta.json"
        marker.write_text(json.dumps(delta))
        with original.open("rb") as src:
            parent = MemoryParent("old", PAGE * 2, src.fileno())
            compose_pages(self.images, self.root / "composed", "g", parent)
            want = b"".join(bytes([c]) * PAGE for c in b"hBmAtp")
            self.assertEqual((self.root / "composed").read_bytes(), want)
            original.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "truncated memory parent"):
                compose_pages(self.images, self.root / "invalid", "g", parent)
            marker.write_text(json.dumps(dict(generation="g", parent="", main_logical_bytes=3 * PAGE, inherited=[])))
            compose_pages(self.images, self.root / "full", "g", parent)
            self.assertEqual((self.root / "full").read_bytes(), compact)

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
