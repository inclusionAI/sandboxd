"""Archive contract tests; no gVisor execution or network access required."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


CORE_MEMBERS = (
    "runsc",
    "containerd-shim-runsc-v1",
    "gvisor-bin/gvisor_sentry",
)
MEMBERS_1012 = (
    "runsc",
    "containerd-shim-runsc-v1",
    "gvisor-bin/checkpointgofer",
    "gvisor-bin/gvisor_sentry",
    "gvisor-bin/gvisor-sentry-prewarmer",
    "gvisor-bin/runsc-fd-parking",
    "gvisor-bin/runsc-metric-server",
)
MEMBERS_1222 = MEMBERS_1012 + (
    "gvisor-bin/runsc-netgofer",
    "gvisor-bin/gvisor-proc-umounter",
)
MEMBERS_FUTURE = MEMBERS_1222 + (
    "gvisor-bin/runsc-future-helper",
)
INSTALLER = Path(__file__).with_name("install-gvisor.sh")


class InstallTest(unittest.TestCase):
    def check_archive(
        self,
        members=MEMBERS_1012,
        extra=None,
        bad_hash=False,
        success=False,
        prefix="./",
        raw_members=None,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "gvisor.tar.bz2"
            destination = root / "bin"
            entries = raw_members if raw_members is not None else [prefix + name for name in members]
            with tarfile.open(archive, "w:bz2") as output:
                for name in entries:
                    info = tarfile.TarInfo(name)
                    data = f"payload:{name}\n".encode()
                    info.size = len(data)
                    output.addfile(info, io.BytesIO(data))
                if extra:
                    if isinstance(extra, (list, tuple)):
                        for item in extra:
                            output.addfile(item)
                    else:
                        output.addfile(extra)
            digest = hashlib.sha512(archive.read_bytes()).hexdigest()
            result = subprocess.run(
                ["bash", str(INSTALLER), str(archive), "0" * 128 if bad_hash else digest,
                 str(destination)], capture_output=True, text=True,
            )
            self.assertEqual(result.returncode == 0, success, result.stderr)
            if success:
                for name in members:
                    self.assertTrue(os.access(destination / name, os.X_OK))
                    self.assertEqual(
                        (destination / name).read_bytes(),
                        f"payload:{prefix}{name}\n".encode(),
                    )
            else:
                self.assertFalse(destination.exists())

    def test_complete_bundle_1012_seven_files(self):
        self.check_archive(members=MEMBERS_1012, success=True)

    def test_complete_bundle_1222_nine_files(self):
        self.check_archive(members=MEMBERS_1222, success=True)

    def test_complete_bundle_future_ten_files(self):
        self.check_archive(members=MEMBERS_FUTURE, success=True)

    def test_complete_bundle_with_explicit_directories(self):
        dirs = []
        for name in ("./", "./gvisor-bin/"):
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            dirs.append(info)
        self.check_archive(members=MEMBERS_1222, extra=dirs, success=True)

    def test_complete_bundle_with_spaced_owner_group(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "gvisor.tar.bz2"
            destination = root / "bin"
            with tarfile.open(archive, "w:bz2", format=tarfile.PAX_FORMAT) as output:
                for dir_name in ("./", "./gvisor-bin/"):
                    info = tarfile.TarInfo(dir_name)
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    info.uname = "domain user"
                    info.gname = "domain admins"
                    output.addfile(info)
                for name in MEMBERS_1222:
                    info = tarfile.TarInfo("./" + name)
                    data = f"payload:{name}\n".encode()
                    info.size = len(data)
                    info.uname = "domain user"
                    info.gname = "domain admins"
                    output.addfile(info, io.BytesIO(data))
            digest = hashlib.sha512(archive.read_bytes()).hexdigest()
            result = subprocess.run(
                ["bash", str(INSTALLER), str(archive), digest, str(destination)],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in MEMBERS_1222:
                self.assertTrue(os.access(destination / name, os.X_OK))

    def test_leading_dash_helper_rejected(self):
        self.check_archive(members=MEMBERS_1012 + ("gvisor-bin/-dash-helper",))

    def test_non_searchable_directory_cleans_up_stage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "gvisor.tar.bz2"
            destination = root / "bin"
            with tarfile.open(archive, "w:bz2") as output:
                bad_dir = tarfile.TarInfo("./gvisor-bin/")
                bad_dir.type = tarfile.DIRTYPE
                bad_dir.mode = 0o644
                output.addfile(bad_dir)
                for name in MEMBERS_1012:
                    info = tarfile.TarInfo("./" + name)
                    data = b"payload\n"
                    info.size = len(data)
                    output.addfile(info, io.BytesIO(data))
            digest = hashlib.sha512(archive.read_bytes()).hexdigest()
            result = subprocess.run(
                ["bash", str(INSTALLER), str(archive), digest, str(destination)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(list(destination.glob(".gvisor-install.*")), [])
            self.assertFalse((destination / "runsc").exists())

    def test_bad_checksum(self):
        self.check_archive(bad_hash=True)

    def test_missing_core_member(self):
        for member in CORE_MEMBERS:
            with self.subTest(member=member):
                self.check_archive(members=tuple(name for name in MEMBERS_1012 if name != member))

    def test_duplicate(self):
        self.check_archive(members=MEMBERS_1012 + ("runsc",))

    def test_duplicate_with_and_without_dot_slash(self):
        raw = ["./" + name for name in MEMBERS_1012] + ["runsc"]
        self.check_archive(raw_members=raw)

    def test_duplicate_helper(self):
        self.check_archive(members=MEMBERS_1012 + ("gvisor-bin/gvisor_sentry",))

    def test_unexpected_top_level_file(self):
        self.check_archive(members=MEMBERS_1012 + ("extra",))

    def test_traversal(self):
        for bad in ("../escape", "gvisor-bin/../escape", "gvisor-bin/.."):
            with self.subTest(bad=bad):
                self.check_archive(members=MEMBERS_1012 + (bad,))

    def test_hidden_file(self):
        for bad in (".hidden", "gvisor-bin/.hidden"):
            with self.subTest(bad=bad):
                self.check_archive(members=MEMBERS_1012 + (bad,))

    def test_nested_subdirectory(self):
        self.check_archive(members=MEMBERS_1012 + ("gvisor-bin/nested/helper",))
        dir_info = tarfile.TarInfo("./gvisor-bin/nested/")
        dir_info.type = tarfile.DIRTYPE
        self.check_archive(extra=dir_info)
        dir_no_slash = tarfile.TarInfo("./gvisor-bin/nested")
        dir_no_slash.type = tarfile.DIRTYPE
        self.check_archive(extra=dir_no_slash)

    def test_symlink(self):
        info = tarfile.TarInfo("./runsc")
        info.type = tarfile.SYMTYPE
        info.linkname = "/bin/sh"
        self.check_archive(members=MEMBERS_1012[1:], extra=info)

        helper_link = tarfile.TarInfo("./gvisor-bin/runsc-netgofer")
        helper_link.type = tarfile.SYMTYPE
        helper_link.linkname = "/bin/sh"
        self.check_archive(members=MEMBERS_1012, extra=helper_link)

    def test_hardlink(self):
        info = tarfile.TarInfo("./runsc")
        info.type = tarfile.LNKTYPE
        info.linkname = "./gvisor-bin/gvisor_sentry"
        self.check_archive(members=MEMBERS_1012[1:], extra=info)

    def test_special_fifo_member(self):
        info = tarfile.TarInfo("./gvisor-bin/fifo-helper")
        info.type = tarfile.FIFOTYPE
        self.check_archive(members=MEMBERS_1012, extra=info)

    def test_unexpected_directory(self):
        info = tarfile.TarInfo("../escape/")
        info.type = tarfile.DIRTYPE
        self.check_archive(extra=info)


class LocalBundleTest(unittest.TestCase):
    def stage(
        self,
        members=MEMBERS_1012,
        missing=None,
        same_directory=False,
        nonexecutable=None,
        symlink_helper=None,
        hidden_helper=None,
        nested_subdir=False,
    ):
        helper = INSTALLER.parent.parent / "test/e2e/gvisor-bundle.sh"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source with spaces"
            destination = source if same_directory else root / "output"
            for name in members:
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if name != missing:
                    path.write_text(name)
                    path.chmod(0o644 if name == nonexecutable else 0o755)
            if symlink_helper:
                link_path = source / symlink_helper
                link_path.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(source / "gvisor-bin/gvisor_sentry", link_path)
            if hidden_helper:
                hidden_path = source / hidden_helper
                hidden_path.parent.mkdir(parents=True, exist_ok=True)
                hidden_path.write_text("hidden")
                hidden_path.chmod(0o755)
            if nested_subdir:
                (source / "gvisor-bin/nested").mkdir(parents=True, exist_ok=True)
            result = subprocess.run(
                ["bash", "-ec", '. "$1"; copy_gvisor_bundle "$2" "$3"',
                 "test", str(helper), str(source / "runsc"), str(destination)],
                capture_output=True, text=True,
            )
            failed = any(
                (missing, nonexecutable, symlink_helper, hidden_helper, nested_subdir)
            )
            self.assertEqual(result.returncode == 0, not failed, result.stderr)
            if failed:
                self.assertFalse(destination.exists())
            else:
                for name in members:
                    self.assertEqual((destination / name).read_text(), name)
                    self.assertTrue(os.access(destination / name, os.X_OK))

    def test_complete_local_bundle_1012(self):
        self.stage(members=MEMBERS_1012)

    def test_complete_local_bundle_1222(self):
        self.stage(members=MEMBERS_1222)

    def test_complete_local_bundle_future(self):
        self.stage(members=MEMBERS_FUTURE)

    def test_already_staged_bundle(self):
        self.stage(members=MEMBERS_1222, same_directory=True)

    def test_each_missing_core_member(self):
        for member in CORE_MEMBERS:
            with self.subTest(member=member):
                self.stage(missing=member)

    def test_nonexecutable_helper(self):
        self.stage(nonexecutable="gvisor-bin/checkpointgofer")

    def test_symlink_helper_rejected(self):
        self.stage(symlink_helper="gvisor-bin/runsc-netgofer")

    def test_hidden_helper_rejected(self):
        self.stage(hidden_helper="gvisor-bin/.hidden")

    def test_leading_dash_helper_rejected(self):
        self.stage(hidden_helper="gvisor-bin/-dash-helper")

    def test_nested_subdir_rejected(self):
        self.stage(nested_subdir=True)

    def test_downgrade_removes_stale_sidecars(self):
        helper = INSTALLER.parent.parent / "test/e2e/gvisor-bundle.sh"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            src_1222 = root / "src-1222"
            src_1012 = root / "src-1012"
            destination = root / "output"
            for src, members in ((src_1222, MEMBERS_1222), (src_1012, MEMBERS_1012)):
                for name in members:
                    path = src / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(f"{src.name}:{name}")
                    path.chmod(0o755)

            for src in (src_1222, src_1012):
                result = subprocess.run(
                    ["bash", "-ec", '. "$1"; copy_gvisor_bundle "$2" "$3"',
                     "test", str(helper), str(src / "runsc"), str(destination)],
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

            for name in MEMBERS_1012:
                self.assertEqual((destination / name).read_text(), f"src-1012:{name}")
            self.assertFalse((destination / "gvisor-bin/runsc-netgofer").exists())
            self.assertFalse((destination / "gvisor-bin/gvisor-proc-umounter").exists())


if __name__ == "__main__":
    unittest.main()
