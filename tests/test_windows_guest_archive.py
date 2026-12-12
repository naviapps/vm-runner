"""Run the archive producer on macOS, Linux or in a Windows guest."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from vm_runner.artifacts import WINDOWS_ARCHIVE


class GuestArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "artifacts"
        self.root.mkdir()
        self.output = self.root.parent / "artifacts.zip"

    def archive(self, limit=65536):
        return subprocess.run(
            [sys.executable, "-c", WINDOWS_ARCHIVE, str(self.root), str(self.output), str(limit)],
            capture_output=True,
            text=True,
        )

    def test_deep_unicode_and_hidden_files_retain_relative_paths_and_contents(self):
        relative = Path(*(["long-entry-" + "a" * 40] * 6), "日本語.bin")
        write_root = self.root
        if os.name == "nt":
            write_root = Path("\\\\?\\" + str(write_root))
            self.addCleanup(shutil.rmtree, write_root)
        path = write_root / relative
        path.parent.mkdir(parents=True)
        path.write_bytes(b"native output")
        (self.root / ".hidden").write_bytes(b"hidden output")
        result = self.archive()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["bytes"], self.output.stat().st_size)
        with zipfile.ZipFile(self.output) as archive:
            self.assertEqual(archive.read(relative.as_posix()), b"native output")
            self.assertEqual(archive.read(".hidden"), b"hidden output")

    def test_out_of_range_file_times_do_not_lose_collected_diagnostics(self):
        fixtures = {
            "historical.log": (1971, (1980, 1, 1, 0, 0, 0)),
            "future.log": (2110, (2107, 12, 31, 23, 59, 58)),
        }
        for name, (year, _) in fixtures.items():
            path = self.root / name
            path.write_bytes(name.encode())
            timestamp = datetime(year, 6, 1, tzinfo=UTC).timestamp()
            os.utime(path, (timestamp, timestamp))
        (self.root / "result.json").write_bytes(b"current output")
        original_times = {path.name: path.stat().st_mtime_ns for path in self.root.iterdir()}

        result = self.archive()
        self.assertEqual(result.returncode, 0, result.stderr)
        data = self.output.read_bytes()
        self.assertEqual(
            json.loads(result.stdout),
            {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()},
        )
        with zipfile.ZipFile(self.output) as archive:
            for name, (_, expected_time) in fixtures.items():
                self.assertEqual(archive.getinfo(name).date_time, expected_time)
                self.assertEqual(archive.read(name), name.encode())
            self.assertEqual(archive.read("result.json"), b"current output")
        self.assertEqual(
            {path.name: path.stat().st_mtime_ns for path in self.root.iterdir()}, original_times
        )
        replay = self.archive()
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertEqual(replay.stdout, result.stdout)
        self.assertEqual(self.output.read_bytes(), data)

    def test_empty_tree_does_not_create_an_artifact(self):
        result = self.archive()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNone(json.loads(result.stdout))
        self.assertFalse(self.output.exists())

    def test_fresh_archive_hash_covers_final_bytes_without_rereading(self):
        content = os.urandom(1024 * 1024 + 17)
        (self.root / "result.bin").write_bytes(content)
        limit = 2 * 1024 * 1024
        argv = ["guest", str(self.root), str(self.output), str(limit)]
        receipt = io.StringIO()
        open_path = Path.open

        def open_once(path, mode):
            if not path.parent.samefile(self.root):
                self.assertEqual(mode, "xb", "archive reread")
            return open_path(path, mode)

        with (
            patch.object(sys, "argv", argv),
            patch.object(sys, "stdout", receipt),
            patch.object(Path, "open", open_once),
        ):
            exec(WINDOWS_ARCHIVE, {})

        packed = self.output.read_bytes()
        self.assertEqual(
            json.loads(receipt.getvalue()),
            {"bytes": len(packed), "sha256": hashlib.sha256(packed).hexdigest()},
        )
        with zipfile.ZipFile(self.output) as archive:
            self.assertEqual(archive.read("result.bin"), content)
        replay = self.archive(limit)
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertEqual(replay.stdout, receipt.getvalue())

    def test_artifact_metadata_can_differ_between_a_path_and_open_descriptor(self):
        content = b"native Windows output"
        source = self.root / "result.exe"
        source.write_bytes(content)
        source.chmod(0o700)
        fstat = os.fstat

        def descriptor_metadata(descriptor):
            info = fstat(descriptor)
            return SimpleNamespace(
                st_dev=info.st_dev,
                st_ino=info.st_ino,
                st_mode=info.st_mode & ~0o111,
                st_size=info.st_size,
                st_mtime_ns=info.st_mtime_ns,
                st_ctime_ns=info.st_ctime_ns + 1,
                st_birthtime_ns=getattr(info, "st_birthtime_ns", None),
            )

        argv = ["guest", str(self.root), str(self.output), "65536"]
        with patch.object(sys, "argv", argv), patch.object(os, "fstat", descriptor_metadata):
            for _ in range(2):
                receipt = io.StringIO()
                with patch.object(sys, "stdout", receipt):
                    exec(WINDOWS_ARCHIVE, {})
                packed = self.output.read_bytes()
                self.assertEqual(
                    json.loads(receipt.getvalue()),
                    {"bytes": len(packed), "sha256": hashlib.sha256(packed).hexdigest()},
                )
        with zipfile.ZipFile(self.output) as archive:
            self.assertEqual(archive.read("result.exe"), content)

    def test_zip_footer_stays_within_output_limit(self):
        (self.root / "result.bin").write_bytes(b"x")
        limit = 96
        result = self.archive(limit)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Guest artifact exceeds size limit", result.stderr)
        self.assertEqual(list(self.root.parent.iterdir()), [self.root])
        retry = self.archive()
        self.assertEqual(retry.returncode, 0, retry.stderr)
        with zipfile.ZipFile(self.output) as archive:
            self.assertEqual(archive.read("result.bin"), b"x")

    def test_new_archive_rejects_source_changes_after_inventory(self):
        source = self.root / "result.bin"
        source.write_bytes(b"original")
        original = source.stat()
        open_path = Path.open

        def change_source(path, mode):
            if mode == "xb":
                source.write_bytes(b"modified")
                os.utime(source, ns=(original.st_atime_ns, original.st_mtime_ns + 2_000_000_000))
            return open_path(path, mode)

        argv = ["guest", str(self.root), str(self.output), "65536"]
        with patch.object(sys, "argv", argv), patch.object(Path, "open", change_source):
            with self.assertRaisesRegex(RuntimeError, "content changed"):
                exec(WINDOWS_ARCHIVE, {})
        self.assertEqual(list(self.root.parent.iterdir()), [self.root])

    def test_completed_archive_replay_binds_every_source_chunk(self):
        source = self.root / "result.bin"
        source.write_bytes(b"a" * (1024 * 1024) + b"tail")
        limit = 2 * 1024 * 1024
        first = self.archive(limit=limit)
        self.assertEqual(first.returncode, 0, first.stderr)
        data = self.output.read_bytes()
        modified = self.output.stat().st_mtime_ns
        replay = self.archive(limit=limit)
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertEqual(json.loads(first.stdout), json.loads(replay.stdout))
        self.assertEqual(self.output.read_bytes(), data)
        self.assertEqual(self.output.stat().st_mtime_ns, modified)
        with source.open("r+b") as stream:
            stream.seek(-4, os.SEEK_END)
            stream.write(b"diff")
        changed = self.archive(limit=limit)
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn("cache bytes or ownership changed", changed.stderr)
        self.assertEqual(self.output.read_bytes(), data)
        self.assertEqual(self.output.stat().st_mtime_ns, modified)

    def test_overlapping_publish_reuses_exact_bytes_from_the_winner(self):
        (self.root / "result.bin").write_bytes(b"native result")
        publish = os.link
        argv = ["guest", str(self.root), str(self.output), "65536"]
        receipt = io.StringIO()

        def winner_publishes_first(staged, output, *, follow_symlinks):
            self.assertFalse(follow_symlinks)
            self.assertTrue(staged.parent.parent.samefile(self.output.parent))
            with zipfile.ZipFile(staged) as archive:
                self.assertEqual(archive.read("result.bin"), b"native result")
            # Simulate a winning producer whose final ZIP is already complete.
            output.write_bytes(staged.read_bytes())
            publish(staged, output, follow_symlinks=False)

        with (
            tempfile.TemporaryDirectory() as alternate_temp,
            patch.object(tempfile, "tempdir", alternate_temp),
            patch.object(sys, "argv", argv),
            patch.object(sys, "stdout", receipt),
            patch.object(os, "link", winner_publishes_first),
        ):
            exec(WINDOWS_ARCHIVE, {})
            self.assertEqual(list(Path(alternate_temp).iterdir()), [])

        packed = self.output.read_bytes()
        self.assertEqual(
            json.loads(receipt.getvalue()),
            {"bytes": len(packed), "sha256": hashlib.sha256(packed).hexdigest()},
        )
        self.assertEqual(set(self.root.parent.iterdir()), {self.root, self.output})

    def test_replay_rejects_a_same_length_archive_for_another_destination(self):
        (self.root / "result.bin").write_bytes(b"original")
        original = self.archive()
        self.assertEqual(original.returncode, 0, original.stderr)
        original_output = self.output
        self.output = self.root.parent / "different.zip"
        self.assertEqual(self.archive().returncode, 0)
        foreign = self.output.read_bytes()
        self.assertEqual(len(foreign), original_output.stat().st_size)
        original_output.write_bytes(foreign)
        self.output = original_output

        replay = self.archive()
        self.assertNotEqual(replay.returncode, 0)
        self.assertIn("cache bytes or ownership changed", replay.stderr)
        self.assertEqual(self.output.read_bytes(), foreign)

    def test_partial_existing_archive_is_rejected_without_rewriting_it(self):
        (self.root / "result.json").write_text("native result")
        self.assertEqual(self.archive().returncode, 0)
        partial = self.output.read_bytes()[:32]
        self.output.write_bytes(partial)
        replay = self.archive()
        self.assertNotEqual(replay.returncode, 0)
        self.assertIn("cache bytes or ownership changed", replay.stderr)
        self.assertEqual(self.output.read_bytes(), partial)

    def test_compressible_tree_over_raw_budget_is_rejected_before_creating_zip(self):
        for name in ("first", "second"):
            (self.root / name).write_bytes(bytes(3072))
        result = self.archive(limit=4096)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("6144 bytes exceed the 4096-byte limit", result.stderr)
        self.assertEqual(list(self.root.parent.iterdir()), [self.root])

    def test_links_size_limit_and_existing_destination_are_rejected(self):
        link = self.root / "link"
        try:
            link.symlink_to(self.root.parent, target_is_directory=True)
        except OSError as error:
            if getattr(error, "winerror", None) != 1314:
                raise
        else:
            self.assertNotEqual(self.archive().returncode, 0)
            link.unlink()
        self.output.unlink(missing_ok=True)
        (self.root / "large").write_bytes(os.urandom(4096))
        self.assertNotEqual(self.archive(limit=1024).returncode, 0)
        self.output.write_bytes(b"retained artifact")
        self.assertNotEqual(self.archive().returncode, 0)
        self.assertEqual(self.output.read_bytes(), b"retained artifact")
