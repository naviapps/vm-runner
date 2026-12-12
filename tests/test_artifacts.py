import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from vm_runner.artifacts import MAXIMUM_BYTES, WINDOWS_ARCHIVE, copy_with_digest, store_chunks
from vm_runner.tart import Tart
from vm_runner.vm import Runtime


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
        path = self.root / relative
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
            if not path.is_relative_to(self.root):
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
        open_path = Path.open

        def change_source(path, mode):
            if mode == "xb":
                source.write_bytes(b"modified")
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
            self.assertEqual(staged.parent.parent, self.output.parent)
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
        (self.root / "link").symlink_to(self.root.parent)
        self.assertNotEqual(self.archive().returncode, 0)
        (self.root / "link").unlink()
        self.output.unlink(missing_ok=True)
        (self.root / "large").write_bytes(os.urandom(4096))
        self.assertNotEqual(self.archive(limit=1024).returncode, 0)
        self.output.write_bytes(b"retained artifact")
        self.assertNotEqual(self.archive().returncode, 0)
        self.assertEqual(self.output.read_bytes(), b"retained artifact")


class TartArtifactTransferTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        log = tempfile.TemporaryFile()
        self.addCleanup(log.close)
        self.processes = []
        self.vm = Tart(
            {"tart": "fixture", "tart_home": str(self.root)},
            {},
            {"name": "owned-fixture", "vmProcess": {"pid": 123, "identity": "owned"}},
            lambda: None,
            log,
            runtime=Runtime(run=self.run_guest, popen=self.spawn_guest, identity=lambda _: "owned"),
        )
        self.vm.process = Mock(pid=123, poll=Mock(return_value=None))
        self.vm.verify = Mock()

    def guest_command(self, argv):
        self.assertEqual(argv[:3], ["fixture", "exec", "owned-fixture"])
        return argv[3:]

    def run_guest(self, argv, **options):
        return subprocess.run(self.guest_command(argv), **options)

    def spawn_guest(self, argv, **options):
        process = subprocess.Popen(self.guest_command(argv), **options)
        self.processes.append(process)
        return process

    def test_only_an_absent_artifact_root_is_treated_as_no_artifacts(self):
        source = self.root / "artifacts"
        destination = self.root / "retained.zip"
        self.assertIsNone(self.vm.collect_artifacts(str(self.root), destination))
        source.write_text("not an artifact directory")
        with self.assertRaises(subprocess.CalledProcessError):
            self.vm.collect_artifacts(str(self.root), destination)
        self.assertFalse(destination.exists())

    @unittest.skipUnless(sys.platform == "darwin", "Tart artifact packing uses macOS ditto")
    def test_retains_the_exact_guest_archive_and_receipt(self):
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        data = os.urandom(2 * 1024 * 1024)
        (artifacts / "result.bin").write_bytes(data)
        destination = self.root / "retained.zip"
        with patch.object(self.vm, "execute", wraps=self.vm.execute) as execute:
            receipt = self.vm.collect_artifacts(str(self.root), destination)
        execute.assert_not_called()
        packed = (self.root / "artifacts.zip").read_bytes()
        self.assertEqual(destination.read_bytes(), packed)
        self.assertEqual(
            receipt,
            {
                "path": str(destination),
                "bytes": len(packed),
                "sha256": hashlib.sha256(packed).hexdigest(),
            },
        )
        with zipfile.ZipFile(destination) as archive:
            self.assertEqual(archive.read("artifacts/result.bin"), data)
        self.assertEqual(len(self.processes), 1)

    @unittest.skipUnless(sys.platform == "darwin", "Tart artifact size query uses macOS stat")
    def test_oversized_archive_is_rejected_before_hashing_or_transfer(self):
        destination = self.root / "retained.zip"
        archive = self.root / "artifacts.zip"
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        # Empty files take ZIP headers and directory entries without allocating file blocks.
        for index in range(64):
            (artifacts / f"empty-{index:02}").touch()
        usage = subprocess.check_output(["/usr/bin/du", "-sk", artifacts]).split()[0]
        limit = max(1, int(usage) * 1024)
        observed = []

        transfer = self.vm.execute_chunks

        def stream(*command, **options):
            with closing(transfer(*command, **options)) as chunks:
                for chunk in chunks:
                    observed.append(chunk)
                    yield chunk

        with (
            patch.object(self.vm, "execute_chunks", side_effect=stream),
            patch("vm_runner.tart.MAXIMUM_BYTES", limit),
            self.assertRaisesRegex(RuntimeError, "Guest artifact exceeds size limit"),
        ):
            self.vm.collect_artifacts(str(self.root), destination)
        self.assertGreater(archive.stat().st_size, limit)
        self.assertEqual(b"".join(observed), b"archive-limit\n")
        self.assertEqual(len(self.processes), 1)
        self.assertFalse(destination.exists())

    def test_input_over_budget_is_rejected_before_packaging_or_transfer(self):
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        (artifacts / "result").write_bytes(os.urandom(8192))
        destination = self.root / "retained.zip"
        with (
            patch("vm_runner.tart.MAXIMUM_BYTES", 1),
            self.assertRaisesRegex(RuntimeError, "Guest artifacts exceed size limit"),
        ):
            self.vm.collect_artifacts(str(self.root), destination)
        self.assertFalse((self.root / "artifacts.zip").exists())
        self.assertEqual(len(self.processes), 1)
        self.assertFalse(destination.exists())

    def test_framed_transfer_retains_binary_output_after_a_fragmented_header(self):
        data = b"\n\xffverified\n"
        destination = self.root / "retained.zip"
        digest = hashlib.sha256(data).hexdigest()
        first = f"{len(data)} {digest[:18]}".encode()
        rest = digest[18:].encode() + b"\n" + data[:2]
        chunks = (part for part in (first, rest, data[2:]))
        with patch.object(self.vm, "execute_chunks", return_value=chunks):
            receipt = self.vm.collect_artifacts(str(self.root), destination)
        self.assertEqual(destination.read_bytes(), data)
        self.assertEqual(receipt["sha256"], digest)

    def test_bad_framing_cannot_publish(self):
        destination = self.root / "retained.zip"
        for frame in (b"", b"x" * 81, b"5 bad\nvalid", b"absent\nbody"):
            with (
                self.subTest(frame=frame),
                patch.object(self.vm, "execute_chunks", return_value=(part for part in (frame,))),
                self.assertRaisesRegex(RuntimeError, "Invalid Tart artifact metadata"),
            ):
                self.vm.collect_artifacts(str(self.root), destination)
            self.assertFalse(destination.exists())

    def test_limit_or_failed_exit_cannot_publish_even_with_valid_prefix(self):
        destination = self.root / "retained.zip"
        digest = hashlib.sha256(b"valid").hexdigest()
        stream = self.vm.execute_chunks
        for command, failure in (
            ("os.write(1,header+b'validmore'); time.sleep(30)", RuntimeError),
            ("os.write(1,header+b'valid'); raise SystemExit(7)", subprocess.CalledProcessError),
        ):
            with self.subTest(command=command):
                code = f"import os,time; header = b'5 {digest}\\n'; {command}"
                frames = stream(sys.executable, "-c", code)
                with (
                    patch.object(self.vm, "execute_chunks", return_value=frames),
                    self.assertRaises(failure),
                ):
                    self.vm.collect_artifacts(str(self.root), destination)
                self.assertIsNotNone(self.processes[-1].poll())
                self.assertEqual(list(self.root.iterdir()), [])

    def test_stream_timeout_reaps_the_subprocess(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            list(
                self.vm.execute_chunks(
                    sys.executable, "-c", "import time; time.sleep(30)", timeout=0.1
                )
            )
        self.assertIsNotNone(self.processes[0].poll())

    def test_stream_keeps_stderr_out_of_archive_bytes(self):
        with tempfile.TemporaryFile() as diagnostics:
            output = b"".join(
                self.vm.execute_chunks(
                    sys.executable,
                    "-c",
                    "import os; os.write(2, b'guest warning'); os.write(1, b'archive')",
                    stderr=diagnostics,
                )
            )
            diagnostics.seek(0)
            self.assertEqual(diagnostics.read(), b"guest warning")
        self.assertEqual(output, b"archive")

    def test_stream_rejects_changed_vm_process_ownership_before_spawning(self):
        self.vm.process = Mock()
        self.vm.process.poll.return_value = None
        self.vm.receipt["vmProcess"] = {"pid": 42, "identity": "old"}
        with self.assertRaisesRegex(RuntimeError, "process ownership changed"):
            list(self.vm.execute_chunks("/bin/cat", "archive"))
        self.assertEqual(self.processes, [])


class RetainedArtifactTests(unittest.TestCase):
    def test_copied_stream_requires_complete_staging_writes(self):
        output = Mock()
        output.write.return_value = 1
        with self.assertRaisesRegex(OSError, "Incomplete write"):
            copy_with_digest(io.BytesIO(b"incomplete"), output)

    def test_artifact_corruption_oversize_and_overwrite_cannot_publish(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact.zip"
            data = b"opaque bytes"
            digest = hashlib.sha256(data).hexdigest()
            with self.assertRaisesRegex(RuntimeError, "checksum"):
                store_chunks(path, [data], size=len(data), digest="0" * 64)
            with self.assertRaisesRegex(RuntimeError, "size limit"):
                store_chunks(path, [data], size=MAXIMUM_BYTES + 1, digest=digest)
            self.assertEqual(list(Path(directory).iterdir()), [])
            self.assertEqual(
                store_chunks(path, [b"", data, b""], size=len(data), digest=digest)["bytes"],
                len(data),
            )
            changed = b"changed"
            with self.assertRaisesRegex(RuntimeError, "replace"):
                store_chunks(
                    path, [changed], size=len(changed), digest=hashlib.sha256(changed).hexdigest()
                )
            self.assertEqual(path.read_bytes(), data)

    def test_dangling_destination_link_does_not_redirect_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "artifacts.zip"
            foreign = Path(directory) / "foreign.zip"
            destination.symlink_to(foreign)
            data = b"verified guest artifact"
            with self.assertRaisesRegex(RuntimeError, "replace"):
                store_chunks(
                    destination, [data], size=len(data), digest=hashlib.sha256(data).hexdigest()
                )
            self.assertFalse(foreign.exists())
            self.assertEqual(list(Path(directory).iterdir()), [destination])
