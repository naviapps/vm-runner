import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from tests._receipt_fixture import receipt_binary
from vm_runner import local
from vm_runner.artifacts import MAXIMUM_BYTES, copy_with_digest, store_chunks
from vm_runner.tart import Tart
from vm_runner.vm import Runtime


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

    def test_local_tar_waits_for_the_stream_exit_and_retains_all_bytes(self):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as packed:
            member = tarfile.TarInfo("results/output")
            member.size = 7
            packed.addfile(member, io.BytesIO(b"fixture"))
        data = archive.getvalue() + b"retained suffix" * 4096
        companion = receipt_binary()
        session = local.Session(
            directory=self.root,
            receipt={},
            save=Mock(),
            vm=self.vm,
            log=self.vm.log,
            tart_extractor=local._ArchiveTool(
                companion, hashlib.sha256(companion.read_bytes()).hexdigest()
            ),
        )
        retained = self.root / "guest-results.tar"
        results = self.root / "results"
        cases = (
            ("truncated", data[:513], 0, 0, ValueError),
            ("failed exit", data, 7, 0, subprocess.CalledProcessError),
            ("timeout after TAR end", data, 0, 30, subprocess.TimeoutExpired),
            ("success", data, 0, 0, None),
        )
        for name, payload, status, pause, failure in cases:
            code = (
                "import sys, time; "
                f"sys.stdout.buffer.write({payload!r}); sys.stdout.flush(); "
                f"time.sleep({pause}); raise SystemExit({status})"
            )
            command = [sys.executable, "-c", code]
            with self.subTest(name=name):
                if failure:
                    with self.assertRaises(failure):
                        session.collect_tar(command, timeout=0.5 if pause else 5)
                    self.assertFalse(retained.exists())
                    self.assertFalse(results.exists())
                    self.assertNotIn("artifactArchive", session.receipt)
                    self.assertFalse(list(self.root.glob(".guest-*")))
                else:
                    self.assertEqual(session.collect_tar(command, timeout=5), results)
                    self.assertEqual(retained.read_bytes(), data)
                    self.assertEqual((results / "output").read_bytes(), b"fixture")
                    self.assertEqual(
                        session.receipt["artifactArchive"],
                        {
                            "file": retained.name,
                            "bytes": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(),
                        },
                    )
                self.assertIsNotNone(self.processes[-1].poll())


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
