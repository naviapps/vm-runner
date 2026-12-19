import base64
import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from tests._receipt_fixture import receipt_binary
from vm_runner import archive_tool, local
from vm_runner.artifacts import MAXIMUM_BYTES, TRANSFER_BYTES, store_windows_batches
from vm_runner.tart import Tart
from vm_runner.vm import Runtime
from vm_runner.workspace_source import copy_with_digest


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
        environment = patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(receipt_binary()))
        environment.start()
        self.addCleanup(environment.stop)

    def guest_command(self, argv):
        self.assertEqual(argv[:3], ["fixture", "exec", "owned-fixture"])
        return [
            argument
            for argument in argv[3:]
            if sys.platform == "darwin" or argument != "--no-mac-metadata"
        ]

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

    def test_protocol_cache_binds_a_successful_probe_to_path_and_digest(self):
        first = self.root.resolve() / "first"
        second = self.root.resolve() / "second"
        for executable in (first, second):
            executable.write_text(
                f"#!/bin/sh\nprintf '{archive_tool._ARCHIVE_PROTOCOL.decode()}\\n'\n"
            )
            executable.chmod(0o700)

        digest = archive_tool._archive_tool_digest

        def revoke_execute(path):
            sha256 = digest(path)
            path.chmod(0o600)
            return sha256

        cache = set()
        with (
            patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(first)),
            patch("subprocess.run", wraps=subprocess.run) as run,
        ):
            archive_tool._archive_tool(protocol_cache=cache)
            archive_tool._archive_tool(protocol_cache=cache)
            with patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(second)):
                archive_tool._archive_tool(protocol_cache=cache)
            with patch.object(archive_tool, "_archive_tool_digest", side_effect=revoke_execute):
                with self.assertRaises(PermissionError):
                    archive_tool._archive_tool(protocol_cache=cache)
            first.chmod(0o700)
            first.write_text("#!/bin/sh\nprintf 'wrong protocol\\n'\n")
            for _ in range(2):
                with self.assertRaisesRegex(ValueError, "incompatible archive protocol"):
                    archive_tool._archive_tool(protocol_cache=cache)

        self.assertEqual(
            [call.args[0][0] for call in run.call_args_list], [first, second, first, first, first]
        )

    def test_retains_a_zip_with_exact_file_contents_and_empty_directories(self):
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        (artifacts / "empty").mkdir()
        data = os.urandom(2 * 1024 * 1024)
        (artifacts / "result.bin").write_bytes(data)
        (artifacts / "result.bin").chmod(0o755)
        destination = self.root / "retained.zip"
        receipt = self.vm.collect_artifacts(str(self.root), str(destination))
        packed = destination.read_bytes()
        self.assertEqual(destination.stat().st_mode & 0o7777, 0o600)
        self.assertFalse((self.root / "artifacts.zip").exists())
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
            self.assertTrue(archive.getinfo("artifacts/empty/").is_dir())
            self.assertTrue(archive.getinfo("artifacts/result.bin").external_attr >> 16 & 0o100)
        self.assertEqual(len(self.processes), 1)

    def test_unsafe_entries_cannot_be_retained(self):
        destination = self.root / "retained.zip"
        for name, kind, diagnostic in (
            ("artifacts/escape", tarfile.SYMTYPE, "ordinary non-sparse"),
            ("artifacts/../escape", tarfile.REGTYPE, "exact relative POSIX"),
            ("unexpected/file", tarfile.REGTYPE, "unsafe or duplicate"),
        ):
            with self.subTest(name=name):
                member = tarfile.TarInfo(name)
                member.type = kind
                payload = self.tar_bytes(member)
                with self.assertRaisesRegex(ValueError, diagnostic):
                    self.transfer(payload, destination)
                self.assertFalse(destination.exists())

    def test_ambiguous_members_and_a_dangling_destination_cannot_publish(self):
        destination = self.root / "retained.zip"
        case_collision = self.tar_bytes(
            tarfile.TarInfo("artifacts/A"), tarfile.TarInfo("artifacts/a")
        )
        with self.assertRaisesRegex(ValueError, "ambiguous member names"):
            self.transfer(case_collision, destination)
        self.assertFalse(destination.exists())
        missing = self.root / "missing.zip"
        destination.symlink_to(missing)
        with self.assertRaisesRegex(RuntimeError, "Refusing to replace"):
            self.transfer(self.tar_bytes(tarfile.TarInfo("artifacts/file")), destination)
        self.assertEqual(destination.readlink(), missing)
        self.assertFalse(missing.exists())

    def test_transport_and_expanded_limits(self):
        destination = self.root / "retained.zip"
        directory = tarfile.TarInfo("artifacts")
        directory.type = tarfile.DIRTYPE
        oversized = tarfile.TarInfo("artifacts/oversized")
        oversized.size = 8192
        for payload, error in (
            (self.tar_bytes(directory), "Guest artifact TAR exceeds size limit"),
            (oversized.tobuf(), "Expanded guest artifacts exceed size limit"),
        ):
            with (
                self.subTest(error=error),
                patch("vm_runner.tart.MAXIMUM_BYTES", 4096),
                self.assertRaisesRegex(ValueError, error),
            ):
                self.transfer(payload, destination)
            self.assertFalse(destination.exists())

    def test_failing_or_incomplete_transfer_never_publishes(self):
        destination = self.root / "retained.zip"
        payload = self.tar_bytes(tarfile.TarInfo("artifacts/file"))
        for data, status, pause, failure in (
            (payload[:513], 0, 0, ValueError),
            (payload + b"unexpected trailing data", 0, 0, ValueError),
            (payload, 7, 0, subprocess.CalledProcessError),
            (payload, 0, 30, subprocess.TimeoutExpired),
        ):
            with self.subTest(status=status, pause=pause, bytes=len(data)):
                with self.assertRaises(failure):
                    self.transfer(data, destination, status=status, pause=pause)
                self.assertIsNotNone(self.processes[-1].poll())
                self.assertEqual(list(self.root.iterdir()), [])

    def test_stream_keeps_stderr_out_of_archive_bytes(self):
        destination = self.root / "retained.zip"
        self.transfer(self.tar_bytes(tarfile.TarInfo("artifacts/file")), destination)
        self.vm.log.seek(0)
        self.assertIn(b"guest warning", self.vm.log.read())
        with zipfile.ZipFile(destination) as archive:
            self.assertEqual(archive.namelist(), ["artifacts/file"])

    def test_replaced_staged_file_is_rejected_even_when_its_size_matches(self):
        destination = self.root / "retained.zip"
        run = archive_tool._ArchiveTool.run

        def replace(companion, arguments, **options):
            result = run(companion, arguments, **options)
            if arguments[0] == "--archive-tart-artifacts-v2":
                pending = arguments[1]
                changed = pending.with_name("substitution")
                changed.write_bytes(b"x" * pending.stat().st_size)
                changed.chmod(0o600)
                changed.replace(pending)
            return result

        with (
            patch.object(archive_tool._ArchiveTool, "run", replace),
            self.assertRaisesRegex(ValueError, "differs from its collection receipt"),
        ):
            self.transfer(self.tar_bytes(tarfile.TarInfo("artifacts/file")), destination)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_unexpected_hosted_receipt_fields_cannot_publish(self):
        destination = self.root / "retained.zip"
        run = archive_tool._ArchiveTool.run

        def add_field(companion, arguments, **options):
            result = run(companion, arguments, **options)
            if arguments[0] == "--archive-tart-artifacts-v2":
                receipt = json.loads(result.stdout)
                receipt["unexpected"] = True
                result.stdout = json.dumps(receipt).encode()
            return result

        with (
            patch.object(archive_tool._ArchiveTool, "run", add_field),
            self.assertRaisesRegex(ValueError, "differs from its collection receipt"),
        ):
            self.transfer(self.tar_bytes(tarfile.TarInfo("artifacts/file")), destination)
        self.assertEqual(list(self.root.iterdir()), [])

    @staticmethod
    def tar_bytes(*members):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as packed:
            for member in members:
                packed.addfile(member)
        return archive.getvalue()

    def transfer(self, payload, destination, *, status=0, pause=0):
        execute = self.vm.execute_stream
        code = (
            "import sys,time; sys.stderr.write('guest warning'); "
            f"sys.stdout.buffer.write({payload!r}); sys.stdout.flush(); "
            f"time.sleep({pause}); raise SystemExit({status})"
        )
        with patch.object(
            self.vm,
            "execute_stream",
            return_value=execute(
                sys.executable, "-c", code, timeout=0.5 if pause else 5, stderr=self.vm.log
            ),
        ):
            return self.vm.collect_artifacts(str(self.root), destination)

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
            tart_extractor=archive_tool._ArchiveTool(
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
    def setUp(self):
        self.enterContext(patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(receipt_binary())))

    def test_copied_stream_requires_complete_staging_writes(self):
        output = Mock()
        output.write.return_value = 1
        with self.assertRaisesRegex(OSError, "Incomplete write"):
            copy_with_digest(io.BytesIO(b"incomplete"), output)

    def test_artifact_corruption_oversize_and_overwrite_cannot_publish(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact.zip"
            data = b"opaque bytes"
            encoded = base64.b64encode(data) + b"\n"
            digest = hashlib.sha256(data).hexdigest()
            with self.assertRaisesRegex(RuntimeError, "checksum"):
                store_windows_batches(path, [encoded], size=len(data), digest="0" * 64)
            for batches, size, error in (
                ([encoded], len(data) + 1, "truncated"),
                ([encoded], len(data) - 1, "truncated"),
                ([encoded + b"AAAA"], len(data), "encoded batch size limit"),
                ([encoded[:-2] + b"!\n"], len(data), "invalid Base64"),
                ([encoded, b""], len(data), "truncated or malformed"),
                ([encoded, encoded], len(data), "size or checksum"),
            ):
                with (
                    self.subTest(error=error, size=size),
                    self.assertRaisesRegex(RuntimeError, error),
                ):
                    store_windows_batches(path, batches, size=size, digest=digest)
            with self.assertRaisesRegex(RuntimeError, "size limit"):
                store_windows_batches(path, [encoded], size=MAXIMUM_BYTES + 1, digest=digest)
            self.assertEqual(list(Path(directory).iterdir()), [])
            self.assertEqual(
                store_windows_batches(path, [encoded], size=len(data), digest=digest)["bytes"],
                len(data),
            )
            changed = b"changed"
            with self.assertRaisesRegex(RuntimeError, "replace"):
                store_windows_batches(
                    path,
                    [base64.b64encode(changed) + b"\n"],
                    size=len(changed),
                    digest=hashlib.sha256(changed).hexdigest(),
                )
            self.assertEqual(path.read_bytes(), data)

    def test_dangling_destination_link_does_not_redirect_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "artifacts.zip"
            foreign = Path(directory) / "foreign.zip"
            destination.symlink_to(foreign)
            data = b"verified guest artifact"
            with self.assertRaisesRegex(RuntimeError, "replace"):
                store_windows_batches(
                    destination,
                    [base64.b64encode(data) + b"\n"],
                    size=len(data),
                    digest=hashlib.sha256(data).hexdigest(),
                )
            self.assertFalse(foreign.exists())
            self.assertEqual(list(Path(directory).iterdir()), [destination])

    def test_windows_archive_rejects_replacement_while_waiting_for_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / "artifacts.zip"
            data = b"verified guest artifact"
            receive = socket.socket.recv

            def replace(connection, size):
                ready = receive(connection, size)
                if ready == b"+":
                    return ready
                self.assertEqual(ready, b"\n")
                self.assertFalse(destination.exists())
                (pending,) = root.glob(".artifact-*/pending")
                substitute = pending.with_name("substitute")
                substitute.write_bytes(b"x" * len(data))
                substitute.chmod(0o600)
                substitute.replace(pending)
                return ready

            with (
                patch.object(socket.socket, "recv", replace),
                self.assertRaisesRegex(RuntimeError, "changed before publication"),
            ):
                store_windows_batches(
                    destination,
                    [base64.b64encode(data) + b"\n"],
                    size=len(data),
                    digest=hashlib.sha256(data).hexdigest(),
                )
            self.assertEqual(list(root.iterdir()), [])

    def test_stalled_host_companion_is_reaped_at_the_transfer_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            executable = root / "stalled-companion"
            executable.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = --tart-extractor-protocol ]; then '
                f"printf '{archive_tool._ARCHIVE_PROTOCOL.decode()}\\n'; exit; fi\n"
                'touch "$2/.vm-runner-output-stalled"\n'
                "exec /bin/sleep 30\n"
            )
            executable.chmod(0o700)
            child = None
            start = subprocess.Popen
            clock = 0

            def spawn(command, **options):
                nonlocal child, clock
                process = start(command, **options)
                if command[1] == "--publish-windows-artifacts-v2":
                    child = process
                    clock = 0.9
                return process

            for size in (1, TRANSFER_BYTES):
                # The small write fits in the socket buffer and waits for an acknowledgment.
                clock = 0
                child = None
                data = b"x" * size

                def batches():
                    yield base64.b64encode(data) + b"\n"
                    self.fail("Requested another batch without acknowledgment")

                with (
                    self.subTest(size=size),
                    patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(executable)),
                    patch("subprocess.Popen", side_effect=spawn),
                    patch("vm_runner.artifacts.time.monotonic", side_effect=lambda: clock),
                    self.assertRaisesRegex(TimeoutError, "collection exceeded its deadline"),
                ):
                    store_windows_batches(
                        root / "artifacts.zip",
                        batches(),
                        size=size,
                        digest=hashlib.sha256(data).hexdigest(),
                        deadline=1,
                    )
                self.assertIsNotNone(child)
                self.assertIsNotNone(child.returncode)
                self.assertEqual(list(root.iterdir()), [executable])
