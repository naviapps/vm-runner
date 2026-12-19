import hashlib
import io
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import unittest
import uuid
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tests._receipt_fixture import receipt_binary
from vm_runner import local, state
from vm_runner.archive_tool import _ArchiveTool
from vm_runner.parallels import Parallels
from vm_runner.state import ACTIVE_LOCAL_RECEIPT, Lease, write_json
from vm_runner.vm import Runtime, TartVM

IMAGE = "ghcr.io/example/fixture@sha256:" + "a" * 64


def archive_bytes(entries=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, data, kind in entries or [
            ("results/summary.json", b'{"fixture":true}', tarfile.REGTYPE)
        ]:
            member = tarfile.TarInfo(name)
            member.type = kind
            member.linkname = "/outside" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ""
            member.size = len(data) if kind == tarfile.REGTYPE else 0
            archive.addfile(member, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
    return output.getvalue()


@contextmanager
def archive_stream(data, timeout):
    with tempfile.TemporaryFile() as source:
        source.write(data)
        source.seek(0)
        yield SimpleNamespace(stdout=source), lambda: timeout


class LocalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(
            patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())})
        )

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.host = {
            "state": str(self.root / "state"),
            "tart_home": str(self.root / "storage"),
            "tart": "/fixture/tart",
        }
        self.profile = {"image": IMAGE, "cpu": 2, "memory": 2048}
        self.events = []
        self.output = archive_bytes()
        self.failure = None
        self.offline_supported = False
        test = self

        class Provider:
            def __init__(self, host, profile, receipt, save, log, **options):
                test.events.append("construct")
                self.receipt = receipt

            def create(self):
                test.events.append("create")

            def require_guest_offline(self):
                test.events.append("check-offline")
                if not test.offline_supported:
                    raise ValueError("Guest offline mode requires Tart run --net-fd")

            def start(self, *, guest_offline=False, source_share=None):
                test.events.append("start-offline" if guest_offline else "start")
                if source_share is not None:
                    test.assertEqual(list(source_share.iterdir()), [])

            def execute(self, *command, **options):
                test.events.append(tuple(command))

            @contextmanager
            def execute_stream(self, *command, timeout, stderr):
                test.events.append(tuple(command))
                test.assertEqual(command[:2], ("/usr/bin/tar", "-cf"))
                with archive_stream(test.output, timeout) as stream:
                    yield stream

            def cleanup(self):
                test.events.append("cleanup")
                if test.failure:
                    raise test.failure

        self.provider = Provider

    def run_job(self, operation, **options):
        return local.execute_job(
            self.host,
            self.profile,
            self.root / "results",
            operation,
            provider_factory=self.provider,
            **options,
        )

    def test_actions_lease_blocks_local_execution_before_creating_any_result_or_vm(self):
        with Lease(self.host["state"]):
            with self.assertRaisesRegex(RuntimeError, "Another controller"):
                self.run_job(Mock())
        self.assertFalse(self.events)
        self.assertFalse((self.root / "results").exists())
        _, receipt = self.run_job(lambda session: None)
        self.assertEqual(receipt["exitCode"], 0)

    def test_local_prepared_base_can_run_without_a_registry_image(self):
        del self.profile["image"]
        operation = Mock()
        with self.assertRaisesRegex(ValueError, "immutable digest"):
            self.run_job(operation)
        self.assertFalse(self.events)
        self.assertFalse((self.root / "results").exists())
        self.profile.update(
            os_major=26,
            tools_root="/fixture/tools",
            prepared_base={
                "name": "vm-built-from-ipsw",
                "manifest_sha256": "a" * 64,
                "identity": {
                    "path": "/fixture/storage/vms/vm-built-from-ipsw",
                    "device": 1,
                    "inode": 1,
                    "ecid": "fixture-ecid",
                    "macAddress": "fixture-mac",
                },
            },
        )
        self.provider = Mock(wraps=self.provider)
        _, receipt = self.run_job(operation)
        self.assertEqual(receipt["exitCode"], 0)
        self.assertEqual(receipt["vmProfile"], self.profile)
        self.assertEqual(self.provider.call_args.args[1], self.profile)
        operation.assert_called_once()

    def test_private_canonical_receipt_precedes_provider_construction_and_export(self):
        original = self.provider
        results = self.root / "results"
        results.mkdir()
        results.chmod(0o775)

        def factory(host, profile, receipt, save, log, **options):
            path = Path(host["state"]) / "jobs" / receipt["name"] / ACTIVE_LOCAL_RECEIPT
            self.assertEqual(json.loads(path.read_text()), receipt)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertFalse((self.root / "results" / receipt["name"]).exists())
            return original(host, profile, receipt, save, log, **options)

        self.provider = factory

        def operation(session):
            report = session.directory / "report"
            report.write_bytes(b"report contents")
            report.chmod(0o644)

        directory, receipt = self.run_job(operation)
        self.assertEqual(receipt["state"], "finished")
        canonical = Path(self.host["state"]) / "jobs" / receipt["name"]
        self.assertEqual(results.stat().st_mode & 0o777, 0o775)
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual((directory / "report").stat().st_mode & 0o777, 0o644)
        for name in ("vm.log", "lease.json"):
            self.assertEqual((directory / name).read_bytes(), (canonical / name).read_bytes())
            self.assertEqual((directory / name).stat().st_mode & 0o777, 0o600)
        self.assertFalse((canonical / ACTIVE_LOCAL_RECEIPT).exists())

    def test_failed_log_open_does_not_register_a_job_or_block_retry(self):
        open_path = Path.open
        operation = Mock()

        def fail_log(path, *args, **kwargs):
            if path.name == "vm.log":
                raise OSError("VM log unavailable")
            return open_path(path, *args, **kwargs)

        with patch.object(Path, "open", fail_log), self.assertRaisesRegex(OSError, "VM log"):
            self.run_job(operation)
        operation.assert_not_called()
        self.assertFalse(self.events)
        self.assertFalse(
            list((Path(self.host["state"]) / "jobs").glob("*/" + ACTIVE_LOCAL_RECEIPT))
        )
        _, receipt = self.run_job(operation)
        self.assertEqual(receipt["exitCode"], 0)

    def test_failed_journal_publication_never_constructs_a_provider(self):
        write = local.write_json

        def checkpoint(path, receipt):
            if path.name == ACTIVE_LOCAL_RECEIPT:
                raise OSError("journal checkpoint failed")
            write(path, receipt)

        with (
            patch.object(local, "write_json", side_effect=checkpoint),
            self.assertRaisesRegex(OSError, "journal"),
        ):
            self.run_job(Mock())
        self.assertFalse(self.events)

    def test_existing_export_is_preserved_after_job_cleanup(self):
        destination = None
        run = _ArchiveTool.run

        def operation(session):
            nonlocal destination
            destination = self.root / "results" / session.receipt["name"]

        def collide(tool, arguments, **options):
            if arguments[0] == "--publish-local-result-v1":
                self.assertEqual(self.events[-1], "cleanup")
                destination.mkdir(mode=0o700)
                if retained:
                    (destination / "existing").write_bytes(retained)
            return run(tool, arguments, **options)

        for retained in (b"", b"previous result"):
            with patch.object(_ArchiveTool, "run", collide), self.assertRaises(FileExistsError):
                self.run_job(operation)
            if retained:
                self.assertEqual((destination / "existing").read_bytes(), retained)
            else:
                self.assertEqual(list(destination.iterdir()), [])
            self.assertFalse((destination / "lease.json").exists())
            self.assertFalse(list((self.root / "results").glob(".vm-runner-*")))
            canonical = Path(self.host["state"]) / "jobs" / destination.name
            self.assertEqual(
                json.loads((canonical / "lease.json").read_text())["state"], "finished"
            )
            self.assertFalse((canonical / ACTIVE_LOCAL_RECEIPT).exists())

    def test_unsafe_result_entry_is_never_exported(self):
        protected = self.root / "existing.txt"
        protected.write_bytes(b"previous data")

        def operation(session):
            nested = session.directory / "nested"
            nested.mkdir()
            make_unsafe(nested / "artifact")

        for make_unsafe in (
            lambda path: path.symlink_to(protected),
            lambda path: os.link(protected, path),
            os.mkfifo,
        ):
            with self.assertRaisesRegex(ValueError, "Unsafe local result entry: nested/artifact"):
                self.run_job(operation)
            self.assertFalse(list((self.root / "results").iterdir()))
            self.assertEqual(self.events[-1], "cleanup")
        self.assertEqual(protected.read_bytes(), b"previous data")

    def test_result_publication_rejects_a_linked_staging_directory(self):
        run = _ArchiveTool.run

        def replace_stage(tool, arguments, **options):
            if arguments[0] != "--publish-local-result-v1":
                return run(tool, arguments, **options)
            staging = Path(arguments[2])
            original = staging.rename(staging.with_suffix(".original"))
            staging.symlink_to(original, target_is_directory=True)
            try:
                return run(tool, arguments, **options)
            finally:
                staging.unlink()
                original.rename(staging)

        with patch.object(_ArchiveTool, "run", replace_stage), self.assertRaises(ValueError):
            self.run_job(Mock())
        self.assertEqual(list((self.root / "results").iterdir()), [])
        self.assertEqual(self.events[-1], "cleanup")

    def test_legacy_active_pointer_requires_recovery_with_previous_release(self):
        legacy = Path(self.host["state"]) / "local-job.json"
        legacy.parent.mkdir(mode=0o700)
        legacy.write_bytes(b"retained legacy recovery information")
        with self.assertRaisesRegex(RuntimeError, "previous VM Runner version"):
            self.run_job(Mock())
        self.assertEqual(legacy.read_bytes(), b"retained legacy recovery information")
        self.assertFalse(self.events)
        self.assertFalse((self.root / "results").exists())

    def test_unfinished_actions_receipts_block_direct_jobs_without_github(self):
        path = Path(self.host["state"]) / "jobs/vm-runner-fixture/receipt.json"
        path.parent.mkdir(parents=True)
        with patch("vm_runner.github.GitHub", side_effect=AssertionError("No GitHub APIs")):
            for state in ("preparing", "running", "cleanup-required"):
                write_json(path, {"state": state})
                with (
                    self.subTest(state=state),
                    self.assertRaisesRegex(RuntimeError, "CI service recovery"),
                ):
                    self.run_job(Mock())
                self.assertFalse(self.events)
                self.assertFalse((self.root / "results").exists())
                self.assertEqual(json.loads(path.read_text()), {"state": state})
            write_json(path, {"state": "finished"})
            _, receipt = self.run_job(Mock())
        self.assertEqual(receipt["exitCode"], 0)

    def test_transfer_invocation_is_argv_only_and_uses_streams_and_private_marker(self):
        payload = self.root / "payload.tar"
        payload.write_bytes(b"caller validated archive fixture")
        transfers = []

        def operation(session):
            execute = session.vm.execute

            def observed(*command, **options):
                if command[:3] == ("/bin/sh", "-c", local.TART_SOURCE_SETUP):
                    transfers.append((options["timeout"], options["stdin"].read()))
                return execute(*command, **options)

            session.vm.execute = observed
            session.upload_archive(payload)
            session.execute(
                ["/usr/bin/python3", session.guest + "/checks.py", "--lease", session.lease],
                timeout=9,
            )

        directory, receipt = self.run_job(operation, context={"caller": "fixture"})
        guest = "/tmp/" + receipt["name"]
        self.assertEqual(
            self.events,
            [
                "construct",
                "create",
                "start",
                (
                    "/bin/sh",
                    "-c",
                    local.TART_SOURCE_SETUP,
                    "vm-execution",
                    guest,
                    json.dumps({"lease": receipt["lease"]}),
                    "tar",
                ),
                ("/usr/bin/python3", guest + "/checks.py", "--lease", receipt["lease"]),
                "cleanup",
            ],
        )
        self.assertEqual(transfers, [(120, payload.read_bytes())])
        self.assertEqual(
            [
                (step["name"], step["status"])
                for step in receipt["timings"]
                if step["name"].startswith("source-")
            ],
            [("source-transfer", "completed")],
        )
        self.assertEqual(receipt["context"], {"caller": "fixture"})
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(json.loads((directory / "lease.json").read_text()), receipt)

    def test_source_upload_failures_are_stage_specific_and_cleanup_without_collection(self):
        payload = self.root / "payload.tar"
        payload.write_bytes(b"caller validated archive fixture")
        private_argv = ["/usr/bin/env", "PRIVATE_UPLOAD_FIXTURE=must-not-be-printed"]
        required = (
            (
                "source-directory",
                subprocess.CalledProcessError(73, private_argv),
                "subprocess exited with status 73",
            ),
            (
                "source-transfer",
                subprocess.TimeoutExpired(private_argv, 540),
                "subprocess timed out after 540s",
            ),
            (
                "source-transfer",
                subprocess.CalledProcessError(66, private_argv),
                "subprocess exited with status 66",
            ),
            (
                "source-marker",
                subprocess.CalledProcessError(74, private_argv),
                "subprocess exited with status 74",
            ),
            (
                "source-transfer",
                subprocess.CalledProcessError(-2, private_argv),
                "subprocess terminated by signal 2",
            ),
        )
        for stage, error, detail in required:
            self.events.clear()
            verify, collect = Mock(), Mock()

            def operation(session):
                def failing(*argv, **options):
                    self.assertEqual(argv[:3], ("/bin/sh", "-c", local.TART_SOURCE_SETUP))
                    self.assertEqual(options["timeout"], 540)
                    raise error

                session.vm.execute = failing
                try:
                    session.upload_archive(payload, timeout=540)
                finally:
                    self.assertFalse(session.uploaded)
                verify()

            with self.subTest(stage=stage, detail=detail):
                directory, receipt = self.run_job(operation, collect=collect)
                self.assertEqual(receipt["exitCode"], 1)
                self.assertEqual(receipt["state"], "finished")
                self.assertEqual(receipt["error"], f"{stage}: {detail}")
                self.assertEqual(
                    [
                        (step["name"], step["status"])
                        for step in receipt["timings"]
                        if step["name"].startswith("source-")
                    ],
                    [("source-transfer", "failed")],
                )
                serialized = (directory / "lease.json").read_text()
                self.assertEqual(json.loads(serialized), receipt)
                self.assertNotIn("PRIVATE_UPLOAD_FIXTURE", serialized)
                verify.assert_not_called()
                collect.assert_not_called()
                self.assertEqual(self.events[-1], "cleanup")
                self.assertFalse(
                    list((Path(self.host["state"]) / "jobs").glob("*/" + ACTIVE_LOCAL_RECEIPT))
                )

    def test_source_setup_shell_extracts_before_publishing_one_private_lease(self):
        marker = json.dumps({"lease": "test lease"})
        source = archive_bytes([("source.txt", b"exact source", tarfile.REGTYPE)])

        def setup(directory, payload=source, kind="tar"):
            return subprocess.run(
                ["/bin/sh", "-c", local.TART_SOURCE_SETUP, "fixture", directory, marker, kind],
                input=payload,
                capture_output=True,
                check=False,
            ).returncode

        target = self.root / "new workspace"
        self.assertEqual(setup(target), 0)
        self.assertEqual((target / "source.txt").read_bytes(), b"exact source")
        self.assertEqual((target / "lease.json").read_text(), marker)
        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
        self.assertEqual((target / "lease.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual(setup(target, b"replacement"), 73)
        self.assertEqual((target / "lease.json").read_text(), marker)

        bad = self.root / "bad"
        self.assertEqual(setup(bad, b"not a tar archive"), 66)
        self.assertFalse((bad / "lease.json").exists())

        reserved = self.root / "reserved"
        conflicting = archive_bytes([("lease.json", b"preexisting", tarfile.REGTYPE)])
        self.assertEqual(setup(reserved, conflicting), 74)
        self.assertEqual((reserved / "lease.json").read_bytes(), b"preexisting")

        empty = self.root / "empty"
        self.assertEqual(setup(empty, b"", kind="empty"), 0)
        self.assertEqual(list(empty.iterdir()), [empty / "lease.json"])
        self.assertEqual((empty / "lease.json").read_text(), marker)

    def test_shared_source_is_verified_before_extraction(self):
        marker = json.dumps({"lease": "owned"})
        source = self.root / "shared.tar"
        data = archive_bytes([("source.txt", b"exact source", tarfile.REGTYPE)])
        source.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()

        def prepare(destination, size, checksum):
            return subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    local.TART_SOURCE_SETUP,
                    "fixture",
                    destination,
                    marker,
                    "shared-tar",
                    source,
                    str(size),
                    checksum,
                ],
                capture_output=True,
                check=False,
            )

        for name, size, checksum in (
            ("bad-size", len(data) - 1, digest),
            ("bad-hash", len(data), "0" * 64),
        ):
            with self.subTest(name=name):
                workspace = self.root / name
                self.assertEqual(prepare(workspace, size, checksum).returncode, 68)
                self.assertEqual(list(workspace.iterdir()), [])

        workspace = self.root / "good"
        result = prepare(workspace, len(data), digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((workspace / "source.txt").read_bytes(), b"exact source")
        self.assertEqual((workspace / "lease.json").read_text(), marker)

    def test_shared_source_is_visible_only_during_owned_transfer(self):
        source = self.root / "input.tar"
        data = archive_bytes()
        source.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        observed_mounts = []

        def operation(session):
            share = session.tart_source_share
            self.assertEqual(list(share.iterdir()), [])
            observed_mounts.append(share)

            def execute(*command, **options):
                self.assertNotIn("stdin", options)
                self.assertEqual(
                    command[-4:],
                    (
                        "shared-tar",
                        "/Volumes/My Shared Files/vm-runner-input/source.tar",
                        str(archive.size),
                        archive.sha256,
                    ),
                )
                self.assertTrue((share / archive.path.name).samefile(archive.path))

            session.vm.execute = execute
            session.upload_archive(archive.path)
            self.assertEqual(list(share.iterdir()), [])

        with local.stage_tart_source_archive(source, expect_sha256=digest) as archive:
            source.write_bytes(b"changed after capture")
            self.assertEqual(archive.path.read_bytes(), data)
            self.assertEqual(archive.size, len(data))
            self.assertEqual(archive.sha256, digest)
            _, receipt = self.run_job(operation, tart_source_archive=archive)
        self.assertFalse(archive.path.parent.exists())
        self.assertEqual(receipt["exitCode"], 0)
        self.assertEqual(
            receipt["tartSourceArchive"],
            {
                "bytes": archive.size,
                "sha256": archive.sha256,
                "transport": "read-only-directory",
            },
        )
        self.assertEqual(len(observed_mounts), 1)
        self.assertFalse(observed_mounts[0].exists())

    def test_stage_tart_source_checks_large_file_and_cleans_up_on_caller_error(self):
        source = self.root / "large.tar"
        size = 64 * 1024**2 + 1
        with source.open("wb") as stream:
            stream.truncate(size)
        with self.assertRaisesRegex(RuntimeError, "caller validation failed"):
            with local.stage_tart_source_archive(source) as archive:
                self.assertEqual(archive.size, size)
                with source.open("rb") as stream:
                    self.assertEqual(
                        archive.sha256, hashlib.file_digest(stream, "sha256").hexdigest()
                    )
                raise RuntimeError("caller validation failed")
        self.assertFalse(archive.path.parent.exists())

    def test_stage_tart_source_rejects_invalid_input_before_transfer(self):
        source = self.root / "valid.tar"
        source.write_bytes(archive_bytes())
        empty = self.root / "empty.tar"
        empty.touch()
        link = self.root / "link.tar"
        link.symlink_to(source)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for path, digest, diagnostic in (
            (source, "0" * 64, "SHA-256 differs"),
            (source, "invalid", "64 lowercase hex digits"),
            (empty, None, "nonempty regular file"),
            (link, None, "requires a readable regular file"),
            (fifo, None, "requires a readable regular file"),
        ):
            with self.subTest(path=path, diagnostic=diagnostic):
                with self.assertRaisesRegex(ValueError, diagnostic):
                    with local.stage_tart_source_archive(path, expect_sha256=digest):
                        self.fail("Invalid input was offered to the caller")

    def test_stage_tart_source_companion_publishes_exclusively_after_verification(self):
        source = self.root / "input.tar"
        source.write_bytes(b"sealed source")
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        directory = self.root.resolve() / "staging"
        directory.mkdir(mode=0o700)
        destination = directory / "source.tar"
        companion = local._archive_tool()
        command = ["--stage-tart-source-v1", source, destination]

        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            companion.run([*command, "0" * 64], failure="Cannot stage input")
        self.assertEqual(list(directory.iterdir()), [])

        companion.run([*command, digest], failure="Cannot stage input")
        self.assertEqual(list(directory.iterdir()), [destination])
        original = destination.stat()
        self.assertEqual(original.st_mode & 0o777, 0o400)
        self.assertEqual(original.st_nlink, 1)
        source.write_bytes(b"different data")
        with self.assertRaisesRegex(ValueError, "File exists"):
            companion.run(command, failure="Cannot stage input")
        self.assertTrue(os.path.samestat(original, destination.stat()))
        self.assertEqual(destination.read_bytes(), b"sealed source")
        self.assertEqual(list(directory.iterdir()), [destination])

    def test_stage_tart_source_rejects_replacement_after_companion_capture(self):
        source = self.root / "input.tar"
        source.write_bytes(b"sealed source")
        run = local._ArchiveTool.run

        def substitute(companion, arguments, **options):
            result = run(companion, arguments, **options)
            if arguments[0] != "--stage-tart-source-v1":
                return result
            staged = arguments[2]
            replacement = staged.with_name("replacement")
            replacement.write_bytes(b"sealed source")
            replacement.chmod(0o400)
            replacement.replace(staged)
            return result

        with (
            patch.object(local._ArchiveTool, "run", substitute),
            self.assertRaisesRegex(ValueError, "changed after staging"),
            local.stage_tart_source_archive(source),
        ):
            self.fail("Replacement was offered to the caller")

    def test_archive_upload_rejects_invalid_timeout_before_guest_commands(self):
        session = local.Session(self.root, {"name": "fixture"}, Mock(), Mock(), io.BytesIO())
        for timeout in (True, 1.5, "120", 0, -1, local.MAXIMUM_UPLOAD_TIMEOUT + 1):
            with (
                self.subTest(timeout=timeout),
                self.assertRaisesRegex(ValueError, "Tart archive upload timeout"),
            ):
                session.upload_archive(self.root / "unused.tar", timeout=timeout)
        session.vm.execute.assert_not_called()
        self.assertFalse(session.uploaded)
        self.assertNotIn("timings", session.receipt)

    def test_operation_failure_collects_diagnostics_and_does_not_become_success(self):
        program = "print('fixture guest program')\n" * 1200

        def operation(session):
            session.uploaded = True
            session.log.write(b"guest diagnostic\n")
            raise subprocess.CalledProcessError(
                7, ["/usr/bin/env", "FIXTURE_SETTING=guest-only", "python3", "-c", program]
            )

        directory, receipt = self.run_job(
            operation, collect=lambda session: session.collect_tar(["/usr/bin/tar", "-cf", "-"])
        )
        self.assertEqual(receipt["exitCode"], 1)
        self.assertEqual(receipt["error"], "running: subprocess exited with status 7")
        recorded = (directory / "lease.json").read_text()
        self.assertEqual(json.loads(recorded), receipt)
        self.assertNotIn("fixture guest program", recorded)
        self.assertNotIn("FIXTURE_SETTING", recorded)
        self.assertIn(b"guest diagnostic\n", (directory / "vm.log").read_bytes())
        self.assertEqual(
            json.loads((directory / "results/summary.json").read_text()), {"fixture": True}
        )
        retained = (directory / "guest-results.tar").read_bytes()
        self.assertEqual(retained, self.output)
        self.assertEqual(
            receipt["artifactArchive"],
            {
                "file": "guest-results.tar",
                "bytes": len(retained),
                "sha256": hashlib.sha256(retained).hexdigest(),
            },
        )
        with receipt_binary().open("rb") as helper:
            self.assertEqual(
                receipt["artifactExtractorSHA256"],
                hashlib.file_digest(helper, "sha256").hexdigest(),
            )
        self.assertEqual(self.events[-1], "cleanup")
        self.assertFalse(list(directory.glob(".guest-*")))

    def test_prepare_can_reuse_a_verified_result_without_vm_creation(self):
        operation = Mock()
        _, receipt = self.run_job(operation, prepare=lambda session: False)
        self.assertEqual(receipt["exitCode"], 0)
        self.assertEqual(self.events, ["construct", "cleanup"])
        operation.assert_not_called()

    def test_guest_offline_requires_support_before_clone_and_does_not_probe_reuse(self):
        operation = Mock()
        _, receipt = self.run_job(operation, guest_offline=True)
        self.assertEqual(receipt["exitCode"], 1)
        self.assertIn("requires Tart run --net-fd", receipt["error"])
        self.assertEqual(self.events, ["construct", "check-offline", "cleanup"])
        operation.assert_not_called()

        self.events.clear()
        _, receipt = self.run_job(operation, guest_offline=True, prepare=lambda session: False)
        self.assertEqual(receipt["exitCode"], 0)
        self.assertNotIn("guestNetwork", receipt)
        self.assertEqual(self.events, ["construct", "cleanup"])
        operation.assert_not_called()

        self.events.clear()
        self.offline_supported = True
        _, receipt = self.run_job(operation, guest_offline=True)
        self.assertEqual(receipt["exitCode"], 0)
        self.assertEqual(
            self.events, ["construct", "check-offline", "create", "start-offline", "cleanup"]
        )
        operation.assert_called_once()

    def test_command_timeout_and_prepare_failures_still_cleanup(self):
        for boundary, stage in (("prepare", "preparing"), ("operation", "running")):

            def fail(session):
                raise subprocess.TimeoutExpired(["fixture"], 1)

            with self.subTest(boundary=boundary):
                _, receipt = self.run_job(fail, prepare=fail if boundary == "prepare" else None)
                self.assertEqual(receipt["exitCode"], 1)
                self.assertEqual(receipt["state"], "finished")
                self.assertEqual(receipt["error"], f"{stage}: subprocess timed out after 1s")
                self.assertEqual(self.events[-1], "cleanup")

    def test_operation_and_collection_failures_cannot_skip_cleanup(self):
        signals = (signal.SIGTERM, signal.SIGINT)
        for boundary, failures in (
            ("operation", (RuntimeError("operation fixture"), *signals)),
            (
                "collect",
                (
                    RuntimeError("collection fixture"),
                    KeyboardInterrupt("collection interrupted"),
                    *signals,
                ),
            ),
            ("checkpoint", (InterruptedError("checkpoint fixture"), *signals)),
        ):
            for failure in failures:

                def fail():
                    if isinstance(failure, BaseException):
                        raise failure
                    signal.raise_signal(failure)

                def operation(session):
                    session.uploaded = True
                    if boundary == "operation":
                        fail()

                def collect(session):
                    if boundary == "collect":
                        fail()

                write = local.write_json

                def save(path, receipt):
                    if receipt["state"] == "collecting" and boundary == "checkpoint":
                        fail()
                    write(path, receipt)

                previous = {
                    number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)
                }
                with (
                    self.subTest(boundary=boundary, failure=failure),
                    patch.object(local, "write_json", side_effect=save),
                ):
                    directory, receipt = self.run_job(operation, collect=collect)
                    self.assertEqual(receipt["exitCode"], 1)
                    self.assertEqual(receipt["state"], "finished")
                    receipt_key = "error" if boundary == "operation" else "artifactError"
                    message = (
                        str(failure)
                        if isinstance(failure, BaseException)
                        else f"VM execution received signal {failure}"
                    )
                    self.assertEqual(receipt[receipt_key], message)
                    self.assertEqual(self.events[-1], "cleanup")
                    self.assertEqual(
                        json.loads((directory / "lease.json").read_text())["exitCode"], 1
                    )
                    self.assertEqual(
                        previous, {number: signal.getsignal(number) for number in previous}
                    )

    def test_sigterm_interrupts_a_blocking_guest_command(self):
        pid = self.root / "guest-process"

        def operation(_):
            subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import os, signal, sys, time; from pathlib import Path; "
                    "Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(0.1); "
                    "os.kill(os.getppid(), signal.SIGTERM); time.sleep(60)",
                    str(pid),
                ],
                check=True,
                timeout=5,
            )

        _, receipt = self.run_job(operation)
        self.assertEqual(receipt["exitCode"], 1)
        self.assertEqual(receipt["state"], "finished")
        self.assertEqual(receipt["error"], f"VM execution received signal {signal.SIGTERM}")
        self.assertEqual(self.events[-1], "cleanup")
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pid.read_text()), 0)

    def test_creation_boot_and_operation_checkpoints_cannot_bypass_cleanup(self):
        write = local.write_json
        for boundary in ("creating", "booting", "running"):

            def checkpoint(path, receipt):
                if receipt["state"] == boundary:
                    raise OSError("failed " + boundary + " checkpoint")
                write(path, receipt)

            with (
                self.subTest(boundary=boundary),
                patch.object(local, "write_json", side_effect=checkpoint),
            ):
                directory, receipt = self.run_job(Mock())
                self.assertEqual(receipt["exitCode"], 1)
                self.assertEqual(receipt["state"], "finished")
                self.assertEqual(self.events[-1], "cleanup")
                self.assertEqual(json.loads((directory / "lease.json").read_text()), receipt)
                self.assertFalse(
                    list((Path(self.host["state"]) / "jobs").glob("*/" + ACTIVE_LOCAL_RECEIPT))
                )

    def test_failed_cleanup_is_durable_and_releases_the_host_lease(self):
        self.failure = RuntimeError("ownership changed")
        directory, receipt = self.run_job(lambda session: None)
        self.assertEqual(receipt["state"], "cleanup-required")
        self.assertEqual(receipt["cleanupError"], "ownership changed")
        self.assertEqual(receipt["exitCode"], 1)
        self.assertEqual(json.loads((directory / ACTIVE_LOCAL_RECEIPT).read_text()), receipt)
        self.assertFalse((self.root / "results" / directory.name).exists())
        with Lease(self.host["state"]):
            pass

    def test_subprocess_failures_keep_collection_and_cleanup_distinct(self):
        self.failure = subprocess.CalledProcessError(-signal.SIGTERM, ["cleanup-fixture"])

        def operation(session):
            session.uploaded = True

        collect = Mock(side_effect=subprocess.TimeoutExpired(["collect-fixture"], 2.5))
        directory, receipt = self.run_job(operation, collect=collect)

        self.assertEqual(receipt["state"], "cleanup-required")
        self.assertEqual(receipt["exitCode"], 1)
        self.assertEqual(receipt["artifactError"], "collecting: subprocess timed out after 2.5s")
        self.assertEqual(
            receipt["cleanupError"],
            f"cleanup: subprocess terminated by signal {signal.SIGTERM.value}",
        )
        self.assertEqual(json.loads((directory / ACTIVE_LOCAL_RECEIPT).read_text()), receipt)
        collect.assert_called_once()

    def test_unsafe_or_partial_artifacts_leave_no_extraction_or_temporary_transfer(self):
        cases = [
            [("../outside", b"invalid", tarfile.REGTYPE)],
            [("/absolute", b"invalid", tarfile.REGTYPE)],
            [("other/file", b"invalid", tarfile.REGTYPE)],
            [("./results/file", b"invalid", tarfile.REGTYPE)],
            [("results/sparse", b"", tarfile.GNUTYPE_SPARSE)],
            [("results/link", b"", tarfile.SYMTYPE)],
            [("results/link", b"", tarfile.LNKTYPE)],
            [("results/fifo", b"", tarfile.FIFOTYPE)],
            [("results/a", b"one", tarfile.REGTYPE), ("results/a", b"two", tarfile.REGTYPE)],
            [("results/a", b"one", tarfile.REGTYPE), ("results/a/b", b"two", tarfile.REGTYPE)],
            [("results/a/b", b"two", tarfile.REGTYPE), ("results/a", b"one", tarfile.REGTYPE)],
            [("results", b"invalid", tarfile.REGTYPE)],
        ]
        for entries in cases + [None]:
            self.output = archive_bytes(entries) if entries is not None else b"partial transport"

            def operation(session):
                session.uploaded = True

            with self.subTest(entries=entries):
                directory, receipt = self.run_job(
                    operation,
                    collect=lambda session: session.collect_tar(["/usr/bin/tar", "-cf", "-"]),
                )
                self.assertEqual(receipt["exitCode"], 1)
                self.assertIn("artifactError", receipt)
                self.assertFalse((directory / "results").exists())
                self.assertFalse((directory / "guest-results.tar").exists())
                self.assertFalse(list(directory.glob(".guest-*")))
                self.assertEqual(self.events[-1], "cleanup")

    @unittest.skipUnless(sys.platform == "darwin", "requires the macOS artifact tar command")
    def test_bsd_tar_with_unverifiable_sibling_is_rejected_before_extraction(self):
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        (artifacts / "report").write_bytes(b"ordinary report")
        (artifacts / "a\\b").write_bytes(b"unverifiable sibling")
        self.output = subprocess.check_output(
            [
                "/usr/bin/tar",
                "-cf",
                "-",
                "--no-mac-metadata",
                "--no-xattrs",
                "-C",
                str(self.root),
                "artifacts",
            ]
        )

        def operation(session):
            session.uploaded = True

        directory, receipt = self.run_job(
            operation,
            collect=lambda session: session.collect_tar(
                ["/usr/bin/tar", "-cf", "-"], root="artifacts"
            ),
        )
        self.assertEqual(receipt["exitCode"], 1)
        self.assertIn("exact relative POSIX paths", receipt["artifactError"])
        self.assertNotIn("artifactArchive", receipt)
        self.assertFalse((directory / "artifacts").exists())
        self.assertFalse((directory / "guest-results.tar").exists())
        self.assertFalse(list(directory.glob(".guest-*")))
        self.assertEqual(self.events[-1], "cleanup")

    def test_artifact_path_collisions_are_rejected_before_extraction(self):
        def operation(session):
            session.uploaded = True

        for first, second in (
            ("results/Result.txt", "results/result.txt"),
            ("results/Build/first.txt", "results/build/second.txt"),
            (
                "results/caf\N{LATIN SMALL LETTER E WITH ACUTE}.txt",
                "results/cafe\N{COMBINING ACUTE ACCENT}.txt",
            ),
        ):
            self.output = archive_bytes(
                [(first, b"first", tarfile.REGTYPE), (second, b"second", tarfile.REGTYPE)]
            )
            with self.subTest(first=first, second=second):
                directory, receipt = self.run_job(
                    operation,
                    collect=lambda session: session.collect_tar(["/usr/bin/tar", "-cf", "-"]),
                )
                self.assertEqual(receipt["exitCode"], 1)
                self.assertEqual(
                    receipt["artifactError"], "Retained Tart archive has ambiguous member names"
                )
                self.assertNotIn("artifactArchive", receipt)
                self.assertFalse((directory / "results").exists())
                self.assertFalse((directory / "guest-results.tar").exists())
                self.assertFalse(list(directory.glob(".guest-*")))
                self.assertEqual(self.events[-1], "cleanup")

    def test_size_bound_and_existing_artifact_destination_preserve_retained_data(self):
        def operation(session):
            session.uploaded = True

        for collision in (False, True):

            def collect(session):
                if collision:
                    (session.directory / "results").mkdir()
                    (session.directory / "results/retained").write_bytes(b"saved diagnostic")
                session.collect_tar(
                    ["/usr/bin/tar", "-cf", "-"], maximum_bytes=1 if not collision else 65536
                )

            with self.subTest(collision=collision):
                directory, receipt = self.run_job(operation, collect=collect)
                self.assertEqual(receipt["exitCode"], 1)
                self.assertFalse((directory / "guest-results.tar").exists())
                if collision:
                    self.assertEqual(
                        (directory / "results/retained").read_bytes(), b"saved diagnostic"
                    )

    def test_interrupted_transfer_removes_partial_bytes_and_retains_existing_archive(self):
        def operation(session):
            session.uploaded = True

        for collision in (False, True):

            def collect(session):
                if collision:
                    (session.directory / "guest-results.tar").write_bytes(b"retained archive")
                else:

                    @contextmanager
                    def transfer(*command, timeout, stderr):
                        with archive_stream(self.output, timeout) as stream:
                            yield stream
                            raise subprocess.TimeoutExpired(command, timeout)

                    session.vm.execute_stream = transfer
                session.collect_tar(["/usr/bin/tar", "-cf", "-"])

            with self.subTest(collision=collision):
                directory, receipt = self.run_job(operation, collect=collect)
                self.assertEqual(receipt["exitCode"], 1)
                self.assertFalse((directory / "results").exists())
                self.assertFalse(list(directory.glob(".guest-*")))
                if collision:
                    self.assertEqual(
                        (directory / "guest-results.tar").read_bytes(), b"retained archive"
                    )
                else:
                    self.assertFalse((directory / "guest-results.tar").exists())
                self.assertEqual(self.events[-1], "cleanup")

    def test_tar_byte_limit_stops_transfer_before_writing_excess(self):
        limit = 1024 * 1024
        prefix = self.output.ljust(limit, b"\0")

        def operation(session):
            session.uploaded = True

        def collect(session):
            @contextmanager
            def bounded_transfer(*command, stderr, timeout):
                self.assertEqual(command, ("/usr/bin/tar", "-cf", "-"))
                self.assertEqual(timeout, 2)
                self.assertIs(stderr, session.log)
                with archive_stream(prefix + b"!", timeout) as stream:
                    try:
                        yield stream
                    finally:
                        (staging,) = session.directory.glob(".guest-extract-*")
                        self.assertFalse((staging / "guest-results.tar").exists())

            session.vm.execute_stream = bounded_transfer
            session.collect_tar(["/usr/bin/tar", "-cf", "-"], maximum_bytes=limit, timeout=2)

        directory, receipt = self.run_job(operation, collect=collect)
        self.assertEqual(receipt["exitCode"], 1)
        self.assertEqual(receipt["artifactError"], "Guest artifact archive exceeds size limit")
        self.assertFalse((directory / "results").exists())
        self.assertFalse((directory / "guest-results.tar").exists())
        self.assertFalse(list(directory.glob(".guest-*")))
        self.assertEqual(self.events[-1], "cleanup")

    def test_collection_rejects_invalid_roots_before_guest_commands(self):
        session = local.Session(directory=self.root, receipt={}, save=Mock(), vm=Mock(), log=None)
        cases = (
            ("", "single path components"),
            ("results/reports", "single path components"),
            ("lease.json", "collides with an execution record"),
            ("LEASE.JSON", "collides with an execution record"),
            ("vm.log", "collides with an execution record"),
            ("Vm.Log", "collides with an execution record"),
            ("guest-results.tar", "collides with an execution record"),
            ("Guest-Results.TAR", "collides with an execution record"),
        )
        for root, diagnostic in cases:
            with self.subTest(root=root), self.assertRaisesRegex(ValueError, diagnostic):
                session.collect_tar(["/usr/bin/tar", "-cf", "-"], root=root)
        session.vm.execute_stream.assert_not_called()

    def test_tart_writer_seals_selected_trees_and_reports_emitted_bytes(self):
        source = self.root.resolve()
        (source / "program").write_bytes(b"captured executable")
        (source / "program").chmod(0o700)
        (source / "current").symlink_to("program")
        long_target = "a" * 180
        (source / long_target).write_bytes(b"long file")
        (source / "long-link").symlink_to(long_target)
        (source / "receipt.json").write_bytes(b"{}")
        file_digest = hashlib.sha256(b"{}").hexdigest()
        trees = [
            {
                "root": str(source),
                "prefix": "output",
                "members": ["program", "current", "long-link", long_target],
            },
            {"root": str(source), "prefix": "", "members": ["receipt.json"]},
        ]
        files = [
            {
                "source": str(source / "receipt.json"),
                "name": "private/manifest.json",
                "sha256": file_digest,
                "mode": 0o600,
            }
        ]
        with tempfile.TemporaryFile() as target:
            receipt = local.write_tart_trees(target, trees, files=files, include_members=True)
            target.seek(0)
            data = target.read()
        self.assertEqual(receipt["bytes"], len(data))
        self.assertEqual(receipt["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(
            receipt["trees"],
            [
                {
                    "program": hashlib.sha256(b"captured executable").hexdigest(),
                    "current": "link:program",
                    "long-link": f"link:{long_target}",
                    long_target: hashlib.sha256(b"long file").hexdigest(),
                },
                {"receipt.json": file_digest},
            ],
        )
        self.assertEqual(receipt["files"], {"private/manifest.json": file_digest})
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            self.assertEqual(receipt["members"].keys(), set(archive.getnames()))
            self.assertEqual(receipt["members"]["output"], {"kind": "directory"})
            self.assertEqual(
                receipt["members"]["output/current"],
                {"kind": "symlink", "target": "program", "destination": "output/program"},
            )
            program = archive.getmember("output/program")
            self.assertEqual(
                receipt["members"][program.name],
                {
                    "kind": "file",
                    "size": program.size,
                    "offset": program.offset_data,
                    "mode": program.mode,
                },
            )
            self.assertEqual(program.mode, 0o700)
            self.assertEqual(archive.getmember("output/current").linkname, "program")
            self.assertEqual(archive.extractfile("receipt.json").read(), b"{}")
            self.assertEqual(archive.getmember("private/manifest.json").mode, 0o600)
            self.assertEqual(receipt["members"]["private/manifest.json"]["mode"], 0o600)
            self.assertEqual(archive.extractfile("private/manifest.json").read(), b"{}")
        payload = self.root / "payload.tar"
        payload.write_bytes(data)
        with (
            patch("subprocess.Popen", wraps=subprocess.Popen) as spawn,
            local.stage_tart_source_archive(payload, expect_sha256=receipt["sha256"]) as staged,
        ):
            self.assertEqual(local.read_tart_source_members(staged), receipt["members"])
        self.assertEqual(
            [
                tuple(call.args[0][1:3]) if call.args[0][1] == "--tart-host-v1" else call.args[0][1]
                for call in spawn.call_args_list
            ],
            [
                "--tart-extractor-protocol",
                "--stage-tart-source-v1",
                ("--tart-host-v1", "captured-source"),
                ("--tart-host-v1", "source-members"),
            ],
        )
        with (
            patch("subprocess.Popen", wraps=subprocess.Popen) as spawn,
            local.write_tart_source_archive(trees, files=files) as (written, captured),
        ):
            self.assertEqual(
                captured, {key: value for key, value in receipt.items() if key != "members"}
            )
            with written.open_verified() as stream:
                self.assertEqual(stream.read(), data)
            self.assertEqual(written.path.stat().st_mode & 0o777, 0o400)
            members = local.read_tart_source_members(written)
            self.assertEqual(members, receipt["members"])
            members["output/program"]["offset"] = 0
            self.assertEqual(local.read_tart_source_members(written), receipt["members"])
        self.assertFalse(written.path.parent.exists())
        self.assertEqual(
            [
                tuple(call.args[0][1:3]) if call.args[0][1] == "--tart-host-v1" else call.args[0][1]
                for call in spawn.call_args_list
            ],
            [
                "--tart-extractor-protocol",
                "--write-tart-source-v1",
                ("--tart-host-v1", "captured-source"),
                ("--tart-host-v1", "open-source"),
                ("--tart-host-v1", "open-source"),
                ("--tart-host-v1", "captured-source"),
                ("--tart-host-v1", "captured-source"),
            ],
        )

    def test_tart_source_writer_only_publishes_a_complete_archive_to_a_new_path(self):
        directory = self.root.resolve() / "output"
        directory.mkdir(mode=0o700)
        destination = directory / "source.tar"
        companion = local._archive_tool()
        # An empty TAR still has two end blocks.
        request = b'{"trees":[]}'
        command = ["--write-tart-source-v1", destination]
        with self.assertRaisesRegex(ValueError, "exceeds size limit"):
            companion.run([*command, "512"], input=request, failure="Cannot write source")
        self.assertEqual(list(directory.iterdir()), [])
        companion.run([*command, "1024"], input=request, failure="Cannot write source")
        original = destination.stat()
        with self.assertRaisesRegex(ValueError, "File exists"):
            companion.run([*command, "1024"], input=request, failure="Cannot write source")
        self.assertTrue(os.path.samestat(original, destination.stat()))
        self.assertEqual(destination.read_bytes(), bytes(1024))
        self.assertEqual(list(directory.iterdir()), [destination])

    def test_written_tart_source_rejects_replacement_before_admission(self):
        run = local._ArchiveTool.run

        def substitute(companion, arguments, **options):
            result = run(companion, arguments, **options)
            if arguments[0] != "--write-tart-source-v1":
                return result
            staged = arguments[1]
            replacement = staged.with_name("replacement")
            replacement.write_bytes(staged.read_bytes())
            replacement.chmod(0o400)
            replacement.replace(staged)
            return result

        with (
            patch.object(local._ArchiveTool, "run", substitute),
            self.assertRaisesRegex(ValueError, "changed after writing"),
            local.write_tart_source_archive([]),
        ):
            self.fail("Replacement was offered to the caller")

    def test_written_tart_source_rejects_changed_descriptor_before_reusing_members(self):
        with local.write_tart_source_archive([]) as (source, _):
            before = source.path.stat()
            source.path.chmod(0o600)
            source.path.write_bytes(b"!" + bytes(before.st_size - 1))
            source.path.chmod(0o400)
            os.utime(source.path, ns=(before.st_atime_ns, before.st_mtime_ns))
            with self.assertRaisesRegex(ValueError, "changed after writing"):
                local.read_tart_source_members(source)

    def test_staged_tart_archive_rejects_replacement_before_member_read(self):
        payload = self.root / "payload.tar"
        payload.write_bytes(archive_bytes())
        with local.stage_tart_source_archive(payload) as staged:
            replacement = staged.path.with_name("replacement")
            replacement.write_bytes(staged.path.read_bytes())
            replacement.chmod(0o400)
            replacement.replace(staged.path)
            with self.assertRaisesRegex(ValueError, "changed after validation"):
                local.read_tart_source_members(staged)

    def test_staged_tart_archive_rejects_the_changed_companion_before_member_read(self):
        payload = self.root / "payload.tar"
        payload.write_bytes(archive_bytes())
        helper = self.root / "vm-runner-receipt"
        original = Path(os.environ["VM_RUNNER_RECEIPT_BIN"])
        launcher = f'#!/bin/sh\nexec {shlex.quote(str(original))} "$@"\n'
        helper.write_text(launcher + "# A\n")
        helper.chmod(0o700)
        with (
            patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(helper)),
            local.stage_tart_source_archive(payload) as staged,
            patch("subprocess.Popen", wraps=subprocess.Popen) as spawn,
        ):
            before = helper.stat()
            helper.write_text(launcher + "# B\n")
            os.utime(helper, ns=(before.st_atime_ns, before.st_mtime_ns))
            with self.assertRaisesRegex(ValueError, "changed after preflight"):
                local.read_tart_source_members(staged)
            spawn.assert_not_called()
        self.assertFalse(staged.path.parent.exists())

    def test_source_pack_restore_rewinds_the_inherited_descriptor(self):
        source = self.root / "source.pack"
        data = b"pack fixture"
        source.write_bytes(data)
        mirror = self.root / "source.git"
        revision = "a" * 40
        digest = hashlib.sha256(data).hexdigest()
        with source.open("rb") as pack, patch.object(local, "_archive_tool") as tool:
            pack.read(1)
            with self.assertRaisesRegex(ValueError, "must start at the beginning"):
                local.restore_source_git_pack(pack, mirror, revision, digest, len(data))
            tool.assert_not_called()
            pack.seek(0)
            tool.return_value.run.side_effect = lambda *_, stdin, **__: self.assertEqual(
                os.read(stdin.fileno(), len(data)), data
            )

            local.restore_source_git_pack(pack, mirror, revision, digest, len(data))

        self.assertEqual(
            tool.return_value.run.call_args.args[0],
            ["--restore-source-git-pack-v1", str(mirror), revision, digest, str(len(data))],
        )

    def test_tart_reader_resolves_pax_names_and_reads_exact_ranges(self):
        payload = self.root / "payload.tar"
        name = '説明 "report"'
        data = b"file contents" * 8192
        with tarfile.open(payload, "w") as archive:
            directory = tarfile.TarInfo("reports")
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            file = tarfile.TarInfo(f"reports/{name}")
            file.size = len(data)
            file.mode = 0o4700
            file.pax_headers = {"mtime": "1.25", "size": str(file.size)}
            archive.addfile(file, io.BytesIO(data))
            link = tarfile.TarInfo("reports/current")
            link.type = tarfile.SYMTYPE
            link.mode = 0o700
            link.linkname = name
            archive.addfile(link)
            archive.addfile(tarfile.TarInfo("manifest.json"))

        with local.stage_tart_source_archive(payload) as staged:
            members = local.read_tart_source_members(staged)
            self.assertEqual(members["reports"], {"kind": "directory"})
            self.assertEqual(
                members["reports/current"],
                {"kind": "symlink", "target": name, "destination": f"reports/{name}"},
            )
            file = members[f"reports/{name}"]
            self.assertEqual(file["size"], len(data))
            self.assertEqual(file["mode"], 0o4700)
            self.assertEqual(members["manifest.json"]["size"], 0)
            with staged.open_verified() as stream:
                stream.seek(file["offset"])
                self.assertEqual(stream.read(file["size"]), data)

    def test_tart_reader_rejects_corrupt_framing_and_unsupported_members(self):
        payload = self.root / "payload.tar"
        raw = archive_bytes([("data", b"x", tarfile.REGTYPE)])
        bad_mode_header = bytearray(raw[:512])
        bad_mode_header[100:108] = b"0000800\0"
        bad_mode_header[148:156] = b" " * 8
        bad_mode_header[148:156] = f"{sum(bad_mode_header):06o}\0 ".encode("ascii")
        compressed = io.BytesIO()
        with tarfile.open(fileobj=compressed, mode="w:gz") as archive:
            archive.addfile(tarfile.TarInfo("data"))
        cases = [
            (b"X" + raw[1:], "checksum"),
            (bad_mode_header + raw[512:], "Invalid Tart source TAR number"),
            (raw[:513] + b"X" + raw[514:], "padding"),
            (raw[:1536], "end marker"),
            (raw + raw, "trailing bytes"),
            (compressed.getvalue(), "uncompressed TAR"),
            (archive_bytes([("hardlink", b"", tarfile.LNKTYPE)]), "ordinary files"),
            (archive_bytes([("file", b"", tarfile.GNUTYPE_SPARSE)]), "ordinary files"),
        ]
        for data, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                payload.write_bytes(data)
                with (
                    local.stage_tart_source_archive(payload) as staged,
                    self.assertRaisesRegex(ValueError, diagnostic),
                ):
                    local.read_tart_source_members(staged)

    def test_tart_file_inventory_requires_unsigned_integer_mode(self):
        entry = {"kind": "file", "offset": 512, "size": 1}
        self.assertFalse(local._valid_tart_member(entry, 1024))
        for invalid in (True, -1, 2**32, 448.0, "700"):
            with self.subTest(mode=invalid):
                self.assertFalse(local._valid_tart_member(entry | {"mode": invalid}, 1024))
        self.assertTrue(local._valid_tart_member(entry | {"mode": 0o4700}, 1024))

    def test_local_job_requires_the_host_companion_before_creating_the_vm(self):
        legacy = self.root / "legacy-helper"
        legacy.write_text('#!/bin/sh\nprintf "33\\n"\n')
        legacy.chmod(0o700)
        for helper in (self.root / "missing-helper", legacy):
            with (
                self.subTest(helper=helper.name),
                patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(helper)}),
                self.assertRaisesRegex(ValueError, "VM_RUNNER_RECEIPT_BIN"),
            ):
                self.run_job(Mock())
        self.assertFalse(self.events)
        self.assertFalse((self.root / "results").exists())

    def test_tart_collection_rejects_extractor_changed_after_preflight(self):
        original = Path(os.environ["VM_RUNNER_RECEIPT_BIN"])
        helper = self.root / "vm-runner-receipt"
        shutil.copy2(original, helper)

        def operation(session):
            session.uploaded = True
            with helper.open("ab") as stream:
                stream.write(b"replaced fixture bytes")

        with (
            patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(helper)}),
            self.assertRaisesRegex(ValueError, "archive executable changed after preflight"),
        ):
            self.run_job(
                operation, collect=lambda session: session.collect_tar(["/usr/bin/tar", "-cf", "-"])
            )
        (directory,) = (Path(self.host["state"]) / "jobs").iterdir()
        receipt = json.loads((directory / "lease.json").read_text())
        self.assertEqual(receipt["state"], "finished")
        self.assertEqual(
            receipt["artifactError"], "VM Runner archive executable changed after preflight"
        )
        self.assertNotIn("artifactExtractorSHA256", receipt)
        self.assertEqual(list((self.root / "results").iterdir()), [])
        self.assertEqual(self.events[-1], "cleanup")

    def test_late_artifact_collisions_keep_existing_results_and_do_not_publish_partial_output(self):
        def operation(session):
            session.uploaded = True

        for collision in ("guest-results.tar", "results"):
            with self.subTest(collision=collision):

                def collect(session):
                    @contextmanager
                    def transfer(*command, timeout, stderr):
                        with archive_stream(self.output, timeout) as stream:
                            yield stream
                            destination = session.directory / collision
                            if collision == "results":
                                destination.mkdir()
                            else:
                                destination.write_bytes(b"retained by another writer")

                    session.vm.execute_stream = transfer
                    session.collect_tar(["/usr/bin/tar", "-cf", "-"])

                directory, receipt = self.run_job(operation, collect=collect)
                self.assertEqual(receipt["exitCode"], 1)
                self.assertEqual(
                    receipt["artifactError"], "Guest artifact destination already exists"
                )
                self.assertNotIn("artifactArchive", receipt)
                if collision == "results":
                    self.assertEqual(list((directory / "results").iterdir()), [])
                    self.assertFalse((directory / "guest-results.tar").exists())
                else:
                    self.assertEqual(
                        (directory / "guest-results.tar").read_bytes(),
                        b"retained by another writer",
                    )
                    self.assertFalse((directory / "results").exists())
                self.assertFalse(list(directory.glob(".guest-*")))

    def test_interrupted_guest_after_capture_does_not_publish_either_output(self):
        def operation(session):
            session.uploaded = True

        def collect(session):
            @contextmanager
            def transfer(*command, timeout, stderr):
                with archive_stream(self.output, timeout) as stream:
                    yield stream
                    (staging,) = session.directory.glob(".guest-extract-*")
                    self.assertEqual((staging / "guest-results.tar").read_bytes(), self.output)
                    self.assertEqual(
                        (staging / "results/summary.json").read_bytes(), b'{"fixture":true}'
                    )
                    self.assertFalse((session.directory / "guest-results.tar").exists())
                    self.assertFalse((session.directory / "results").exists())
                    raise state.ExecutionInterrupted("interrupted before publication")

            session.vm.execute_stream = transfer
            session.collect_tar(["/usr/bin/tar", "-cf", "-"])

        directory, receipt = self.run_job(operation, collect=collect)
        self.assertEqual(receipt["artifactError"], "interrupted before publication")
        self.assertNotIn("artifactArchive", receipt)
        self.assertFalse((directory / "guest-results.tar").exists())
        self.assertFalse((directory / "results").exists())
        self.assertFalse(list(directory.glob(".guest-*")))

    def test_interruption_during_publication_retains_both_outputs_and_receipt(self):
        def operation(session):
            session.uploaded = True

        run = _ArchiveTool.run

        def interrupt_at_publication(tool, arguments, **options):
            if arguments[0] == "--publish-tart-collection-v1":
                self.assertTrue(options["start_new_session"])
                os.kill(os.getpid(), signal.SIGTERM)
            return run(tool, arguments, **options)

        with patch.object(_ArchiveTool, "run", interrupt_at_publication):
            directory, receipt = self.run_job(
                operation, collect=lambda session: session.collect_tar(["/usr/bin/tar", "-cf", "-"])
            )

        self.assertEqual(receipt["exitCode"], 1)
        self.assertIn(f"received signal {signal.SIGTERM.value}", receipt["artifactError"])
        self.assertEqual((directory / "guest-results.tar").read_bytes(), self.output)
        self.assertEqual((directory / "results/summary.json").read_bytes(), b'{"fixture":true}')
        self.assertEqual(
            receipt["artifactArchive"],
            {
                "file": "guest-results.tar",
                "bytes": len(self.output),
                "sha256": hashlib.sha256(self.output).hexdigest(),
            },
        )
        self.assertFalse(list(directory.glob(".guest-*")))
        self.assertEqual(self.events[-1], "cleanup")

    def test_collection_rejects_staged_outputs_replaced_after_capture(self):
        def operation(session):
            session.uploaded = True

        for output in ("guest-results.tar", "results"):
            with self.subTest(output=output):

                def collect(session):
                    @contextmanager
                    def transfer(*command, timeout, stderr):
                        with archive_stream(self.output, timeout) as stream:
                            yield stream
                            (staging,) = session.directory.glob(".guest-extract-*")
                            captured = staging / output
                            moved = captured.rename(self.root / f"original-{output}")
                            if output == "results":
                                shutil.copytree(moved, captured)
                            else:
                                shutil.copy2(moved, captured)

                    session.vm.execute_stream = transfer
                    session.collect_tar(["/usr/bin/tar", "-cf", "-"])

                directory, receipt = self.run_job(operation, collect=collect)
                self.assertEqual(receipt["exitCode"], 1)
                self.assertEqual(
                    receipt["artifactError"], "Guest artifact collection changed before publication"
                )
                self.assertNotIn("artifactArchive", receipt)
                self.assertFalse((directory / "guest-results.tar").exists())
                self.assertFalse((directory / "results").exists())
                self.assertFalse(list(directory.glob(".guest-*")))

    def test_invalid_profile_or_host_is_rejected_before_provider_construction(self):
        for key, value in (("image", "mutable:latest"), ("cpu", 0), ("memory", 1)):
            with self.subTest(key=key):
                with patch.dict(self.profile, {key: value}), self.assertRaises(ValueError):
                    self.run_job(Mock())
        with patch.dict(self.host, {"state": "relative"}), self.assertRaises(ValueError):
            self.run_job(Mock())
        self.assertFalse(self.events)
        self.assertFalse((self.root / "results").exists())


class LocalRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(receipt_binary())))
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.tart = self.root / "tart"
        self.tart.write_bytes(b"\xca\xfe\xba\xbe")
        self.tart.chmod(0o700)
        self.host = {
            "state": str(self.root / "state"),
            "tart_home": str(self.root / "storage"),
            "tart": str(self.tart),
        }
        self.profile = {"image": IMAGE, "cpu": 2, "memory": 2048}
        self.events = []
        self.running = False
        self.vm_identity = "owned VM process start time command"
        self.cleanup_failure = RuntimeError("simulated owner loss before cleanup")
        self.factories = []
        self.process = Mock(pid=123)
        self.process.poll.side_effect = lambda: None if self.running else 0
        test = self

        class Provider(TartVM):
            def cleanup(self):
                test.events.append(("cleanup", self.name))
                if test.cleanup_failure:
                    raise test.cleanup_failure
                super().cleanup()

        def run(command, **options):
            arguments = command[1:]
            self.events.append(tuple(arguments))
            output = ""
            if arguments[0] == "clone":
                vm_path = self.root / "storage/vms" / arguments[2]
                vm_path.mkdir(parents=True)
                (vm_path / "config.json").write_text(
                    json.dumps({"ecid": "owned", "macAddress": "00:01"})
                )
            elif arguments[0] == "list":
                output = (
                    json.dumps([{"Name": self.name, "Running": self.running}])
                    if hasattr(self, "name")
                    else "[]"
                )
            elif arguments[0] == "--version":
                output = "Tart fixture"
            elif arguments[0] == "stop":
                self.running = False
            elif arguments[0] == "delete":
                shutil.rmtree(self.root / "storage/vms" / arguments[1])
            elif arguments[0] != "exec" and arguments[0] != "set":
                raise AssertionError("Unexpected fake provider command: " + repr(arguments))
            return subprocess.CompletedProcess(command, 0, stdout=output)

        def popen(command, **options):
            self.name = command[2]
            self.running = True
            return self.process

        def identity(pid, *, require_observation=False):
            if require_observation and not self.running:
                return None
            return self.vm_identity

        self.runtime = Runtime(run=run, popen=popen, identity=identity)

        def factory(host, profile, receipt, save, log, **options):
            self.factories.append((host, profile, receipt.copy()))
            return Provider(host, profile, receipt, save, log, runtime=self.runtime, **options)

        self.factory = factory
        provider_patch = patch.object(local, "TartVM", side_effect=factory)
        self.addCleanup(provider_patch.stop)
        provider_patch.start()
        with patch.object(local, "process_identity", return_value="lost owner identity"):
            self.directory, self.receipt = local.execute_job(
                self.host, self.profile, self.root / "results", self.operation
            )
        self.path = self.directory / ACTIVE_LOCAL_RECEIPT
        self.finished_path = self.directory / "lease.json"
        # Model a crash before any successful cleanup/finished checkpoint.
        self.receipt.update(state="running", exitCode=0)
        self.receipt.pop("finished")
        write_json(self.path, self.receipt)
        self.cleanup_failure = None
        self.events.clear()
        self.factories.clear()

    def operation(self, session):
        (session.directory / "diagnostic.txt").write_bytes(b"retained diagnostic")
        session.log.write(b"original VM diagnostic\n")

    def recover(self):
        with Lease(self.host["state"]), patch.object(local, "process_identity", return_value=None):
            local.recover_local(self.host)

    def test_dead_owner_recovers_only_recorded_vm_as_failure_and_retains_diagnostics(self):
        # Previously written receipts can still refer to a launcher.
        self.tart.write_text('#!/bin/sh\nexec /old/tart "$@"\n')
        unrelated = self.root / "storage/vms/unrelated"
        unrelated.mkdir()
        (unrelated / "keep").write_bytes(b"foreign VM")
        self.recover()
        recovered = json.loads(self.finished_path.read_text())
        self.assertEqual(recovered["state"], "finished")
        self.assertEqual(recovered["exitCode"], 1)
        self.assertIn("recovered", recovered)
        self.assertIn("owner lost", recovered["error"])
        self.assertEqual(self.factories[0][1], self.profile)
        self.assertEqual(self.factories[0][2]["vmIdentity"], self.receipt["vmIdentity"])
        self.assertEqual(self.factories[0][2]["vmProcess"], self.receipt["vmProcess"])
        self.assertIn(("stop", self.name, "--timeout", "30"), self.events)
        self.assertIn(("delete", self.name), self.events)
        self.assertFalse((self.root / "storage/vms" / self.name).exists())
        self.assertEqual((unrelated / "keep").read_bytes(), b"foreign VM")
        self.assertFalse((self.root / "results" / self.directory.name).exists())
        self.assertEqual((self.directory / "vm.log").read_bytes(), b"original VM diagnostic\n")
        self.assertFalse(self.path.exists())
        self.assertEqual(recovered["timings"][-1]["name"], "cleanup-vm")

    def test_live_owner_blocks_recovery_and_new_work_without_modifying_receipt(self):
        before = self.path.read_bytes()
        with (
            Lease(self.host["state"]),
            patch.object(local, "process_identity", return_value="lost owner identity"),
            self.assertRaisesRegex(RuntimeError, "still alive"),
        ):
            local.recover_local(self.host)
        with (
            patch.object(local, "process_identity", return_value="lost owner identity"),
            self.assertRaisesRegex(RuntimeError, "still alive"),
        ):
            local.execute_job(self.host, self.profile, self.root / "new-results", Mock())
        self.assertFalse(self.events)
        self.assertFalse(self.factories)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse((self.root / "new-results").exists())
        self.assertTrue(self.path.exists())

    def observed_owner(self, observed):
        return patch.object(state, "_native_process_observation", return_value=observed)

    def test_digest_owner_requires_exact_or_observably_different_process_identity(self):
        owner = self.receipt["owner"]
        raw = owner["identity"]
        digest = hashlib.sha256(raw.encode()).hexdigest()

        def publish(identity):
            owner["identity"] = identity
            write_json(self.path, self.receipt)

        publish({"sha256": digest, "unknown": True})
        with (
            Lease(self.host["state"]),
            self.assertRaisesRegex(RuntimeError, "Cannot read canonical"),
        ):
            local.recover_local(self.host)
        publish({"sha256": digest})
        before = self.path.read_bytes()
        for observed, message in (
            ({"status": "identity", "identity": raw}, "still alive"),
            ({"status": "unobservable"}, "could not be observed"),
        ):
            with (
                Lease(self.host["state"]),
                self.observed_owner(observed) as probe,
                self.assertRaisesRegex(RuntimeError, message),
            ):
                local.recover_local(self.host)
            probe.assert_called_once_with(owner["pid"], True, None)
            self.assertEqual((self.path.read_bytes()), before)
        self.assertFalse(self.factories)
        self.assertFalse(self.events)

        observed = {"status": "identity", "identity": raw + " (reused PID)"}
        with Lease(self.host["state"]), self.observed_owner(observed):
            local.recover_local(self.host)
        self.assertIn(("delete", self.name), self.events)
        self.assertFalse(self.path.exists())
        self.assertEqual(json.loads(self.finished_path.read_bytes())["exitCode"], 1)

    def test_legacy_owner_inspection_failure_preserves_the_active_lease(self):
        before = self.path.read_bytes()
        observed = {"status": "unobservable"}
        with (
            Lease(self.host["state"]),
            self.observed_owner(observed),
            self.assertRaisesRegex(RuntimeError, "could not be observed"),
        ):
            local.recover_local(self.host)
        self.assertEqual((self.path.read_bytes()), before)
        self.assertFalse(self.factories)
        self.assertFalse(self.events)

    def test_changed_disk_or_reused_vm_pid_blocks_cleanup_and_new_work(self):
        config = self.root / "storage/vms" / self.name / "config.json"
        original = config.read_bytes()
        for changed in ("disk", "pid"):
            with self.subTest(changed=changed):
                config.write_bytes(original)
                self.vm_identity = "owned VM process start time command"
                if changed == "disk":
                    config.write_text(json.dumps({"ecid": "replaced", "macAddress": "00:01"}))
                else:
                    self.vm_identity = "reused VM PID"
                self.events.clear()
                with self.assertRaisesRegex(RuntimeError, "Local cleanup incomplete"):
                    self.recover()
                recovered = json.loads(self.path.read_text())
                self.assertEqual(recovered["state"], "cleanup-required")
                self.assertEqual(recovered["exitCode"], 1)
                self.assertTrue(self.path.exists())
                with (
                    patch.object(local, "process_identity", return_value=None),
                    self.assertRaisesRegex(RuntimeError, "Local cleanup incomplete"),
                ):
                    local.execute_job(self.host, self.profile, self.root / "new-results", Mock())
                self.assertFalse((self.root / "new-results").exists())
                self.assertFalse(
                    any(event[0] in ("stop", "delete", "clone") for event in self.events)
                )
                self.assertEqual(
                    (self.directory / "vm.log").read_bytes(), b"original VM diagnostic\n"
                )

    def test_partial_clone_without_recorded_identity_stays_registered_and_blocks_new_work(self):
        receipt = dict(self.receipt)
        receipt.pop("vmIdentity")
        write_json(self.path, receipt)
        with (
            patch.object(local, "process_identity", return_value=None),
            self.assertRaisesRegex(RuntimeError, "Partial clone"),
        ):
            local.execute_job(self.host, self.profile, self.root / "new-results", Mock())
        self.assertEqual(json.loads(self.path.read_text())["state"], "cleanup-required")
        self.assertTrue(self.path.exists())
        self.assertFalse((self.root / "new-results").exists())
        self.assertFalse(any(event[0] in ("stop", "delete", "clone") for event in self.events))

    def test_recovery_is_idempotent_and_takes_no_nested_lease(self):
        self.recover()
        before, events = self.finished_path.read_bytes(), list(self.events)
        self.recover()
        self.assertEqual(self.events, events)
        self.assertEqual(self.finished_path.read_bytes(), before)
        self.assertEqual(len(self.factories), 1)

    def test_direct_execution_recovers_before_starting_fresh_work(self):
        def operation(session):
            self.assertFalse((self.root / "storage/vms" / self.receipt["name"]).exists())
            self.assertEqual(json.loads(self.finished_path.read_text())["exitCode"], 1)
            self.assertNotEqual(session.lease, self.receipt["lease"])

        with patch.object(local, "process_identity", return_value="new owner identity"):
            directory, receipt = local.execute_job(
                self.host, self.profile, self.root / "new-results", operation
            )
        self.assertNotEqual(directory, self.directory)
        self.assertEqual(receipt["exitCode"], 0)
        self.assertEqual(self.events[0], ("cleanup", self.receipt["name"]))
        self.assertFalse(self.path.exists())

    def test_failed_recovery_checkpoint_cannot_bypass_cleanup_and_retry_is_idempotent(self):
        before = self.path.read_bytes()
        with (
            patch.object(local, "write_json", side_effect=OSError("finished checkpoint failed")),
            self.assertRaisesRegex(OSError, "checkpoint"),
        ):
            self.recover()
        self.assertIn(("delete", self.name), self.events)
        self.assertFalse((self.root / "storage/vms" / self.name).exists())
        self.assertTrue(self.path.exists())
        self.assertEqual(self.path.read_bytes(), before)
        self.recover()
        self.assertEqual(sum(event[0] == "delete" for event in self.events), 1)
        self.assertEqual(json.loads(self.finished_path.read_text())["exitCode"], 1)
        self.assertFalse(self.path.exists())

    def test_final_execution_checkpoint_failure_retains_pending_receipt_after_cleanup(self):
        self.recover()
        self.events.clear()
        write = local.write_json

        def checkpoint(path, receipt):
            if receipt["state"] == "finished":
                raise OSError("final execution checkpoint failed")
            write(path, receipt)

        with (
            patch.object(local, "write_json", side_effect=checkpoint),
            self.assertRaisesRegex(OSError, "final execution"),
        ):
            local.execute_job(self.host, self.profile, self.root / "new-results", Mock())
        (pending,) = (Path(self.host["state"]) / "jobs").glob("*/" + ACTIVE_LOCAL_RECEIPT)
        self.assertEqual(sum(event[0] == "delete" for event in self.events), 1)
        self.assertNotEqual(pending, self.path)
        self.assertFalse((self.root / "new-results" / pending.parent.name).exists())
        self.recover()
        self.assertEqual(json.loads(pending.with_name("lease.json").read_text())["exitCode"], 1)
        self.assertFalse(pending.exists())

    def test_finished_checkpoint_precedes_journal_rename(self):
        with (
            patch.object(
                local, "finalize_local_receipt", side_effect=OSError("journal rename failed")
            ),
            self.assertRaisesRegex(OSError, "journal rename"),
        ):
            self.recover()
        self.assertEqual(json.loads(self.path.read_text())["state"], "finished")
        self.assertEqual(json.loads(self.path.read_text())["exitCode"], 1)
        events = list(self.events)
        self.recover()
        self.assertEqual(self.events, events)
        self.assertFalse(self.path.exists())

    def test_receipt_identity_mismatches_block_recovery(self):
        changes = [
            {"schema": True},
            {"host": dict(self.host, state=str(self.root / "other-state"))},
            {"name": "other-" + str(uuid.uuid4())},
            {"lease": str(uuid.uuid4())},
            {"owner": {"pid": os.getpid(), "identity": None}},
            {"vmName": "different VM"},
            {"vmProfile": {"provider": "parallels"}},
        ]
        for change in changes:
            with self.subTest(change=change):
                write_json(self.path, self.receipt | change)
                with self.assertRaisesRegex(RuntimeError, "Cannot read canonical"):
                    self.recover()
                self.assertFalse(self.factories)
                self.assertFalse(self.events)

    def test_unsafe_registered_receipts_block_recovery_before_provider_use(self):
        retained = self.directory / "retained.json"
        self.path.rename(retained)
        self.path.symlink_to(retained)
        with self.assertRaisesRegex(RuntimeError, "Cannot read canonical"):
            self.recover()
        self.path.unlink()
        os.link(retained, self.path)
        with self.assertRaisesRegex(RuntimeError, "Cannot read canonical"):
            self.recover()
        retained.unlink()
        self.path.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "Cannot read canonical"):
            self.recover()
        self.assertFalse(self.factories)
        self.assertFalse(self.events)
        self.assertTrue(self.path.exists())

    def test_registered_receipt_replaced_during_decode_blocks_recovery(self):
        decode = state._decode_job_receipt

        def replace_after_decode(path, data, **options):
            receipt = decode(path, data, **options)
            write_json(self.path, dict(receipt, state="finished"))
            return receipt

        with (
            patch.object(state, "_decode_job_receipt", side_effect=replace_after_decode),
            self.assertRaisesRegex(RuntimeError, "Cannot read canonical"),
        ):
            self.recover()
        self.assertEqual(json.loads(self.path.read_bytes())["state"], "finished")
        self.assertTrue(self.path.exists())
        self.assertFalse(self.factories)
        self.assertFalse(self.events)

    def test_large_receipt_recovers_through_existing_host_state_ancestor_alias(self):
        alias = self.root / "host-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.host["state"] = str(alias / "state")
        context = {"inventory": "x" * 1024**2, "largeNumber": 2**128}
        write_json(self.path, dict(self.receipt, host=self.host, context=context))

        self.recover()

        recovered = json.loads(self.finished_path.read_bytes())
        self.assertEqual(recovered["state"], "finished")
        self.assertEqual(recovered["context"], context)
        self.assertFalse(self.path.exists())

    def test_parallels_recovery_recreates_recorded_provider_and_restores_exact_baseline(self):
        self.recover()
        host = {"state": self.host["state"], "prlctl": "/fixture/prlctl"}
        profile = {
            "provider": "parallels",
            "vm_id": str(uuid.uuid4()),
            "vm_name": "vm-runner-windows-fixture",
            "home": str(self.root / "fixture.pvm"),
            "baseline": "{" + str(uuid.uuid4()) + "}",
            "os_build": 26300,
            "tools_root": r"C:\Tools",
            "python": r"C:\Tools\python\python.exe",
            "work_root": r"C:\jobs",
            "workspace_root": r"C:\w",
        }
        Path(profile["home"]).mkdir()
        details = {
            "ID": profile["vm_id"],
            "Name": profile["vm_name"],
            "Home": profile["home"],
            "State": "stopped",
        }
        events = []

        def factory(selected_host, selected_profile, receipt, save, log):
            self.assertEqual(selected_host, host)
            self.assertEqual(selected_profile, profile)
            vm = Parallels(selected_host, selected_profile, receipt, save, log)
            vm.details = lambda **options: details

            def create():
                receipt["vmIdentity"] = vm.identity()
                save()

            def start():
                receipt["vmProcess"] = {"pid": 7, "identity": "owned Windows process"}
                details["State"] = "running"
                save()

            def run(*arguments, **options):
                events.append(arguments)
                if arguments[0] in ("stop", "snapshot-switch"):
                    details["State"] = "stopped"
                else:
                    raise AssertionError("Unexpected recovery command")

            vm.create, vm.start, vm.run = create, start, run
            vm.info = lambda: {"fixture": True}
            if self.cleanup_failure:
                vm.cleanup = Mock(side_effect=self.cleanup_failure)
            return vm

        self.cleanup_failure = RuntimeError("simulated owner loss")
        with (
            patch.object(local, "Parallels", side_effect=factory),
            patch.object(local, "process_identity", return_value="lost owner identity"),
        ):
            directory, receipt = local.execute_job(
                host, profile, self.root / "windows-results", self.operation
            )
        self.cleanup_failure = subprocess.TimeoutExpired(["fixture-prlctl", "stop"], 120)

        def windows_process(pid, *, require_observation=False, timeout=None):
            if require_observation and details["State"] == "stopped":
                return None
            return "owned Windows process"

        with (
            patch.object(local, "Parallels", side_effect=factory),
            patch("vm_runner.parallels.process_identity", side_effect=windows_process),
            patch.object(local, "process_identity", return_value=None),
            Lease(host["state"]),
        ):
            with self.assertRaisesRegex(RuntimeError, "Local cleanup incomplete"):
                local.recover_local(host)
            failed = json.loads((directory / ACTIVE_LOCAL_RECEIPT).read_text())
            self.assertEqual(failed["state"], "cleanup-required")
            self.assertEqual(failed["cleanupError"], "cleanup: subprocess timed out after 120s")
            self.assertTrue((directory / ACTIVE_LOCAL_RECEIPT).exists())
            self.cleanup_failure = None
            local.recover_local(host)
        recovered = json.loads((directory / "lease.json").read_text())
        self.assertEqual(recovered["exitCode"], 1)
        self.assertEqual(recovered["state"], "finished")
        self.assertIn("owner lost", recovered["error"])
        self.assertNotIn("cleanupError", recovered)
        self.assertEqual(recovered["restoredBaseline"], profile["baseline"])
        self.assertEqual(
            [step["status"] for step in recovered["timings"] if step["name"] == "cleanup-vm"],
            ["failed", "failed", "completed"],
        )
        self.assertEqual(
            events,
            [
                ("stop", profile["vm_id"], "--kill"),
                ("snapshot-switch", profile["vm_id"], "-i", profile["baseline"], "--skip-resume"),
            ],
        )
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
