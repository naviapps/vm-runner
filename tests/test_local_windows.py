import base64
import hashlib
import io
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import contextmanager
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tests._parallels_fixtures import guest_inspection, sealed_policy, windows_source_helper_fixture
from tests._receipt_fixture import receipt_binary
from vm_runner import (
    local,
    local_windows,
)
from vm_runner import (
    windows_local_guest as guest,
)
from vm_runner.archive_paths import MAXIMUM_BYTES, windows_zip_members
from vm_runner.artifacts import TRANSFER_BYTES, store_chunks, synced_artifact_output
from vm_runner.config import load
from vm_runner.local_windows import WindowsSession
from vm_runner.parallels import Parallels
from vm_runner.state import ACTIVE_LOCAL_RECEIPT, Lease

VM_ID = "12345678-1234-1234-1234-123456789abc"
BASELINE = "{87654321-4321-4321-4321-cba987654321}"


def profile(root):
    return {
        "provider": "parallels",
        "vm_id": VM_ID,
        "vm_name": "vm-runner-windows-local",
        "home": str(root / "designated.pvm"),
        "baseline": BASELINE,
        "os_build": 26300,
        "tools_root": r"C:\Tools",
        "python": r"C:\Tools\python\python.exe",
        "work_root": r"C:\jobs",
        "workspace_root": r"C:\w",
        "boot_timeout": 30,
        "job_timeout": 900,
        "environment": {"RUSTUP_HOME": r"C:\Tools\rustup", "EXTRA_TOOL_ROOT": r"C:\Tools\extra"},
        "path": [r"C:\Tools\cargo\bin", r"C:\Tools\extra"],
    }


def write_zip(path, entries=None):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries or [("src/日本語.rs", b"owned source"), (".hidden", b"fixture")]:
            archive.writestr(name, data)


class WindowsIdentityValidationTests(unittest.TestCase):
    def test_a_missing_expected_windows_build_reports_the_invalid_setting(self):
        settings = profile(Path("/tmp"))
        del settings["os_build"]
        with self.assertRaisesRegex(ValueError, "os_build must be a positive integer"):
            local_windows.validate({"prlctl": "/bin/prlctl"}, settings)

    def test_configuration_rejects_retired_build_evidence(self):
        example = (
            Path(__file__).resolve().parents[1] / "vm_runner/config.example.toml"
        ).read_text()
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "ci.toml"
            config.write_text(example + "\n[profiles.windows-11.build_evidence]\n")
            with self.assertRaisesRegex(ValueError, "build_evidence"):
                load(config)

    def test_custom_display_name_requires_explicit_dedication(self):
        host = {"prlctl": "/bin/prlctl"}
        custom = dict(profile(Path("/tmp")), vm_name="Windows 11", home="/tmp/Windows 11.pvm")
        local_windows.validate(host, profile(Path("/tmp")))
        for settings in ({}, {"dedicated": False}, {"dedicated": 1}, {"dedicated": "true"}):
            with self.subTest(settings=settings), self.assertRaisesRegex(ValueError, "dedicated"):
                local_windows.validate(host, dict(custom, **settings))
        local_windows.validate(host, dict(custom, dedicated=True))

    def test_config_load_adopts_the_exact_custom_name_without_relaxing_identity(self):
        example = (
            Path(__file__).resolve().parents[1] / "vm_runner/config.example.toml"
        ).read_text()
        custom = example.replace(
            'vm_name = "vm-runner-windows-11-arm64"',
            'vm_name = "Windows 11"\ndedicated = true',
        ).replace(
            'home = "~/Parallels/vm-runner-windows-11-arm64.pvm"', 'home = "/tmp/Windows 11.pvm"'
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ci.toml"
            path.write_text(custom)
            windows = load(path)["profiles"]["windows-11"]
        self.assertEqual(windows["vm_name"], "Windows 11")
        self.assertEqual(windows["home"], "/tmp/Windows 11.pvm")
        for changes in (
            {"vm_id": "1" * 36},
            {"baseline": "{" + "1" * 36 + "}"},
            {"home": "relative/Windows 11.pvm"},
            {"vm_name": "Windows 11\n"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                local_windows.validate({"prlctl": "/bin/prlctl"}, dict(windows, **changes))


class WindowsSessionTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}))
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.payload = self.root / "payload.zip"
        write_zip(self.payload)
        self.events = []
        self.vm = Mock(profile=profile(self.root))
        self.receipt = {"lease": "fixture", "name": "vm-job-fixture"}
        self.session = WindowsSession(self.root, self.receipt, Mock(), self.vm, io.BytesIO())

    def test_guest_program_is_frozen_once_per_session(self):
        source = Mock(return_value=b"local helper")
        actions = ["initialize", "source-owned", "initialized", "source-owned"]
        with patch.object(local_windows, "local_guest_source", source):
            for action in actions:
                self.session._python(action, {}, timeout=10)
                source.return_value = b"changed local helper"
        source.assert_called_once_with()
        calls = self.vm.powershell.call_args_list
        self.assertEqual(len({call.args[0] for call in calls}), 1)
        self.assertIn(base64.b64encode(b"local helper").decode(), calls[0].args[0])
        self.assertEqual(
            [json.loads(call.kwargs["input"])["action"] for call in calls],
            actions,
        )

    def test_upload_from_symlink_uses_bounded_stdin_chunks_and_records_transport_identity(self):
        with zipfile.ZipFile(self.payload, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("large-source.bin", b"x" * (guest.SOURCE_CHUNK_BYTES + 17))
        link = self.root / "source-link.zip"
        link.symlink_to(self.payload.name)

        def operation(script, **options):
            self.events.append((script, options))
            return subprocess.CompletedProcess([], 0)

        self.vm.powershell.side_effect = operation
        self.session.upload_archive(link)
        specifications = [
            json.loads(options["input"])
            for script, options in self.events
            if script.startswith("$OutputEncoding=")
        ]
        self.assertEqual(
            [spec["action"] for spec in specifications],
            ["initialize", "source-owned", "chunk", "chunk", "extract"],
        )
        frames = [spec for spec in specifications if spec["action"] == "chunk"]
        self.assertEqual([spec["offset"] for spec in frames], [0, guest.SOURCE_CHUNK_BYTES])
        chunks = [base64.b64decode(spec["data"], validate=True) for spec in frames]
        self.assertEqual(
            [len(chunk) for chunk in chunks],
            [guest.SOURCE_CHUNK_BYTES, self.payload.stat().st_size - guest.SOURCE_CHUNK_BYTES],
        )
        self.assertEqual(
            [spec["sha256"] for spec in frames],
            [hashlib.sha256(chunk).hexdigest() for chunk in chunks],
        )
        self.assertEqual(b"".join(chunks), self.payload.read_bytes())
        expected = hashlib.sha256(self.payload.read_bytes()).hexdigest()
        self.assertEqual(specifications[-1]["sha256"], expected)
        self.assertEqual(
            self.receipt["sourceArchive"],
            {"bytes": self.payload.stat().st_size, "sha256": expected, "complete": True},
        )
        self.assertEqual(self.session.guest, r"C:\w\vm-job-fixture")
        self.assertEqual(self.session.artifacts, r"C:\jobs\vm-job-fixture\artifacts")
        self.assertTrue(self.session.uploaded)
        self.assertFalse(
            any("runner" in script or "JITCONFIG" in script for script, _ in self.events)
        )

    def test_owned_source_archive_reuses_the_checked_file_and_digest(self):
        self.payload.chmod(0o600)
        expected = self.payload.read_bytes()
        with (
            patch.object(local_windows.tempfile, "TemporaryFile", side_effect=AssertionError),
            local_windows.prepare_owned_source_archive(self.payload) as (members, source),
        ):
            self.assertTrue(os.path.samestat(self.payload.stat(), os.fstat(source.stream.fileno())))
            self.assertEqual(members, {})
            self.session.upload_archive(source)

        specifications = [
            json.loads(call.kwargs["input"])
            for call in self.vm.powershell.call_args_list
            if call.args[0].startswith("$OutputEncoding=")
        ]
        chunks = [spec for spec in specifications if spec["action"] == "chunk"]
        self.assertEqual(b"".join(base64.b64decode(spec["data"]) for spec in chunks), expected)
        self.assertEqual(
            self.receipt["sourceArchive"],
            {
                "bytes": len(expected),
                "sha256": hashlib.sha256(expected).hexdigest(),
                "complete": True,
            },
        )

    def test_owned_source_archive_reads_only_the_exact_requested_members(self):
        with zipfile.ZipFile(self.payload, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("dir/日本語.txt", b"deflated\0\x80")
            archive.writestr("stored", b"stored bytes", compress_type=zipfile.ZIP_STORED)
            archive.writestr("empty", b"")
            archive.writestr("ignored", b"unused bytes")
        self.payload.chmod(0o600)
        requested = ("empty", "stored", "dir/日本語.txt")
        with local_windows.prepare_owned_source_archive(self.payload, read_members=requested) as (
            members,
            source,
        ):
            self.assertEqual(
                members,
                {"empty": b"", "stored": b"stored bytes", "dir/日本語.txt": b"deflated\0\x80"},
            )
            self.assertEqual(source.sha256, hashlib.sha256(self.payload.read_bytes()).hexdigest())

    def test_owned_source_archive_rejects_invalid_member_selection(self):
        with zipfile.ZipFile(self.payload, "w") as archive:
            archive.writestr("ordinary", b"fixture")
            archive.writestr("dir/", b"")
            directory = zipfile.ZipInfo("directory-without-slash")
            directory.external_attr = stat.S_IFDIR << 16
            archive.writestr(directory, b"")
            label = zipfile.ZipInfo("label")
            label.create_system = 0
            label.external_attr = 0x08
            archive.writestr(label, b"")
            archive.writestr("bzip2", b"other compression", compress_type=zipfile.ZIP_BZIP2)
        self.payload.chmod(0o600)
        for names, diagnostic in (
            (("ordinary", "missing"), "member is missing"),
            (("Ordinary",), "member is missing"),
            (("./ordinary",), "exact relative POSIX paths"),
            (("ordinary", "ordinary"), "distinct source ZIP files"),
            (("dir",), "regular source ZIP member"),
            (("directory-without-slash",), "regular source ZIP member"),
            (("label",), "regular source ZIP member"),
            (("bzip2",), "Unsupported source ZIP compression"),
            (("name",) * 65, "selection exceeds size limit"),
            (("a" * (16 * 1024 + 1),), "selection exceeds size limit"),
        ):
            with (
                self.subTest(names=tuple(name[:40] for name in names)),
                self.assertRaisesRegex(ValueError, diagnostic),
                local_windows.prepare_owned_source_archive(self.payload, read_members=names),
            ):
                self.fail("Invalid member selection passed preflight")

    def test_owned_source_archive_limits_combined_selected_bytes(self):
        limit = 4 * 1024 * 1024
        write_zip(self.payload, [("a", b"a" * limit), ("b", b"b")])
        self.payload.chmod(0o600)
        with local_windows.prepare_owned_source_archive(self.payload, read_members=("a",)) as (
            members,
            _,
        ):
            self.assertEqual(members, {"a": b"a" * limit})
        with (
            self.assertRaisesRegex(ValueError, "Selected source ZIP members exceed size limit"),
            local_windows.prepare_owned_source_archive(self.payload, read_members=("b", "a")),
        ):
            self.fail("Oversized selection passed preflight")

    def test_owned_source_archive_checks_selected_crc_and_exact_size(self):
        selected = "member"
        write_zip(self.payload, [(selected, b"fixture")])
        self.payload.chmod(0o600)
        raw = self.payload.read_bytes()
        central = raw.index(b"PK\x01\x02")
        for local_offset, central_offset, value, diagnostic in (
            (14, 16, 0, "Invalid checksum"),
            (22, 24, 6, "Invalid source ZIP"),
            (22, 24, 8, "Invalid source ZIP"),
        ):
            data = bytearray(raw)
            struct.pack_into("<I", data, local_offset, value)
            struct.pack_into("<I", data, central + central_offset, value)
            self.payload.write_bytes(data)
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ValueError, diagnostic),
                local_windows.prepare_owned_source_archive(self.payload, read_members=(selected,)),
            ):
                self.fail("Corrupt source ZIP passed preflight")

    def test_owned_source_archive_rejects_path_replacement_before_guest_use(self):
        self.payload.chmod(0o600)
        replacement = self.root / "replacement.zip"
        write_zip(replacement, [("changed", b"data")])
        replacement.chmod(0o600)
        with local_windows.prepare_owned_source_archive(self.payload) as (_, source):
            replacement.replace(self.payload)
            with self.assertRaisesRegex(ValueError, "source archive changed"):
                self.session.upload_archive(source)
        self.assertNotIn("sourceArchive", self.receipt)
        self.vm.powershell.assert_not_called()

    def test_owned_source_archive_rejects_same_inode_edits_during_upload(self):
        self.payload.chmod(0o600)

        def operation(script, **options):
            if (
                script.startswith("$OutputEncoding=")
                and json.loads(options["input"])["action"] == "chunk"
            ):
                with self.payload.open("r+b") as stream:
                    stream.write(b"Changed")
            return subprocess.CompletedProcess([], 0)

        self.vm.powershell.side_effect = operation
        with local_windows.prepare_owned_source_archive(self.payload) as (_, source):
            with self.assertRaisesRegex(ValueError, "source archive changed"):
                self.session.upload_archive(source)
        self.assertFalse(self.receipt["sourceArchive"]["complete"])
        specifications = [
            json.loads(call.kwargs["input"])
            for call in self.vm.powershell.call_args_list
            if call.args[0].startswith("$OutputEncoding=")
        ]
        self.assertNotIn("extract", [spec["action"] for spec in specifications])

    def test_owned_source_archive_rejects_shared_files_and_owned_workspace_records(self):
        self.payload.chmod(0o640)
        with (
            self.assertRaisesRegex(ValueError, "private regular"),
            local_windows.prepare_owned_source_archive(self.payload),
        ):
            self.fail("Shared source passed preflight")
        self.payload.chmod(0o600)
        write_zip(self.payload, [("lease.json", b"invalid")])
        with (
            self.assertRaisesRegex(ValueError, "workspace ownership record"),
            local_windows.prepare_owned_source_archive(self.payload),
        ):
            self.fail("Reserved source passed preflight")

    def test_unsafe_oversized_or_protocol_colliding_source_never_reaches_guest(self):
        for name in (
            "../escape",
            "./alias",
            "inside//alias",
            "C:/escape",
            "inside\\escape",
            "LEASE.JSON",
            "./LEASE.JSON",
            ".source-upload.json/child",
            ".SOURCE-UPLOAD.JSON.PENDING",
            ".//.SOURCE-UPLOAD.JSON.PENDING",
        ):
            write_zip(self.payload, [(name, b"fixture")])
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.session.upload_archive(self.payload)
            self.vm.powershell.assert_not_called()
            self.assertNotIn("sourceArchive", self.receipt)
        with (
            patch.object(local_windows, "MAXIMUM_BYTES", 1),
            self.assertRaisesRegex(ValueError, "Source archive: exceeds --maximum-bytes=1"),
        ):
            self.session.upload_archive(self.payload)
        self.vm.powershell.assert_not_called()

    def test_case_conflicting_implicit_directories_never_reach_guest(self):
        write_zip(self.payload, [("Src/first.rs", b"first"), ("src/second.rs", b"second")])
        with self.assertRaisesRegex(ValueError, "ambiguous Windows directory names"):
            self.session.upload_archive(self.payload)
        self.vm.powershell.assert_not_called()
        self.assertNotIn("sourceArchive", self.receipt)

    def test_lost_chunk_acknowledgement_retries_only_identical_cache_requests(self):
        for failure in (
            subprocess.CalledProcessError(255, ["prlctl"]),
            subprocess.CalledProcessError(75, ["pending"]),
            subprocess.TimeoutExpired("prlctl", 60),
        ):
            self.vm.powershell.reset_mock()
            chunks = []

            def operation(script, **options):
                if (
                    script.startswith("$OutputEncoding=")
                    and json.loads(options["input"])["action"] == "chunk"
                ):
                    chunks.append(options["input"])
                    if len(chunks) == 1:
                        raise failure
                return subprocess.CompletedProcess([], 0)

            self.vm.powershell.side_effect = operation
            with self.subTest(failure=failure), patch.object(local_windows.time, "sleep"):
                self.session.upload_archive(self.payload)
            self.assertEqual(chunks, [chunks[0], chunks[0]])
            self.assertTrue(self.receipt["sourceArchive"]["complete"])
            self.assertEqual(
                self.receipt["sourceArchive"]["transportRetries"], [{"offset": 0, "attempt": 1}]
            )

    def test_permanent_transfer_error_and_interruption_never_replay(self):
        for failure in (
            subprocess.CalledProcessError(1, ["invalid-chunk"]),
            KeyboardInterrupt("interrupted"),
        ):
            self.vm.powershell.reset_mock()

            def operation(script, **options):
                if (
                    script.startswith("$OutputEncoding=")
                    and json.loads(options["input"])["action"] == "chunk"
                ):
                    raise failure
                return subprocess.CompletedProcess([], 0)

            self.vm.powershell.side_effect = operation
            self.session.uploaded = False
            with self.subTest(failure=failure), self.assertRaises(type(failure)):
                self.session.upload_archive(self.payload)
            calls = self.vm.powershell.call_args_list
            self.assertEqual(
                sum(
                    call.args[0].startswith("$OutputEncoding=")
                    and json.loads(call.kwargs["input"])["action"] == "chunk"
                    for call in calls
                ),
                1,
            )
            self.assertFalse(self.receipt["sourceArchive"]["complete"])

    def test_upload_deadline_prevents_a_late_chunk_or_extract(self):
        self.session.uploaded = True
        with patch.object(local_windows.time, "monotonic", return_value=0) as clock:

            def initialize(**options):
                clock.return_value = 301

            with (
                patch.object(self.session, "_initialize", side_effect=initialize),
                self.assertRaisesRegex(TimeoutError, "deadline"),
            ):
                self.session.upload_archive(self.payload, timeout=300)
        self.vm.powershell.assert_not_called()

    def test_failed_source_preflight_never_reaches_guest(self):
        for failure, error, diagnostic in (
            (subprocess.TimeoutExpired("--capture-file-v1", 300), TimeoutError, "deadline"),
            (
                ValueError("Input capture changed while reading"),
                ValueError,
                "changed while reading",
            ),
        ):

            def fail_capture(tool, arguments, *, stdout, timeout, **options):
                self.assertEqual(arguments[0], "--capture-file-v1")
                self.assertEqual(arguments[3], "--source-zip")
                self.assertGreater(timeout, 0)
                self.assertLessEqual(timeout, 300)
                stdout.write(self.payload.read_bytes())
                raise failure

            with (
                self.subTest(failure=failure),
                patch.object(local._ArchiveTool, "run", fail_capture),
                self.assertRaisesRegex(error, diagnostic),
            ):
                self.session.upload_archive(self.payload, timeout=300)
            self.vm.powershell.assert_not_called()
            self.assertNotIn("sourceArchive", self.receipt)

    def test_upload_deadline_expires_during_zip_preflight(self):
        original_run = local._ArchiveTool.run
        with patch.object(local_windows.time, "monotonic", return_value=0) as clock:

            def validate(tool, arguments, **options):
                result = original_run(tool, arguments, **options)
                if arguments[0] == "--capture-file-v1":
                    clock.return_value = 301
                return result

            with (
                patch.object(local._ArchiveTool, "run", validate),
                patch.object(self.session, "_initialize") as initialize,
                self.assertRaisesRegex(TimeoutError, "deadline"),
            ):
                self.session.upload_archive(self.payload, timeout=300)
        initialize.assert_not_called()
        self.vm.powershell.assert_not_called()

    def test_upload_deadline_retains_preflight_elapsed_time(self):
        original_run = local._ArchiveTool.run
        preflight = []
        with patch.object(local_windows.time, "monotonic", return_value=0) as clock:

            def validate(tool, arguments, **options):
                preflight.append((arguments[0], arguments[3], options["timeout"]))
                result = original_run(tool, arguments, **options)
                clock.return_value = 7
                return result

            with (
                patch.object(local._ArchiveTool, "run", validate),
                patch.object(self.session, "_initialize") as initialize,
            ):
                self.session.upload_archive(self.payload, timeout=10)
        self.assertEqual(preflight, [("--capture-file-v1", "--source-zip", 10)])
        initialize.assert_called_once_with(timeout=3)
        self.assertEqual(
            [call.kwargs["timeout"] for call in self.vm.powershell.call_args_list], [3, 3]
        )
        self.assertEqual(
            [call.kwargs.get("deadline") for call in self.vm.powershell.call_args_list], [10, 10]
        )
        self.assertTrue(self.receipt["sourceArchive"]["complete"])

    def test_source_chunk_transport_retry_budget_does_not_extract(self):
        chunks = []
        actions = []

        def operation(script, **options):
            if script.startswith("$OutputEncoding="):
                action = json.loads(options["input"])["action"]
                actions.append(action)
                if action == "chunk":
                    chunks.append(options["input"])
                    raise subprocess.CalledProcessError(255, ["transport"])
            return subprocess.CompletedProcess([], 0)

        self.vm.powershell.side_effect = operation
        with (
            patch.object(local_windows.time, "sleep"),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            self.session.upload_archive(self.payload)
        self.assertEqual(len(chunks), 3)
        self.assertTrue(all(chunk == chunks[0] for chunk in chunks))
        self.assertNotIn("extract", actions)
        self.assertFalse(self.receipt["sourceArchive"]["complete"])

    def test_extraction_transport_loss_observes_the_real_guest_checkpoint(self):
        cases = [
            ("before", ["extract", "extracted", "extract"], "retried", True),
            ("after", ["extract", "extracted"], "completed", True),
            ("partial", ["extract", "extracted"], None, False),
            ("changed_archive", ["extract", "extracted"], None, False),
            ("changed_lease", ["extract", "extracted"], None, False),
            ("twice", ["extract", "extracted", "extract", "extracted"], "retried", False),
        ]
        for failure, expected, recovery, success in cases:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as root:
                work = Path(root).resolve() / "work"
                workspace = work.parent / "workspace"
                lease = self.session.lease
                guest.initialize({"work": str(work), "workspace": str(workspace), "lease": lease})
                self.session.uploaded = True
                calls, deadlines, frames = [], set(), []
                extract = Mock(side_effect=guest.extract)

                def operation(script, **options):
                    spec = json.loads(options["input"])
                    action = spec.pop("action")
                    if action == "chunk":
                        result = guest.store_chunk(spec | {"work": str(work)})
                    else:
                        calls.append(action)
                        frames.append(spec)
                        deadlines.add(options["deadline"])
                        spec |= {"archive": str(work / "payload.zip"), "workspace": str(workspace)}
                        if action == "extracted":
                            try:
                                result = guest.source_extraction_state(spec)
                            except ValueError as error:
                                raise subprocess.CalledProcessError(1, ["checkpoint"]) from error
                        elif action == "extract":
                            if failure == "twice" or failure == "before" and len(calls) == 1:
                                raise subprocess.CalledProcessError(255, ["prlctl"])
                            if failure == "partial":
                                (work / ".source-extract.json").write_text("{}")
                                (work / "payload.zip").write_bytes(b"partial")
                                (workspace / "partial").write_bytes(b"retained")
                                raise subprocess.CalledProcessError(255, ["prlctl"])
                            result = extract(spec)
                            if failure == "changed_archive":
                                (work / "payload.zip").write_bytes(b"changed")
                            if failure == "changed_lease":
                                (workspace / "lease.json").write_text('{"lease":"foreign"}')
                            if failure != "before":
                                raise subprocess.CalledProcessError(255, ["prlctl"])
                        else:
                            self.fail("Unexpected operation during extraction")
                    if result:
                        raise subprocess.CalledProcessError(result, ["guest"])
                    return subprocess.CompletedProcess([], 0)

                self.vm.powershell.side_effect = operation
                if success:
                    self.session.upload_archive(self.payload)
                    self.assertEqual((workspace / "src/日本語.rs").read_bytes(), b"owned source")
                    extract.assert_called_once()
                else:
                    with self.assertRaisesRegex(RuntimeError, "could not be verified"):
                        self.session.upload_archive(self.payload)
                self.assertEqual(calls, expected)
                self.assertEqual(len(deadlines), 1)
                self.assertTrue(all(frame == frames[0] for frame in frames))
                self.assertEqual(self.receipt["sourceArchive"].get("extractionRecovery"), recovery)
                self.assertEqual(self.receipt["sourceArchive"]["complete"], success)
                if failure == "partial":
                    self.assertEqual((workspace / "partial").read_bytes(), b"retained")
                    extract.assert_not_called()

    def test_native_argv_environment_and_stdin_are_json_data_without_shell_interpolation(self):
        self.session.uploaded = True
        command = [
            r"C:\Tools\cargo\bin\cargo.exe",
            "test",
            "",
            'quoted "value"',
            "日本語",
            "$(literal); &",
        ]
        self.session.execute(
            command,
            cwd=self.session.guest,
            env={"CARGO_HOME": self.session.guest + r"\.cargo"},
            input=b"fixture stdin",
            timeout=37,
            capture_output=True,
        )
        call = self.vm.powershell.call_args
        specification = json.loads(call.kwargs["input"])
        self.assertEqual(specification["argv"], command)
        self.assertEqual(specification["cwd"], self.session.guest)
        self.assertEqual(specification["environment"]["RUSTUP_HOME"], r"C:\Tools\rustup")
        self.assertEqual(
            specification["environment"]["CARGO_HOME"], self.session.guest + r"\.cargo"
        )
        self.assertEqual(base64.b64decode(specification["input"]), b"fixture stdin")
        self.assertEqual(specification["timeout"], 37)
        self.assertEqual(call.kwargs["timeout"], 52)
        self.assertTrue(call.kwargs["capture_output"])
        self.assertNotIn("$(literal)", call.args[0])
        self.assertIn("[Console]::In.ReadToEnd()", call.args[0])
        self.assertIn("$OutputEncoding=[Text.UTF8Encoding]", call.args[0])

    def test_native_effects_and_explicit_powershell_are_never_retried(self):
        self.session.uploaded = True
        for operation in (
            lambda: self.session.execute([r"C:\Tools\fixture.exe"]),
            lambda: self.session.powershell("Write-Error 'fixture'; exit 19", timeout=5),
        ):
            self.vm.powershell.reset_mock()
            self.vm.powershell.side_effect = subprocess.CalledProcessError(255, ["prlctl"])
            with self.assertRaises(subprocess.CalledProcessError):
                operation()
            self.vm.powershell.assert_called_once()

    def test_native_invocation_records_only_numeric_exit_status_or_timeout(self):
        self.session.uploaded = True
        command = [r"C:\Tools\fixture.exe", "private-argument"]
        cases = (
            (
                subprocess.CalledProcessError(255, command, stderr=b"private stderr"),
                {"kind": "exit", "exitStatus": 255},
            ),
            (
                subprocess.TimeoutExpired(command, 45, stderr=b"private stderr"),
                {"kind": "timeout"},
            ),
        )
        for error, expected in cases:
            with self.subTest(kind=expected["kind"]):
                self.vm.powershell.reset_mock()
                self.vm.powershell.side_effect = error
                with self.assertRaises(type(error)) as captured:
                    self.session.execute(command, input=b"private stdin", timeout=30)
                self.assertIs(captured.exception, error)
                self.vm.powershell.assert_called_once()
                self.assertEqual(self.receipt["windowsNativeExecutionFailure"], expected)

    def test_invalid_argv_script_or_unbounded_input_is_refused(self):
        for command in (
            [],
            ["cargo.exe"],
            [r"C:\Tools\build.cmd"],
            [r"C:\Tools\..\fixture.exe"],
            [r"\\host\share\fixture.exe"],
            [r"C:\Tools\fixture.exe", "bad\0value"],
        ):
            with self.subTest(command=command), self.assertRaises(ValueError):
                self.session.execute(command)
        with self.assertRaises(ValueError):
            self.session.execute([r"C:\Tools\fixture.exe"], input=b"x" * (TRANSFER_BYTES + 1))
        with self.assertRaises(ValueError):
            self.session.powershell("fixture", timeout=0)
        self.session.uploaded = True
        for options in ({"text": True}, {"encoding": "utf-8"}, {"errors": "strict"}):
            with self.subTest(options=options):
                with self.assertRaisesRegex(ValueError, "returns bytes"):
                    self.session.execute([r"C:\Tools\fixture.exe"], **options)
                with self.assertRaisesRegex(ValueError, "returns bytes"):
                    self.session.powershell("fixture", **options)
        self.vm.powershell.assert_not_called()

    def test_collection_reuses_existing_bounded_collector_and_publishes_only_complete_bytes(self):
        data = b"opaque artifact fixture"

        def collect(work, path, *, deadline):
            self.assertEqual(work, self.session.work)
            self.assertEqual(deadline, 310)
            self.assertEqual(path, self.root / "artifacts.zip")
            return store_chunks(
                path, [data], size=len(data), digest=hashlib.sha256(data).hexdigest()
            )

        self.vm.collect_artifacts.side_effect = collect
        with (
            patch("vm_runner.local_windows.time.monotonic", return_value=10),
            patch("vm_runner.artifacts.os.link", wraps=os.link) as link,
        ):
            result = self.session.collect_artifacts()
        link.assert_called_once()
        self.assertEqual(Path(result["path"]).read_bytes(), data)
        self.assertEqual(
            self.receipt["artifactArchive"]["sha256"], hashlib.sha256(data).hexdigest()
        )
        self.assertFalse(list(self.root.glob(".artifact-*")))
        with self.assertRaises(FileExistsError):
            self.session.collect_artifacts()
        self.assertEqual((self.root / "artifacts.zip").read_bytes(), data)
        self.vm.collect_artifacts.assert_called_once()

    def test_partial_collection_is_discarded_without_claiming_a_retained_archive(self):
        def chunks():
            yield b"partial"
            raise KeyboardInterrupt("collection interrupted")

        def collect(work, path, *, deadline):
            return store_chunks(path, chunks(), size=16, digest="unused")

        self.vm.collect_artifacts.side_effect = collect
        with self.assertRaises(KeyboardInterrupt):
            self.session.collect_artifacts()
        self.assertFalse((self.root / "artifacts.zip").exists())
        self.assertFalse(list(self.root.glob(".artifact-*")))
        self.assertNotIn("artifactArchive", self.receipt)

    def test_artifact_collection_refuses_invalid_timeouts_before_contacting_the_guest(self):
        for timeout in (False, 2.5, "3", 0, 86401):
            with (
                self.subTest(timeout=timeout),
                self.assertRaisesRegex(ValueError, "collection timeout must be"),
            ):
                self.session.collect_artifacts(timeout=timeout)
        self.vm.is_running.assert_not_called()
        self.vm.collect_artifacts.assert_not_called()
        self.assertFalse((self.root / "artifacts.zip").exists())

    def test_replaced_process_owner_cannot_collect(self):
        self.session.uploaded = True
        self.vm.is_running.return_value = False
        with self.assertRaisesRegex(RuntimeError, "ownership changed"):
            self.session.collect_artifacts()
        self.vm.powershell.assert_not_called()
        self.vm.collect_artifacts.assert_not_called()

    def owned_provider(self):
        self.session.uploaded = True
        vm = Parallels(
            {"prlctl": "/fixture/prlctl"}, self.vm.profile, self.receipt, Mock(), io.BytesIO()
        )
        home = Path(vm.profile["home"])
        home.mkdir()
        details = {
            "ID": VM_ID,
            "Name": vm.profile["vm_name"],
            "Home": str(home),
            "State": "running",
        }
        self.receipt["vmIdentity"] = vm._identity_from_details(details)
        self.receipt["vmProcess"] = {"pid": 111, "identity": "owned"}
        self.session.vm = vm
        return details

    def test_powershell_transport_checks_ownership_once_and_keeps_data_off_argv(self):
        details = self.owned_provider()
        with (
            patch("vm_runner.parallels.process_identity", return_value="owned") as inspect,
            patch(
                "vm_runner.parallels.subprocess.run",
                side_effect=[Mock(stdout=json.dumps([details]).encode()), Mock()],
            ) as operation,
        ):
            self.session.execute([r"C:\Tools\fixture.exe", "literal data"], timeout=9)
        probe, call = operation.call_args_list
        self.assertEqual(probe.args[0], ["/fixture/prlctl", "list", "-i", "-j", VM_ID])
        inspect.assert_called_once_with(111, timeout=None)
        self.assertEqual(call.args[0][:4], ["/fixture/prlctl", "exec", VM_ID, "--current-user"])
        encoded_script, data = call.kwargs["input"].split(b"\n", 1)
        self.assertIn("literal data", json.loads(data)["argv"])
        self.assertNotIn("literal data", " ".join(call.args[0]))
        self.assertIn("$data | &", base64.b64decode(encoded_script).decode())
        self.assertLess(len(" ".join(call.args[0])), 2048)

    def test_local_transport_refuses_a_replaced_machine_or_process_and_a_stopped_vm(self):
        details = self.owned_provider()
        for changes, process, error in (
            ({"ID": BASELINE}, "owned", "Parallels VM identity changed"),
            ({"Name": "different"}, "owned", "machine name or home changed"),
            ({}, "reused", "process ownership changed"),
            ({"State": "stopped"}, "owned", "process ownership changed"),
        ):
            with (
                self.subTest(changes=changes, process=process),
                patch("vm_runner.parallels.process_identity", return_value=process),
                patch(
                    "vm_runner.parallels.subprocess.run",
                    return_value=Mock(stdout=json.dumps([dict(details, **changes)]).encode()),
                ) as operation,
                self.assertRaisesRegex(RuntimeError, error),
            ):
                self.session.powershell("Write-Output fixture")
            operation.assert_called_once()
            self.assertEqual(operation.call_args.args[0][1], "list")


class WorkspaceAclTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.spec = {
            "work": str(self.root / "work" / "job"),
            "workspace": str(self.root / "workspace" / "job"),
            "lease": "fixture",
        }
        self.clock, self.calls, self.costs = 0, [], {}
        self.acl = Mock(return_value=subprocess.CompletedProcess([], 0))
        self.initialize = Mock(side_effect=guest.initialize)
        self.ownership = Mock(side_effect=guest.source_owned)
        self.vm = Mock(profile=profile(self.root))
        self.vm.is_running.return_value = True
        self.vm.powershell.side_effect = self.transport
        self.session = WindowsSession(
            self.root, {"name": "job", "lease": "fixture"}, Mock(), self.vm, io.BytesIO()
        )
        self.addCleanup(patch.stopall)
        patch.object(local_windows.time, "monotonic", side_effect=lambda: self.clock).start()
        self.sleep = patch.object(local_windows.time, "sleep", side_effect=self.advance).start()

    def advance(self, seconds):
        self.clock += seconds

    def transport(self, script, **options):
        spec = json.loads(options["input"]) if "input" in options else None
        action = spec["action"] if spec else "acl"
        self.calls.append((action, script, options))
        self.advance(self.costs.get(action, 0))
        if spec:
            self.assertEqual(
                {key: spec[key] for key in ("work", "workspace", "lease")},
                {"work": self.session.work, "workspace": self.session.guest, "lease": "fixture"},
            )
            if action == "initialize":
                self.initialize(self.spec)
            elif action == "initialized":
                try:
                    result = guest.confirm_initialized(self.spec)
                    if result:
                        raise subprocess.CalledProcessError(result, ["initialization-not-started"])
                except (ValueError, FileNotFoundError) as error:
                    raise subprocess.CalledProcessError(1, ["incomplete-initialization"]) from error
            elif action == "source-owned":
                try:
                    self.ownership(self.spec)
                except ValueError as error:
                    raise subprocess.CalledProcessError(1, ["guest-ownership"]) from error
            else:
                self.fail("Unexpected operation during ACL initialization")
            return subprocess.CompletedProcess([], 0)
        return self.acl(script, **options)

    def test_255_repeats_identical_acl_only_after_fresh_ownership_check(self):
        self.acl.side_effect = [
            subprocess.CalledProcessError(255, ["lost-ack"]),
            subprocess.CompletedProcess([], 0),
        ]
        self.session._initialize(timeout=10)
        self.assertEqual(
            [call[0] for call in self.calls],
            ["initialize", "source-owned", "acl", "source-owned", "acl"],
        )
        scripts = [script for action, script, options in self.calls if action == "acl"]
        self.assertEqual(scripts[0], scripts[1])
        verifier = base64.b64encode(local_windows.local_guest_source()).decode()
        self.assertTrue(
            all(
                verifier in script
                for action, script, options in self.calls
                if action == "source-owned"
            )
        )
        self.assertIn("icacls.exe", scripts[0])
        self.assertIn(self.session.work, scripts[0])
        self.assertIn(self.session.guest, scripts[0])
        self.initialize.assert_called_once()
        self.assertEqual(self.ownership.call_count, 2)
        self.assertTrue(self.session.uploaded)
        calls = len(self.calls)
        self.session._initialize()
        self.assertEqual(len(self.calls), calls)

    def test_255_budget_is_three_acl_attempts_without_reinitialization(self):
        failure = subprocess.CalledProcessError(255, ["transport"])
        self.acl.side_effect = failure
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            self.session._initialize(timeout=10)
        self.assertIs(raised.exception, failure)
        self.assertEqual(self.acl.call_count, 3)
        self.assertEqual(self.ownership.call_count, 3)
        self.initialize.assert_called_once()
        self.assertEqual(self.sleep.call_count, 2)
        self.assertFalse(self.session.uploaded)

    def test_non255_acl_error_is_immediate(self):
        self.acl.side_effect = subprocess.CalledProcessError(75, ["acl-policy-error"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.session._initialize(timeout=10)
        self.acl.assert_called_once()
        self.sleep.assert_not_called()
        self.assertFalse(self.session.uploaded)

    def test_acl_timeout_is_not_retried(self):
        self.acl.side_effect = subprocess.TimeoutExpired("acl", 10)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.session._initialize(timeout=10)
        self.acl.assert_called_once()
        self.sleep.assert_not_called()

    def test_lost_initialization_ack_is_confirmed_without_replaying_creation(self):
        def lost(*args):
            guest.initialize(self.spec)
            raise subprocess.CalledProcessError(255, ["initialize"])

        self.initialize.side_effect = lost
        self.session._initialize(timeout=10)
        self.initialize.assert_called_once()
        self.assertTrue(self.session.uploaded)
        self.assertTrue(self.session.receipt["initializationAcknowledgmentRecovered"])
        self.assertEqual(
            [call[0] for call in self.calls], ["initialize", "initialized", "source-owned", "acl"]
        )

    def test_transport_failure_before_creation_retries_only_after_proven_absence(self):
        attempts = 0

        def initialize(spec):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise subprocess.CalledProcessError(255, ["not-delivered"])
            guest.initialize(spec)

        self.initialize.side_effect = initialize
        self.session._initialize(timeout=10)
        self.assertEqual(attempts, 2)
        self.assertEqual(
            [call[0] for call in self.calls],
            ["initialize", "initialized", "initialize", "source-owned", "acl"],
        )
        self.assertEqual(self.session.receipt["initializationNotStartedRetries"], [1])
        self.assertTrue(self.session.uploaded)

    def test_partial_creation_never_permits_initialization_replay(self):
        def partial(spec):
            path = Path(spec["work"])
            path.parent.mkdir()
            path.mkdir()
            raise subprocess.CalledProcessError(255, ["partial-create"])

        self.initialize.side_effect = partial
        with self.assertRaises(subprocess.CalledProcessError):
            self.session._initialize(timeout=10)
        self.initialize.assert_called_once()
        self.acl.assert_not_called()
        self.assertFalse(self.session.uploaded)

    def test_unknown_initialization_outcome_cannot_accept_missing_or_partial_work(self):
        for partial in (False, True):
            with self.subTest(partial=partial):
                if partial:
                    guest.initialize(self.spec)
                    (Path(self.spec["work"]) / "payload.zip").unlink()
                self.initialize.side_effect = subprocess.CalledProcessError(255, ["initialize"])
                with self.assertRaises(subprocess.CalledProcessError):
                    self.session._initialize(timeout=10)
                self.acl.assert_not_called()
                self.assertFalse(self.session.uploaded)

    def test_ownership_transport_loss_does_not_reach_or_retry_acl(self):
        self.ownership.side_effect = subprocess.CalledProcessError(255, ["ownership"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.session._initialize(timeout=10)
        self.assertEqual(self.ownership.call_count, 2)
        self.acl.assert_not_called()
        self.sleep.assert_called_once_with(1)

    def test_lost_read_only_ownership_response_rechecks_before_acl(self):
        def check(spec):
            guest.source_owned(spec)
            if self.ownership.call_count == 1:
                raise subprocess.CalledProcessError(255, ["ownership"])

        self.ownership.side_effect = check
        self.session._initialize(timeout=10)
        self.assertEqual(
            [call[0] for call in self.calls], ["initialize", "source-owned", "source-owned", "acl"]
        )
        self.assertTrue(self.session.receipt["ownershipTransportRetried"])

    def test_changed_lease_prevents_second_acl_attempt(self):
        def lose_ack(*args, **options):
            (Path(self.spec["workspace"]) / "lease.json").write_text('{"lease":"foreign"}')
            raise subprocess.CalledProcessError(255, ["lost-ack"])

        self.acl.side_effect = lose_ack
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            self.session._initialize(timeout=10)
        self.assertEqual(raised.exception.returncode, 1)
        self.acl.assert_called_once()
        self.assertEqual(self.ownership.call_count, 2)
        self.initialize.assert_called_once()
        self.assertFalse(self.session.uploaded)

    def test_reparse_replacement_prevents_second_acl_attempt(self):
        original = Path.lstat

        def lstat(path, *args, **options):
            metadata = original(path, *args, **options)
            if self.acl.call_count and path == Path(self.spec["work"]):
                return SimpleNamespace(
                    st_mode=metadata.st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
                )
            return metadata

        self.acl.side_effect = subprocess.CalledProcessError(255, ["lost-ack"])
        with (
            patch.object(Path, "lstat", lstat),
            self.assertRaises(subprocess.CalledProcessError) as raised,
        ):
            self.session._initialize(timeout=10)
        self.assertEqual(raised.exception.returncode, 1)
        self.acl.assert_called_once()
        self.assertEqual(self.ownership.call_count, 2)
        self.initialize.assert_called_once()

    def test_initialization_ownership_backoff_and_acl_share_original_deadline(self):
        self.costs = {"initialize": 3, "source-owned": 2, "acl": 0.5}
        self.acl.side_effect = [
            subprocess.CalledProcessError(255, ["lost-ack"]),
            subprocess.CompletedProcess([], 0),
        ]
        self.session._initialize(timeout=10)
        self.assertEqual(
            [options["timeout"] for action, script, options in self.calls], [10, 7, 5, 3.5, 1.5]
        )
        self.assertTrue(all(options["deadline"] == 10 for action, script, options in self.calls))
        self.assertEqual(self.clock, 9)

    def test_ownership_consuming_deadline_prevents_acl(self):
        self.costs = {"initialize": 3, "source-owned": 7}
        with self.assertRaisesRegex(TimeoutError, "deadline"):
            self.session._initialize(timeout=10)
        self.acl.assert_not_called()
        self.assertFalse(self.session.uploaded)

    def test_initialization_consuming_deadline_prevents_ownership_and_acl(self):
        self.costs = {"initialize": 10}
        with self.assertRaisesRegex(TimeoutError, "deadline"):
            self.session._initialize(timeout=10)
        self.ownership.assert_not_called()
        self.acl.assert_not_called()

    def test_backoff_is_clamped_and_expired_budget_prevents_retry(self):
        self.costs = {"acl": 0.25}
        self.acl.side_effect = subprocess.CalledProcessError(255, ["lost-ack"])
        with self.assertRaisesRegex(TimeoutError, "deadline"):
            self.session._initialize(timeout=0.5)
        self.sleep.assert_called_once_with(0.25)
        self.assertEqual(self.clock, 0.5)
        self.acl.assert_called_once()
        self.ownership.assert_called_once()

    def test_late_acl_success_does_not_claim_initialized_workspace(self):
        self.costs = {"acl": 11}
        with self.assertRaisesRegex(TimeoutError, "deadline"):
            self.session._initialize(timeout=10)
        self.assertFalse(self.session.uploaded)


class GuestChunkTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.work, self.source = self.root / "work", self.root / "source"
        guest.initialize(
            {"work": str(self.work), "workspace": str(self.source), "lease": "fixture"}
        )

    def specification(self, data, offset=0):
        return {
            "work": str(self.work),
            "lease": "fixture",
            "offset": offset,
            "data": base64.b64encode(data).decode(),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def test_duplicate_chunk_confirms_existing_bytes_and_rejects_corruption(self):
        spec = self.specification(b"source bytes")
        self.assertEqual(guest.store_chunk(spec), 0)
        part = self.work / "chunks/0"
        payload = self.work / "payload.zip"
        before = part.stat()
        before_payload = payload.stat()
        self.assertEqual(guest.store_chunk(spec), 0)
        self.assertEqual(part.stat().st_ino, before.st_ino)
        self.assertEqual(part.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(payload.stat().st_mtime_ns, before_payload.st_mtime_ns)
        self.assertEqual(payload.read_bytes(), b"source bytes")
        self.assertEqual(json.loads(part.read_text()), len(b"source bytes"))
        payload.write_bytes(b"foreign data")
        with self.assertRaisesRegex(ValueError, "Previously transferred"):
            guest.store_chunk(spec)
        payload.write_bytes(b"source bytes")
        part.unlink()
        (self.root / "external").write_bytes(b"source bytes")
        part.symlink_to(self.root / "external")
        with self.assertRaisesRegex(ValueError, "Previously transferred"):
            guest.store_chunk(spec)

    def test_pending_claim_and_bad_identity_never_publish(self):
        pending = self.work / "chunks/0.pending"
        pending.write_bytes(b"partial")
        self.assertEqual(guest.store_chunk(self.specification(b"source bytes")), 75)
        self.assertEqual(pending.read_bytes(), b"partial")
        self.assertFalse((self.work / "chunks/0").exists())
        for change in (
            {"sha256": "bad"},
            {"offset": -1},
            {"offset": True},
            {"offset": 1},
            {"offset": MAXIMUM_BYTES},
            {"data": "!invalid"},
            {"lease": "foreign"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                guest.store_chunk(self.specification(b"source bytes") | change)

    def test_publication_between_lookup_and_claim_does_not_replace_the_part(self):
        spec = self.specification(b"source bytes")
        part, pending = self.work / "chunks/0", self.work / "chunks/0.pending"
        original = Path.open
        published = []

        def opening(path, mode="r", *args, **options):
            if path == pending and mode == "xb":
                with patch.object(Path, "open", original):
                    self.assertEqual(guest.store_chunk(spec), 0)
                published.append(part.stat().st_ino)
            return original(path, mode, *args, **options)

        with patch.object(Path, "open", opening):
            self.assertEqual(guest.store_chunk(spec), 0)
        self.assertEqual(part.stat().st_ino, published[0])
        self.assertFalse(pending.exists())

    def test_multichunk_assembly_and_extraction_verify_the_whole_archive(self):
        payload = self.root / "fixture.zip"
        data = b"x" * (guest.SOURCE_CHUNK_BYTES + 17)
        with zipfile.ZipFile(payload, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("src/日本語.rs", data)
            archive.writestr(".hidden", b"fixture")
        raw = payload.read_bytes()
        for offset in reversed(range(0, len(raw), guest.SOURCE_CHUNK_BYTES)):
            self.assertEqual(
                guest.store_chunk(
                    self.specification(raw[offset : offset + guest.SOURCE_CHUNK_BYTES], offset)
                ),
                0,
            )
        self.assertEqual((self.work / "payload.zip").read_bytes(), raw)
        identity = {
            "lease": "fixture",
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        request = identity | {
            "archive": str(self.work / "payload.zip"),
            "workspace": str(self.source),
            "chunks": True,
        }
        subprocess.run(
            [sys.executable, "-I", "-B", "-c", local_windows.local_guest_source().decode()],
            input=json.dumps(request | {"action": "extract"}).encode(),
            cwd=self.root,
            check=True,
            timeout=10,
        )
        self.assertEqual(guest.extract(request), 0)
        self.assertEqual((self.source / "src/日本語.rs").read_bytes(), data)
        self.assertEqual((self.source / ".hidden").read_bytes(), b"fixture")
        self.assertEqual(json.loads((self.source / ".source-upload.json").read_text()), identity)
        self.assertEqual(guest.store_chunk(self.specification(raw[: guest.SOURCE_CHUNK_BYTES])), 0)
        with self.assertRaisesRegex(ValueError, "Source extraction already claimed"):
            guest.store_chunk(self.specification(b"late", 2 * guest.SOURCE_CHUNK_BYTES))

    def test_pending_writer_blocks_extraction_even_when_expected_ranges_are_complete(self):
        archive = self.work / "payload.zip"
        payload = self.root / "fixture.zip"
        write_zip(payload, [("source.bin", b"source")])
        raw = payload.read_bytes()
        spec = {
            "archive": str(archive),
            "workspace": str(self.source),
            "lease": "fixture",
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "chunks": True,
        }
        self.assertEqual(guest.store_chunk(self.specification(raw)), 0)
        (self.work / "chunks" / (str(guest.SOURCE_CHUNK_BYTES) + ".pending")).touch()
        with self.assertRaisesRegex(ValueError, "Source assembly chunk changed"):
            guest.extract(spec)
        self.assertEqual(archive.read_bytes(), raw)
        self.assertEqual(guest.source_extraction_state(spec), guest.EXTRACT_INCOMPLETE)
        self.assertEqual([path.name for path in self.source.iterdir()], ["lease.json"])

    def test_late_original_extraction_cannot_write_after_the_retry_claims(self):
        payload = self.root / "fixture.zip"
        write_zip(payload, [("source.bin", b"source")])
        raw = payload.read_bytes()
        self.assertEqual(guest.store_chunk(self.specification(raw)), 0)
        spec = {
            "archive": str(self.work / "payload.zip"),
            "workspace": str(self.source),
            "lease": "fixture",
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "chunks": True,
        }
        self.assertEqual(guest.source_extraction_state(spec), guest.EXTRACT_NOT_STARTED)
        claim = self.work / ".source-extract.json"
        original = Path.open
        written = []

        def open_with_late_request(path, mode="r", *args, **kwargs):
            if path == claim and mode == "x" and not written:
                with patch.object(Path, "open", original):
                    self.assertIsNone(guest.extract(spec))
                    written.append((self.source / "source.bin").stat().st_ino)
            return original(path, mode, *args, **kwargs)

        with patch.object(Path, "open", open_with_late_request):
            self.assertEqual(guest.extract(spec), guest.EXTRACT_INCOMPLETE)
        self.assertEqual(guest.source_extraction_state(spec), 0)
        self.assertEqual((self.source / "source.bin").stat().st_ino, written[0])


class WindowsJobTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.host = {"state": str(self.root / "state"), "prlctl": "/fixture/prlctl"}
        self.host.update(windows_source_helper_fixture(self.root / "vm-runner-source-pack.exe"))
        self.profile = profile(self.root)
        self.vm = Mock(profile=self.profile)
        self.vm.info.return_value = {"architecture": "Arm64", "build": "26300"}
        self.events = []
        for name in ("create", "start", "info", "cleanup"):
            getattr(self.vm, name).side_effect = lambda *args, event=name, **kwargs: (
                self.events.append(event)
                or ({"architecture": "Arm64", "build": "26300"} if event == "info" else None)
            )

        def install_windows_helper(work, helper):
            receipt = self.factory.call_args.args[2]
            self.assertEqual(work, receipt["workspaceAttempted"]["work"])
            self.events.append("install-helper")
            receipt["windowsHelper"] = {
                "lease": receipt["lease"],
                "sha256": helper.sha256,
                "protocol": 3,
            }

        self.vm.install_windows_helper.side_effect = install_windows_helper
        self.factory = Mock(return_value=self.vm)

    def use_parallels_transport(self, powershell):
        def factory(*args):
            vm = Parallels(*args)
            for name in ("create", "start", "info", "is_running", "cleanup"):
                setattr(vm, name, getattr(self.vm, name))
            vm.powershell = powershell
            return vm

        self.factory.side_effect = factory

    def run_job(self, operation, **options):
        return local.execute_job(
            self.host,
            self.profile,
            self.root / "results",
            operation,
            provider_factory=self.factory,
            **options,
        )

    def test_profile_needs_no_tart_github_or_controller_configuration(self):
        self.host.pop("windows_source_helper")
        self.host.pop("windows_source_helper_sha256")

        def operation(session):
            self.assertIsInstance(session, WindowsSession)
            self.assertEqual(
                session.guest,
                str(PureWindowsPath(self.profile["workspace_root"]) / session.receipt["name"]),
            )
            self.events.append("caller")

        with (
            patch("vm_runner.github.GitHub", side_effect=AssertionError("No GitHub access")),
            patch("vm_runner.config.load", side_effect=AssertionError("No config file reads")),
        ):
            directory, receipt = self.run_job(operation, context={"source": "caller-owned"})
        self.assertEqual(self.events, ["create", "start", "info", "caller", "cleanup"])
        self.assertEqual(receipt["backend"], "parallels")
        self.assertEqual(receipt["vmName"], self.profile["vm_name"])
        self.assertEqual(receipt["host"], self.host)
        self.assertEqual(receipt["context"], {"source": "caller-owned"})
        self.assertEqual(receipt["exitCode"], 0)
        self.assertEqual(json.loads((directory / "lease.json").read_text()), receipt)
        self.factory.assert_called_once()
        self.vm.install_windows_helper.assert_not_called()
        self.vm.install_runner.assert_not_called()
        self.vm.launch_runner.assert_not_called()

    def test_default_factory_is_the_existing_parallels_class(self):
        with patch.object(local, "Parallels", self.factory):
            _, receipt = local.execute_job(
                self.host, self.profile, self.root / "results", lambda session: None
            )
        self.assertEqual(receipt["exitCode"], 0)
        self.factory.assert_called_once()

    def test_shared_actions_lease_stops_windows_before_provider_construction(self):
        with Lease(self.host["state"]), self.assertRaisesRegex(RuntimeError, "Another controller"):
            self.run_job(Mock())
        self.factory.assert_not_called()
        self.assertFalse((self.root / "results").exists())

    def test_invalid_designated_profile_is_rejected_before_vm_operations(self):
        changes = [
            {"vm_id": "bad"},
            {"baseline": "bad"},
            {"vm_name": "human-windows"},
            {"home": "relative"},
            {"work_root": "C:\\"},
            {"workspace_root": r"C:\jobs\overlap"},
            {"tools_root": r"\\host\share"},
            {"python": r"C:\tools\python.cmd"},
            {"git": r"C:\jobs\git.exe"},
            {"runner_cache": r"C:\w\runner-cache"},
            {"os_build": 0},
            {"job_timeout": 0},
            {"environment": {"invalid=name": "value"}},
            {"environment": {"Path": "a", "PATH": "b"}},
            {"path": ["relative"]},
        ]
        original = dict(self.profile)
        for change in changes:
            self.profile.clear()
            self.profile.update(original | change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.run_job(Mock())
        self.factory.assert_not_called()
        self.assertFalse((self.root / "results").exists())

    def test_windows_job_collects_before_cleanup_after_interruption(self):
        def operation(session):
            session.uploaded = True
            self.events.append("caller")
            raise KeyboardInterrupt("fixture")

        def collect(session):
            self.events.append("collect")

        directory, receipt = self.run_job(operation, collect=collect)
        self.assertEqual(
            self.events,
            ["create", "start", "info", "install-helper", "caller", "collect", "cleanup"],
        )
        self.assertEqual((receipt["state"], receipt["exitCode"]), ("finished", 1))
        self.assertEqual(json.loads((directory / "lease.json").read_text()), receipt)

    def test_missing_or_changed_artifact_helper_precedes_vm_creation(self):
        for digest, error in ((None, "host.windows_source_helper"), ("0" * 64, "checksum differs")):
            self.host["windows_source_helper_sha256"] = digest
            with self.subTest(digest=digest), self.assertRaisesRegex(ValueError, error):
                self.run_job(Mock(), collect=Mock())
        self.factory.assert_not_called()
        self.assertFalse((self.root / "results").exists())

    def test_old_artifact_helper_protocol_cannot_reach_payload(self):
        def powershell(script, **options):
            if "--source-pack-protocol" in script:
                self.events.append("handshake")
                return subprocess.CompletedProcess([], 0, stdout=b"2")
            return subprocess.CompletedProcess([], 0)

        self.use_parallels_transport(powershell)
        operation, collect = Mock(), Mock()
        _, receipt = self.run_job(operation, collect=collect)
        self.assertEqual(self.events, ["create", "start", "info", "handshake", "cleanup"])
        self.assertEqual(receipt["exitCode"], 1)
        self.assertIn("protocol", receipt["error"].lower())
        self.assertNotIn("protocol", receipt["windowsHelper"])
        operation.assert_not_called()
        collect.assert_not_called()

    def test_native_baseline_check_failure_cannot_reach_payload(self):
        self.vm.info.side_effect = RuntimeError("baseline mismatch")
        operation = Mock()
        _, receipt = self.run_job(operation)
        self.assertEqual(receipt["exitCode"], 1)
        self.assertEqual(receipt["error"], "baseline mismatch")
        operation.assert_not_called()
        self.vm.cleanup.assert_called_once()

    def test_collection_discards_archive_completed_after_deadline_and_restores_baseline(self):
        data = b"valid fixture artifacts"
        digest = hashlib.sha256(data).hexdigest()
        clock = 10

        def powershell(script, **options):
            if "--source-pack-protocol" in script:
                self.events.append("handshake")
                self.assertEqual(
                    base64.b64decode(options["input"], validate=True),
                    Path(self.host["windows_source_helper"]).read_bytes(),
                )
                return subprocess.CompletedProcess([], 0, stdout=b"3")
            if "--archive-artifacts-windows-v1" in script:
                self.events.append("transfer")
                self.assertEqual(options["deadline"], 15)
                self.assertIn(".windows-helper", script)
                self.assertIn(self.host["windows_source_helper_sha256"], script)
                return subprocess.CompletedProcess(
                    [], 0, stdout=json.dumps({"bytes": len(data), "sha256": digest}).encode()
                )
            if "ToBase64String($b)" in script:
                return subprocess.CompletedProcess([], 0, stdout=base64.b64encode(data))
            return subprocess.CompletedProcess([], 0)

        @contextmanager
        def sync(pending):
            nonlocal clock
            with synced_artifact_output(pending) as stream:
                yield stream
            clock = 15

        self.use_parallels_transport(powershell)
        operation = Mock(side_effect=lambda session: self.events.append("caller"))
        with (
            patch("vm_runner.local_windows.time.monotonic", side_effect=lambda: clock),
            patch("vm_runner.artifacts.synced_artifact_output", sync),
        ):
            directory, receipt = self.run_job(
                operation, collect=lambda session: session.collect_artifacts(timeout=5)
            )
        self.assertEqual(
            self.events, ["create", "start", "info", "handshake", "caller", "transfer", "cleanup"]
        )
        self.assertEqual((receipt["state"], receipt["exitCode"]), ("finished", 1))
        self.assertEqual(
            receipt["artifactError"], "Windows artifact collection exceeded its deadline"
        )
        self.assertNotIn("artifactArchive", receipt)
        self.assertFalse((directory / "artifacts.zip").exists())
        self.assertFalse(list(directory.glob(".artifact-*")))
        self.assertFalse(
            list((Path(self.host["state"]) / "jobs").glob("*/" + ACTIVE_LOCAL_RECEIPT))
        )
        self.assertEqual(json.loads((directory / "lease.json").read_text()), receipt)
        with Lease(self.host["state"]):
            pass


class ExistingParallelsLifecycleTests(unittest.TestCase):
    def test_local_job_uses_existing_sealed_baseline_claim_start_and_restore(self):
        for case in (
            "normal",
            "changed-owner",
            "stop-timeout-stopped",
            "stop-timeout-running",
            "stop-timeout-switch-failed",
        ):
            with (
                self.subTest(case=case),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                selected = profile(root)
                Path(selected["home"]).mkdir()
                details = {
                    **sealed_policy(),
                    "ID": VM_ID,
                    "Name": selected["vm_name"],
                    "Home": selected["home"],
                    "State": "stopped",
                }
                events = []
                now = 1

                def advance(seconds):
                    nonlocal now
                    now += seconds
                    if case in ("stop-timeout-stopped", "stop-timeout-switch-failed"):
                        details["State"] = "stopped"

                def process_identity(_, *, require_observation=False, timeout=None):
                    if require_observation and details["State"] == "stopped":
                        return None
                    return "owned pid start command"

                def factory(host, selected_profile, receipt, save, log):
                    vm = Parallels(host, selected_profile, receipt, save, log)
                    vm.details = Mock(side_effect=lambda **kwargs: details)

                    def run(*arguments, **options):
                        events.append(arguments)
                        if arguments[0] == "snapshot-list":
                            return subprocess.CompletedProcess(
                                arguments,
                                0,
                                stdout=json.dumps({BASELINE: {"state": "poweroff"}}).encode(),
                            )
                        if arguments[0] == "start":
                            details["State"] = "running"
                        elif arguments[0] == "stop" and case.startswith("stop-timeout"):
                            raise subprocess.TimeoutExpired(arguments, 120)
                        elif (
                            arguments[0] == "snapshot-switch"
                            and case == "stop-timeout-switch-failed"
                            and len(events) == 5
                        ):
                            raise subprocess.CalledProcessError(1, arguments)
                        elif arguments[0] in ("snapshot-switch", "stop"):
                            details["State"] = "stopped"
                        else:
                            raise AssertionError("Unexpected lifecycle command " + repr(arguments))
                        return subprocess.CompletedProcess(arguments, 0)

                    vm.run = run
                    vm.powershell = Mock(
                        side_effect=[
                            subprocess.CompletedProcess([], 0, stdout=b"ready\r\n"),
                            subprocess.CompletedProcess(
                                [], 0, stdout=json.dumps(guest_inspection()).encode()
                            ),
                        ]
                    )
                    return vm

                def operation(session):
                    if case == "changed-owner":
                        details["Name"] = "human-windows"
                    if case == "stop-timeout-running":
                        raise RuntimeError("Owned guest operation failed")

                host = {"state": str(root / "state"), "prlctl": "/fixture/prlctl"}
                with (
                    patch("vm_runner.parallels.time.monotonic", side_effect=lambda: now),
                    patch("vm_runner.parallels.time.sleep", side_effect=advance),
                    patch("vm_runner.parallels.process_identity", side_effect=process_identity),
                    patch(
                        "vm_runner.parallels.subprocess.check_output",
                        return_value="123 /Applications/Parallels.app/prl_vm_app --uuid {"
                        + VM_ID
                        + "}\n",
                    ),
                ):
                    job, receipt = local.execute_job(
                        host,
                        selected,
                        root / "results",
                        operation,
                        provider_factory=factory,
                    )
                self.assertEqual(
                    [event[0] for event in events[:3]],
                    ["snapshot-list", "snapshot-switch", "start"],
                )
                active = root / "state/jobs" / receipt["name"] / ACTIVE_LOCAL_RECEIPT
                failures = {
                    "changed-owner": 3,
                    "stop-timeout-running": 4,
                    "stop-timeout-switch-failed": 5,
                }
                if case in failures:
                    self.assertEqual(receipt["state"], "cleanup-required")
                    self.assertEqual(receipt["exitCode"], 1)
                    self.assertEqual(json.loads(active.read_text()), receipt)
                    self.assertEqual(job, active.parent.resolve())
                    self.assertFalse((root / "results" / receipt["name"]).exists())
                    self.assertEqual(len(events), failures[case])
                    self.assertNotIn("restoredBaseline", receipt)
                else:
                    self.assertEqual(json.loads((job / "lease.json").read_text()), receipt)
                    self.assertEqual(receipt["state"], "finished")
                    self.assertEqual(receipt["exitCode"], 0)
                    self.assertFalse(active.exists())
                    self.assertEqual(
                        [event[0] for event in events],
                        ["snapshot-list", "snapshot-switch", "start", "stop", "snapshot-switch"],
                    )
                    self.assertEqual(receipt["restoredBaseline"], BASELINE)
                    self.assertEqual(
                        events[-1], ("snapshot-switch", VM_ID, "-i", BASELINE, "--skip-resume")
                    )
                self.assertEqual(
                    receipt.get("windowsStopTimeoutRecovered"),
                    True if case == "stop-timeout-stopped" else None,
                )
                if case == "stop-timeout-running":
                    details["State"] = "stopping"

                    def finish_stop(seconds):
                        advance(seconds)
                        details["State"] = "stopped"

                    with (
                        local.Lease(host["state"]),
                        patch("vm_runner.local.Parallels", side_effect=factory),
                        patch("vm_runner.local.process_identity", return_value=None),
                        patch("vm_runner.parallels.process_identity", side_effect=process_identity),
                        patch("vm_runner.parallels.time.monotonic", side_effect=lambda: now),
                        patch("vm_runner.parallels.time.sleep", side_effect=finish_stop),
                    ):
                        local.recover_local(host)
                    recovered = json.loads((job / "lease.json").read_text())
                    self.assertEqual([event[0] for event in events].count("stop"), 1)
                    self.assertEqual(recovered["state"], "finished")
                    self.assertEqual(recovered["exitCode"], 1)
                    self.assertEqual(recovered["error"], "Owned guest operation failed")
                    self.assertEqual(recovered["restoredBaseline"], BASELINE)
                    self.assertEqual(
                        recovered["windowsStopAttempt"],
                        {"outcome": "timeout", "timeoutSeconds": 120},
                    )
                    self.assertNotIn("windowsStopTimeoutRecovered", recovered)
                    self.assertFalse(active.exists())


class GuestInitializationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.work = self.root / "work" / "vm-job-fixture"
        self.workspace = self.root / "workspace" / "vm-job-fixture"
        self.spec = {"work": str(self.work), "workspace": str(self.workspace), "lease": "fixture"}

    def test_absent_configured_roots_are_created_with_exclusive_owned_job_directories(self):
        # The native baseline has work_root but lacks workspace_root.
        for work_exists in (True, False):
            with (
                self.subTest(work_root_exists=work_exists),
                tempfile.TemporaryDirectory(dir=self.root) as directory,
            ):
                root = Path(directory)
                work, workspace = root / "work" / "job", root / "workspace" / "job"
                if work_exists:
                    work.parent.mkdir()
                guest.initialize(
                    {"work": str(work), "workspace": str(workspace), "lease": "fixture"}
                )
                for path in (work, workspace):
                    self.assertEqual(
                        json.loads((path / "lease.json").read_text()), {"lease": "fixture"}
                    )
                self.assertTrue((work / "artifacts").is_dir())
                self.assertEqual((work / "payload.zip").read_bytes(), b"")
                self.assertEqual({path.name for path in root.iterdir()}, {"work", "workspace"})

    def test_missing_ancestors_above_configured_roots_are_not_created(self):
        self.spec["workspace"] = str(self.root / "unconfigured" / "workspace" / "job")
        with self.assertRaises(FileNotFoundError):
            guest.initialize(self.spec)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_linked_roots_and_ancestors_are_refused_before_creation(self):
        outside = self.root / "outside"
        outside.mkdir()
        link = self.root / "linked"
        link.symlink_to(outside, target_is_directory=True)
        for path in (link / "job", link / "workspace" / "job"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "links or reparse"):
                guest.initialize(self.spec | {"workspace": str(path)})
            self.assertEqual(list(outside.iterdir()), [])
            self.assertFalse(self.work.parent.exists())
        link.unlink()
        link.symlink_to(self.root / "missing", target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "links or reparse"):
            guest.initialize(self.spec | {"workspace": str(link / "job")})
        self.assertFalse(self.work.parent.exists())

    def test_windows_directory_reparse_points_are_refused(self):
        self.workspace.parent.mkdir()
        original = Path.lstat

        def lstat(path, *args, **kwargs):
            value = original(path, *args, **kwargs)
            if path == self.workspace.parent:
                return SimpleNamespace(
                    st_mode=value.st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
                )
            return value

        with patch.object(Path, "lstat", lstat), self.assertRaisesRegex(ValueError, "reparse"):
            guest.initialize(self.spec)
        self.assertFalse(self.work.parent.exists())
        self.assertEqual(list(self.workspace.parent.iterdir()), [])

    def test_existing_job_ownership_is_never_reused_or_replaced(self):
        self.work.mkdir(parents=True)
        marker = self.work / "lease.json"
        marker.write_bytes(b"retained foreign lease")
        with self.assertRaises(FileExistsError):
            guest.initialize(self.spec)
        self.assertEqual(marker.read_bytes(), b"retained foreign lease")
        self.assertFalse((self.work / "artifacts").exists())
        self.assertFalse(self.workspace.exists())


class GuestTransportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.payload = self.root / "fixture.zip"
        write_zip(self.payload)

    def stage_archive(self, root):
        lease = {
            "work": str(root / "work"),
            "workspace": str(root / "workspace"),
            "lease": "fixture",
        }
        data = self.payload.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        guest.initialize(lease)
        self.assertEqual(
            guest.store_chunk(
                lease | {"offset": 0, "data": base64.b64encode(data).decode(), "sha256": digest}
            ),
            0,
        )
        return lease | {
            "archive": str(root / "work/payload.zip"),
            "bytes": len(data),
            "sha256": digest,
            "chunks": True,
        }

    def test_standalone_guest_execution_unsets_and_overrides_inherited_environment(self):
        probe = (
            "import json, os; print(json.dumps([os.environ.get(key) "
            'for key in ("KEEP", "REMOVE", "PATH")]))'
        )
        request = {
            "action": "execute",
            "argv": [sys.executable, "-I", "-B", "-c", probe],
            "cwd": str(self.root),
            "environment": {"REMOVE": None, "PATH": r"D:\Existing Tools"},
            "path": [r"C:\Pinned Tools"],
            "timeout": 5,
        }
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", local_windows.local_guest_source().decode()],
            input=json.dumps(request).encode(),
            env={"KEEP": "inherited", "REMOVE": "inherited", "PATH": "inherited"},
            cwd=self.root,
            capture_output=True,
            check=True,
            timeout=10,
        )
        self.assertEqual(
            json.loads(result.stdout), ["inherited", None, r"C:\Pinned Tools;D:\Existing Tools"]
        )

    def test_wrong_identity_or_protocol_prevents_source_extraction(self):
        for change, error in (
            ({"sha256": "a" * 64}, "checksum changed"),
            ({"bytes": 1}, "chunk changed"),
            ({"lease": "foreign"}, "lease changed"),
            ({"chunks": False}, "requires the leased chunked source upload"),
        ):
            with self.subTest(change=change), tempfile.TemporaryDirectory(dir=self.root) as root:
                spec = self.stage_archive(Path(root))
                with self.assertRaisesRegex(ValueError, error):
                    guest.extract(spec | change)
                self.assertEqual(
                    [path.name for path in Path(spec["workspace"]).iterdir()], ["lease.json"]
                )

    def test_source_ownership_names_are_reserved_only_at_the_workspace_root(self):
        write_zip(self.payload, [("./LEASE.JSON", b"fixture")])
        with zipfile.ZipFile(self.payload) as archive:
            self.assertEqual(len(windows_zip_members(archive)), 1)
        with tempfile.TemporaryDirectory(dir=self.root) as root:
            spec = self.stage_archive(Path(root))
            with self.assertRaisesRegex(ValueError, "workspace ownership record"):
                guest.extract(spec)
            self.assertEqual(guest.source_extraction_state(spec), guest.EXTRACT_INCOMPLETE)
        write_zip(self.payload, [("source/lease.json", b"fixture")])
        spec = self.stage_archive(self.root)
        self.assertIsNone(guest.extract(spec))
        self.assertEqual((Path(spec["workspace"]) / "source/lease.json").read_bytes(), b"fixture")

    def test_archive_rejects_ambiguous_directory_spellings(self):
        for pair in (
            ("Src/first.rs", "src/second.rs"),
            ("src/Core/first.rs", "src/core/second.rs"),
            ("Src/", "src/second.rs"),
        ):
            for names in (pair, pair[::-1]):
                write_zip(
                    self.payload, [(name, b"" if name.endswith("/") else b"data") for name in names]
                )
                with (
                    self.subTest(names=names),
                    zipfile.ZipFile(self.payload) as archive,
                    self.assertRaisesRegex(ValueError, "ambiguous Windows directory names"),
                ):
                    windows_zip_members(archive)

    def test_directory_entries_and_implicit_parents_with_exact_spelling_are_accepted(self):
        names = ("src/Core/first.rs", "src/Core/", "src/Core/second.rs", "other/core/first.rs")
        for order in (names, names[::-1]):
            write_zip(
                self.payload, [(name, b"" if name.endswith("/") else b"data") for name in order]
            )
            with self.subTest(order=order), zipfile.ZipFile(self.payload) as archive:
                self.assertEqual(
                    [member.filename for member in windows_zip_members(archive)], list(order)
                )

    def test_windows_aliases_links_parent_files_and_size_limits_are_refused(self):
        names = [
            "../outside",
            "/absolute",
            "C:/drive",
            r"dir\file",
            "trailing. ",
            "CON.txt",
            "file:stream",
        ]
        for entries in [[(name, b"fixture")] for name in names] + [
            [("A", b"first"), ("a", b"second")],
            [("parent", b"file"), ("parent/child", b"child")],
        ]:
            write_zip(self.payload, entries)
            with (
                self.subTest(entries=entries),
                zipfile.ZipFile(self.payload) as archive,
                self.assertRaises(ValueError),
            ):
                windows_zip_members(archive)
        for mode in (stat.S_IFLNK, stat.S_IFIFO):
            with zipfile.ZipFile(self.payload, "w") as archive:
                item = zipfile.ZipInfo("link")
                item.external_attr = (mode | 0o777) << 16
                archive.writestr(item, b"target")
            with zipfile.ZipFile(self.payload) as archive, self.assertRaises(ValueError):
                windows_zip_members(archive)
        write_zip(self.payload)
        with (
            zipfile.ZipFile(self.payload) as archive,
            self.assertRaisesRegex(ValueError, "size limit"),
        ):
            windows_zip_members(archive, limit=1)

    def test_existing_workspace_data_prevents_source_extraction(self):
        spec = self.stage_archive(self.root)
        workspace = Path(spec["workspace"])
        (workspace / ".hidden").write_bytes(b"retained")
        with self.assertRaisesRegex(ValueError, "changed the leased paths"):
            guest.extract(spec)
        self.assertEqual((workspace / ".hidden").read_bytes(), b"retained")
        self.assertFalse((workspace / "src").exists())

    def test_native_child_receives_exact_argv_and_timeout_without_a_shell(self):
        spec = {
            "argv": [r"C:\Tools\fixture.exe", "", "日本語", 'quote "inside"', "$(literal)"],
            "cwd": r"C:\w\job",
            "environment": {"RUSTUP_HOME": r"C:\Tools\rustup", "GH_TOKEN": None},
            "path": [r"C:\Tools\cargo\bin"],
            "timeout": 11,
            "input": base64.b64encode(b"fixture").decode(),
        }
        with (
            patch.dict(guest.os.environ, {"GH_TOKEN": "never-forward"}),
            patch.object(
                guest.subprocess, "run", return_value=subprocess.CompletedProcess(spec["argv"], 31)
            ) as run,
        ):
            self.assertEqual(guest.execute(spec), 31)
        self.assertEqual(run.call_args.args, (spec["argv"],))
        self.assertEqual(run.call_args.kwargs["timeout"], 11)
        self.assertEqual(run.call_args.kwargs["input"], b"fixture")
        self.assertNotIn("shell", run.call_args.kwargs)
        self.assertNotIn("GH_TOKEN", run.call_args.kwargs["env"])
        self.assertTrue(run.call_args.kwargs["env"]["PATH"].startswith(r"C:\Tools\cargo\bin;"))


if __name__ == "__main__":
    unittest.main()
