import base64
import hashlib
import io
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tests._git_fixtures import export_pack, git_line
from tests._receipt_fixture import receipt_binary
from vm_runner import windows_guest_files
from vm_runner import windows_local_guest as local_guest
from vm_runner import windows_runner_guest as guest
from vm_runner.local_windows import local_guest_source
from vm_runner.parallels import Parallels, WindowsRunner, runner_source


class RunnerTransportTests(unittest.TestCase):
    def setUp(self):
        self.receipt = {"name": "vm-runner-fixture"}
        self.log = io.BytesIO()
        profile = {
            "vm_id": "fixture",
            "python": r"C:\tools\python\python.exe",
            "work_root": r"C:\work",
        }
        self.vm = Parallels(
            {"prlctl": "never-execute"}, profile, self.receipt, Mock(), io.BytesIO()
        )
        self.vm.verify = Mock()
        self.directory = r"C:\work\vm-runner-fixture"
        self.calls = []
        self.state = None
        self.failure = None
        self.drop_before_start = 0
        self.startups = 0
        self.absent = False
        self.clock = 0
        self.addCleanup(patch.stopall)
        patch("vm_runner.parallels.time.monotonic", side_effect=lambda: self.clock).start()
        patch("vm_runner.parallels.time.sleep", side_effect=self.advance).start()
        self.vm.powershell = Mock(side_effect=self.transport)

    def advance(self, seconds):
        self.clock += seconds

    def transport(self, script, **options):
        spec = json.loads(options["input"])
        action = spec["action"]
        self.calls.append((action, script, options))
        if action == "launch":
            self.assertIs(options["user"], True)
            self.assertNotIn("jit-secret-fixture", script)
            self.assertNotIn("jit-secret-fixture", options.get("env", {}))
            self.assertEqual(spec["secret"], "jit-secret-fixture")
            self.assertEqual(
                spec["sourceSHA256"], hashlib.sha256(spec["source"].encode()).hexdigest()
            )
            if self.drop_before_start:
                self.drop_before_start -= 1
                raise subprocess.CalledProcessError(255, ["rpc"])
            if self.state is None:
                self.startups += 1
                self.state = {
                    "nonce": spec["nonce"],
                    "sourceSHA256": spec["sourceSHA256"],
                    "phase": "running",
                    "supervisor": {"pid": 10, "created": 100},
                    "runner": {"pid": 11, "created": 101},
                }
            if self.failure is not None:
                raise self.failure
            return Mock(stdout=b"")
        if action == "status":
            self.assertIs(options["user"], False)
            self.assertNotIn("secret", spec)
            if self.absent or self.state is None:
                state = {key: spec[key] for key in guest.RUNNER_OWNER_FIELDS} | {"phase": "absent"}
            else:
                state = self.state
            return Mock(stdout=json.dumps(state).encode())
        if action == "logs":
            content = b"owned runner output\r\n"
            return Mock(
                stdout=json.dumps(
                    {
                        "offset": spec["offset"],
                        "size": len(content),
                        "truncated": False,
                        "data": base64.b64encode(content[spec["offset"] :]).decode(),
                    }
                ).encode()
            )
        self.fail("Unexpected runner mutation")

    def launch(self):
        return self.vm.launch_runner(self.directory, "jit-secret-fixture", self.log)

    def test_acknowledged_launch_returns_guest_handle_without_host_pid(self):
        process = self.launch()
        self.assertIsInstance(process, WindowsRunner)
        self.assertFalse(hasattr(process, "pid"))
        self.assertFalse(hasattr(process, "terminate"))
        self.assertIsNone(process.poll())
        self.assertEqual(self.receipt["guestRunnerLaunch"], "acknowledged")
        self.assertEqual(self.receipt["guestRunnerState"], self.state)
        self.assertEqual([call[0] for call in self.calls], ["status", "launch", "status", "status"])
        self.assertNotIn("jit-secret-fixture", json.dumps(self.receipt))

    def test_lost_ack_pipe_and_timeout_observe_existing_claim_without_replaying(self):
        failures = (
            subprocess.CalledProcessError(255, ["rpc"], output=b"secret response"),
            BrokenPipeError("sensitive input"),
            subprocess.TimeoutExpired("rpc", 30),
        )
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                self.receipt.pop("guestRunner", None)
                self.state, self.startups = None, 0
                self.failure = failure
                self.calls.clear()
                process = self.launch()
                self.assertIsNone(process.poll())
                launches = [call for call in self.calls if call[0] == "launch"]
                self.assertEqual(len(launches), 1)
                self.assertEqual(self.startups, 1)
                self.assertEqual(self.receipt["guestRunnerLaunch"], "unacknowledged")
                self.assertNotIn("sensitive", json.dumps(self.receipt))

    def test_ambiguous_absent_start_is_bounded_and_refuses_a_second_launch(self):
        self.failure = subprocess.CalledProcessError(255, ["rpc"])
        self.absent = True
        self.drop_before_start = 3
        with self.assertRaisesRegex(RuntimeError, "ambiguous"):
            self.launch()
        self.assertEqual(self.clock, 62)
        self.assertEqual(self.startups, 0)
        self.assertEqual(sum(call[0] == "launch" for call in self.calls), 3)
        self.assertIsInstance(self.vm.process, WindowsRunner)
        with self.assertRaisesRegex(RuntimeError, "unclaimed"):
            self.launch()
        self.assertEqual(sum(call[0] == "launch" for call in self.calls), 3)

    def test_dropped_launch_before_guest_body_recovers_same_nonce(self):
        self.drop_before_start = 1
        process = self.launch()
        self.assertIsNone(process.poll())
        launches = [call for call in self.calls if call[0] == "launch"]
        self.assertEqual(len(launches), 2)
        self.assertEqual(self.startups, 1)
        self.assertEqual(launches[0][2]["input"], launches[1][2]["input"])
        self.assertEqual(self.receipt["guestRunnerLaunchRequests"], 2)

    def test_lost_acknowledged_reply_confirms_same_process_without_replay(self):
        normal = self.vm.powershell.side_effect

        def lose_first_ack(script, **options):
            result = normal(script, **options)
            if json.loads(options["input"])["action"] == "launch":
                raise subprocess.CalledProcessError(255, ["lost-ack"])
            return result

        self.vm.powershell.side_effect = lose_first_ack
        process = self.launch()
        self.assertIsNone(process.poll())
        self.assertEqual(self.startups, 1)
        self.assertEqual(self.receipt["guestRunnerLaunchRequests"], 1)

    def test_policy_launch_failure_does_not_resubmit(self):
        normal = self.vm.powershell.side_effect

        def deny_launch(script, **options):
            if json.loads(options["input"])["action"] == "launch":
                raise subprocess.CalledProcessError(1, ["denied"])
            return normal(script, **options)

        self.vm.powershell.side_effect = deny_launch
        with self.assertRaisesRegex(RuntimeError, "ownership inspection failed"):
            self.launch()
        self.assertEqual(self.vm.powershell.call_count, 2)
        self.assertEqual(self.receipt["guestRunnerLaunchRequests"], 1)

    def test_failed_system_preflight_never_submits_an_interactive_launch(self):
        self.vm.powershell.side_effect = subprocess.CalledProcessError(1, ["session-denied"])
        with self.assertRaisesRegex(RuntimeError, "status transport or ownership"):
            self.launch()
        self.vm.powershell.assert_called_once()
        self.assertIs(self.vm.powershell.call_args.kwargs["user"], False)
        self.assertNotIn("guestRunnerLaunchRequests", self.receipt)

    def test_already_claimed_runner_blocks_the_launch_before_mutating(self):
        self.state = None
        normal = self.vm.powershell.side_effect

        def claimed(script, **options):
            spec = json.loads(options["input"])
            if spec["action"] == "status":
                owner = {key: spec[key] for key in guest.RUNNER_OWNER_FIELDS}
                return Mock(stdout=json.dumps(owner | {"phase": "starting"}).encode())
            return normal(script, **options)

        self.vm.powershell.side_effect = claimed
        with self.assertRaisesRegex(RuntimeError, "already claimed"):
            self.launch()
        self.vm.powershell.assert_called_once()

    def test_status_poll_rejects_large_malformed_or_unexpected_payloads(self):
        process = self.launch()
        bad_payloads = (
            (b"x" * (guest.STATUS_BYTES_LIMIT + 1), "status exceeds its byte limit"),
            (bytes([255]), "Malformed Windows runner response"),
            (
                json.dumps(self.state | {"unrecognized": "do not report"}).encode(),
                "Invalid Windows runner state",
            ),
        )
        for payload, message in bad_payloads:
            with self.subTest(message=message):
                self.vm.powershell.reset_mock()
                self.vm.powershell.side_effect = None
                self.vm.powershell.return_value = Mock(stdout=payload)
                with self.assertRaisesRegex(RuntimeError, message):
                    process.poll()
                self.vm.powershell.assert_called_once()
                self.assertNotIn("unrecognized", self.receipt["guestRunnerState"])

    def test_launch_and_confirmation_share_bounded_budgets(self):
        self.drop_before_start = 3
        self.absent = True
        normal = self.vm.powershell.side_effect

        def timeout(script, **options):
            if json.loads(options["input"])["action"] == "launch":
                self.advance(options["timeout"])
                raise subprocess.TimeoutExpired("rpc", options["timeout"])
            return normal(script, **options)

        self.vm.powershell.side_effect = timeout
        with self.assertRaisesRegex(RuntimeError, "ambiguous"):
            self.launch()
        self.assertEqual(self.clock, 90)
        self.assertEqual(self.receipt["guestRunnerLaunchRequests"], 1)

    def test_reads_retry_only_transport_errors_and_fail_after_three(self):
        process = self.launch()
        healthy = Mock(stdout=json.dumps(self.state).encode())
        self.vm.powershell.side_effect = [
            subprocess.CalledProcessError(255, ["rpc"]),
            subprocess.TimeoutExpired("rpc", 10),
            healthy,
        ]
        self.assertIsNone(process.poll())
        self.vm.powershell.reset_mock()
        self.vm.powershell.side_effect = subprocess.CalledProcessError(
            255, ["rpc"], output=b"private"
        )
        with self.assertRaisesRegex(RuntimeError, "inspection failed"):
            process.poll()
        self.assertEqual(self.vm.powershell.call_count, 3)
        self.vm.powershell.reset_mock()
        self.vm.powershell.side_effect = subprocess.CalledProcessError(1, ["rpc"])
        with self.assertRaises(RuntimeError):
            process.poll()
        self.assertEqual(self.vm.powershell.call_count, 1)

    def test_changed_nonce_source_process_and_missing_owner_fail_closed(self):
        process = self.launch()
        original = self.state
        for changed in (
            {"nonce": "foreign"},
            {"sourceSHA256": "changed"},
            {"runner": {"pid": 11, "created": 999}},
            {"phase": "lost"},
            {"phase": "failed"},
            {"phase": "absent"},
        ):
            with self.subTest(change=changed):
                self.state = dict(original, **changed)
                with self.assertRaises(RuntimeError):
                    process.poll()
        self.assertEqual(sum(call[0] == "launch" for call in self.calls), 1)

    def test_actual_runner_exit_and_logs_are_retained_separately(self):
        process = self.launch()
        with self.assertRaises(subprocess.TimeoutExpired):
            process.wait(timeout=2)
        self.state.update(phase="exited", returncode=7)
        self.assertEqual(process.poll(), 7)
        self.assertEqual(process.wait(timeout=1), 7)
        process.collect_logs()
        process.collect_logs()
        self.assertEqual(self.log.getvalue(), b"owned runner output\r\n")
        self.assertEqual(self.receipt["guestRunnerState"]["returncode"], 7)
        self.assertEqual(self.receipt["guestRunnerLog"]["bytes"], len(self.log.getvalue()))
        self.state["returncode"] = 0
        with self.assertRaisesRegex(RuntimeError, "terminal state changed"):
            process.poll()

    def test_handle_uses_its_pinned_source_for_later_reads(self):
        process = self.launch()
        with patch("vm_runner.parallels.runner_source", side_effect=AssertionError("source drift")):
            self.assertIsNone(process.poll())

    def test_launch_failure_state_is_not_replayed(self):
        normal = self.vm.powershell.side_effect

        def failed_start(script, **options):
            result = normal(script, **options)
            if json.loads(options["input"])["action"] == "launch":
                self.state["phase"] = "failed"
            return result

        self.vm.powershell.side_effect = failed_start
        with self.assertRaisesRegex(RuntimeError, "during launch"):
            self.launch()
        self.assertEqual(sum(call[0] == "launch" for call in self.calls), 1)


class SystemStatusTests(unittest.TestCase):
    def test_status_only_reads_the_runner_from_session_zero(self):
        for success, session in ((True, 0), (True, 3), (False, 0)):
            with self.subTest(success=success, session=session):

                def identify(pid, pointer):
                    self.assertEqual(pid, os.getpid())
                    pointer._obj.value = session
                    return success

                kernel = SimpleNamespace(ProcessIdToSessionId=Mock(side_effect=identify))
                spec = {"action": "status", "nonce": "owned"}
                state = {"phase": "absent"}
                with (
                    patch.object(guest.ctypes, "WinDLL", return_value=kernel, create=True),
                    patch.object(guest, "status", return_value=state) as observe,
                    patch.object(guest.sys, "argv", ["probe"]),
                    patch.object(guest.sys, "stdin", io.StringIO(json.dumps(spec))),
                    patch.object(guest.sys, "stdout", io.StringIO()) as output,
                    patch.object(guest.sys, "stderr", io.StringIO()),
                ):
                    if success and session == 0:
                        self.assertEqual(guest.main(), 0)
                        self.assertEqual(json.loads(output.getvalue()), state)
                        observe.assert_called_once_with(spec)
                    else:
                        self.assertEqual(guest.main(), 1)
                        self.assertFalse(output.getvalue())
                        observe.assert_not_called()


class SourceOwnershipTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.spec = {
            "work": str(self.root / "work"),
            "workspace": str(self.root / "workspace"),
            "lease": "owned-transfer",
        }
        for key in ("work", "workspace"):
            directory = Path(self.spec[key])
            directory.mkdir()
            (directory / "lease.json").write_text(json.dumps({"lease": self.spec["lease"]}))

    def snapshot(self):
        return {
            path.relative_to(self.root): path.read_bytes()
            for path in self.root.rglob("*")
            if path.is_file()
        }

    def test_exact_both_directory_leases_are_verified_read_only_by_guest_protocol(self):
        before = self.snapshot()
        command = self.spec | {"action": "source-owned"}
        for program in (local_guest_source, runner_source):
            with self.subTest(program=program.__name__):
                arguments = [sys.executable, "-I", "-B", "-c", program().decode("utf-8")]
                for spec, expected in ((command, 0), (command | {"lease": "foreign"}, 1)):
                    result = subprocess.run(
                        arguments,
                        input=json.dumps(spec).encode("utf-8"),
                        capture_output=True,
                        cwd=self.root,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertEqual(result.stdout, b"")
        self.assertEqual(self.snapshot(), before)

    def test_record_growth_does_not_bypass_the_metadata_size_check(self):
        marker = Path(self.spec["workspace"]) / "lease.json"
        record = marker.read_bytes()
        initial = marker.stat()
        marker.write_bytes(record + b" " * windows_guest_files.MAXIMUM_RECORD_BYTES)
        with (
            patch.object(windows_guest_files, "plain_metadata", return_value=initial),
            self.assertRaisesRegex(ValueError, "record exceeds limit"),
        ):
            windows_guest_files.read_json(marker)

    def test_guest_protocol_keeps_failed_ownership_evidence_private(self):
        marker = Path(self.spec["workspace"]) / "lease.json"
        marker.write_text(" " * 16384 + json.dumps({"lease": self.spec["lease"]}))
        before = self.snapshot()
        with (
            patch.object(
                local_guest.sys,
                "stdin",
                io.StringIO(json.dumps(self.spec | {"action": "source-owned"})),
            ),
            patch.object(local_guest.sys, "stderr", io.StringIO()) as errors,
        ):
            self.assertEqual(local_guest.main(), 1)
        self.assertEqual(errors.getvalue(), "Source directory ownership changed\n")
        self.assertEqual(self.snapshot(), before)

    def test_either_directory_requires_exact_lease_record(self):
        for key in ("work", "workspace"):
            marker = Path(self.spec[key]) / "lease.json"
            original = marker.read_bytes()
            for value in ({"lease": "foreign"}, {"lease": self.spec["lease"], "foreign": True}):
                marker.write_text(json.dumps(value))
                before = self.snapshot()
                with (
                    self.subTest(directory=key, value=value),
                    self.assertRaisesRegex(ValueError, "ownership changed"),
                ):
                    local_guest.source_owned(self.spec)
                self.assertEqual(self.snapshot(), before)
            marker.write_bytes(original)

    def test_missing_lease_record_is_not_recreated(self):
        marker = Path(self.spec["workspace"]) / "lease.json"
        marker.unlink()
        before = self.snapshot()
        with self.assertRaises(FileNotFoundError):
            local_guest.source_owned(self.spec)
        self.assertEqual(self.snapshot(), before)

    def test_link_reparse_and_hardlinked_control_paths_are_rejected(self):
        original = Path.lstat
        changes = [
            (self.root, {"st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT}),
            (Path(self.spec["work"]), {"st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT}),
            (Path(self.spec["workspace"]), {"st_mode": stat.S_IFLNK | 0o777}),
            (
                Path(self.spec["workspace"]) / "lease.json",
                {"st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT},
            ),
            (Path(self.spec["work"]) / "lease.json", {"st_mode": stat.S_IFLNK | 0o777}),
            (Path(self.spec["work"]) / "lease.json", {"st_nlink": 2}),
        ]
        before = self.snapshot()
        for target, changed in changes:

            def lstat(path, *args, **options):
                metadata = original(path, *args, **options)
                if path == target:
                    return SimpleNamespace(
                        **(
                            {
                                "st_mode": metadata.st_mode,
                                "st_nlink": metadata.st_nlink,
                                "st_file_attributes": getattr(metadata, "st_file_attributes", 0),
                            }
                            | changed
                        )
                    )
                return metadata

            with (
                self.subTest(path=target, changed=changed),
                patch.object(Path, "lstat", lstat),
                self.assertRaisesRegex(ValueError, "Unsafe Windows guest"),
            ):
                local_guest.source_owned(self.spec)
        self.assertEqual(self.snapshot(), before)


class SourceSetupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        for name in ("runner", "work", "workspace"):
            (self.root / name).mkdir(mode=0o700)
        helper_directory = self.root / "runner/.windows-helper"
        helper_directory.mkdir(mode=0o700)
        self.helper = helper_directory / "vm-runner-source-pack.exe"
        self.helper.write_bytes(b"reviewed source pack helper fixture")
        self.spec = {
            "directory": str(self.root / "runner"),
            "work": str(self.root / "work"),
            "workspace": str(self.root / "workspace"),
            "lease": "owned-source-transfer",
            "bytes": 123,
            "sha256": "b" * 64,
            "git": str(self.root / "git.exe"),
            "helperLease": "owned-job-helper",
            "sourceHelperSHA256": hashlib.sha256(self.helper.read_bytes()).hexdigest(),
        }
        (helper_directory / "lease.json").write_text(
            json.dumps({"lease": self.spec["helperLease"]})
        )
        for name in ("work", "workspace"):
            (self.root / name / "lease.json").write_text(json.dumps({"lease": self.spec["lease"]}))
        (self.root / "workspace/.source-upload.json").write_text(
            json.dumps({key: self.spec[key] for key in ("lease", "bytes", "sha256")})
        )
        self.pack = self.root / "workspace/0.pack"
        self.pack.write_bytes(b"immutable pack fixture")
        self.item = {
            "repository": "example/private",
            "pack": "0.pack",
            "revision": "c" * 40,
            "sha256": hashlib.sha256(self.pack.read_bytes()).hexdigest(),
            "url": "https://github.com/example/private.git",
        }
        self.write_manifest([self.item])
        self.restores = 0

        def run(command, **options):
            helper, operation, git, source, manifest_digest, timeout = command
            self.assertEqual(helper, str(self.helper))
            self.assertEqual(git, self.spec["git"])
            source = Path(source)
            self.assertEqual(source, self.root / "runner/sources")
            self.assertEqual(manifest_digest, self.spec["manifestSHA256"])
            self.assertTrue(0 < int(timeout) / 1000 < options["timeout"] <= 90)
            self.assertNotIn("GH_TOKEN", options["env"])
            self.assertEqual(options["stdin"], subprocess.DEVNULL)
            raw = (source / "manifest.json").read_bytes()
            if hashlib.sha256(raw).hexdigest() != manifest_digest:
                return Mock(returncode=1)
            items = json.loads(raw)
            for index, item in enumerate(items):
                self.assertEqual(item["pack"], f"{index}.pack")
                data = (source / item["pack"]).read_bytes()
                if hashlib.sha256(data).hexdigest() != item["sha256"]:
                    return Mock(returncode=1)
                mirror = source / f"{index}.git"
                if operation == "--prepare-source-git-packs-windows-v1":
                    self.restores += 1
                    mirror.mkdir()
                else:
                    self.assertEqual(operation, "--verify-source-git-packs-windows-v1")
                    self.assertTrue(mirror.is_dir())
            return Mock(returncode=0, stdout=json.dumps([item["url"] for item in items]).encode())

        self.real_run = guest.subprocess.run
        self.native = patch.object(guest.subprocess, "run", side_effect=run).start()
        self.addCleanup(patch.stopall)

    def write_manifest(self, entries):
        raw = json.dumps(entries).encode("utf-8")
        (self.root / "workspace/manifest.json").write_bytes(raw)
        self.spec["manifestSHA256"] = hashlib.sha256(raw).hexdigest()

    def use_host_helper(self):
        # Exercise the versioned guest handoff and real Git on a Unix test host.
        binary = shlex.quote(str(receipt_binary()))
        python = shlex.quote(sys.executable)
        program = textwrap.dedent("""\
            import hashlib
            import json
            import subprocess
            import sys
            import time
            from pathlib import Path

            binary, operation, _, source, digest, timeout = sys.argv[1:]
            if operation != "--prepare-source-git-packs-windows-v1":
                sys.exit(1)
            deadline = time.monotonic() + int(timeout) / 1000
            source = Path(source)
            raw = (source / "manifest.json").read_bytes()
            if hashlib.sha256(raw).hexdigest() != digest:
                sys.exit(1)
            items = json.loads(raw)
            for index, item in enumerate(items):
                pack = source / f"{index}.pack"
                with pack.open("rb") as stream:
                    subprocess.run(
                        [
                            binary,
                            "--restore-source-git-pack-v1",
                            str(source / f"{index}.git"),
                            item["revision"],
                            item["sha256"],
                            str(pack.stat().st_size),
                        ],
                        stdin=stream,
                        check=True,
                        timeout=deadline - time.monotonic(),
                    )
            print(json.dumps([item["url"] for item in items]))
            """)
        self.helper.write_text(
            f'#!/bin/sh\nexec {python} -I -B -c {shlex.quote(program)} {binary} "$@"\n'
        )
        self.helper.chmod(0o700)
        self.spec["sourceHelperSHA256"] = hashlib.sha256(self.helper.read_bytes()).hexdigest()

    def test_source_records_never_publish_partial_json(self):
        original_dump = guest.json.dump
        observations = []

        def publishing(value, output):
            record = "owner" if "work" in value else "complete"
            output.write("{")
            output.flush()
            calls = self.native.call_count
            try:
                result = guest.prepare_sources(self.spec)
            except json.JSONDecodeError:
                result = "partial JSON observed"
            observations.append((record, result, self.native.call_count - calls))
            output.seek(0)
            original_dump(value, output)

        with patch.object(guest.json, "dump", side_effect=publishing):
            self.assertEqual(guest.prepare_sources(self.spec), {"complete": True})
        self.assertEqual(
            observations,
            [
                ("owner", {"pending": True}, 0),
                ("complete", {"pending": True}, 0),
            ],
        )
        self.assertEqual(guest.prepare_sources(self.spec), {"complete": True})
        self.assertEqual(self.restores, 1)

    def test_repeat_setup_verifies_the_completed_upload_without_restoring_again(self):
        with patch.dict(os.environ, {"GH_TOKEN": "fixture credential"}):
            self.assertEqual(guest.prepare_sources(self.spec), {"complete": True})
            self.assertEqual(guest.prepare_sources(self.spec), {"complete": True})
        self.assertEqual(
            [call.args[0][1] for call in self.native.call_args_list],
            ["--prepare-source-git-packs-windows-v1", "--verify-source-git-packs-windows-v1"],
        )
        self.assertEqual(self.restores, 1)
        self.assertFalse((self.root / "workspace").exists())
        self.assertTrue((self.root / "runner/sources/manifest.json").exists())
        (self.root / "runner/gitconfig").write_text("changed")
        with self.assertRaisesRegex(ValueError, "Completed source setup changed"):
            guest.prepare_sources(self.spec)

    def test_replay_rejects_pack_changes_without_preparing_again(self):
        self.assertEqual(guest.prepare_sources(self.spec), {"complete": True})
        (self.root / "runner/sources/0.pack").write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "Source pack verification failed"):
            guest.prepare_sources(self.spec)
        self.assertEqual(self.native.call_count, 2)
        self.assertEqual(self.native.call_args.args[0][1], "--verify-source-git-packs-windows-v1")
        self.assertEqual(self.restores, 1)

    def test_expired_replay_keeps_the_completed_source_setup_without_running_helper(self):
        self.assertEqual(guest.prepare_sources(self.spec), {"complete": True})
        with (
            patch.object(guest.time, "monotonic", side_effect=[0, 90]),
            self.assertRaisesRegex(TimeoutError, "Source mirror setup exceeded its deadline"),
        ):
            guest.prepare_sources(self.spec)
        self.native.assert_called_once()
        self.assertEqual(guest.prepare_sources(self.spec), {"complete": True})
        self.assertEqual(self.restores, 1)

    def test_source_setup_requires_a_manifest_checksum_before_claiming_ownership(self):
        spec = self.spec.copy()
        del spec["manifestSHA256"]
        for supplied in (spec, dict(spec, manifestSHA256=None)):
            with self.assertRaisesRegex(ValueError, "manifest checksum is required"):
                guest.prepare_sources(supplied)
        self.assertFalse((self.root / "runner/.source-setup").exists())
        self.native.assert_not_called()

    def test_changed_manifest_is_rejected_before_decoding_or_preparing_sources(self):
        (self.root / "workspace/manifest.json").write_bytes(b"\xff")
        with self.assertRaisesRegex(RuntimeError, "Source pack preparation failed"):
            guest.prepare_sources(self.spec)
        self.assertFalse((self.root / "runner/gitconfig").exists())
        self.native.assert_called_once()
        self.assertEqual(self.restores, 0)

    def test_replay_requires_the_original_manifest_bytes_and_checksum(self):
        self.assertEqual(guest.prepare_sources(self.spec), {"complete": True})
        path = self.root / "runner/sources/manifest.json"
        raw = path.read_bytes() + b"\n"
        path.write_bytes(raw)
        calls = self.native.call_count
        with self.assertRaisesRegex(RuntimeError, "Source pack verification failed"):
            guest.prepare_sources(self.spec)
        with self.assertRaisesRegex(ValueError, "Source setup ownership changed"):
            guest.prepare_sources(dict(self.spec, manifestSHA256=hashlib.sha256(raw).hexdigest()))
        self.assertEqual(self.native.call_count, calls + 1)

    def test_helper_checksum_is_required_before_moving_or_preparing_sources(self):
        self.helper.write_bytes(b"unreviewed helper replacement")
        with self.assertRaisesRegex(ValueError, "Source pack helper checksum changed"):
            guest.prepare_sources(self.spec)
        self.assertEqual(guest.prepare_sources(self.spec), {"pending": True})
        self.assertTrue((self.root / "workspace").is_dir())
        self.native.assert_not_called()

    def test_missing_job_helper_cannot_use_matching_bytes_from_transfer_work(self):
        self.helper.rename(Path(self.spec["work"]) / self.helper.name)
        with self.assertRaises(FileNotFoundError):
            guest.prepare_sources(self.spec)
        self.assertTrue((self.root / "workspace").is_dir())
        self.native.assert_not_called()

    def test_job_helper_rejects_the_source_transfer_lease(self):
        marker = self.helper.parent / "lease.json"
        marker.write_text(json.dumps({"lease": self.spec["lease"]}))
        with self.assertRaisesRegex(ValueError, "Windows helper lease changed"):
            guest.prepare_sources(self.spec)
        self.assertTrue((self.root / "workspace").is_dir())
        self.native.assert_not_called()

    def test_linked_helper_cannot_be_run(self):
        destination = self.root / self.helper.name
        self.helper.rename(destination)
        self.helper.symlink_to(destination)
        with self.assertRaisesRegex(ValueError, "Unsafe Windows guest path"):
            guest.prepare_sources(self.spec)
        self.native.assert_not_called()

    def write_pack_fixture(self, *, contents="checkout", suffix=b""):
        self.use_host_helper()
        executable = shutil.which("git")
        if executable is None:
            self.skipTest("The source mirror fixture requires Git")
        self.spec["git"] = executable
        origin = self.root / "origin"
        origin.mkdir()
        git_line(origin, "init", "--initial-branch=main", executable=executable)
        for content in ("first", "pinned"):
            (origin / "fixture").write_text(content, encoding="utf-8")
            git_line(origin, "add", "fixture", executable=executable)
            git_line(origin, "commit", "--no-gpg-sign", "-m", content, executable=executable)
        revision = git_line(origin, "rev-parse", "HEAD", executable=executable)
        objects = [revision]
        if contents != "commit":
            root = revision
            if contents == "checkout":
                root += "^{tree}"
            objects.extend(
                git_line(
                    origin,
                    "rev-list",
                    "--objects",
                    "--no-object-names",
                    root,
                    executable=executable,
                ).splitlines()
            )
        data = subprocess.check_output(
            [executable, "-C", origin, "pack-objects", "--stdout"],
            input=("\n".join(objects) + "\n").encode("ascii"),
            env={key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
            timeout=30,
        )
        data += suffix
        self.pack.write_bytes(data)
        self.item.update(revision=revision, sha256=hashlib.sha256(data).hexdigest())
        self.write_manifest([self.item])
        return executable

    def test_git_rewrites_to_pack_with_only_the_pinned_commit(self):
        with patch.object(guest.subprocess, "run", self.real_run):
            executable = self.write_pack_fixture()
            revision = self.item["revision"]
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-c", runner_source().decode("utf-8")],
                input=json.dumps(dict(self.spec, action="sources")).encode(),
                cwd=self.root,
                capture_output=True,
                check=True,
                timeout=30,
            )
            self.assertEqual(json.loads(result.stdout), {"complete": True})
            mirror = self.root / "runner/sources/0.git"
            self.assertEqual(git_line(mirror, "rev-list", "HEAD", executable=executable), revision)
            self.assertEqual(
                git_line(mirror, "show", "HEAD:fixture", executable=executable), "pinned"
            )
            head = git_line(
                self.root,
                "-c",
                f"include.path={self.root / 'runner/gitconfig'}",
                "ls-remote",
                self.item["url"],
                "HEAD",
                executable=executable,
            )
            self.assertEqual(head, revision + "\tHEAD")

    def test_pack_with_parent_history_is_rejected_before_publication(self):
        with patch.object(guest.subprocess, "run", self.real_run):
            self.write_pack_fixture(contents="history")
            with self.assertRaisesRegex(RuntimeError, "Source pack preparation failed"):
                guest.prepare_sources(self.spec)
            self.assertFalse((self.root / "runner/gitconfig").exists())
            self.assertEqual(guest.prepare_sources(self.spec), {"pending": True})

    def test_pack_with_trailing_data_is_rejected_before_publication(self):
        with patch.object(guest.subprocess, "run", self.real_run):
            self.write_pack_fixture(suffix=b"extra data")
            with self.assertRaises((ValueError, RuntimeError)):
                guest.prepare_sources(self.spec)
            self.assertFalse((self.root / "runner/gitconfig").exists())

    def test_pack_missing_the_pinned_commit_tree_is_rejected_before_publication(self):
        with patch.object(guest.subprocess, "run", self.real_run):
            self.write_pack_fixture(contents="commit")
            with self.assertRaises(RuntimeError):
                guest.prepare_sources(self.spec)
            self.assertFalse((self.root / "runner/gitconfig").exists())

    def test_git_rewrites_same_path_on_two_hosts_to_their_own_pinned_packs(self):
        git = shutil.which("git")
        if git is None:
            self.skipTest("The source mirror fixture requires Git")
        self.spec["git"] = git
        urls = ("https://git.example.org/team/a.b", "https://localhost:8443/team/a.b")
        entries = []
        self.pack.unlink()
        with patch.object(guest.subprocess, "run", self.real_run):
            self.use_host_helper()
            for index, url in enumerate(urls):
                origin = self.root / f"origin-{index}"
                origin.mkdir()
                git_line(origin, "init", "--initial-branch=main", executable=git)
                git_line(
                    origin, "commit", "--allow-empty", "--no-gpg-sign", "-m", url, executable=git
                )
                pack = self.pack.with_name(f"{index}.pack")
                revision = git_line(origin, "rev-parse", "HEAD", executable=git)
                export_pack(origin, pack, revision, executable=git)
                entries.append(
                    {
                        "repository": url,
                        "url": url,
                        "pack": pack.name,
                        "revision": revision,
                        "sha256": hashlib.sha256(pack.read_bytes()).hexdigest(),
                    }
                )
            self.write_manifest(entries)
            self.assertEqual(guest.prepare_sources(self.spec), {"complete": True})
            configuration = self.root / "runner/gitconfig"
            sources = self.root / "runner/sources"
            expected = "[core]\nlongpaths = true\nautocrlf = false\n" + "".join(
                f'[url "{(sources / f"{index}.git").as_uri()}"]\n insteadOf = {url}\n'
                for index, url in enumerate(urls)
            )
            self.assertEqual(configuration.read_bytes(), expected.encode("utf-8"))
            for entry in entries:
                # The test helper allows only file transport. Git must use the generated rewrite.
                head = git_line(
                    self.root,
                    "-c",
                    f"include.path={configuration}",
                    "ls-remote",
                    entry["url"],
                    "HEAD",
                    executable=git,
                )
                self.assertEqual(head, entry["revision"] + "\tHEAD")

    def test_partial_setup_claim_never_executes_git_or_moves_sources(self):
        control = self.root / "runner/.source-setup"
        control.mkdir()
        self.assertEqual(guest.prepare_sources(self.spec), {"pending": True})
        self.native.assert_not_called()
        self.assertTrue((self.root / "workspace").exists())
        (control / "owner.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "ownership changed"):
            guest.prepare_sources(self.spec)
        self.native.assert_not_called()

    def test_pack_corruption_retains_partial_claim_without_retrying_restore(self):
        self.pack.with_name("1.pack").write_bytes(b"changed")
        self.write_manifest(
            [
                self.item,
                dict(
                    self.item,
                    pack="1.pack",
                    url="https://github.com/example/second.git",
                    repository="example/second",
                ),
            ]
        )
        with self.assertRaisesRegex(RuntimeError, "Source pack preparation failed"):
            guest.prepare_sources(self.spec)
        self.assertEqual(guest.prepare_sources(self.spec), {"pending": True})
        self.native.assert_called_once()
        self.assertFalse((self.root / "runner/gitconfig").exists())

    def test_invalid_helper_response_cannot_publish_git_configuration(self):
        self.native.side_effect = None
        self.native.return_value = Mock(returncode=0, stdout=b'{"urls": []}')
        with self.assertRaisesRegex(ValueError, "Invalid source pack helper response"):
            guest.prepare_sources(self.spec)
        self.assertFalse((self.root / "runner/gitconfig").exists())
        self.assertEqual(guest.prepare_sources(self.spec), {"pending": True})
        self.native.assert_called_once()

    def test_wrong_lease_and_revision_fail_before_completion(self):
        (self.root / "workspace/lease.json").write_text('{"lease":"foreign"}')
        with self.assertRaisesRegex(ValueError, "ownership or digest changed"):
            guest.prepare_sources(self.spec)
        self.native.assert_not_called()

    def test_helper_timeout_cannot_publish_git_configuration_or_retry_preparation(self):
        self.native.side_effect = subprocess.TimeoutExpired([str(self.helper)], 90)
        with self.assertRaises(subprocess.TimeoutExpired):
            guest.prepare_sources(self.spec)
        self.assertFalse((self.root / "runner/gitconfig").exists())
        self.assertFalse((self.root / "runner/.source-setup/complete.json").exists())
        self.assertEqual(guest.prepare_sources(self.spec), {"pending": True})
        self.native.assert_called_once()


class GuestRunnerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve() / "owned"
        self.directory.mkdir()
        (self.directory / "run.cmd").write_text("@echo fixture")
        source = runner_source().decode("utf-8")
        self.spec = {
            "directory": str(self.directory),
            "nonce": "owned-nonce",
            "sourceSHA256": hashlib.sha256(source.encode()).hexdigest(),
        }
        self.source = source

    def prepare(self):
        control = self.directory / ".runner-control"
        control.mkdir()
        (control / "owner.json").write_text(json.dumps(guest.owner(self.spec)))
        (control / "supervisor.py").write_text(self.source)
        return control

    def test_launch_is_exclusive_detached_and_jit_is_only_in_anonymous_pipe(self):
        child = Mock(stdin=Mock())
        with (
            patch.object(guest.subprocess, "DETACHED_PROCESS", 8, create=True),
            patch.object(guest.subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000, create=True),
            patch.object(guest.subprocess, "Popen", return_value=child) as launch,
        ):
            guest.launch(dict(self.spec, source=self.source, secret="ephemeral-jit"))
            self.assertEqual(launch.call_args.kwargs["creationflags"], 0x01000008)
            self.assertNotIn("ephemeral-jit", repr(launch.call_args))
            child.stdin.write.assert_called_once()
            self.assertEqual(
                json.loads(child.stdin.write.call_args.args[0])["secret"], "ephemeral-jit"
            )
            child.stdin.close.assert_called_once()
            before = {
                p: (p.read_bytes(), p.stat().st_mtime_ns)
                for p in self.directory.rglob("*")
                if p.is_file()
            }
            guest.launch(dict(self.spec, source=self.source, secret="ephemeral-jit"))
            self.assertEqual(before, {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in before})
            launch.assert_called_once()
        for path in self.directory.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"ephemeral-jit", path.read_bytes())

    def test_supervisor_records_child_exit_and_restores_power_without_logging_secret(self):
        control = self.prepare()
        child = Mock(pid=22)
        child.wait.return_value = 7
        kernel = Mock()
        inherited = {}
        literal = "$(not code)\n'user literal'"

        def create(*args, **kwargs):
            inherited.update(kwargs["env"])
            return child

        with (
            patch.object(guest.ctypes, "WinDLL", return_value=kernel, create=True),
            patch.object(guest.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True),
            patch.object(
                guest,
                "identity",
                side_effect=[{"pid": 21, "created": 1}, {"pid": 22, "created": 2}],
            ),
            patch.dict("os.environ", {"SystemRoot": r"C:\Windows", "GH_TOKEN": "inherited"}),
            patch.object(guest.subprocess, "Popen", side_effect=create) as launch,
        ):
            guest.supervise(
                dict(
                    self.spec,
                    secret="ephemeral-jit",
                    path=[r"C:\Python", r"C:\Git\cmd"],
                    environment={
                        "ACTION VALUE": literal,
                        "EMPTY": "",
                        "GH_TOKEN": None,
                        "PATH": r"D:\caller path",
                    },
                )
            )
        self.assertEqual(guest.read_json(control / "state.json")["returncode"], 7)
        self.assertNotIn("ephemeral-jit", (control / "state.json").read_text())
        self.assertNotIn("ephemeral-jit", repr(launch.call_args.args))
        self.assertNotIn("ACTIONS_RUNNER_INPUT_JITCONFIG", launch.call_args.kwargs["env"])
        self.assertEqual(inherited["ACTIONS_RUNNER_INPUT_JITCONFIG"], "ephemeral-jit")
        self.assertEqual(inherited["ACTION VALUE"], literal)
        self.assertEqual(inherited["EMPTY"], "")
        self.assertNotIn("GH_TOKEN", inherited)
        self.assertEqual(inherited["PATH"], r"C:\Python;C:\Git\cmd;D:\caller path")
        self.assertEqual(launch.call_args.kwargs["creationflags"], 0x08000000)
        self.assertEqual(kernel.SetThreadExecutionState.call_args_list[-1].args, (0x80000000,))

    def test_failed_native_start_is_recorded_and_never_repeated(self):
        control = self.prepare()
        with (
            patch.object(guest.ctypes, "WinDLL", return_value=Mock(), create=True),
            patch.object(guest.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True),
            patch.object(guest, "identity", return_value={"pid": 21, "created": 1}),
            patch.dict("os.environ", {"SystemRoot": r"C:\Windows"}),
            patch.object(
                guest.subprocess, "Popen", side_effect=OSError("private exception")
            ) as launch,
        ):
            with self.assertRaises(OSError):
                guest.supervise(dict(self.spec, secret="ephemeral-jit"))
        launch.assert_called_once()
        state = guest.read_json(control / "state.json")
        self.assertEqual(state["phase"], "failed")
        self.assertNotIn("private exception", json.dumps(state))

    def test_guest_status_rejects_reused_pid_owner_source_and_linked_records(self):
        control = self.prepare()
        state = dict(
            guest.owner(self.spec),
            phase="running",
            supervisor={"pid": 10, "created": 1},
            runner={"pid": 11, "created": 2},
        )
        guest.write_state(control, state)
        with patch.object(
            guest,
            "process_record",
            side_effect=lambda pid: {"pid": pid, "created": pid - 9, "alive": True},
        ):
            self.assertEqual(guest.status(self.spec), state)
        with patch.object(
            guest, "process_record", return_value={"pid": 10, "created": 999, "alive": True}
        ):
            with self.assertRaisesRegex(ValueError, "owner changed"):
                guest.status(self.spec)
        with patch.object(guest, "process_record", return_value=None):
            self.assertEqual(guest.status(self.spec)["phase"], "lost")
        with self.assertRaisesRegex(ValueError, "ownership changed"):
            guest.status(dict(self.spec, nonce="foreign"))
        (control / "supervisor.py").write_text("changed")
        with self.assertRaisesRegex(ValueError, "source changed"):
            guest.status(self.spec)
        (control / "supervisor.py").write_text(self.source)
        record = control / "owner.json"
        target = control / "other.json"
        record.rename(target)
        record.symlink_to(target)
        with self.assertRaises(ValueError):
            guest.status(self.spec)

    def test_main_failure_emits_no_traceback_or_jit(self):
        with (
            patch.object(
                guest.sys,
                "stdin",
                io.StringIO(json.dumps({"action": "unknown", "secret": "jit-private"})),
            ),
            patch.object(guest.sys, "argv", ["helper"]),
            patch.object(guest.sys, "stderr", io.StringIO()) as output,
        ):
            self.assertEqual(guest.main(), 1)
        self.assertNotIn("jit-private", output.getvalue())
        self.assertNotIn("Traceback", output.getvalue())

    def test_partial_secret_pipe_failure_keeps_exclusive_launch_claim(self):
        child = Mock(stdin=Mock())
        child.stdin.write.side_effect = BrokenPipeError()
        with (
            patch.object(guest.subprocess, "DETACHED_PROCESS", 8, create=True),
            patch.object(guest.subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000, create=True),
            patch.object(guest.subprocess, "Popen", return_value=child) as launch,
        ):
            with self.assertRaises(BrokenPipeError):
                guest.launch(dict(self.spec, source=self.source, secret="ephemeral-jit"))
            guest.launch(dict(self.spec, source=self.source, secret="ephemeral-jit"))
        launch.assert_called_once()

    def test_existing_partial_or_foreign_claim_never_writes_or_spawns(self):
        control = self.directory / ".runner-control"
        control.mkdir()
        for partial in (True, False):
            if not partial:
                (control / "owner.json").write_text('{"nonce":"foreign"}')
            before = list(control.iterdir())
            with patch.object(guest.subprocess, "Popen") as spawn:
                guest.launch(dict(self.spec, source=self.source, secret="ephemeral-jit"))
                spawn.assert_not_called()
            self.assertEqual(list(control.iterdir()), before)
            if partial:
                self.assertEqual(guest.status(self.spec)["phase"], "starting")
            else:
                with self.assertRaisesRegex(ValueError, "ownership changed"):
                    guest.status(self.spec)

    def test_win32_identity_uses_process_creation_time_and_live_handle(self):
        kernel = Mock()
        kernel.OpenProcess.return_value = 123
        kernel.WaitForSingleObject.return_value = 258

        def times(handle, created, exited, system, user):
            created.dwHighDateTime, created.dwLowDateTime = 1, 2
            return True

        kernel.GetProcessTimes.side_effect = times
        with patch.object(guest.ctypes, "WinDLL", return_value=kernel, create=True):
            self.assertEqual(
                guest.process_record(9), {"pid": 9, "created": (1 << 32) | 2, "alive": True}
            )
        kernel.CloseHandle.assert_called_once_with(123)

    def test_child_exit_publication_race_does_not_report_a_lost_supervisor(self):
        control = self.prepare()
        state = dict(
            guest.owner(self.spec),
            phase="running",
            supervisor={"pid": 10, "created": 1},
            runner={"pid": 11, "created": 2},
        )
        guest.write_state(control, state)
        with patch.object(
            guest,
            "process_record",
            side_effect=[
                {"pid": 10, "created": 1, "alive": True},
                {"pid": 11, "created": 2, "alive": False},
            ],
        ):
            self.assertEqual(guest.status(self.spec), state)
        state.update(phase="exited", returncode=7)
        guest.write_state(control, state)
        with patch.object(
            guest, "process_record", side_effect=AssertionError("historical PID reuse")
        ):
            self.assertEqual(guest.status(self.spec), state)

    def test_windows_read_sharing_collision_retries_only_same_state_publication(self):
        control = self.prepare()
        real_replace = guest.os.replace
        attempts = []

        def replace(source, destination):
            attempts.append((source, destination))
            if len(attempts) == 1:
                raise PermissionError("reader still open")
            return real_replace(source, destination)

        with (
            patch.object(guest.os, "replace", side_effect=replace),
            patch.object(guest.time, "sleep"),
        ):
            guest.write_state(control, dict(guest.owner(self.spec), phase="starting"))
        self.assertEqual(attempts[0], attempts[1])


if __name__ == "__main__":
    unittest.main()
