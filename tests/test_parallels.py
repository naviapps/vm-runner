import base64
import ctypes
import hashlib
import io
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import unittest
import zipfile
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tests._parallels_fixtures import (
    complete_source_upload_fixture,
    guest_inspection,
    prlctl_fixture,
    sealed_policy,
    windows_source_helper_fixture,
)
from tests._receipt_fixture import receipt_binary
from vm_runner import windows_input_desktop, windows_local_guest
from vm_runner.archive_tool import _ARCHIVE_PROTOCOL, _archive_tool
from vm_runner.local_windows import (
    SOURCE_CHUNK_BYTES,
    _source_guard,
    _ValidatedSource,
    _VerifiedGitSources,
)
from vm_runner.parallels import (
    SOURCE_PACK_HELPER,
    STOP_OBSERVATION_SECONDS,
    STOP_PROBE_SECONDS,
    WINDOWS_HELPER_DIRECTORY,
    WINDOWS_HELPER_PROTOCOL,
    Parallels,
    WindowsRunner,
    WindowsSourceHelperError,
    prepare_windows_source_helper,
    runner_source,
    validate_machine,
)
from vm_runner.state import process_identity
from vm_runner.workspace_source import TRANSFER_BYTES, _identity

WINDOWS_SOURCE_SETUP = "--setup-source-git-packs-windows-v1"
WINDOWS_SOURCE_UPLOAD = "--windows-source-upload-v2"


class InputDesktopTests(unittest.TestCase):
    def test_native_desktop_name_uses_a_bounded_buffer_and_closes_the_handle(self):
        user = Mock()
        desktop = 0x100000123
        user.OpenInputDesktop.return_value = desktop

        def read_name(handle, field, name, capacity, _length):
            self.assertEqual((handle, field), (desktop, 2))
            self.assertEqual(capacity, ctypes.sizeof(ctypes.c_wchar) * 256)
            name.value = "Winlogon"
            return True

        user.GetUserObjectInformationW.side_effect = read_name
        with patch.object(ctypes, "WinDLL", return_value=user, create=True) as load:
            self.assertEqual(windows_input_desktop.input_desktop(), "Winlogon")
            user.GetUserObjectInformationW.side_effect = None
            user.GetUserObjectInformationW.return_value = False
            with self.assertRaisesRegex(OSError, "Cannot inspect input desktop"):
                windows_input_desktop.input_desktop()
        self.assertEqual(load.call_count, 2)
        self.assertIs(user.OpenInputDesktop.restype, ctypes.c_void_p)
        self.assertEqual(user.CloseDesktop.call_count, 2)
        user.CloseDesktop.assert_called_with(desktop)

    def test_unavailable_desktop_never_reads_or_closes_a_null_handle(self):
        user = Mock()
        user.OpenInputDesktop.return_value = None
        with (
            patch.object(ctypes, "WinDLL", return_value=user, create=True),
            self.assertRaisesRegex(OSError, "locked or unavailable"),
        ):
            windows_input_desktop.input_desktop()
        user.GetUserObjectInformationW.assert_not_called()
        user.CloseDesktop.assert_not_called()


class ParallelsTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}))
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.profile = {
            "vm_id": "designated",
            "vm_name": "vm-runner-windows",
            "home": self.temporary.name,
            "baseline": "baseline",
            "python": r"C:\tools\python\python.exe",
            "git": r"C:\tools\git\cmd\git.exe",
            "runner_cache": r"C:\tools\runner-cache",
        }
        self.receipt = {"name": "vm-runner-job"}
        self.vm = Parallels(
            {"prlctl": "/usr/local/bin/prlctl"}, self.profile, self.receipt, Mock(), Mock()
        )
        self.details = {
            "ID": "designated",
            "Name": "vm-runner-windows",
            "Home": self.temporary.name,
            "State": "stopped",
        }
        self.vm.details = Mock(return_value=self.details)

    def test_running_machine_is_never_restored_or_claimed(self):
        self.details["State"] = "running"
        self.vm.run = Mock()
        with self.assertRaisesRegex(RuntimeError, "refusing a running machine"):
            self.vm.create()
        self.vm.run.assert_not_called()
        self.assertNotIn("vmIdentity", self.receipt)

    def test_machine_that_started_during_snapshot_lookup_is_not_claimed(self):
        self.vm.validate_policy = Mock()

        def list_snapshots(*arguments, **_):
            self.assertEqual(arguments, ("snapshot-list", "designated", "-j"))
            self.details["State"] = "running"
            return Mock(stdout=b'{"baseline":{"state":"poweroff"}}')

        self.vm.run = Mock(side_effect=list_snapshots)
        with self.assertRaisesRegex(RuntimeError, "refusing a running machine"):
            self.vm.create()
        self.vm.run.assert_called_once()
        self.assertNotIn("vmIdentity", self.receipt)

    def test_start_will_not_adopt_a_machine_started_after_preparation(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.details["State"] = "running"
        self.vm.run = Mock()
        with self.assertRaisesRegex(RuntimeError, "refusing a running machine"):
            self.vm.start()
        self.vm.run.assert_not_called()
        self.assertNotIn("vmProcess", self.receipt)

    def test_only_powered_off_baselines_can_be_claimed(self):
        self.vm.validate_policy = Mock()
        for snapshots in (b"", b"{}", b'{"baseline":{"state":"running"}}'):
            self.vm.run = Mock(return_value=Mock(stdout=snapshots))
            with self.assertRaisesRegex(RuntimeError, "powered-off snapshot"):
                self.vm.create()
            self.assertNotIn("vmIdentity", self.receipt)
            self.assertEqual(self.vm.run.call_count, 1)
        self.vm.run = Mock(return_value=Mock(stdout=b'{"baseline":{"state":"poweroff"}}'))
        self.vm.create()
        self.assertEqual(
            self.vm.run.call_args.args,
            ("snapshot-switch", "designated", "-i", "baseline", "--skip-resume"),
        )

    def test_hosted_runner_passes_explicit_paths_and_environment_as_data(self):
        tools = PureWindowsPath(r"C:\CI worker's tools")
        payload = "$(not a command)\n'still literal'"
        self.profile.update(
            python=str(tools / "python/python.exe"),
            git=str(tools / "git/cmd/git.exe"),
            work_root=r"C:\worker's jobs",
            path=[r"C:\extra/path"],
            environment={"custom Value": payload, "another": None},
        )
        self.vm.verify = Mock()
        _, lease = self.bind_windows_job()
        digest = "a" * 64
        self.vm.host["windows_source_helper_sha256"] = digest
        self.receipt["windowsHelper"] = {
            "lease": lease,
            "sha256": digest,
            "protocol": WINDOWS_HELPER_PROTOCOL,
        }
        job = PureWindowsPath(self.profile["work_root"]) / self.vm.name
        with patch("vm_runner.parallels.WindowsRunner") as runner:
            runner.return_value.inspect.side_effect = ["absent", "running"]
            self.vm.launch_runner(str(job), "fixture-jit", self.vm.log)
        flags = runner.return_value.request.call_args.kwargs
        self.assertEqual(runner.call_args.kwargs["native_helper"], (job, lease, digest))
        self.assertNotIn("source", flags)
        self.assertNotIn("setup", flags)
        self.assertEqual(
            flags["path"], [str(tools / "python"), str(tools / "git/cmd"), r"C:\extra\path"]
        )
        environment = flags["environment"]
        self.assertEqual(environment["CUSTOM VALUE"], payload)
        self.assertIsNone(environment["ANOTHER"])
        self.assertEqual(environment["VM_RUNNER_ARTIFACTS_DIR"], str(job / "artifacts"))
        self.assertEqual(
            environment["VM_RUNNER_SOURCE_MANIFEST"], str(job / "sources/manifest.json")
        )
        self.assertIsNone(environment["VM_RUNNER_PREPARED_MANIFEST_SHA256"])
        self.assertEqual(environment["GIT_CONFIG_GLOBAL"], str(job / "gitconfig"))
        self.assertIsNone(environment["GH_TOKEN"])
        self.assertIsNone(environment["GITHUB_TOKEN"])
        self.assertNotIn("VM_RUNNER_OWNED_VM", environment)
        self.assertNotIn("CARGO_HOME", environment)
        self.assertNotIn("fixture-jit", repr(environment))

    def test_profile_cannot_override_reserved_runner_environment(self):
        self.profile.update(
            vm_id="00000000-0000-4000-8000-000000000002",
            baseline="{00000000-0000-4000-8000-000000000003}",
            os_build=26300,
        )
        validate_machine(self.profile | {"environment": {"CARGO_HOME": r"C:\tools\cargo"}})
        for name in (
            "vm_runner_source_manifest",
            "Git_Config_Global",
            "GIT_CONFIG_COUNT",
            "GITHUB_TOKEN",
            "gh_token",
            "Actions_Runner_Input_JitConfig",
        ):
            with self.subTest(variable=name), self.assertRaisesRegex(ValueError, "reserved"):
                validate_machine(self.profile | {"environment": {name: "override"}})

    def test_cleanup_refuses_replaced_home_and_reused_process(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.vm.run = Mock()
        self.details["Name"] = "human-windows"
        with self.assertRaisesRegex(RuntimeError, "name or home changed"):
            self.vm.cleanup()
        self.details["Name"] = "vm-runner-windows"
        self.details["State"] = "running"
        self.receipt["vmProcess"] = {"pid": 1, "identity": "owned"}
        with patch("vm_runner.parallels.process_identity", return_value="reused"):
            with self.assertRaisesRegex(RuntimeError, "refusing to stop"):
                self.vm.cleanup()
        self.vm.run.assert_not_called()

    def test_cleanup_rechecks_identity_before_restoring_a_stopped_vm(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.vm.details.side_effect = [self.details, dict(self.details, Name="different VM")]
        self.vm.run = Mock()
        with self.assertRaisesRegex(RuntimeError, "name or home changed"):
            self.vm.cleanup()
        self.vm.run.assert_not_called()
        self.assertNotIn("restoredBaseline", self.receipt)

    def test_cleanup_waits_for_recorded_process_exit_even_if_machine_reports_stopped(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.receipt["vmProcess"] = {"pid": 111, "identity": "owned"}
        now = 0

        def advance(seconds):
            nonlocal now
            now += seconds

        def restore(*arguments, **_):
            self.assertEqual(arguments[0], "snapshot-switch")
            self.assertEqual(now, 1)

        self.vm.run = Mock(side_effect=restore)
        with (
            patch("vm_runner.parallels.time.monotonic", side_effect=lambda: now),
            patch("vm_runner.parallels.time.sleep", side_effect=advance),
            patch("vm_runner.parallels.process_identity", side_effect=["owned", None]) as inspect,
        ):
            self.vm.cleanup()
        self.assertEqual(inspect.call_count, 2)
        self.vm.run.assert_called_once()
        self.assertEqual(self.receipt["restoredBaseline"], "baseline")

    def test_acknowledged_restore_recovery_requires_the_same_stopped_vm_and_baseline(self):
        cases = {
            "recorded-baseline": "different baseline",
            "current-snapshot": "no longer the current snapshot",
            "changed-disk": "machine ownership changed",
            "running-vm": "refusing a running machine",
            "reused-pid": "process ownership changed",
        }
        for scenario, reason in cases.items():
            with self.subTest(scenario=scenario):
                self.details["State"] = "running" if scenario == "running-vm" else "stopped"
                self.receipt.update(
                    vmIdentity=self.vm.identity(),
                    vmProcess={"pid": 111, "identity": "owned"},
                    restoredBaseline="other" if scenario == "recorded-baseline" else "baseline",
                )
                if scenario == "changed-disk":
                    self.receipt["vmIdentity"]["inode"] += 1
                self.vm.run = Mock(
                    return_value=Mock(
                        stdout=json.dumps(
                            {
                                "baseline": {
                                    "state": "poweroff",
                                    "current": scenario != "current-snapshot",
                                }
                            }
                        )
                    )
                )
                with (
                    patch(
                        "vm_runner.parallels.process_identity",
                        return_value="other" if scenario == "reused-pid" else None,
                    ),
                    self.assertRaisesRegex(RuntimeError, reason),
                ):
                    self.vm.cleanup()
                self.assertTrue(
                    all(call.args[0] == "snapshot-list" for call in self.vm.run.call_args_list)
                )

    def test_cleanup_reports_failed_restore_checkpoint(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.vm.run = Mock()
        self.vm.save.side_effect = OSError("receipt could not be written")
        with self.assertRaisesRegex(OSError, "receipt could not be written"):
            self.vm.cleanup()
        self.assertEqual(self.vm.run.call_args.args[0], "snapshot-switch")
        self.vm.save.assert_called_once()

    def test_stop_timeout_observation_refuses_late_changed_or_cancelled_checks(self):
        cases = (
            ("late-status", TimeoutError, "Could not observe"),
            ("late-process", TimeoutError, "Could not observe"),
            ("reused-pid", RuntimeError, "process ownership changed"),
            ("changed-home", RuntimeError, "name or home changed"),
            ("changed-inode", RuntimeError, "machine ownership changed"),
            ("cancelled", InterruptedError, "interrupted"),
        )
        for scenario, error, reason in cases:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temporary:
                self.receipt.pop("windowsStopAttempt", None)
                home = Path(temporary) / "vm"
                home.mkdir()
                self.profile["home"] = str(home)
                details = dict(self.details, Home=str(home), State="running")
                self.vm.details = Mock(return_value=details)
                self.receipt["vmIdentity"] = self.vm.identity()
                self.receipt["vmProcess"] = {"pid": 111, "identity": "owned"}
                expired = subprocess.TimeoutExpired(["stop"], 120)
                self.vm.run = Mock(side_effect=expired)
                now = 10

                def inspect(*, timeout=None):
                    nonlocal now
                    if timeout is None:
                        return details
                    self.assertEqual(timeout, STOP_PROBE_SECONDS)
                    if scenario == "late-status":
                        now += STOP_OBSERVATION_SECONDS
                    if scenario == "cancelled":
                        raise InterruptedError("interrupted")
                    if scenario == "changed-home":
                        return dict(details, State="stopped", Home=temporary)
                    if scenario == "changed-inode":
                        home.rename(home.with_name("old-vm"))
                        home.mkdir()
                    return dict(details, State="stopped")

                def process_identity(pid, *, require_observation=False, timeout=None):
                    nonlocal now
                    self.assertEqual(pid, 111)
                    if not require_observation:
                        return "owned"
                    self.assertEqual(timeout, STOP_PROBE_SECONDS)
                    if scenario == "late-process":
                        now += STOP_OBSERVATION_SECONDS
                    return "different process" if scenario == "reused-pid" else None

                self.vm.details.side_effect = inspect
                with (
                    patch("vm_runner.parallels.time.monotonic", side_effect=lambda: now),
                    patch("vm_runner.parallels.process_identity", side_effect=process_identity),
                    self.assertRaisesRegex(error, reason),
                ):
                    self.vm.cleanup()
                self.vm.run.assert_called_once()
                self.assertEqual(self.vm.run.call_args.args, ("stop", "designated", "--kill"))
                self.assertEqual(
                    self.receipt["windowsStopAttempt"],
                    {"outcome": "timeout", "timeoutSeconds": 120},
                )
                self.assertNotIn("restoredBaseline", self.receipt)
                self.assertNotIn("windowsStopTimeoutRecovered", self.receipt)

    def test_stop_observation_retries_bounded_reads_and_requires_process_exit(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.receipt["vmProcess"] = {"pid": 111, "identity": "owned"}
        self.details["State"] = "running"
        now = 0
        reads = 0
        saves = []

        def advance(seconds):
            nonlocal now
            now += seconds

        def stop_or_restore(*arguments, **options):
            if arguments[0] == "stop":
                self.assertEqual(saves, [{"outcome": "intent"}])
                raise subprocess.TimeoutExpired(arguments, 120)
            self.assertEqual(arguments[0], "snapshot-switch")
            self.assertEqual(now, 150)

        def inspect(*, timeout=None):
            nonlocal reads
            if timeout is None:
                return self.details
            reads += 1
            self.assertEqual(timeout, STOP_PROBE_SECONDS)
            if reads == 1:
                advance(timeout)
                raise subprocess.TimeoutExpired(["read-only list"], timeout)
            self.details["State"] = "stopped" if now >= 135 else "stopping"
            return self.details

        def process_identity(pid, *, require_observation=False, timeout=None):
            self.assertEqual(pid, 111)
            if not require_observation:
                return "owned"
            self.assertEqual(timeout, STOP_PROBE_SECONDS)
            if reads == 2:
                advance(timeout)
                raise subprocess.TimeoutExpired(["read-only ps"], timeout)
            return "owned" if now < 150 else None

        self.vm.details.side_effect = inspect
        self.vm.run = Mock(side_effect=stop_or_restore)
        self.vm.save = Mock(
            side_effect=lambda: saves.append(dict(self.receipt["windowsStopAttempt"]))
        )
        with (
            patch("vm_runner.parallels.time.monotonic", side_effect=lambda: now),
            patch("vm_runner.parallels.time.sleep", side_effect=advance),
            patch("vm_runner.parallels.process_identity", side_effect=process_identity),
        ):
            self.vm.cleanup()
        self.assertEqual(
            [call.args[0] for call in self.vm.run.call_args_list], ["stop", "snapshot-switch"]
        )
        self.assertEqual(saves[-1], {"outcome": "timeout", "timeoutSeconds": 120})
        self.assertEqual(self.receipt["restoredBaseline"], "baseline")
        self.assertTrue(self.receipt["windowsStopTimeoutRecovered"])

    def test_cleanup_waits_for_existing_stop_without_submitting_another(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.receipt["vmProcess"] = {"pid": 111, "identity": "owned"}
        for outcome in (None, "intent", "timeout"):
            with self.subTest(outcome=outcome):
                self.receipt.pop("restoredBaseline", None)
                self.details["State"] = "stopping" if outcome is None else "running"
                if outcome is not None:
                    self.receipt["windowsStopAttempt"] = {"outcome": outcome}
                now = 0

                def advance(seconds):
                    nonlocal now
                    now += seconds
                    self.details["State"] = "stopped"

                def process_identity(_, *, require_observation=False, timeout=None):
                    self.assertTrue(require_observation)
                    return "owned" if now == 0 else None

                self.vm.run = Mock()
                with (
                    patch("vm_runner.parallels.time.monotonic", side_effect=lambda: now),
                    patch("vm_runner.parallels.time.sleep", side_effect=advance),
                    patch("vm_runner.parallels.process_identity", side_effect=process_identity),
                ):
                    self.vm.cleanup()
                self.vm.run.assert_called_once()
                self.assertEqual(
                    self.vm.run.call_args.args,
                    ("snapshot-switch", "designated", "-i", "baseline", "--skip-resume"),
                )
                self.assertNotIn("windowsStopTimeoutRecovered", self.receipt)

    def test_nonzero_and_cancelled_stop_never_enter_the_observation_window(self):
        self.details["State"] = "running"
        self.receipt["vmIdentity"] = self.vm.identity()
        self.receipt["vmProcess"] = {"pid": 111, "identity": "owned"}
        errors = (
            (subprocess.CalledProcessError(1, ["stop"]), {"outcome": "exit", "exitStatus": 1}),
            (KeyboardInterrupt(), {"outcome": "interrupted"}),
            (InterruptedError(), {"outcome": "interrupted"}),
            (PermissionError(), {"outcome": "os-error"}),
        )
        for error, expected in errors:
            with self.subTest(error=type(error).__name__):
                self.receipt.pop("windowsStopAttempt", None)
                self.vm.run = Mock(side_effect=error)
                self.vm.details.reset_mock()
                with (
                    patch("vm_runner.parallels.process_identity", return_value="owned"),
                    self.assertRaises(type(error)) as caught,
                ):
                    self.vm.cleanup()
                self.assertIs(caught.exception, error)
                self.assertEqual(self.vm.details.call_count, 2)
                self.vm.run.assert_called_once()
                self.assertEqual(self.receipt["windowsStopAttempt"], expected)
                self.assertNotIn("restoredBaseline", self.receipt)

    def test_cleanup_restores_once_without_creating_snapshot_chains(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.vm.run = Mock(
            return_value=Mock(stdout=b'{"baseline":{"state":"poweroff","current":true}}')
        )
        self.vm.cleanup()
        self.profile["build_evidence"] = {
            "receipt": str(Path(self.temporary.name) / "missing" / "lease.json"),
            "sha256": "a" * 64,
            "target": "x86_64-pc-windows-msvc",
        }
        self.vm.cleanup()
        self.assertEqual(self.receipt["restoredBaseline"], "baseline")
        self.assertEqual(
            [command.args for command in self.vm.run.call_args_list],
            [
                ("snapshot-switch", "designated", "-i", "baseline", "--skip-resume"),
                ("snapshot-list", "designated", "-j"),
            ],
        )

    def test_long_script_and_secret_use_stdin_without_command_arguments(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        script = "Write-Output 'trusted';" * 1000
        payload = b"one-job-secret\n"
        program, _, journal, contents = prlctl_fixture(self.temporary.name, self.details)
        self.vm.host["prlctl"] = str(program)
        self.vm.powershell(script, input=payload)
        probe, command = [json.loads(line) for line in journal.read_text().splitlines()]
        self.assertEqual(probe, ["list", "-i", "-j", "designated"])
        self.assertEqual(command[:3], ["exec", "designated", "--current-user"])
        self.assertLess(len(" ".join(command)), 2048)
        self.assertNotIn("one-job-secret", " ".join(command))
        frame, data = contents.read_bytes().split(b"\n", 1)
        self.assertEqual(base64.b64decode(frame), script.encode())
        self.assertEqual(data, payload)

    def test_runner_rpc_deadline_includes_vm_identity_inspection(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        program, configuration, journal, contents = prlctl_fixture(
            self.temporary.name, self.details
        )
        self.vm.host["prlctl"] = str(program)
        self.vm.powershell("'status'", timeout=10, deadline=time.monotonic() + 10)
        self.assertTrue(contents.exists())
        contents.unlink()
        journal.unlink()
        configuration.write_text(json.dumps({"details": self.details, "list_delay": 2}))
        with self.assertRaises(subprocess.TimeoutExpired):
            self.vm.powershell("'status'", timeout=10, deadline=time.monotonic() + 0.5)
        self.assertFalse(contents.exists())
        self.assertEqual(
            [json.loads(line)[0] for line in journal.read_text().splitlines()], ["list"]
        )

    def test_native_rpc_preserves_transport_exit_and_partial_timeout_diagnostics(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        program, configuration, _, _ = prlctl_fixture(self.temporary.name, self.details)
        self.vm.host["prlctl"] = str(program)
        response = {
            "details": self.details,
            "stdout": "fixture output",
            "stderr": "fixture diagnostic",
        }
        configuration.write_text(json.dumps(response | {"exit": 255}))
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.vm.powershell("'status'", capture_output=True)
        self.assertEqual(error.exception.returncode, 255)
        self.assertEqual(error.exception.stdout, b"fixture output")
        self.assertEqual(error.exception.stderr, b"fixture diagnostic")
        configuration.write_text(json.dumps(response | {"exec_delay": 5}))
        with self.assertRaises(subprocess.TimeoutExpired) as error:
            self.vm.powershell("'status'", capture_output=True, timeout=0.5)
        self.assertEqual(error.exception.stdout, b"fixture output")
        self.assertEqual(error.exception.stderr, b"fixture diagnostic")

    def test_local_rpc_deadline_includes_vm_and_process_identity_inspection(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.receipt["vmProcess"] = {"pid": os.getpid(), "identity": process_identity(os.getpid())}
        program, _, journal, contents = prlctl_fixture(
            self.temporary.name, dict(self.details, State="running")
        )
        self.vm.host["prlctl"] = str(program)
        self.vm.powershell(
            "'status'", require_running=True, timeout=10, deadline=time.monotonic() + 10
        )
        self.assertTrue(contents.exists())
        contents.unlink()
        self.receipt["vmProcess"]["identity"] = "foreign"
        with self.assertRaisesRegex(RuntimeError, "process ownership changed"):
            self.vm.powershell(
                "'status'", require_running=True, timeout=10, deadline=time.monotonic() + 10
            )
        self.assertFalse(contents.exists())
        self.assertEqual(
            [json.loads(line)[0] for line in journal.read_text().splitlines()],
            ["list", "exec", "list"],
        )

    def test_guest_sharing_and_secure_boot_must_remain_sealed(self):
        details = sealed_policy()
        Parallels.validate_policy(details)
        details["USB and Bluetooth"]["Automatic sharing gamepads"] = "on"
        with self.assertRaisesRegex(RuntimeError, "sharing policy"):
            Parallels.validate_policy(details)
        details["USB and Bluetooth"]["Automatic sharing gamepads"] = "off"
        details["EFI Secure boot"] = "off"
        with self.assertRaisesRegex(RuntimeError, "TPM/Secure Boot"):
            Parallels.validate_policy(details)

    def publication_fixture(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.vm.validate_policy = Mock()
        self.vm.is_running = Mock(return_value=True)
        self.vm.info = Mock(return_value={"workspaceEntries": 0, "workEntries": 0})
        baseline = (
            "{" + "a" * 8 + "-" + "a" * 4 + "-" + "a" * 4 + "-" + "a" * 4 + "-" + "a" * 12 + "}"
        )
        self.vm.run = Mock(
            side_effect=[
                Mock(),
                Mock(stdout="{}"),
                Mock(),
                Mock(stdout=json.dumps({baseline: {"name": "prepared", "state": "poweroff"}})),
            ]
        )
        return baseline

    def test_baseline_publication_checks_guest_and_policy_before_and_after_stopping(self):
        baseline = self.publication_fixture()
        running = dict(self.details, State="running")
        stopped = dict(self.details)
        self.vm.details.side_effect = [running, stopped, stopped]
        self.assertEqual(self.vm.publish_baseline("prepared", "Public tools only"), baseline)
        self.vm.info.assert_called_once()
        self.vm.is_running.assert_called_once()
        self.assertEqual(
            [check.args for check in self.vm.validate_policy.call_args_list],
            [(running,), (stopped,), (stopped,)],
        )
        self.assertEqual(self.receipt["publishedBaseline"], baseline)
        self.assertEqual(self.profile["baseline"], "baseline")

    def test_unknown_snapshot_outcome_records_one_attempt_without_publishing_a_baseline(self):
        self.publication_fixture()
        self.vm.run.side_effect = [
            Mock(),
            Mock(stdout="{}"),
            subprocess.TimeoutExpired("snapshot", 600),
        ]
        with self.assertRaises(subprocess.TimeoutExpired):
            self.vm.publish_baseline("prepared", "Public tools only")
        self.assertEqual(self.receipt["baselinePublicationAttempted"], "prepared")
        self.assertNotIn("publishedBaseline", self.receipt)
        self.assertEqual(sum(c.args[0] == "snapshot" for c in self.vm.run.call_args_list), 1)

    def test_dirty_guest_or_changed_isolation_never_seals_a_baseline(self):
        for boundary in ("guest", "policy"):
            self.publication_fixture()
            if boundary == "guest":
                self.vm.info.side_effect = RuntimeError("Work roots contain source")
            else:
                self.vm.validate_policy.side_effect = RuntimeError("Sharing changed")
            with self.assertRaises(RuntimeError):
                self.vm.publish_baseline("prepared", "Public tools only")
            self.vm.run.assert_not_called()
            self.vm.info.side_effect = None

    def runner_archive(self):
        self.profile.update(work_root="C:\\work", workspace_root="C:\\w", tools_root="C:\\tools")
        archive = Path(self.temporary.name) / "runner.zip"
        with zipfile.ZipFile(archive, "w") as fixture:
            fixture.writestr("run.cmd", "@echo owned runner fixture")
        return archive, hashlib.sha256(archive.read_bytes()).hexdigest()

    def bind_windows_job(self):
        lease = "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa"
        self.vm.name = self.receipt["name"] = f"vm-runner-{lease}"
        directory = str(PureWindowsPath(self.profile["work_root"]) / self.vm.name)
        return directory, lease

    def source_archive(self, *, size=2 * 1024 * 1024 + 100, install_helper=True, extra_pack=False):
        self.runner_archive()
        self.vm.verify = Mock()
        self.vm.is_running = Mock(return_value=True)
        root = Path(self.temporary.name).resolve() / "guest"
        self.guest_path = lambda value: root.joinpath(*PureWindowsPath(value).parts[1:])
        self.runner_directory, lease = self.bind_windows_job()
        self.guest_path(self.runner_directory).mkdir(parents=True)
        packs = [("example/private", "a" * 40, os.urandom(size))]
        if extra_pack:
            packs.append(("example/another", "b" * 40, b"another test pack"))
        entries = [
            {
                "repository": repository,
                "pack": f"{index}.pack",
                "revision": revision,
                "url": f"https://github.com/{repository}.git",
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            for index, (repository, revision, data) in enumerate(packs)
        ]
        manifest = json.dumps(entries).encode("utf-8")
        self.manifest_digest = hashlib.sha256(manifest).hexdigest()
        archive = Path(self.temporary.name) / "sources.zip"
        with zipfile.ZipFile(archive, "w") as packed:
            packed.writestr("manifest.json", manifest)
            for entry, (_, _, data) in zip(entries, packs, strict=True):
                packed.writestr(entry["pack"], data)
        self.source_calls = []
        self.drop_chunk, self.drop_setup, self.drop_setup_before = False, False, False
        self.setup_pending = False
        self.helper_protocol = f"{WINDOWS_HELPER_PROTOCOL}\r\n".encode()
        helper_path = Path(self.temporary.name) / SOURCE_PACK_HELPER
        self.vm.host.update(windows_source_helper_fixture(helper_path))
        self.helper = prepare_windows_source_helper(self.vm.host)
        self.guest_helper = None
        helper_path.write_bytes(b"different host executable after preflight")
        helper_directory = self.guest_path(self.runner_directory) / WINDOWS_HELPER_DIRECTORY
        lease_record = helper_directory / "lease.json"

        def transport(script, **options):
            if "input" not in options:  # Private ACL setup, no command payload.
                if "--source-pack-protocol" in script:
                    self.assertNotIn("CreateNew", script)
                    if not helper_directory.exists() and helper_directory.parent.is_dir():
                        return Mock(stdout=b"absent\r\n")
                    if (
                        lease_record.is_file()
                        and lease_record.read_text() == json.dumps({"lease": lease})
                        and self.guest_helper
                        and self.guest_helper.read_bytes() == self.helper.program
                    ):
                        return Mock(stdout=self.helper_protocol)
                    raise subprocess.CalledProcessError(1, ["helper-inspect"])
                return Mock(stdout=b"")
            if "Windows helper requires an unused private job path" in script:
                self.source_calls.append(("source-helper", {}, options))
                self.assertIn("icacls.exe", script)
                self.assertIn("Get-FileHash", script)
                self.assertIn("--source-pack-protocol", script)
                self.assertIn(self.helper.sha256, script)
                helper_directory.mkdir()
                lease_record.write_text(json.dumps({"lease": lease}))
                self.guest_helper = helper_directory / SOURCE_PACK_HELPER
                payload = base64.b64decode(options["input"], validate=True)
                self.assertEqual(payload, self.helper.program)
                self.guest_helper.write_bytes(payload)
                return Mock(stdout=self.helper_protocol)
            value = json.loads(options["input"])
            if WINDOWS_SOURCE_SETUP in script:
                self.source_calls.append(("setup", value, options))
                self.assertEqual(self.receipt["windowsHelper"]["protocol"], WINDOWS_HELPER_PROTOCOL)
                self.assertIn("Get-FileHash -InputStream $f", script)
                self.assertIn(self.helper.sha256, script)
                self.assertIn(lease, script)
                self.assertIn(f"$data | & $p '{WINDOWS_SOURCE_SETUP}'", script)
                self.assertIn("exit $LASTEXITCODE", script)
                transfer = self.receipt["sourceTransfer"]
                extracted = next(
                    data for action, data, _ in self.source_calls if action == "extract"
                )
                self.assertEqual(
                    value,
                    {
                        "directory": self.runner_directory,
                        "work": extracted["work"],
                        "workspace": extracted["workspace"],
                        "lease": transfer["lease"],
                        "sha256": transfer["sourceArchive"]["sha256"],
                        "bytes": transfer["sourceArchive"]["bytes"],
                        "manifestSHA256": self.manifest_digest,
                        "git": self.profile["git"],
                        "helperLease": lease,
                        "sourceHelperSHA256": self.helper.sha256,
                    },
                )
                if self.drop_setup_before:
                    self.drop_setup_before = False
                    raise subprocess.CalledProcessError(255, ["dropped-source-setup"])
                if self.setup_pending:
                    return Mock(stdout=b'{"pending":true}')
                if self.drop_setup:
                    self.drop_setup = False
                    raise subprocess.CalledProcessError(255, ["lost-source-setup-ack"])
                return Mock(stdout=b'{"complete":true}')
            action = value["action"]
            self.source_calls.append((action, value.copy(), options))
            if action in ("chunk", "extract"):
                self.assertNotEqual(value["lease"], lease)
                self.assertNotIn("helper", value)
                helper = PureWindowsPath(self.runner_directory) / WINDOWS_HELPER_DIRECTORY
                self.assertIn(f"$p='{helper / SOURCE_PACK_HELPER}'", script)
                self.assertIn("Get-FileHash -InputStream $f", script)
                self.assertIn(self.helper.sha256, script)
                self.assertIn(lease, script)
                self.assertIn(f"$data | & $p '{WINDOWS_SOURCE_UPLOAD}'", script)
                self.assertIn("exit $LASTEXITCODE", script)
            for key in ("directory", "work", "workspace", "archive"):
                if key in value:
                    value[key] = str(self.guest_path(value[key]))
            if action == "initialize":
                windows_local_guest.initialize(value)
                return Mock(stdout=b"")
            if action == "source-owned":
                windows_local_guest.source_owned(value)
                return Mock(stdout=b"")
            if action == "chunk":
                data = base64.b64decode(value["data"], validate=True)
                self.assertEqual(hashlib.sha256(data).hexdigest(), value["sha256"])
                with (Path(value["work"]) / "payload.zip").open("r+b") as output:
                    output.seek(value["offset"])
                    output.write(data)
                if self.drop_chunk:
                    self.drop_chunk = False
                    raise subprocess.CalledProcessError(255, ["lost-chunk-ack"])
                return Mock(stdout=b"")
            if action == "extract":
                complete_source_upload_fixture(value)
                return Mock(stdout=b"")
            self.fail(f"Unexpected guest action {action}")

        self.vm.powershell = Mock(side_effect=transport)
        if install_helper:
            self.vm.install_windows_helper(self.runner_directory, self.helper)
            self.vm.powershell.reset_mock()
            self.vm.save.reset_mock()
        return archive, hashlib.sha256(archive.read_bytes()).hexdigest()

    def install_sources(self, directory, archive, digest, log):
        data = archive.read_bytes()
        with tempfile.TemporaryFile(buffering=0) as stream:
            stream.write(data)
            source = _VerifiedGitSources.detached(
                stream,
                len(data),
                hashlib.sha256(data).hexdigest(),
                _identity(os.fstat(stream.fileno())),
                self.manifest_digest,
                companion=_archive_tool(),
            )
            self.vm.install_sources(
                directory, archive, digest, log, source_helper=self.helper, verified_archive=source
            )

    def test_source_helper_must_have_the_reviewed_digest_and_native_pe_header(self):
        executable = Path(self.temporary.name) / SOURCE_PACK_HELPER
        host = windows_source_helper_fixture(executable)
        path = executable.with_suffix(".link")
        path.symlink_to(executable)
        with self.assertRaisesRegex(ValueError, "Cannot open the reviewed"):
            prepare_windows_source_helper(dict(host, windows_source_helper=str(path)))
        valid = executable.read_bytes()
        executable.write_bytes(valid[:-1] + b"!")
        with self.assertRaisesRegex(ValueError, "checksum differs"):
            prepare_windows_source_helper(host)
        for options in ({"machine": 0x8664}, {"flags": 0x2002}):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "ARM64 PE32\\+"):
                prepare_windows_source_helper(windows_source_helper_fixture(executable, **options))

        for header in (valid[:63], valid[:-1], valid[:60] + b"\xff" * 4 + valid[64:]):
            executable.write_bytes(header)
            current = dict(host, windows_source_helper_sha256=hashlib.sha256(header).hexdigest())
            with (
                self.subTest(size=len(header)),
                self.assertRaisesRegex(
                    ValueError, "bounded, regular Windows source helper|ARM64 PE32\\+"
                ),
            ):
                prepare_windows_source_helper(current)

    def test_source_helper_rejects_the_previous_host_archive_protocol(self):
        root = Path(self.temporary.name)
        host = windows_source_helper_fixture(root / SOURCE_PACK_HELPER)
        old_helper = root / "old-vm-runner-receipt"
        old_helper.write_text("#!/bin/sh\nprintf '37\\n'\n")
        old_helper.chmod(0o700)
        with (
            patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(old_helper)),
            self.assertRaisesRegex(WindowsSourceHelperError, "incompatible archive protocol"),
        ):
            prepare_windows_source_helper(host)

    def test_sources_use_existing_chunk_upload_and_recover_lost_chunk_and_setup_ack(self):
        chunk_bytes = SOURCE_CHUNK_BYTES
        archive, digest = self.source_archive(size=2 * chunk_bytes + 100, extra_pack=True)
        self.drop_chunk, self.drop_setup = True, True
        with patch("vm_runner.local_windows.time.sleep"):
            self.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        transfer = self.receipt["sourceTransfer"]
        self.assertNotEqual(transfer["name"], self.receipt["name"])
        self.assertTrue(transfer["sourceArchive"]["complete"])
        self.assertEqual(transfer["sourceArchive"]["sha256"], digest)
        self.assertEqual(
            transfer["sourceArchive"]["transportRetries"], [{"offset": 0, "attempt": 1}]
        )
        self.assertEqual(transfer["setupTransportRetries"], 1)
        self.assertTrue(transfer["setupComplete"])
        self.assertEqual(self.receipt["windowsHelper"]["protocol"], WINDOWS_HELPER_PROTOCOL)
        self.assertEqual(self.receipt["windowsHelper"]["sha256"], self.helper.sha256)
        actions = [call[0] for call in self.source_calls]
        self.assertEqual(actions.count("initialize"), 1)
        self.assertEqual(actions.count("extract"), 1)
        self.assertEqual(actions.count("source-helper"), 1)
        self.assertEqual(actions.count("setup"), 2)
        self.assertLess(actions.index("source-helper"), actions.index("initialize"))
        setup = [value for action, value, _ in self.source_calls if action == "setup"]
        self.assertEqual(setup[0], setup[1])
        chunks = [call[1] for call in self.source_calls if call[0] == "chunk"]
        self.assertEqual(
            [chunk["offset"] for chunk in chunks], [0, 0, chunk_bytes, 2 * chunk_bytes]
        )
        self.assertEqual(chunks[0]["data"], chunks[1]["data"])
        self.assertTrue(
            all(len(base64.b64decode(chunk["data"])) <= chunk_bytes for chunk in chunks)
        )
        self.assertNotIn("guestRunner", self.receipt)
        self.assertFalse(any(action == "execute" for action in actions))
        self.assertFalse(any(key in self.receipt for key in ("registrationAttempted", "runnerID")))

    def test_source_helper_transfer_failure_does_not_start_source_setup(self):
        self.source_archive(install_helper=False)
        transport = self.vm.powershell.side_effect

        def fail(script, **options):
            if "Windows helper requires an unused private job path" in script:
                raise subprocess.CalledProcessError(1, ["helper-transfer"])
            return transport(script, **options)

        self.vm.powershell.side_effect = fail
        with self.assertRaises(subprocess.CalledProcessError):
            self.vm.install_windows_helper(self.runner_directory, self.helper)
        self.vm.powershell.assert_called_once()
        self.assertFalse(any(action == "setup" for action, _, _ in self.source_calls))
        self.assertNotIn("sourceTransfer", self.receipt)
        self.assertNotIn("protocol", self.receipt["windowsHelper"])

    def test_source_helper_lost_ack_is_inspected_without_replaying_the_executable_upload(self):
        archive, digest = self.source_archive(install_helper=False)
        transport = self.vm.powershell.side_effect
        helper_sends = 0

        def drop_ack(script, **options):
            nonlocal helper_sends
            if "--source-pack-protocol" in script:
                self.assertTrue(options["require_running"])
            result = transport(script, **options)
            if "Windows helper requires an unused private job path" in script:
                helper_sends += 1
                raise subprocess.CalledProcessError(255, ["lost-helper-ack"])
            return result

        self.vm.powershell.side_effect = drop_ack
        self.vm.install_windows_helper(self.runner_directory, self.helper)
        self.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertEqual(helper_sends, 1)
        transfer = self.receipt["sourceTransfer"]
        self.assertTrue(self.receipt["windowsHelperAcknowledgmentRecovered"])
        self.assertTrue(transfer["setupComplete"])
        self.assertEqual(self.receipt["windowsHelper"]["protocol"], WINDOWS_HELPER_PROTOCOL)
        self.assertEqual(self.receipt["windowsHelper"]["sha256"], self.helper.sha256)

    def test_source_helper_replays_once_after_inspecting_an_absent_directory(self):
        self.source_archive(install_helper=False)
        transport = self.vm.powershell.side_effect

        def lose_first_upload(script, **options):
            if self.vm.powershell.call_count == 1:
                raise subprocess.CalledProcessError(255, ["helper-not-delivered"])
            return transport(script, **options)

        self.vm.powershell.side_effect = lose_first_upload
        with patch("vm_runner.parallels.time.monotonic", return_value=10):
            self.vm.install_windows_helper(self.runner_directory, self.helper, deadline=130)
        upload, inspection, replay = self.vm.powershell.call_args_list
        self.assertEqual(upload, replay)
        self.assertNotIn("input", inspection.kwargs)
        self.assertTrue(
            all(call.kwargs["require_running"] for call in (upload, inspection, replay))
        )
        self.assertTrue(
            all(call.kwargs["deadline"] == 130 for call in (upload, inspection, replay))
        )
        self.assertIn(
            f"if(-not(Test-RunnerPath '{self.runner_directory}\\{WINDOWS_HELPER_DIRECTORY}' $true)){{"
            f"if(-not(Test-RunnerPath '{self.runner_directory}' $true))"
            "{throw 'Windows helper job path missing'};'absent';return};",
            inspection.args[0],
        )
        self.assertIn("ReadToEnd() -cne $owner", inspection.args[0])
        self.assertIn(self.helper.sha256, inspection.args[0])
        self.assertNotIn("windowsHelperAcknowledgmentRecovered", self.receipt)
        self.assertEqual(self.receipt["windowsHelper"]["protocol"], WINDOWS_HELPER_PROTOCOL)

    def test_source_helper_partial_directory_prevents_an_upload_replay(self):
        self.source_archive(install_helper=False)
        transport = self.vm.powershell.side_effect
        partial = self.guest_path(self.runner_directory) / WINDOWS_HELPER_DIRECTORY

        def lose_upload_after_directory_claim(script, **options):
            if "input" in options:
                partial.mkdir()
                raise subprocess.CalledProcessError(255, ["helper-reply-lost"])
            return transport(script, **options)

        self.vm.powershell.side_effect = lose_upload_after_directory_claim
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.vm.install_windows_helper(self.runner_directory, self.helper)
        self.assertEqual(error.exception.returncode, 1)
        self.assertEqual(self.vm.powershell.call_count, 2)
        self.assertEqual(list(partial.iterdir()), [])
        self.assertNotIn("protocol", self.receipt["windowsHelper"])

    def test_source_helper_retry_budget_is_one_even_when_both_uploads_are_absent(self):
        self.source_archive(install_helper=False)
        transport = self.vm.powershell.side_effect

        def lose_upload(script, **options):
            if "input" in options:
                raise subprocess.CalledProcessError(255, ["helper-not-delivered"])
            return transport(script, **options)

        self.vm.powershell.side_effect = lose_upload
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.vm.install_windows_helper(self.runner_directory, self.helper)
        self.assertEqual(error.exception.returncode, 255)
        upload, inspection, replay, final_inspection = self.vm.powershell.call_args_list
        self.assertEqual(upload, replay)
        self.assertEqual(inspection, final_inspection)
        self.assertNotIn("protocol", self.receipt["windowsHelper"])

    def test_source_helper_timeout_consuming_deadline_prevents_an_upload_replay(self):
        self.source_archive(install_helper=False)

        with patch("vm_runner.parallels.time.monotonic", return_value=10) as clock:

            def time_out(script, **options):
                clock.return_value = 11
                raise subprocess.TimeoutExpired(["helper-upload"], 1)

            self.vm.powershell.side_effect = time_out
            with self.assertRaisesRegex(
                TimeoutError, "Windows helper inspection exceeded its deadline"
            ):
                self.vm.install_windows_helper(self.runner_directory, self.helper, deadline=11)
        self.vm.powershell.assert_called_once()
        self.assertEqual(self.vm.powershell.call_args.kwargs["deadline"], 11)
        self.assertNotIn("protocol", self.receipt["windowsHelper"])

    def test_old_source_helper_protocol_does_not_start_source_setup(self):
        self.source_archive(install_helper=False)
        self.helper_protocol = b"9\r\n"
        with self.assertRaisesRegex(ValueError, f"must support protocol {WINDOWS_HELPER_PROTOCOL}"):
            self.vm.install_windows_helper(self.runner_directory, self.helper)
        self.assertNotIn("sourceTransfer", self.receipt)
        self.assertNotIn("protocol", self.receipt["windowsHelper"])
        with self.assertRaisesRegex(RuntimeError, "requires an unused job lease"):
            self.vm.install_windows_helper(self.runner_directory, self.helper)
        self.vm.powershell.assert_called_once()

    def test_source_acl_transport_loss_does_not_reinitialize_or_repeat_upload(self):
        archive, digest = self.source_archive()
        transport = self.vm.powershell.side_effect
        attempts = []

        def lost(script, **options):
            if "input" not in options:
                attempts.append(script)
                if len(attempts) == 1:
                    raise subprocess.CalledProcessError(255, ["lost-acl-ack"])
            return transport(script, **options)

        self.vm.powershell.side_effect = lost
        with patch("vm_runner.local_windows.time.sleep"):
            self.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertEqual(attempts, [attempts[0], attempts[0]])
        actions = [call[0] for call in self.source_calls]
        self.assertEqual(actions.count("initialize"), 1)
        self.assertEqual(actions.count("source-owned"), 2)
        self.assertEqual(actions.count("extract"), 1)
        offsets = [call[1]["offset"] for call in self.source_calls if call[0] == "chunk"]
        self.assertEqual(len(offsets), len(set(offsets)))
        self.assertTrue(self.receipt["sourceTransfer"]["setupComplete"])

    def test_source_digest_failure_has_no_guest_effects_or_transfer_receipt(self):
        archive, _ = self.source_archive()
        with self.assertRaisesRegex(RuntimeError, "configured checksum"):
            self.install_sources(self.runner_directory, archive, "0" * 64, io.BytesIO())
        self.vm.save.assert_not_called()
        self.vm.powershell.assert_not_called()
        self.assertNotIn("sourceTransfer", self.receipt)

    def test_source_helper_capture_from_a_different_host_pin_never_reaches_the_guest(self):
        archive, digest = self.source_archive()
        self.vm.host["windows_source_helper_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "differs from its host pin"):
            self.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.vm.powershell.assert_not_called()
        self.assertNotIn("sourceTransfer", self.receipt)

    def test_source_transfer_uses_verified_snapshot_after_host_path_changes(self):
        archive, digest = self.source_archive()
        accepted = archive.read_bytes()

        def save():
            # The initial receipt is saved after the configured digest check,
            # before any guest work.
            if set(self.receipt["sourceTransfer"]) == {"name", "lease"}:
                self.vm.powershell.assert_not_called()
                archive.write_bytes(b"replacement after verification")

        self.vm.save.side_effect = save
        self.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        transfer = self.receipt["sourceTransfer"]
        chunks = [value for action, value, _ in self.source_calls if action == "chunk"]
        self.assertEqual(b"".join(base64.b64decode(chunk["data"]) for chunk in chunks), accepted)
        self.assertEqual(
            transfer["sourceArchive"], {"bytes": len(accepted), "sha256": digest, "complete": True}
        )
        self.assertTrue(transfer["setupComplete"])
        self.assertEqual(archive.read_bytes(), b"replacement after verification")

    def test_source_setup_requires_git_verification_before_recording_a_transfer(self):
        archive, digest = self.source_archive()
        with archive.open("rb") as stream:
            generic = _ValidatedSource(stream, archive.stat().st_size, digest)
            for source in (None, generic):
                with self.assertRaisesRegex(TypeError, "verified Git source archive"):
                    self.vm.install_sources(
                        self.runner_directory,
                        archive,
                        digest,
                        io.BytesIO(),
                        source_helper=self.helper,
                        verified_archive=source,
                    )
        self.vm.save.assert_not_called()
        self.vm.powershell.assert_not_called()
        self.assertNotIn("sourceTransfer", self.receipt)

    def test_closed_source_archive_is_rejected_before_creating_a_transfer(self):
        archive, digest = self.source_archive()
        with archive.open("rb") as stream:
            source = _VerifiedGitSources(
                stream, archive.stat().st_size, digest, manifest_sha256=self.manifest_digest
            )
        with self.assertRaisesRegex(ValueError, "archive is closed"):
            self.vm.install_sources(
                self.runner_directory,
                archive,
                digest,
                io.BytesIO(),
                source_helper=self.helper,
                verified_archive=source,
            )
        self.vm.save.assert_not_called()
        self.vm.powershell.assert_not_called()
        self.assertNotIn("sourceTransfer", self.receipt)

    def test_owned_source_archive_change_rejected_before_creating_a_transfer(self):
        archive, digest = self.source_archive()
        archive.chmod(0o600)
        with archive.open("rb") as stream:
            initial, check = _source_guard(archive, stream)
            source = _VerifiedGitSources(
                stream, initial.st_size, digest, check, manifest_sha256=self.manifest_digest
            )
            archive.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "Owned Windows source archive changed"):
                self.vm.install_sources(
                    self.runner_directory,
                    archive,
                    digest,
                    io.BytesIO(),
                    source_helper=self.helper,
                    verified_archive=source,
                )
        self.vm.save.assert_not_called()
        self.vm.powershell.assert_not_called()
        self.assertNotIn("sourceTransfer", self.receipt)

    def test_direct_offline_sources_upload_the_unlinked_verified_archive(self):
        archive, digest = self.source_archive()
        accepted = archive.read_bytes()
        with (
            archive.open("rb") as stream,
            patch(
                "vm_runner.local_windows._source_snapshot",
                side_effect=AssertionError("Offline source ZIP is already private"),
            ),
        ):
            archive.unlink()
            self.vm.install_sources(
                self.runner_directory,
                archive,
                digest,
                io.BytesIO(),
                source_helper=self.helper,
                verified_archive=_VerifiedGitSources(
                    stream, len(accepted), digest, manifest_sha256=self.manifest_digest
                ),
            )
        chunks = [value for action, value, _ in self.source_calls if action == "chunk"]
        self.assertEqual(b"".join(base64.b64decode(chunk["data"]) for chunk in chunks), accepted)
        transfer = self.receipt["sourceTransfer"]
        self.assertEqual(
            transfer["sourceArchive"], {"bytes": len(accepted), "sha256": digest, "complete": True}
        )
        self.assertTrue(transfer["setupComplete"])

    def test_dropped_source_setup_before_guest_body_replays_the_same_request(self):
        archive, digest = self.source_archive()
        self.drop_setup_before = True
        with patch("vm_runner.parallels.time.sleep"):
            self.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertTrue(self.receipt["sourceTransfer"]["setupComplete"])
        self.assertEqual(self.receipt["sourceTransfer"]["setupTransportRetries"], 1)
        setup = [value for action, value, _ in self.source_calls if action == "setup"]
        self.assertEqual(len(setup), 2)
        self.assertEqual(setup[0], setup[1])

    def test_source_setup_transport_failures_are_bounded_and_keep_receipt_incomplete(self):
        archive, digest = self.source_archive()
        normal = self.vm.powershell.side_effect
        attempts = []

        def lost(script, **options):
            if WINDOWS_SOURCE_SETUP in script:
                attempts.append(options["input"])
                raise subprocess.CalledProcessError(255, ["lost-setup"])
            return normal(script, **options)

        self.vm.powershell.side_effect = lost
        with patch("vm_runner.parallels.time.sleep"):
            with self.assertRaisesRegex(RuntimeError, "inspection failed"):
                self.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertEqual(len(attempts), 3)
        self.assertTrue(all(payload == attempts[0] for payload in attempts))
        self.assertNotIn("setupComplete", self.receipt["sourceTransfer"])

    def test_source_setup_owner_error_never_retries_or_claims_completion(self):
        archive, digest = self.source_archive()
        transport = self.vm.powershell.side_effect

        def denied(script, **options):
            if WINDOWS_SOURCE_SETUP in script:
                raise subprocess.CalledProcessError(
                    1, ["foreign-owner"], stderr=b"private response"
                )
            return transport(script, **options)

        self.vm.powershell.side_effect = denied
        with self.assertRaisesRegex(RuntimeError, "ownership inspection failed") as error:
            self.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertNotIn("private response", str(error.exception))
        self.assertNotIn("setupComplete", self.receipt["sourceTransfer"])
        requests = [
            request
            for request in self.vm.powershell.call_args_list
            if WINDOWS_SOURCE_SETUP in request.args[0]
        ]
        self.assertEqual(len(requests), 1)

    def test_source_setup_pending_is_bounded_without_product_execution(self):
        archive, digest = self.source_archive()
        self.setup_pending = True
        clock = [0]
        with patch("vm_runner.parallels.time") as clock_module:
            clock_module.monotonic.side_effect = lambda: clock[0]
            clock_module.sleep.side_effect = lambda seconds: clock.__setitem__(
                0, clock[0] + seconds
            )
            with self.assertRaisesRegex(TimeoutError, "remains incomplete"):
                self.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertEqual(clock[0], 120)
        self.assertNotIn("setupComplete", self.receipt["sourceTransfer"])
        self.assertNotIn("guestRunner", self.receipt)

    def install_runner(self, archive, digest):
        with archive.open("rb") as source:
            return self.vm.install_runner(source, digest, io.BytesIO())

    def test_runner_cache_hit_uses_explicit_digest_path_without_archive_transfer(self):
        archive, _ = self.runner_archive()
        with zipfile.ZipFile(archive, "a") as fixture:
            fixture.writestr("bin/fixture.bin", b"x" * (1024 * 1024))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.profile["runner_cache"] = r"D:\CI tools' [private]\runner-cache"
        self.vm.powershell = Mock(return_value=Mock(stdout=b"complete\r\n"))
        self.vm._idempotent_powershell = Mock()
        source = Mock(read=Mock(side_effect=AssertionError("guest cache hit read host bytes")))
        with patch("vm_runner.parallels.base64.b64encode") as encode:
            self.assertEqual(
                self.vm.install_runner(source, digest, io.BytesIO()), r"C:\work\vm-runner-job"
            )
            encode.assert_not_called()
            source.read.assert_not_called()
        self.vm._idempotent_powershell.assert_not_called()
        expected_cache = "D:\\CI tools'' [private]\\runner-cache\\" + digest + ".zip"
        self.vm.powershell.assert_called_once()
        install = self.vm.powershell.call_args.args[0]
        self.assertIn("$c='" + expected_cache + "'", install)
        cached_copy = install.index("[IO.File]::Copy($c,$z,$false);")
        self.assertLess(install.index("Assert-RunnerArchive $c"), install.index("New-Item"))
        self.assertLess(install.index("Runner cache changed before copy"), cached_copy)
        self.assertLess(cached_copy, install.index("Assert-RunnerArchive $z;Expand-Archive"))
        self.assertNotIn("FromBase64String", install)
        self.assertEqual(self.vm.powershell.call_args.kwargs["input"], b"")
        self.assertLess(len(base64.b64encode(install.encode()) + b"\n"), 8192)
        self.assertIs(self.receipt["runnerCacheHit"], True)
        self.vm.save.assert_called_once()

    def test_missing_runner_cache_transfers_only_the_validated_host_archive(self):
        archive, digest = self.runner_archive()
        self.vm.powershell = Mock(
            side_effect=[Mock(stdout=b"cache-missing\r\n"), Mock(stdout=b"complete\r\n")]
        )
        self.vm._idempotent_powershell = Mock()
        self.install_runner(archive, digest)
        self.vm._idempotent_powershell.assert_not_called()
        cache, upload = self.vm.powershell.call_args_list
        self.assertEqual(cache.kwargs["input"], b"")
        self.assertLess(
            cache.args[0].index("'cache-missing';return"), cache.args[0].index("New-Item")
        )
        install = upload.args[0]
        self.assertNotIn("[IO.File]::Copy", install)
        self.assertNotIn("cache-missing", install)
        self.assertIn("[IO.FileMode]::CreateNew", install)
        self.assertEqual(upload.kwargs["input"], base64.b64encode(archive.read_bytes()))
        self.assertIs(self.receipt["runnerCacheHit"], False)
        self.vm.save.assert_called_once()

    def test_unconfigured_runner_cache_never_probes_a_guest_path(self):
        archive, digest = self.runner_archive()
        del self.profile["runner_cache"]
        self.vm.powershell = Mock(return_value=Mock(stdout=b"complete\r\n"))
        self.vm._idempotent_powershell = Mock()
        self.install_runner(archive, digest)
        self.vm._idempotent_powershell.assert_not_called()
        self.assertEqual(
            self.vm.powershell.call_args.kwargs["input"], base64.b64encode(archive.read_bytes())
        )
        self.assertIs(self.receipt["runnerCacheHit"], False)

    def test_cache_and_job_paths_reject_links_and_unexpected_types_before_use(self):
        archive, digest = self.runner_archive()
        self.vm.powershell = Mock(return_value=Mock(stdout=b"complete\r\n"))
        self.install_runner(archive, digest)
        install = self.vm.powershell.call_args.args[0]
        self.assertIn("$h='" + digest + "';$d=", install)
        self.assertIn("Test-RunnerPath $parent $true", install)
        self.assertIn("Get-Item -LiteralPath $p -Force -ErrorAction Stop", install)
        self.assertIn("catch [System.Management.Automation.ItemNotFoundException]", install)
        self.assertIn(
            "[IO.Directory]::GetFileSystemEntries($parent,[IO.Path]::GetFileName($p)).Length",
            install,
        )
        self.assertLess(
            install.index("throw 'Uninspectable runner path'"), install.index("return $false\n")
        )
        for guard in (
            "$item -isnot [IO.DirectoryInfo]",
            "$item -isnot [IO.FileInfo]",
            "[IO.FileAttributes]::ReparsePoint",
            "$item.LinkType",
            "throw 'Unsafe runner path",
            "if(-not(Test-RunnerPath $p $false) -or",
            "(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() -ne $h",
        ):
            self.assertIn(guard, install)
        self.assertLess(
            install.index("throw 'Runner directory already exists'"),
            install.index("New-Item -ItemType Directory -Path $d -ErrorAction Stop"),
        )
        self.assertNotIn("-Force", install[install.index("$d=") :])
        self.assertLess(install.index("icacls.exe"), install.index("[IO.File]::Copy"))
        for principal in ("$sid", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"):
            self.assertIn(principal, install)
        self.assertIn("/inheritance:r /grant:r", install)
        self.assertIn("if($LASTEXITCODE -ne 0){throw 'Private job ACL failed'}", install)
        self.assertIn(
            "Assert-RunnerArchive $z;Expand-Archive -LiteralPath $z -DestinationPath $d;", install
        )
        extraction, proof_script = install.split("[IO.File]::WriteAllText($m,$h);")
        self.assertIn("Expand-Archive", extraction)
        for proof in (
            "Test-RunnerPath $m $false",
            "Test-RunnerPath $z $false",
            "Test-RunnerPath ($d+'\\run.cmd') $false",
            "[IO.File]::ReadAllText($m)",
            "Get-FileHash -LiteralPath $z -Algorithm SHA256",
        ):
            self.assertIn(proof, proof_script)

    def test_corrupt_or_unsafe_cache_never_falls_back_to_host_transfer(self):
        archive, digest = self.runner_archive()
        for failure in (
            "checksum mismatch",
            "reparse point",
            "hard link",
            "directory",
            "access denied",
            "cache disappeared before copy",
        ):
            with self.subTest(failure=failure):
                self.vm.powershell = Mock(
                    side_effect=subprocess.CalledProcessError(1, ["guest"], stderr=failure.encode())
                )
                self.vm._idempotent_powershell = Mock()
                self.vm.save.reset_mock()
                with patch("vm_runner.parallels.base64.b64encode") as encode:
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.install_runner(archive, digest)
                    encode.assert_not_called()
                self.vm.powershell.assert_called_once()
                self.vm._idempotent_powershell.assert_not_called()
                self.assertEqual(self.vm.powershell.call_args.kwargs["input"], b"")
                self.assertNotIn("runnerCacheHit", self.receipt)
                self.vm.save.assert_not_called()

    def test_unknown_cache_response_is_not_treated_as_a_miss(self):
        archive, digest = self.runner_archive()
        for response in (b"", b"missing", b"hit", b"cache-missing\r\nunknown", b"incomplete"):
            with self.subTest(response=response):
                self.vm.powershell = Mock(return_value=Mock(stdout=response))
                with self.assertRaisesRegex(RuntimeError, "partial or changed"):
                    self.install_runner(archive, digest)
                self.vm.powershell.assert_called_once()

    def test_cache_miss_after_unacknowledged_install_does_not_transfer_host_archive(self):
        archive, digest = self.runner_archive()
        transport = subprocess.CalledProcessError(255, ["guest"])
        self.vm.powershell = Mock(side_effect=[transport, Mock(stdout=b"cache-missing\r\n")])
        self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"absent\r\n"))
        with (
            patch("vm_runner.parallels.time.sleep") as sleep,
            patch("vm_runner.parallels.base64.b64encode") as encode,
        ):
            with self.assertRaisesRegex(RuntimeError, "cache missing after an unacknowledged"):
                self.install_runner(archive, digest)
            sleep.assert_called_once_with(3)
            encode.assert_not_called()
        first, second = self.vm.powershell.call_args_list
        self.assertEqual(first, second)
        self.vm._idempotent_powershell.assert_called_once()
        self.assertNotIn("runnerCacheHit", self.receipt)

    def test_inspection_miss_response_does_not_transfer_host_archive(self):
        archive, digest = self.runner_archive()
        transport = subprocess.CalledProcessError(255, ["guest"])
        self.vm.powershell = Mock(side_effect=transport)
        self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"cache-missing\r\n"))
        with self.assertRaisesRegex(RuntimeError, "partial or changed"):
            self.install_runner(archive, digest)
        self.vm.powershell.assert_called_once()
        self.assertNotIn("runnerCacheHit", self.receipt)

    def test_installation_inspection_transport_failure_is_bounded_without_replay(self):
        archive, digest = self.runner_archive()
        self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(255, ["guest"]))
        with patch("vm_runner.parallels.time.sleep") as sleep:
            with self.assertRaisesRegex(
                RuntimeError, "runner installation inspection transport failed"
            ):
                self.install_runner(archive, digest)
            self.assertEqual(sleep.call_count, 2)
        install, *inspections = self.vm.powershell.call_args_list
        self.assertIn("New-Item", install.args[0])
        self.assertEqual(len(inspections), 3)
        self.assertEqual(inspections[1:], inspections[:-1])
        self.assertNotIn("New-Item", inspections[0].args[0])
        self.assertNotIn("runnerCacheHit", self.receipt)

    def test_runner_installation_retries_only_when_transport_lost_before_creation(self):
        archive, digest = self.runner_archive()
        transport = subprocess.CalledProcessError(255, ["guest"])
        for cache in (True, False):
            with self.subTest(cache=cache):
                replies = [] if cache else [Mock(stdout=b"cache-missing\r\n")]
                self.vm.powershell = Mock(
                    side_effect=[*replies, transport, Mock(stdout=b"complete\r\n")]
                )
                self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"absent\r\n"))
                with patch("vm_runner.parallels.time.sleep") as sleep:
                    self.assertEqual(
                        self.install_runner(archive, digest),
                        "C:\\work\\vm-runner-job",
                    )
                    sleep.assert_called_once_with(3)
                self.assertEqual(self.vm.powershell.call_count, len(replies) + 2)
                first, second = self.vm.powershell.call_args_list[-2:]
                self.assertEqual(first, second)
                self.assertEqual(
                    first.kwargs["input"],
                    b"" if cache else base64.b64encode(archive.read_bytes()),
                )

    def test_completed_runner_is_reused_after_lost_response_without_reinstallation(self):
        archive, digest = self.runner_archive()
        for cache in (True, False):
            with self.subTest(cache=cache):
                replies = [] if cache else [Mock(stdout=b"cache-missing\r\n")]
                self.vm.powershell = Mock(
                    side_effect=[*replies, subprocess.CalledProcessError(255, ["guest"])]
                )
                self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"complete\r\n"))
                with patch("vm_runner.parallels.time.sleep") as sleep:
                    self.assertEqual(
                        self.install_runner(archive, digest),
                        "C:\\work\\vm-runner-job",
                    )
                    sleep.assert_not_called()
                self.assertEqual(self.vm.powershell.call_count, len(replies) + 1)
                self.assertIs(self.receipt["runnerCacheHit"], cache)

    def test_lost_install_and_inspection_responses_never_repeat_completed_install(self):
        archive, digest = self.runner_archive()
        transport = subprocess.CalledProcessError(255, ["guest"])
        self.vm.powershell = Mock(
            side_effect=[
                transport,
                transport,
                Mock(stdout=b"complete\r\n"),
            ]
        )
        with patch("vm_runner.parallels.time.sleep") as sleep:
            self.assertEqual(self.install_runner(archive, digest), r"C:\work\vm-runner-job")
            sleep.assert_called_once_with(3)
        install, inspect, retry = self.vm.powershell.call_args_list
        self.assertEqual(inspect, retry)
        self.assertIn("New-Item", install.args[0])
        self.assertNotIn("New-Item", inspect.args[0])
        self.assertNotIn("Assert-RunnerArchive $c;", inspect.args[0])
        self.assertTrue(inspect.args[0].endswith(install.args[0].split("WriteAllText($m,$h);")[1]))
        self.assertIs(self.receipt["runnerCacheHit"], True)

    def test_successful_transport_without_completion_proof_is_never_retried(self):
        archive, digest = self.runner_archive()
        for state in (b"absent\r\n", b"incomplete\r\n", b"", b"complete\r\nunknown"):
            with self.subTest(state=state):
                self.vm.powershell = Mock(return_value=Mock(stdout=state))
                self.vm._idempotent_powershell = Mock()
                with self.assertRaisesRegex(RuntimeError, "partial or changed"):
                    self.install_runner(archive, digest)
                self.vm.powershell.assert_called_once()
                self.vm._idempotent_powershell.assert_not_called()
                self.assertNotIn("runnerCacheHit", self.receipt)

    def test_partial_runner_and_policy_failures_are_never_retried(self):
        archive, digest = self.runner_archive()
        for cache in (True, False):
            with self.subTest(cache=cache):
                replies = [] if cache else [Mock(stdout=b"cache-missing\r\n")]
                self.vm.powershell = Mock(
                    side_effect=[*replies, subprocess.CalledProcessError(255, ["guest"])]
                )
                self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"incomplete\r\n"))
                with patch("vm_runner.parallels.time.sleep") as sleep:
                    with self.assertRaisesRegex(RuntimeError, "partial or changed"):
                        self.install_runner(archive, digest)
                    sleep.assert_not_called()
                self.assertEqual(self.vm.powershell.call_count, len(replies) + 1)
                self.assertNotIn("runnerCacheHit", self.receipt)
        self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(1, ["guest"]))
        self.vm._idempotent_powershell = Mock()
        with self.assertRaises(subprocess.CalledProcessError):
            self.install_runner(archive, digest)
        self.vm._idempotent_powershell.assert_not_called()

    def test_runner_installation_transport_retries_are_bounded(self):
        archive, digest = self.runner_archive()
        self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(255, ["guest"]))
        self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"absent\r\n"))
        with patch("vm_runner.parallels.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "installation transport failed"):
                self.install_runner(archive, digest)
            self.assertEqual(sleep.call_count, 2)
        self.assertEqual(self.vm.powershell.call_count, 3)

    def test_boot_readiness_bounds_transport_and_retries_inside_boot_deadline(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.vm.run = Mock()
        self.profile["boot_timeout"] = 12
        now = 100

        def times_out(script, **kwargs):
            nonlocal now
            self.assertLess(script.index("V1 desktop"), script.index(" -I -c "))
            self.assertEqual(kwargs["deadline"], 110)
            self.assertEqual(kwargs["timeout"], 10)
            self.assertTrue(kwargs["capture_output"])
            now = kwargs["deadline"]
            raise subprocess.TimeoutExpired(
                ["private command"],
                kwargs["timeout"],
                stderr=b"VM_RUNNER_GUEST_PROBE_V1 desktop\r\nprivate error",
            )

        def sleep(seconds):
            nonlocal now
            now += seconds

        self.vm.powershell = Mock(side_effect=times_out)
        with (
            patch(
                "vm_runner.parallels.subprocess.check_output",
                return_value="123 /prl_vm_app --uuid {designated}",
            ),
            patch("vm_runner.parallels.process_identity", return_value="owned"),
            patch("vm_runner.parallels.time.monotonic", side_effect=lambda: now),
            patch("vm_runner.parallels.time.sleep", side_effect=sleep) as pause,
            self.assertRaisesRegex(TimeoutError, "interactive guest control did not become ready"),
        ):
            self.vm.start()
        pause.assert_called_once_with(2)
        self.vm.powershell.assert_called_once()
        self.assertEqual(
            self.receipt["windowsGuestReadinessTransport"],
            {
                "exit255Count": 0,
                "timeoutCount": 1,
                "recovered": False,
                "failureStages": {"desktop": 1},
            },
        )
        self.vm.log.write.assert_not_called()

    def test_boot_distinguishes_missing_python_from_an_unlocked_desktop(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.vm.run = Mock()
        for response in (b"ready\r\n", b"missing-python\r\n"):
            with (
                self.subTest(response=response),
                patch(
                    "vm_runner.parallels.subprocess.check_output",
                    return_value="123 /prl_vm_app --uuid {designated}",
                ),
                patch("vm_runner.parallels.process_identity", return_value="owned"),
                patch("vm_runner.parallels.time.sleep") as pause,
            ):
                self.vm.powershell = Mock(return_value=Mock(stdout=response))
                if response.startswith(b"ready"):
                    self.vm.start()
                    self.assertNotIn("windowsGuestInspectionProfileMismatch", self.receipt)
                else:
                    with self.assertRaisesRegex(RuntimeError, "configured transport Python"):
                        self.vm.start()
                    self.assertEqual(
                        self.receipt["windowsGuestInspectionProfileMismatch"], "toolsPythonPresent"
                    )
                self.vm.powershell.assert_called_once()
                pause.assert_not_called()

    def test_info_retries_only_guest_transport_and_preserves_policy_failures(self):
        self.enterContext(
            patch(
                "vm_runner.parallels.time",
                SimpleNamespace(monotonic=time.monotonic, sleep=time.sleep),
            )
        )
        self.profile.update(
            workspace_root="C:\\w",
            work_root="C:\\work",
            python=r"D:\CI tools' [candidate]\python\python.exe",
            os_build=26300,
        )
        value = guest_inspection()
        self.vm.log = io.BytesIO()
        transport = subprocess.CalledProcessError(
            255, ["guest"], stderr=b"transport disconnected\n"
        )
        self.vm.powershell = Mock(side_effect=[transport, Mock(stdout=json.dumps(value).encode())])
        with patch("vm_runner.parallels.time.sleep") as sleep:
            self.assertEqual(self.vm.info(), value)
            sleep.assert_called_once_with(3)
        self.assertEqual(self.vm.powershell.call_count, 2)
        self.assertEqual(self.vm.log.getvalue(), b"")
        self.assertEqual(
            self.receipt["windowsGuestInspectionTransport"],
            {"exit255Count": 1, "recovered": True, "failureStages": {"unobserved": 1}},
        )
        script = self.vm.powershell.call_args.args[0]
        self.assertIn(
            r"Test-Path -LiteralPath 'D:\CI tools'' [candidate]\python\python.exe' -PathType Leaf",
            script,
        )
        self.assertIn(r"& 'D:\CI tools'' [candidate]\python\python.exe' -I -c ", script)
        [payload] = re.findall(r"b64decode\(''([A-Za-z0-9+/=]+)''\)", script)
        self.assertIn(b"GetUserObjectInformationW", base64.b64decode(payload))
        self.assertLess(script.index("$LASTEXITCODE -ne 0"), script.index("V1 workspace"))
        self.vm.powershell = Mock(
            return_value=Mock(stdout=json.dumps(dict(value, toolsPythonPresent=False)).encode())
        )
        with self.assertRaisesRegex(RuntimeError, "configured transport Python"):
            self.vm.info()
        self.vm.powershell = Mock(
            return_value=Mock(stdout=json.dumps(dict(value, activated=False)).encode())
        )
        with patch("vm_runner.parallels.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "baseline does not match"):
                self.vm.info()
            sleep.assert_not_called()
        self.assertEqual(self.vm.powershell.call_count, 1)
        self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(1, ["guest"]))
        with patch("vm_runner.parallels.time.sleep") as sleep:
            with self.assertRaises(subprocess.CalledProcessError):
                self.vm.info()
            sleep.assert_not_called()

    def test_info_profile_mismatch_records_only_the_first_failed_field_after_a_retry(self):
        self.profile.update(
            workspace_root=r"C:\w",
            work_root=r"C:\work",
            tools_root=r"D:\private-tools",
            os_build=26300,
        )
        matching = guest_inspection() | {"user": "private-user"}
        cases = (
            ("architecture", {"architecture": "private-arch", "activated": False}),
            ("session", {"session": 0}),
            ("activated", {"activated": False}),
            ("build", {"build": "private-build"}),
            ("workEntries", {"workEntries": 12}),
            ("workspaceEntries", {"workspaceEntries": 13}),
            ("toolsPythonPresent", {"toolsPythonPresent": False}),
        )
        for field, guest_overrides in cases:
            with self.subTest(field=field):
                self.vm.powershell = Mock(
                    side_effect=[
                        subprocess.TimeoutExpired(
                            ["private command"], 90, stderr=b"VM_RUNNER_GUEST_PROBE_V1 os-cim\n"
                        ),
                        Mock(stdout=json.dumps(matching | guest_overrides).encode()),
                    ]
                )
                expected_error = (
                    "Windows baseline lacks the configured transport Python"
                    if field == "toolsPythonPresent"
                    else "Windows native, licensed, interactive baseline does not match its profile"
                )
                with (
                    patch("vm_runner.parallels.time.sleep"),
                    self.assertRaises(RuntimeError) as raised,
                ):
                    self.vm.info()
                self.assertEqual(str(raised.exception), expected_error)
                self.assertEqual(self.vm.powershell.call_count, 2)
                self.assertEqual(
                    self.receipt,
                    {
                        "name": "vm-runner-job",
                        "windowsGuestInspectionTransport": {
                            "exit255Count": 0,
                            "timeoutCount": 1,
                            "recovered": True,
                            "failureStages": {"os-cim": 1},
                        },
                        "windowsGuestInspectionProfileMismatch": field,
                    },
                )

    def test_info_transport_retries_are_bounded_and_report_diagnostics(self):
        self.profile.update(workspace_root="C:\\w", work_root="C:\\work", tools_root="C:\\tools")
        self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(255, ["guest"]))
        with patch("vm_runner.parallels.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "guest inspection transport failed"):
                self.vm.info()
            self.assertEqual(sleep.call_count, 2)
        self.assertEqual(self.vm.powershell.call_count, 3)
        self.assertEqual(
            self.receipt["windowsGuestInspectionTransport"],
            {"exit255Count": 3, "recovered": False, "failureStages": {"unobserved": 3}},
        )

    def test_info_timeout_retries_within_shared_deadline(self):
        self.profile.update(
            workspace_root=r"C:\w",
            work_root=r"C:\work",
            tools_root=r"C:\tools",
            os_build=26300,
        )
        guest = guest_inspection()
        self.vm.log = io.BytesIO()
        for succeeds in (True, False):
            with self.subTest(succeeds=succeeds):
                now = 20
                deadlines = []

                def invoke(script, *, timeout, deadline, capture_output, require_running):
                    nonlocal now
                    self.assertEqual(timeout, 90)
                    self.assertTrue(capture_output)
                    self.assertFalse(require_running)
                    deadlines.append(deadline)
                    if len(deadlines) == 2 and succeeds:
                        return Mock(stdout=json.dumps(guest).encode())
                    self.assertLess(
                        script.index("V1 os-cim"), script.index("Win32_OperatingSystem")
                    )
                    self.assertLess(
                        script.index("V1 license-cim"), script.index("SoftwareLicensingProduct")
                    )
                    now = deadline
                    stderr = (
                        b"VM_RUNNER_GUEST_PROBE_V1 os-cim\r\n"
                        b"VM_RUNNER_GUEST_PROBE_V1 license-cim\r\n"
                        b"private VM_RUNNER_GUEST_PROBE_V1 complete\n"
                        b"VM_RUNNER_GUEST_PROBE_V1 result"
                        if len(deadlines) == 1
                        else b"x" * 4096 + b"\nVM_RUNNER_GUEST_PROBE_V1 os-cim\n"
                    )
                    raise subprocess.TimeoutExpired(["private command"], timeout, stderr=stderr)

                def sleep(seconds):
                    nonlocal now
                    now += seconds

                self.vm.powershell = Mock(side_effect=invoke)
                with (
                    patch("vm_runner.parallels.time.monotonic", side_effect=lambda: now),
                    patch("vm_runner.parallels.time.sleep", side_effect=sleep),
                ):
                    if succeeds:
                        self.assertEqual(self.vm.info(), guest)
                    else:
                        with self.assertRaisesRegex(
                            TimeoutError, "guest inspection exceeded its deadline"
                        ):
                            self.vm.info()
                self.assertEqual(deadlines, [110, 200])
                self.assertEqual(self.vm.powershell.call_count, 2)
                self.assertEqual(
                    self.receipt["windowsGuestInspectionTransport"],
                    {
                        "exit255Count": 0,
                        "timeoutCount": 1 if succeeds else 2,
                        "recovered": succeeds,
                        "failureStages": {"license-cim": 1}
                        if succeeds
                        else {"license-cim": 1, "unobserved": 1},
                    },
                )
                self.assertEqual(self.vm.log.getvalue(), b"")

    def test_other_idempotent_operations_do_not_retry_timeouts(self):
        error = subprocess.TimeoutExpired(["private command"], 10, stderr=b"private stderr")
        self.vm.powershell = Mock(side_effect=error)
        with (
            patch("vm_runner.parallels.time.monotonic", return_value=10),
            patch("vm_runner.parallels.time.sleep") as sleep,
            self.assertRaises(subprocess.TimeoutExpired) as caught,
        ):
            self.vm._idempotent_powershell("read", "artifact collection", deadline=20)
        self.assertIs(caught.exception, error)
        self.vm.powershell.assert_called_once()
        sleep.assert_not_called()
        self.vm.log.write.assert_not_called()

    def recovery_runner(self, *, legacy=False):
        self.runner_archive()
        directory, _ = self.native_artifact_transfer()
        record = {
            "directory": directory,
            "nonce": "fixture",
            "sourceSHA256": self.receipt["windowsHelper"]["sha256"],
        }
        if legacy:
            self.receipt["windowsHelper"]["protocol"] = 11
            record["sourceSHA256"] = hashlib.sha256(runner_source()).hexdigest()
        previous = {
            "phase": "running",
            "nonce": record["nonce"],
            "sourceSHA256": record["sourceSHA256"],
            "supervisor": {"pid": 2, "created": 3},
            "runner": {"pid": 4, "created": 5},
        }
        self.receipt.update(guestRunner=record, guestRunnerState=previous)
        self.vm.is_running = Mock(return_value=True)
        self.vm.verify = Mock()
        self.vm.collect_artifacts = Mock(return_value={"bytes": 42})
        self.vm.powershell = Mock()
        return directory, dict(previous, phase="exited", returncode=0)

    def test_recovery_requires_a_fresh_exit_from_the_same_owned_runner(self):
        directory, exited = self.recovery_runner()
        self.vm.powershell.return_value = Mock(stdout=json.dumps(exited).encode())
        destination = Path(self.temporary.name) / "artifacts.zip"
        self.assertEqual(self.vm.recover_artifacts(destination), {"bytes": 42})
        self.assertEqual(self.receipt["guestRunnerState"], exited)
        self.vm.verify.assert_called_once_with()
        self.vm.powershell.assert_called_once()
        payload = self.vm.powershell.call_args.kwargs["input"]
        self.assertEqual(
            json.loads(payload),
            dict(
                self.receipt["guestRunner"],
                action="status",
                lease=self.receipt["windowsHelper"]["lease"],
            ),
        )
        self.assertIn("--hosted-runner-windows-v1", self.vm.powershell.call_args.args[0])
        self.vm.collect_artifacts.assert_called_once()
        self.assertEqual(self.vm.collect_artifacts.call_args.args, (directory, destination))
        self.assertGreater(self.vm.collect_artifacts.call_args.kwargs["deadline"], 0)

    def test_legacy_runner_recovery_reads_original_claim_with_pinned_helper(self):
        directory, exited = self.recovery_runner(legacy=True)
        self.vm.powershell.return_value = Mock(stdout=json.dumps(exited).encode())
        destination = Path(self.temporary.name) / "artifacts.zip"
        self.assertEqual(self.vm.recover_artifacts(destination), {"bytes": 42})
        payload = self.vm.powershell.call_args.kwargs["input"]
        self.assertEqual(json.loads(payload), dict(self.receipt["guestRunner"], action="status"))
        self.assertNotIn("--hosted-runner-windows-v1", self.vm.powershell.call_args.args[0])
        self.assertEqual(self.vm.collect_artifacts.call_args.args, (directory, destination))
        self.assertIs(self.vm.collect_artifacts.call_args.kwargs["recovery"], True)

    def test_recovery_waits_for_the_guest_runner_within_one_deadline(self):
        _, exited = self.recovery_runner()
        reading = self.receipt["guestRunnerState"]
        destination = Path(self.temporary.name) / "artifacts.zip"
        with (
            patch.object(WindowsRunner, "request", side_effect=[reading, exited]) as request,
            patch("vm_runner.parallels.time.sleep"),
        ):
            self.assertEqual(self.vm.recover_artifacts(destination), {"bytes": 42})
        self.assertEqual([call.args for call in request.call_args_list], [("status",)] * 2)
        self.assertEqual(request.call_args_list[0].kwargs, request.call_args_list[1].kwargs)
        self.vm.collect_artifacts.reset_mock()
        self.receipt["guestRunnerState"] = reading
        with (
            patch.object(WindowsRunner, "request", return_value=reading),
            patch("vm_runner.parallels.time.monotonic", side_effect=[0, 0, 0, 31]),
            self.assertRaisesRegex(TimeoutError, "did not exit"),
        ):
            self.vm.recover_artifacts(destination)
        self.vm.collect_artifacts.assert_not_called()

    def test_recovery_rejects_a_failed_or_replaced_guest_without_collecting(self):
        _, exited = self.recovery_runner()
        for state in (
            dict(exited, phase="failed"),
            dict(exited, nonce="foreign"),
            dict(exited, runner={"pid": 4, "created": 6}),
        ):
            with self.subTest(state=state):
                self.vm.powershell.return_value = Mock(stdout=json.dumps(state).encode())
                with self.assertRaises(RuntimeError):
                    self.vm.recover_artifacts(Path(self.temporary.name) / "artifacts.zip")
        self.vm.collect_artifacts.assert_not_called()

    def test_recovery_stopped_vm_or_foreign_directory_never_contacts_guest(self):
        self.recovery_runner()
        destination = Path(self.temporary.name) / "artifacts.zip"
        self.vm.is_running.return_value = False
        with self.assertRaisesRegex(RuntimeError, "running VM"):
            self.vm.recover_artifacts(destination)
        self.vm.is_running.return_value = True
        self.receipt["guestRunner"]["directory"] = r"C:\jobs\foreign"
        with self.assertRaisesRegex(RuntimeError, "recorded Windows job"):
            self.vm.recover_artifacts(destination)
        self.vm.powershell.assert_not_called()
        self.vm.collect_artifacts.assert_not_called()

    def test_recovery_refuses_changed_vm_identity_before_guest_contact(self):
        self.recovery_runner()
        self.vm.verify.side_effect = RuntimeError("Windows CI machine ownership changed")
        with self.assertRaisesRegex(RuntimeError, "machine ownership changed"):
            self.vm.recover_artifacts(Path(self.temporary.name) / "artifacts.zip")
        self.vm.powershell.assert_not_called()
        self.vm.collect_artifacts.assert_not_called()

    def native_artifact_transfer(self):
        self.profile["work_root"] = r"C:\CI worker's jobs"
        directory, lease = self.bind_windows_job()
        digest = self.vm.host["windows_source_helper_sha256"] = "a" * 64
        helper = self.receipt["windowsHelper"] = {
            "lease": lease,
            "sha256": digest,
            "protocol": WINDOWS_HELPER_PROTOCOL,
        }
        return directory, helper

    def test_artifact_only_recovery_retries_the_same_verified_native_collection(self):
        _, exited = self.recovery_runner()
        helper = self.receipt["windowsHelper"]
        del self.vm.collect_artifacts
        self.vm.log = io.BytesIO()
        data = b"native artifact fixture"
        digest = hashlib.sha256(data).hexdigest()
        self.vm.powershell.side_effect = [
            Mock(stdout=json.dumps(exited).encode()),
            subprocess.CalledProcessError(255, ["lost archive response"]),
            Mock(stdout=json.dumps({"bytes": len(data), "sha256": digest}).encode()),
            Mock(stdout=base64.b64encode(data) + b"\n"),
        ]
        destination = Path(self.temporary.name) / "artifacts.zip"
        with patch("vm_runner.parallels.time.sleep"):
            result = self.vm.recover_artifacts(destination)
        self.assertEqual(result, {"path": str(destination), "bytes": len(data), "sha256": digest})
        self.assertEqual(destination.read_bytes(), data)
        status, attempt, retry, chunk = self.vm.powershell.call_args_list
        self.assertFalse(status.kwargs["user"])
        self.assertEqual(attempt, retry)
        script = attempt.args[0]
        self.assertIn(f"{self.vm.name}\\{WINDOWS_HELPER_DIRECTORY}\\{SOURCE_PACK_HELPER}", script)
        self.assertIn(f"{self.vm.name}\\{WINDOWS_HELPER_DIRECTORY}\\lease.json", script)
        self.assertIn(helper["lease"], script)
        self.assertIn(helper["sha256"], script)
        self.assertIn("Get-FileHash -InputStream $f", script)
        self.assertIn(
            rf"'--archive-artifacts-windows-v1' 'C:\CI worker''s jobs\{self.vm.name}\artifacts'",
            script,
        )
        self.assertIn(
            rf"'--read-artifact-chunks-windows-v1' 'C:\CI worker''s jobs\{self.vm.name}'"
            f" '{len(data)}' '0' '1'",
            chunk.args[0],
        )
        self.assertIn(helper["lease"], chunk.args[0])
        self.assertIn(helper["sha256"], chunk.args[0])
        self.assertIn("[Console]::Out.Write($chunk)", chunk.args[0])
        self.assertNotIn("sourceTransfer", self.receipt)

    def test_artifact_collection_rejects_older_receipts_without_contacting_guest(self):
        directory, _ = self.native_artifact_transfer()
        del self.receipt["windowsHelper"]
        destination = Path(self.temporary.name) / "artifacts.zip"
        self.vm.powershell = Mock()
        for record in (None, {"setupComplete": True}, {"helperProtocol": 1}, {"helperProtocol": 2}):
            with self.subTest(record=record):
                self.receipt.pop("sourceTransfer", None)
                if record is not None:
                    self.receipt["sourceTransfer"] = record
                with self.assertRaisesRegex(RuntimeError, "recover older jobs"):
                    self.vm.collect_artifacts(directory, destination)
        self.vm.powershell.assert_not_called()
        self.assertFalse(destination.exists())

    def test_native_artifact_collection_refuses_invalid_receipts_and_job_paths(self):
        directory, transfer = self.native_artifact_transfer()
        destination = Path(self.temporary.name) / "artifacts.zip"
        self.vm.powershell = Mock()
        for changed in (
            {"lease": "foreign"},
            {"sha256": "bad"},
            {"sha256": "b" * 64},
            {"protocol": True},
            {"protocol": 1},
            {"protocol": 2},
            {"protocol": 3},
            {"protocol": 4},
            {"protocol": 8},
            {"protocol": 9},
            {"protocol": None},
        ):
            with (
                self.subTest(changed=changed),
                self.assertRaisesRegex(RuntimeError, "helper receipt"),
            ):
                self.receipt["windowsHelper"] = dict(transfer, **changed)
                self.vm.collect_artifacts(directory, destination)
        self.receipt["windowsHelper"] = transfer
        with self.assertRaisesRegex(RuntimeError, "exact job directory"):
            self.vm.collect_artifacts(r"C:\foreign", destination)
        self.vm.powershell.assert_not_called()

    def test_native_artifact_creation_failure_never_falls_back_or_reads_chunks(self):
        directory, _ = self.native_artifact_transfer()
        self.vm.powershell = Mock(
            side_effect=subprocess.CalledProcessError(
                1, ["guest"], stderr=b"Windows source helper checksum mismatch"
            )
        )
        self.vm.log = io.BytesIO()
        destination = Path(self.temporary.name) / "artifacts.zip"
        with self.assertRaisesRegex(RuntimeError, "collection failed"):
            self.vm.collect_artifacts(directory, destination)
        self.vm.powershell.assert_called_once()
        self.assertFalse(destination.exists())

    def test_artifact_collection_rejects_malformed_results_before_reading_chunks(self):
        directory, _ = self.native_artifact_transfer()
        destination = Path(self.temporary.name) / "artifacts.zip"
        for metadata, error in (
            ({"bytes": True, "sha256": "a" * 64}, "size limit"),
            ({"bytes": 2, "sha256": None}, "checksum"),
            ({"bytes": 2, "sha256": "A" * 64}, "checksum"),
        ):
            with self.subTest(metadata=metadata), self.assertRaisesRegex(RuntimeError, error):
                self.vm.powershell = Mock(return_value=Mock(stdout=json.dumps(metadata).encode()))
                self.vm.collect_artifacts(directory, destination)
                self.vm.powershell.assert_called_once()
        self.assertFalse(destination.exists())

    def test_artifact_transfer_requires_matching_host_companion_before_reading_chunks(self):
        root = Path(self.temporary.name).resolve()
        destination = root / "artifacts.zip"
        old_helper = root / "old-vm-runner-receipt"
        directory, _ = self.native_artifact_transfer()
        metadata = json.dumps({"bytes": 1, "sha256": "a" * 64}).encode()
        self.vm.powershell = Mock(return_value=Mock(stdout=metadata))
        old_helper.write_text(f"#!/bin/sh\nprintf '{_ARCHIVE_PROTOCOL.decode()}\\n'\n")
        old_helper.chmod(0o700)
        with patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(old_helper)):
            cache = set()
            _archive_tool(protocol_cache=cache)
            old_helper.write_text("#!/bin/sh\nprintf '51\\n'\n")
            with self.assertRaisesRegex(ValueError, "incompatible archive protocol"):
                self.vm.collect_artifacts(directory, destination, protocol_cache=cache)
        self.vm.powershell.assert_not_called()
        self.assertFalse(destination.exists())
        self.assertFalse(list(root.glob(".artifact-*")))

    def test_artifact_transfer_relays_whole_batches_and_stops_at_first_rejection(self):
        directory, _ = self.native_artifact_transfer()
        chunks = [bytes([index]) * TRANSFER_BYTES for index in range(4)]
        tail = b"tail"
        data = b"".join([*chunks, tail])
        batch = b"".join(base64.b64encode(chunk) + b"\n" for chunk in chunks)
        last_batch = base64.b64encode(tail) + b"\n"
        metadata = json.dumps(
            {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        ).encode()
        self.vm.powershell = Mock(
            side_effect=[
                Mock(stdout=metadata),
                Mock(stdout=batch),
                Mock(stdout=last_batch),
            ]
        )
        output = Path(self.temporary.name) / "artifacts.zip"
        cache = set()
        _archive_tool(protocol_cache=cache)
        sent = []
        sendall = socket.socket.sendall

        def record(connection, payload):
            sent.append(payload)
            return sendall(connection, payload)

        with (
            patch("subprocess.Popen", wraps=subprocess.Popen) as run,
            patch.object(socket.socket, "sendall", record),
        ):
            self.vm.collect_artifacts(directory, output, protocol_cache=cache)
        self.assertEqual(
            [call.args[0][1] for call in run.call_args_list],
            ["--config-policy-v1", "--publish-windows-artifacts-v2"],
        )
        self.assertEqual(
            run.call_args.args[0][3:], [output.name, str(len(data)), json.loads(metadata)["sha256"]]
        )
        self.assertEqual(len(sent), 6)
        self.assertEqual(sent[0], len(batch).to_bytes(8, "little"))
        self.assertIs(sent[1], batch)
        self.assertEqual(sent[2], len(last_batch).to_bytes(8, "little"))
        self.assertIs(sent[3], last_batch)
        self.assertEqual(sent[4:], [bytes(8), b"\n"])
        self.assertEqual(output.read_bytes(), data)
        for call, offsets in zip(
            self.vm.powershell.call_args_list[1:], (range(4), range(4, 5)), strict=True
        ):
            job = directory.replace("'", "''")
            script = call.args[0]
            self.assertEqual(script.count("Get-FileHash -InputStream $f"), 1)
            self.assertEqual(script.count("'--read-artifact-chunks-windows-v1'"), 1)
            self.assertIn(
                f"'--read-artifact-chunks-windows-v1' '{job}' '{len(data)}'"
                f" '{offsets[0] * TRANSFER_BYTES}' '{len(offsets)}'",
                script,
            )
        output.unlink()
        for invalid, error in (
            (b"", "truncated or malformed"),
            (batch[:-1], "truncated or malformed"),
            (batch + b"\n", "encoded batch size limit"),
            (batch.replace(b"\n", b"", 1) + b"\n", "truncated or malformed"),
            (b"!" + batch[1:], "invalid Base64"),
        ):
            with self.subTest(error=error, response_size=len(invalid)):
                self.vm.powershell = Mock(side_effect=[Mock(stdout=metadata), Mock(stdout=invalid)])
                with self.assertRaisesRegex(RuntimeError, error):
                    self.vm.collect_artifacts(directory, output)
                self.assertEqual(self.vm.powershell.call_count, 2)
                self.assertFalse(output.exists())
                self.assertEqual(list(output.parent.glob(".artifact-*")), [])

    def test_artifact_transfer_only_publishes_verified_bytes_to_a_new_path(self):
        directory, _ = self.native_artifact_transfer()
        output = Path(self.temporary.name) / "artifact.zip"
        first, last = b"a" * TRANSFER_BYTES, b"tail"
        data = first + last
        response = base64.b64encode(first) + b"\n" + base64.b64encode(last) + b"\n"
        digest = hashlib.sha256(data).hexdigest()

        for checksum, error in [("0" * 64, "checksum"), (digest, "replace")]:
            with self.subTest(error=error):
                self.vm.powershell = Mock(
                    side_effect=[
                        Mock(stdout=json.dumps({"bytes": len(data), "sha256": checksum}).encode()),
                        Mock(stdout=response),
                    ]
                )
                if error == "replace":
                    output.write_bytes(b"retained result")
                with self.assertRaisesRegex(RuntimeError, error):
                    self.vm.collect_artifacts(directory, output)
                if error == "checksum":
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(output.read_bytes(), b"retained result")
                self.assertEqual(list(output.parent.glob(".artifact-*")), [])

    def test_artifact_recovery_deadline_drops_a_partial_transfer(self):
        directory, _ = self.native_artifact_transfer()
        data = b"a" * (1024 * 1024) + b"tail"
        metadata = json.dumps(
            {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        ).encode()
        clock = 5

        def powershell(script, **_):
            nonlocal clock
            if "--archive-artifacts-windows-v1" in script:
                return Mock(stdout=metadata)
            clock = 11
            return Mock(stdout=base64.b64encode(data[:-4]))

        self.vm.powershell = Mock(side_effect=powershell)
        output = Path(self.temporary.name) / "artifacts.zip"
        with (
            patch("vm_runner.parallels.time.monotonic", side_effect=lambda: clock),
            self.assertRaisesRegex(TimeoutError, "collection exceeded its deadline"),
        ):
            self.vm.collect_artifacts(directory, output, deadline=10)
        self.assertEqual(self.vm.powershell.call_count, 2)
        self.assertTrue(
            all(call.kwargs["deadline"] == 10 for call in self.vm.powershell.call_args_list)
        )
        self.assertFalse(output.exists())
        self.assertEqual(list(output.parent.glob(".artifact-*")), [])

    def test_artifact_transport_retries_the_same_bounded_read(self):
        directory, _ = self.native_artifact_transfer()
        self.vm.log = io.BytesIO()
        first, last = b"a" * TRANSFER_BYTES, b"owned artifact"
        data = first + last
        first_frame = base64.b64encode(first) + b"\n"
        metadata = json.dumps(
            {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        ).encode()
        self.vm.powershell = Mock(
            side_effect=[
                Mock(stdout=metadata),
                subprocess.CalledProcessError(
                    255, ["guest"], output=first_frame, stderr=b"transport disconnected"
                ),
                Mock(stdout=first_frame + base64.b64encode(last) + b"\n"),
            ]
        )
        output = Path(self.temporary.name) / "artifact.zip"
        with patch("vm_runner.parallels.time", Mock(monotonic=time.monotonic)) as clock:
            self.vm.collect_artifacts(directory, output)
            clock.sleep.assert_called_once_with(3)
        self.assertEqual(output.read_bytes(), data)
        calls = self.vm.powershell.call_args_list
        self.assertEqual(calls[1].args, calls[2].args)
        command = "'--read-artifact-chunks-windows-v1'"
        script = calls[1].args[0]
        self.assertEqual(script.count(command), 1)
        self.assertIn(f"'{len(data)}' '0' '2'", script)
        self.assertNotIn(first_frame, self.vm.log.getvalue())

    def test_artifact_failure_logs_diagnostics_without_encoded_contents(self):
        directory, _ = self.native_artifact_transfer()
        self.vm.log = io.BytesIO()
        self.vm.powershell = Mock(
            side_effect=subprocess.CalledProcessError(
                255, ["guest"], output=b"encoded-artifact", stderr=b"archive failed"
            )
        )
        with (
            patch("vm_runner.parallels.time.sleep"),
            self.assertRaisesRegex(RuntimeError, "see vm.log") as raised,
        ):
            self.vm.collect_artifacts(directory, Path(self.temporary.name) / "artifacts.zip")
        self.assertNotIn("encoded-artifact", str(raised.exception))
        self.assertEqual(self.vm.log.getvalue(), b"archive failed" * 3)


if __name__ == "__main__":
    unittest.main()
