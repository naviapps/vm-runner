import base64
import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path, PureWindowsPath
from unittest.mock import Mock, patch

from tests._parallels_fixtures import guest_inspection, sealed_policy
from vm_runner import windows_local_guest, windows_runner_guest
from vm_runner.parallels import (
    RUNNER_SOURCE,
    STOP_OBSERVATION_SECONDS,
    STOP_PROBE_SECONDS,
    Parallels,
    WindowsRunner,
    invocation,
    script_frame,
    validate_machine,
)
from vm_runner.state import write_json
from vm_runner.windows_provisioning import BUILD_TARGETS


class ParallelsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.profile = {
            "vm_id": "designated",
            "vm_name": "vm-runner-windows",
            "home": self.temporary.name,
            "baseline": "baseline",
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

    def build_evidence_fixture(self):
        vm_id = "00000000-0000-4000-8000-000000000002"
        snapshot = "{00000000-0000-4000-8000-000000000003}"
        self.profile.update(
            vm_id=vm_id,
            baseline=snapshot,
            os_build=26300,
            tools_root=r"C:\tools",
            work_root=r"C:\work",
            workspace_root=r"C:\w",
        )
        self.vm.vm_id = vm_id
        self.details["ID"] = vm_id
        self.vm.validate_policy = Mock()
        evidence_path = Path(self.temporary.name) / "lease.json"
        previous = "{00000000-0000-4000-8000-000000000004}"
        evidence = {
            "schema": 1,
            "backend": "parallels",
            "lease": "00000000-0000-4000-8000-000000000001",
            "state": "finished",
            "exitCode": 0,
            "vmProfile": dict(self.profile, baseline=previous),
            "vmIdentity": dict(self.vm.identity(), baseline=previous),
            "publishedBaseline": snapshot,
            "windowsProvisioning": {
                "receiptSHA256": "a" * 64,
                "bundleSHA256": "b" * 64,
                "buildTargets": list(BUILD_TARGETS),
            },
        }
        self.profile["build_evidence"] = {"receipt": str(evidence_path), "target": BUILD_TARGETS[1]}
        self.write_build_evidence(evidence_path, evidence)
        snapshots = {snapshot: {"state": "poweroff"}}
        self.vm.run = Mock(return_value=Mock(stdout=json.dumps(snapshots).encode()))
        self.vm.details.reset_mock()
        return evidence_path, evidence

    def write_build_evidence(self, path, evidence):
        write_json(path, evidence)
        self.profile["build_evidence"]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()

    def test_restore_requires_the_selected_baseline_build_evidence(self):
        path, evidence = self.build_evidence_fixture()
        evidence["windowsProvisioning"]["executedBuildTargets"] = list(BUILD_TARGETS)
        evidence["windowsProvisioning"]["dotnetX64"] = "10.0.403"
        self.write_build_evidence(path, evidence)
        self.vm.create()
        self.assertEqual(self.vm.run.call_args.args[0], "snapshot-switch")
        self.assertEqual(
            self.receipt["windowsBuildEvidence"],
            {
                "leaseSHA256": self.profile["build_evidence"]["sha256"],
                "target": BUILD_TARGETS[1],
                "receiptSHA256": evidence["windowsProvisioning"]["receiptSHA256"],
                "bundleSHA256": evidence["windowsProvisioning"]["bundleSHA256"],
                "executedBuildTargets": list(BUILD_TARGETS),
                "dotnetX64": "10.0.403",
            },
        )

    def test_hosted_runner_exports_x64_dotnet_only_with_verified_capability(self):
        path, evidence = self.build_evidence_fixture()
        tools = r"C:\CI worker's tools"
        self.profile["tools_root"] = evidence["vmProfile"]["tools_root"] = tools
        directory = str(PureWindowsPath(self.profile["work_root"]) / self.vm.name)

        for version in (None, "10.0.403"):
            with self.subTest(dotnet_x64=version):
                if version is not None:
                    evidence["windowsProvisioning"]["dotnetX64"] = version
                self.write_build_evidence(path, evidence)
                self.receipt.pop("guestRunner", None)
                self.vm.create()
                with patch("vm_runner.parallels.WindowsRunner") as runner:
                    runner.return_value.inspect.return_value = "running"
                    self.vm.launch_runner(directory, "fixture-jit", self.vm.log)
                setup = runner.return_value.request.call_args.kwargs["setup"]

                job = PureWindowsPath(directory)
                self.assertIn(f"$env:VM_RUNNER_ARTIFACTS_DIR='{job / 'artifacts'}';", setup)
                self.assertIn(
                    f"$env:VM_RUNNER_SOURCE_MANIFEST='{job / 'sources/manifest.json'}';", setup
                )
                dotnet_x64 = "$dotnetX64" if version is not None else "$null"
                self.assertIn(f"$env:VM_RUNNER_DOTNET_X64_BIN={dotnet_x64};", setup)
                self.assertIn("$env:VM_RUNNER_SDK_TOOLING_X64_SOURCE=$null;", setup)
                self.assertIn("$env:VM_RUNNER_PREPARED_MANIFEST_SHA256=$null;", setup)
                self.assertNotIn("$env:VM_RUNNER_OWNED_VM=", setup)
                self.assertIn(r"$env:DOTNET_BIN='C:\CI worker''s tools\dotnet\dotnet.exe';", setup)
                self.assertIn(r"$env:DOTNET_ROOT='C:\CI worker''s tools\dotnet';", setup)
                self.assertIn(
                    r"$env:PATH='C:\CI worker''s tools\python;C:\CI worker''s tools\git\cmd;"
                    r"C:\CI worker''s tools\cargo\bin;C:\CI worker''s tools\dotnet;'+$env:PATH;",
                    setup,
                )
                if version is None:
                    self.assertNotIn("dotnet-x64", setup)
                else:
                    self.assertIn(
                        r"$dotnetX64='C:\CI worker''s tools\dotnet-x64\dotnet.exe';", setup
                    )
                    self.assertIn("Test-RunnerPath $dotnetX64 $false", setup)

    def test_hosted_runner_exports_only_the_completed_x64_sdk_tooling_checkout(self):
        path, evidence = self.build_evidence_fixture()
        evidence["windowsProvisioning"]["dotnetX64"] = "10.0.403"
        self.write_build_evidence(path, evidence)
        directory = str(PureWindowsPath(self.profile["work_root"]) / self.vm.name)
        self.vm.create()
        self.receipt["windowsX64SDKTooling"] = {
            "repository": "example/build-tools",
            "revision": "a" * 40,
        }
        with self.assertRaisesRegex(RuntimeError, "checkout was not verified"):
            self.vm.launch_runner(directory, "fixture-jit", self.vm.log)
        self.assertNotIn("guestRunner", self.receipt)
        self.receipt["sourceTransfer"] = {"setupComplete": True}
        with patch("vm_runner.parallels.WindowsRunner") as runner:
            runner.return_value.inspect.return_value = "running"
            self.vm.launch_runner(directory, "fixture-jit", self.vm.log)
        setup = runner.return_value.request.call_args.kwargs["setup"]
        checkout = PureWindowsPath(directory) / "sources" / "sdk-tooling-x64"
        self.assertIn(f"$sdkToolingX64='{checkout}';", setup)
        validation = setup.index("Test-RunnerPath $sdkToolingX64 $true")
        self.assertLess(
            validation, setup.index("$env:VM_RUNNER_SDK_TOOLING_X64_SOURCE=$sdkToolingX64;")
        )

    def test_profile_cannot_override_reserved_runner_environment(self):
        self.build_evidence_fixture()
        validate_machine(self.profile | {"environment": {"CARGO_HOME": r"C:\tools\cargo"}})
        for name in ("VM_RUNNER_DOTNET_X64_BIN", "vm_runner_sdk_tooling_x64_source"):
            with self.subTest(variable=name), self.assertRaisesRegex(ValueError, "reserved"):
                validate_machine(self.profile | {"environment": {name: "override"}})

    def test_invalid_build_evidence_refuses_before_vm_inspection_or_restore(self):
        path, evidence = self.build_evidence_fixture()
        for changed in (
            {"state": "cleanup-required"},
            {"exitCode": 1},
            {"publishedBaseline": "{00000000-0000-4000-8000-000000000004}"},
            {"vmProfile": evidence["vmProfile"] | {"os_build": 26200}},
            {"vmProfile": evidence["vmProfile"] | {"tools_root": r"C:\other-tools"}},
        ):
            with self.subTest(changed=changed):
                self.write_build_evidence(path, evidence | changed)
                with self.assertRaisesRegex(ValueError, "Windows build evidence"):
                    self.vm.create()
        self.write_build_evidence(path, evidence)
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "Windows build evidence"):
            self.vm.create()
        self.write_build_evidence(path, evidence)
        path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "Windows build evidence"):
            self.vm.create()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "Windows build evidence"):
            self.vm.create()
        other = path.with_name("other.json")
        write_json(other, evidence)
        path.symlink_to(other)
        with self.assertRaisesRegex(ValueError, "Windows build evidence"):
            self.vm.create()
        self.vm.details.assert_not_called()
        self.vm.run.assert_not_called()
        self.vm.save.assert_not_called()
        self.assertNotIn("vmIdentity", self.receipt)

    def test_build_evidence_for_a_replaced_vm_cannot_claim_or_restore_it(self):
        path, evidence = self.build_evidence_fixture()
        evidence["vmIdentity"]["inode"] += 1
        self.write_build_evidence(path, evidence)
        with self.assertRaisesRegex(ValueError, "Windows build evidence"):
            self.vm.create()
        self.vm.details.assert_not_called()
        self.vm.run.assert_not_called()
        self.vm.save.assert_not_called()
        self.assertNotIn("vmIdentity", self.receipt)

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
            "target": BUILD_TARGETS[1],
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
        with patch("vm_runner.parallels.subprocess.run") as run:
            self.vm.powershell(script, input=payload)
        command = run.call_args.args[0]
        self.assertLess(len(" ".join(command)), 2048)
        self.assertNotIn("one-job-secret", " ".join(command))
        self.assertEqual(run.call_args.kwargs["input"], script_frame(script) + payload)
        self.assertEqual(base64.b64decode(script_frame(script)), script.encode())
        self.assertIn("--current-user", invocation("prlctl", "designated"))

    def test_runner_rpc_deadline_includes_vm_identity_inspection(self):
        self.vm.verify = Mock()
        with (
            patch("vm_runner.parallels.time.monotonic", side_effect=[1, 4]),
            patch("vm_runner.parallels.subprocess.run") as run,
        ):
            self.vm.powershell("'status'", timeout=10, deadline=11)
        self.vm.verify.assert_called_once_with(timeout=10)
        self.assertEqual(run.call_args.kwargs["timeout"], 7)
        with (
            patch("vm_runner.parallels.time.monotonic", side_effect=[1, 12]),
            patch("vm_runner.parallels.subprocess.run") as run,
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                self.vm.powershell("'status'", timeout=10, deadline=11)
            run.assert_not_called()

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
        self.receipt["windowsProvisioning"] = {"buildTargets": list(BUILD_TARGETS)}
        self.assertEqual(self.vm.publish_baseline("prepared", "Public tools only"), baseline)
        self.vm.info.assert_called_once()
        self.vm.is_running.assert_called_once()
        self.assertEqual(
            [check.args for check in self.vm.validate_policy.call_args_list],
            [(running,), (stopped,), (stopped,)],
        )
        self.assertEqual(self.receipt["publishedBaseline"], baseline)
        self.assertNotIn("windowsProvisioning", self.receipt)
        self.assertEqual(self.profile["baseline"], "baseline")

    def provisioning_fixture(self, **overrides):
        self.profile.update(
            os_build=26300, tools_root=r"C:\tools", work_root=r"C:\work", workspace_root=r"C:\w"
        )
        data = json.dumps(
            {
                "schema": 2,
                "architecture": "arm64",
                "activated": True,
                "secureBoot": True,
                "tpmReady": True,
                "build": "26300",
                "bundleSha256": "b" * 64,
                "buildTargets": list(BUILD_TARGETS),
                "toolsRoot": self.profile["tools_root"],
                "workRoot": self.profile["work_root"],
                "workspaceRoot": self.profile["workspace_root"],
            }
            | overrides
        ).encode()
        self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=base64.b64encode(data)))
        return hashlib.sha256(data).hexdigest()

    def test_publication_binds_verified_target_receipt_to_new_snapshot(self):
        baseline = self.publication_fixture()
        digest = self.provisioning_fixture(
            executedBuildTargets=list(BUILD_TARGETS),
            tools={"dotnet": "10.0.403"},
            dotnetX64="10.0.403",
        )

        def inspect_before_stopping(*args):
            self.vm.run.assert_not_called()
            self.assertIn(r"C:\tools\windows-provisioning.json", args[0])
            self.assertIn("ReadBytes($limit+1)", args[0])
            return Mock(stdout=observation)

        observation = self.vm._idempotent_powershell.return_value.stdout
        self.vm._idempotent_powershell.side_effect = inspect_before_stopping
        self.assertEqual(
            self.vm.publish_baseline("prepared", "Public tools only", provisioning_sha256=digest),
            baseline,
        )
        self.assertEqual(
            self.receipt["windowsProvisioning"],
            {
                "receiptSHA256": digest,
                "bundleSHA256": "b" * 64,
                "buildTargets": list(BUILD_TARGETS),
                "executedBuildTargets": list(BUILD_TARGETS),
                "dotnetX64": "10.0.403",
            },
        )
        self.assertEqual(self.receipt["publishedBaseline"], baseline)

    def test_bad_provisioning_evidence_never_stops_the_guest_or_seals_snapshot(self):
        for overrides, override_digest, message in (
            ({}, "d" * 64, "differs from the supplied SHA-256"),
            ({"schema": 1}, None, "lacks verified build targets"),
            ({"buildTargets": [BUILD_TARGETS[0]]}, None, "lacks verified build targets"),
            ({"executedBuildTargets": [BUILD_TARGETS[0]]}, None, "Invalid executed Windows"),
            ({"build": "26100"}, None, "lacks verified build targets"),
            ({"toolsRoot": r"C:\other"}, None, "different guest paths"),
            ({"secureBoot": 1}, None, "lacks verified build targets"),
            ({"dotnetX64": "10.0.403"}, None, "version differs from the native SDK version"),
            (
                {"dotnetX64": "10.0.403", "tools": {"dotnet": "10.0.404"}},
                None,
                "version differs from the native SDK version",
            ),
            (
                {"dotnetX64": "10.0.403-preview.1", "tools": {"dotnet": "10.0.403-preview.1"}},
                None,
                "Invalid verified Windows x64",
            ),
        ):
            with self.subTest(overrides=overrides, override_digest=override_digest):
                self.publication_fixture()
                digest = self.provisioning_fixture(**overrides)
                with self.assertRaisesRegex(ValueError, message):
                    self.vm.publish_baseline(
                        "prepared",
                        "Public tools only",
                        provisioning_sha256=override_digest or digest,
                    )
                self.vm.run.assert_not_called()
                self.assertNotIn("publishedBaseline", self.receipt)
                self.assertNotIn("windowsProvisioning", self.receipt)

    def test_unknown_snapshot_outcome_records_one_attempt_without_publishing_evidence(self):
        self.publication_fixture()
        digest = self.provisioning_fixture()
        self.vm.run.side_effect = [
            Mock(),
            Mock(stdout="{}"),
            subprocess.TimeoutExpired("snapshot", 600),
        ]
        with self.assertRaises(subprocess.TimeoutExpired):
            self.vm.publish_baseline("prepared", "Public tools only", provisioning_sha256=digest)
        self.assertEqual(self.receipt["baselinePublicationAttempted"], "prepared")
        self.assertNotIn("windowsProvisioning", self.receipt)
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

    def source_archive(self, *, size=2 * 1024 * 1024 + 100):
        self.runner_archive()
        self.vm.verify = Mock()
        self.vm.is_running = Mock(return_value=True)
        root = Path(self.temporary.name).resolve() / "guest"
        self.guest_path = lambda value: root.joinpath(*PureWindowsPath(value).parts[1:])
        self.runner_directory = r"C:\work\vm-runner-job"
        self.guest_path(self.runner_directory).mkdir(parents=True)
        data = os.urandom(size)
        self.source_revision = "a" * 40
        archive = Path(self.temporary.name) / "sources.zip"
        with zipfile.ZipFile(archive, "w") as packed:
            packed.writestr(
                "manifest.json",
                json.dumps(
                    [
                        {
                            "bundle": "0.bundle",
                            "revision": self.source_revision,
                            "url": "https://github.com/example/private.git",
                            "sha256": hashlib.sha256(data).hexdigest(),
                        }
                    ]
                ),
            )
            packed.writestr("0.bundle", data)
        self.source_calls, self.clone_calls = [], []
        self.drop_chunk, self.drop_setup, self.drop_setup_before = False, False, False
        self.setup_pending = False

        def git(command, **options):
            self.assertNotIn("GH_TOKEN", options["env"])
            if "clone" in command:
                Path(command[-1]).mkdir()
                self.clone_calls.append(command)
                return Mock(returncode=0, stdout=b"")
            return Mock(returncode=0, stdout=self.source_revision.encode())

        self.git = git

        def transport(script, **options):
            if "input" not in options:  # Private ACL setup, no command payload.
                return Mock(stdout=b"")
            value = json.loads(options["input"])
            action = value["action"]
            self.source_calls.append((action, value, options))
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
                windows_local_guest.store_chunk(value)
                if self.drop_chunk:
                    self.drop_chunk = False
                    raise subprocess.CalledProcessError(255, ["lost-chunk-ack"])
                return Mock(stdout=b"")
            if action == "extract":
                windows_local_guest.extract(value)
                return Mock(stdout=b"")
            self.assertEqual(action, "sources")
            if self.drop_setup_before:
                self.drop_setup_before = False
                raise subprocess.CalledProcessError(255, ["dropped-source-setup"])
            if self.setup_pending:
                return Mock(stdout=b'{"pending":true}')
            with patch("vm_runner.windows_runner_guest.subprocess.run", side_effect=git):
                result = windows_runner_guest.prepare_sources(value)
            if self.drop_setup:
                self.drop_setup = False
                raise subprocess.CalledProcessError(255, ["lost-source-setup-ack"])
            return Mock(stdout=json.dumps(result).encode())

        self.vm.powershell = Mock(side_effect=transport)
        return archive, hashlib.sha256(archive.read_bytes()).hexdigest()

    def test_sources_use_existing_chunk_upload_and_recover_lost_chunk_and_setup_ack(self):
        chunk_bytes = windows_local_guest.SOURCE_CHUNK_BYTES
        archive, digest = self.source_archive(size=2 * chunk_bytes + 100)
        self.drop_chunk, self.drop_setup = True, True
        with patch("vm_runner.local_windows.time.sleep"):
            self.vm.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        transfer = self.receipt["sourceTransfer"]
        self.assertNotEqual(transfer["name"], self.receipt["name"])
        self.assertTrue(transfer["sourceArchive"]["complete"])
        self.assertEqual(transfer["sourceArchive"]["sha256"], digest)
        self.assertEqual(
            transfer["sourceArchive"]["transportRetries"], [{"offset": 0, "attempt": 1}]
        )
        self.assertEqual(transfer["setupTransportRetries"], 1)
        self.assertTrue(transfer["setupComplete"])
        self.assertEqual(len(self.clone_calls), 1)
        actions = [call[0] for call in self.source_calls]
        self.assertEqual(actions.count("initialize"), 1)
        self.assertEqual(actions.count("extract"), 1)
        self.assertEqual(actions.count("sources"), 2)
        chunks = [call[1] for call in self.source_calls if call[0] == "chunk"]
        self.assertEqual(
            [chunk["offset"] for chunk in chunks], [0, 0, chunk_bytes, 2 * chunk_bytes]
        )
        self.assertEqual(chunks[0]["data"], chunks[1]["data"])
        self.assertTrue(
            all(len(base64.b64decode(chunk["data"])) <= chunk_bytes for chunk in chunks)
        )
        destination = self.guest_path(self.runner_directory)
        self.assertTrue((destination / "sources/manifest.json").is_file())
        self.assertTrue((destination / "sources/0.git").is_dir())
        self.assertIn(
            "insteadOf = https://github.com/example/private.git",
            (destination / "gitconfig").read_text(),
        )
        self.assertNotIn("guestRunner", self.receipt)
        self.assertFalse(any(action == "execute" for action in actions))
        self.assertFalse(any(key in self.receipt for key in ("registrationAttempted", "runnerID")))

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
            self.vm.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertEqual(attempts, [attempts[0], attempts[0]])
        actions = [call[0] for call in self.source_calls]
        self.assertEqual(actions.count("initialize"), 1)
        self.assertEqual(actions.count("source-owned"), 2)
        self.assertEqual(actions.count("extract"), 1)
        offsets = [call[1]["offset"] for call in self.source_calls if call[0] == "chunk"]
        self.assertEqual(len(offsets), len(set(offsets)))
        self.assertTrue(self.receipt["sourceTransfer"]["setupComplete"])
        self.assertEqual(len(self.clone_calls), 1)

    def test_source_digest_failure_has_no_guest_effects_or_transfer_receipt(self):
        archive, _ = self.source_archive()
        with self.assertRaisesRegex(RuntimeError, "configured checksum"):
            self.vm.install_sources(self.runner_directory, archive, "0" * 64, io.BytesIO())
        self.vm.powershell.assert_not_called()
        self.assertNotIn("sourceTransfer", self.receipt)

    def test_candidate_sources_require_sealed_x64_dotnet_evidence_before_transfer(self):
        archive, digest = self.source_archive()
        self.receipt["windowsX64SDKTooling"] = {
            "repository": "example/build-tools",
            "revision": "a" * 40,
        }
        with self.assertRaisesRegex(RuntimeError, "sealed x64 .NET SDK evidence"):
            self.vm.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.vm.powershell.assert_not_called()
        self.assertNotIn("sourceTransfer", self.receipt)

    def test_source_transfer_uses_verified_snapshot_after_host_path_changes(self):
        archive, digest = self.source_archive()
        accepted = archive.read_bytes()

        def save():
            # The initial receipt is saved after the configured digest check,
            # before ZIP validation or any guest work.
            if set(self.receipt["sourceTransfer"]) == {"name", "lease"}:
                self.vm.powershell.assert_not_called()
                archive.write_bytes(b"replacement after verification")

        self.vm.save.side_effect = save
        self.vm.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        transfer = self.receipt["sourceTransfer"]
        chunks = [value for action, value, _ in self.source_calls if action == "chunk"]
        self.assertEqual(b"".join(base64.b64decode(chunk["data"]) for chunk in chunks), accepted)
        self.assertEqual(
            transfer["sourceArchive"], {"bytes": len(accepted), "sha256": digest, "complete": True}
        )
        self.assertTrue(transfer["setupComplete"])
        self.assertEqual(archive.read_bytes(), b"replacement after verification")

    def test_verified_source_archive_still_requires_safe_zip_members(self):
        archive, _ = self.source_archive()
        with zipfile.ZipFile(archive, "w") as packed:
            packed.writestr("lease.json", b"owned by the workspace")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()

        with self.assertRaisesRegex(ValueError, "ownership record"):
            self.vm.install_sources(self.runner_directory, archive, digest, io.BytesIO())

        self.vm.powershell.assert_not_called()
        self.assertEqual(set(self.receipt["sourceTransfer"]), {"name", "lease"})

    def test_direct_offline_sources_upload_the_unlinked_verified_archive(self):
        archive, digest = self.source_archive()
        accepted = archive.read_bytes()
        with (
            archive.open("rb") as stream,
            patch("vm_runner.local_windows._source_snapshot") as snapshot,
        ):
            archive.unlink()
            self.vm.install_sources(
                self.runner_directory,
                archive,
                digest,
                io.BytesIO(),
                verified_archive=(stream, len(accepted), digest),
            )
            snapshot.assert_not_called()
        chunks = [value for action, value, _ in self.source_calls if action == "chunk"]
        self.assertEqual(b"".join(base64.b64decode(chunk["data"]) for chunk in chunks), accepted)
        transfer = self.receipt["sourceTransfer"]
        self.assertEqual(
            transfer["sourceArchive"], {"bytes": len(accepted), "sha256": digest, "complete": True}
        )
        self.assertTrue(transfer["setupComplete"])
        self.assertEqual(len(self.clone_calls), 1)

    def test_dropped_source_setup_before_guest_body_recovers_with_one_clone(self):
        archive, digest = self.source_archive()
        self.drop_setup_before = True
        with patch("vm_runner.parallels.time.sleep"):
            self.vm.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertTrue(self.receipt["sourceTransfer"]["setupComplete"])
        self.assertEqual(self.receipt["sourceTransfer"]["setupTransportRetries"], 1)
        self.assertEqual(len(self.clone_calls), 1)

    def test_source_setup_transport_failures_are_bounded_and_keep_receipt_incomplete(self):
        archive, digest = self.source_archive()
        normal = self.vm.powershell.side_effect
        attempts = []

        def lost(script, **options):
            if options.get("input") and json.loads(options["input"])["action"] == "sources":
                attempts.append(options["input"])
                raise subprocess.CalledProcessError(255, ["lost-setup"])
            return normal(script, **options)

        self.vm.powershell.side_effect = lost
        with patch("vm_runner.parallels.time.sleep"):
            with self.assertRaisesRegex(RuntimeError, "inspection failed"):
                self.vm.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertEqual(len(attempts), 3)
        self.assertTrue(all(payload == attempts[0] for payload in attempts))
        self.assertNotIn("setupComplete", self.receipt["sourceTransfer"])
        self.assertEqual(len(self.clone_calls), 0)

    def test_source_setup_owner_error_never_retries_or_claims_completion(self):
        archive, digest = self.source_archive()
        transport = self.vm.powershell.side_effect

        def denied(script, **options):
            if options.get("input") and json.loads(options["input"])["action"] == "sources":
                raise subprocess.CalledProcessError(
                    1, ["foreign-owner"], stderr=b"private response"
                )
            return transport(script, **options)

        self.vm.powershell.side_effect = denied
        with self.assertRaisesRegex(RuntimeError, "ownership inspection failed") as error:
            self.vm.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertNotIn("private response", str(error.exception))
        self.assertNotIn("setupComplete", self.receipt["sourceTransfer"])
        self.assertEqual(len(self.clone_calls), 0)

    def test_source_setup_pending_is_bounded_without_product_execution(self):
        archive, digest = self.source_archive()
        self.setup_pending = True
        clock = [0]
        with (
            patch("vm_runner.parallels.time.monotonic", side_effect=lambda: clock[0]),
            patch(
                "vm_runner.parallels.time.sleep",
                side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
            ),
        ):
            with self.assertRaisesRegex(TimeoutError, "remains incomplete"):
                self.vm.install_sources(self.runner_directory, archive, digest, io.BytesIO())
        self.assertEqual(clock[0], 120)
        self.assertNotIn("setupComplete", self.receipt["sourceTransfer"])
        self.assertEqual(len(self.clone_calls), 0)

    def test_runner_installation_checks_source_before_guest_effects(self):
        archive, digest = self.runner_archive()
        self.vm.powershell = Mock()
        self.vm._idempotent_powershell = Mock()
        with self.assertRaisesRegex(RuntimeError, "configured checksum"):
            self.vm.install_runner(archive, "0" * 64, io.BytesIO())
        archive.write_bytes(archive.read_bytes() + b"changed host archive")
        with self.assertRaisesRegex(RuntimeError, "configured checksum"):
            self.vm.install_runner(archive, digest, io.BytesIO())
        self.vm.powershell.assert_not_called()
        self.vm._idempotent_powershell.assert_not_called()

    def test_runner_cache_hit_uses_explicit_digest_path_without_archive_transfer(self):
        archive, _ = self.runner_archive()
        with zipfile.ZipFile(archive, "a") as fixture:
            fixture.writestr("bin/fixture.bin", b"x" * (1024 * 1024))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.profile["tools_root"] = r"D:\CI tools' [private]"
        self.vm.powershell = Mock(return_value=Mock(stdout=b"complete\r\n"))
        self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"hit\r\n"))
        with patch("vm_runner.parallels.base64.b64encode") as encode:
            self.assertEqual(
                self.vm.install_runner(archive, digest, io.BytesIO()), r"C:\work\vm-runner-job"
            )
            encode.assert_not_called()
        probe = self.vm._idempotent_powershell.call_args_list[0].args[0]
        self.vm._idempotent_powershell.assert_called_once()
        expected_cache = "D:\\CI tools'' [private]\\runner-cache\\" + digest + ".zip"
        self.assertIn("$c='" + expected_cache + "'", probe)
        self.vm.powershell.assert_called_once()
        install = self.vm.powershell.call_args.args[0]
        self.assertIn("$c='" + expected_cache + "'", install)
        self.assertIn("Assert-RunnerArchive $c;[IO.File]::Copy($c,$z,$false);", install)
        self.assertNotIn("FromBase64String", install)
        self.assertEqual(self.vm.powershell.call_args.kwargs["input"], b"")
        self.assertLess(len(script_frame(install)), 8192)
        self.assertIs(self.receipt["runnerCacheHit"], True)
        self.vm.save.assert_called_once()

    def test_missing_runner_cache_transfers_only_the_validated_host_archive(self):
        archive, digest = self.runner_archive()
        self.vm.powershell = Mock(return_value=Mock(stdout=b"complete\r\n"))
        self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"missing\r\n"))
        self.vm.install_runner(archive, digest, io.BytesIO())
        self.vm._idempotent_powershell.assert_called_once()
        self.vm.powershell.assert_called_once()
        install = self.vm.powershell.call_args.args[0]
        self.assertNotIn("[IO.File]::Copy", install)
        self.assertIn("[IO.FileMode]::CreateNew", install)
        self.assertEqual(
            self.vm.powershell.call_args.kwargs["input"], base64.b64encode(archive.read_bytes())
        )
        self.assertIs(self.receipt["runnerCacheHit"], False)
        self.vm.save.assert_called_once()

    def test_cache_and_job_paths_reject_links_and_unexpected_types_before_use(self):
        archive, digest = self.runner_archive()
        self.vm.powershell = Mock(return_value=Mock(stdout=b"complete\r\n"))
        self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"hit\r\n"))
        self.vm.install_runner(archive, digest, io.BytesIO())
        probe = self.vm._idempotent_powershell.call_args.args[0]
        install = self.vm.powershell.call_args.args[0]
        for script in (probe, install):
            self.assertIn("$h='" + digest + "'", script)
            self.assertIn("Test-RunnerPath $parent $true", script)
            self.assertIn("Get-Item -LiteralPath $p -Force -ErrorAction Stop", script)
            self.assertIn("catch [System.Management.Automation.ItemNotFoundException]", script)
            self.assertIn(
                "[IO.Directory]::GetFileSystemEntries($parent,[IO.Path]::GetFileName($p)).Length",
                script,
            )
            self.assertLess(
                script.index("throw 'Uninspectable runner path'"), script.index("return $false\n")
            )
            self.assertIn("$item -isnot [IO.DirectoryInfo]", script)
            self.assertIn("$item -isnot [IO.FileInfo]", script)
            self.assertIn("[IO.FileAttributes]::ReparsePoint", script)
            self.assertIn("$item.LinkType", script)
            self.assertIn("throw 'Unsafe runner path", script)
            self.assertIn("if(-not(Test-RunnerPath $p $false) -or", script)
            self.assertIn(
                "(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() -ne $h",
                script,
            )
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
        ):
            with self.subTest(failure=failure):
                self.vm.powershell = Mock(
                    side_effect=subprocess.CalledProcessError(1, ["guest"], stderr=failure.encode())
                )
                self.vm.save.reset_mock()
                with patch("vm_runner.parallels.base64.b64encode") as encode:
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.vm.install_runner(archive, digest, io.BytesIO())
                    encode.assert_not_called()
                self.vm.powershell.assert_called_once()
                self.assertEqual(self.vm.powershell.call_args.kwargs["capture_output"], True)
                self.assertNotIn("New-Item", self.vm.powershell.call_args.args[0])
                self.assertNotIn("runnerCacheHit", self.receipt)
                self.vm.save.assert_not_called()

    def test_unknown_cache_response_is_not_treated_as_a_miss(self):
        archive, digest = self.runner_archive()
        self.vm.powershell = Mock()
        for response in (b"", b"complete", b"hit\r\nmissing", b"incomplete"):
            with self.subTest(response=response):
                self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=response))
                with self.assertRaisesRegex(RuntimeError, "Unexpected runner cache"):
                    self.vm.install_runner(archive, digest, io.BytesIO())
                self.vm.powershell.assert_not_called()

    def test_cache_changed_after_probe_never_uses_fallback_or_retries_installation(self):
        archive, digest = self.runner_archive()
        self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"hit\r\n"))
        self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(1, ["guest"]))
        with (
            patch("vm_runner.parallels.time.sleep") as sleep,
            patch("vm_runner.parallels.base64.b64encode") as encode,
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                self.vm.install_runner(archive, digest, io.BytesIO())
            sleep.assert_not_called()
            encode.assert_not_called()
        self.vm.powershell.assert_called_once()
        self.vm._idempotent_powershell.assert_called_once()
        self.assertNotIn("runnerCacheHit", self.receipt)

    def test_cache_inspection_transport_retries_only_the_read_only_probe(self):
        archive, digest = self.runner_archive()
        transport = subprocess.CalledProcessError(255, ["guest"])
        self.vm.powershell = Mock(
            side_effect=[transport, Mock(stdout=b"hit\r\n"), Mock(stdout=b"complete\r\n")]
        )
        with patch("vm_runner.parallels.time.sleep") as sleep:
            self.vm.install_runner(archive, digest, io.BytesIO())
            sleep.assert_called_once_with(3)
        probe, retry, install = self.vm.powershell.call_args_list
        self.assertEqual(probe, retry)
        self.assertNotIn("New-Item", probe.args[0])
        self.assertIn("[IO.File]::Copy", install.args[0])
        self.assertIs(self.receipt["runnerCacheHit"], True)

    def test_cache_inspection_transport_failure_is_bounded_without_installation(self):
        archive, digest = self.runner_archive()
        self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(255, ["guest"]))
        with patch("vm_runner.parallels.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "runner cache inspection transport failed"):
                self.vm.install_runner(archive, digest, io.BytesIO())
            self.assertEqual(sleep.call_count, 2)
        self.assertEqual(self.vm.powershell.call_count, 3)
        self.assertTrue(
            all(
                call == self.vm.powershell.call_args_list[0]
                for call in self.vm.powershell.call_args_list
            )
        )
        self.assertNotIn("New-Item", self.vm.powershell.call_args.args[0])
        self.assertNotIn("runnerCacheHit", self.receipt)

    def test_runner_installation_retries_only_when_transport_lost_before_creation(self):
        archive, digest = self.runner_archive()
        transport = subprocess.CalledProcessError(255, ["guest"])
        for cache_state in (b"hit\r\n", b"missing\r\n"):
            with self.subTest(cache=cache_state):
                self.vm.powershell = Mock(side_effect=[transport, Mock(stdout=b"complete\r\n")])
                self.vm._idempotent_powershell = Mock(
                    side_effect=[
                        Mock(stdout=cache_state),
                        Mock(stdout=b"absent\r\n"),
                    ]
                )
                with patch("vm_runner.parallels.time.sleep") as sleep:
                    self.assertEqual(
                        self.vm.install_runner(archive, digest, io.BytesIO()),
                        "C:\\work\\vm-runner-job",
                    )
                    sleep.assert_called_once_with(3)
                self.assertEqual(self.vm.powershell.call_count, 2)
                first, second = self.vm.powershell.call_args_list
                self.assertEqual(first, second)
                self.assertEqual(
                    first.kwargs["input"],
                    b""
                    if cache_state.startswith(b"hit")
                    else base64.b64encode(archive.read_bytes()),
                )

    def test_completed_runner_is_reused_after_lost_response_without_reinstallation(self):
        archive, digest = self.runner_archive()
        for cache_state in (b"hit\r\n", b"missing\r\n"):
            with self.subTest(cache=cache_state):
                self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(255, ["guest"]))
                self.vm._idempotent_powershell = Mock(
                    side_effect=[Mock(stdout=cache_state), Mock(stdout=b"complete\r\n")]
                )
                with patch("vm_runner.parallels.time.sleep") as sleep:
                    self.assertEqual(
                        self.vm.install_runner(archive, digest, io.BytesIO()),
                        "C:\\work\\vm-runner-job",
                    )
                    sleep.assert_not_called()
                self.vm.powershell.assert_called_once()
                self.assertEqual(self.receipt["runnerCacheHit"], cache_state.startswith(b"hit"))

    def test_lost_install_and_inspection_responses_never_repeat_completed_install(self):
        archive, digest = self.runner_archive()
        transport = subprocess.CalledProcessError(255, ["guest"])
        self.vm.powershell = Mock(
            side_effect=[
                Mock(stdout=b"hit\r\n"),
                transport,
                transport,
                Mock(stdout=b"complete\r\n"),
            ]
        )
        with patch("vm_runner.parallels.time.sleep") as sleep:
            self.assertEqual(
                self.vm.install_runner(archive, digest, io.BytesIO()), r"C:\work\vm-runner-job"
            )
            sleep.assert_called_once_with(3)
        _, install, inspect, retry = self.vm.powershell.call_args_list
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
                self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"hit\r\n"))
                with self.assertRaisesRegex(RuntimeError, "partial or changed"):
                    self.vm.install_runner(archive, digest, io.BytesIO())
                self.vm.powershell.assert_called_once()
                self.vm._idempotent_powershell.assert_called_once()
                self.assertNotIn("runnerCacheHit", self.receipt)

    def test_partial_runner_and_policy_failures_are_never_retried(self):
        archive, digest = self.runner_archive()
        for cache_state in (b"hit\r\n", b"missing\r\n"):
            with self.subTest(cache=cache_state):
                self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(255, ["guest"]))
                self.vm._idempotent_powershell = Mock(
                    side_effect=[Mock(stdout=cache_state), Mock(stdout=b"incomplete\r\n")]
                )
                with patch("vm_runner.parallels.time.sleep") as sleep:
                    with self.assertRaisesRegex(RuntimeError, "partial or changed"):
                        self.vm.install_runner(archive, digest, io.BytesIO())
                    sleep.assert_not_called()
                self.vm.powershell.assert_called_once()
                self.assertNotIn("runnerCacheHit", self.receipt)
        self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(1, ["guest"]))
        self.vm._idempotent_powershell = Mock(return_value=Mock(stdout=b"hit\r\n"))
        with self.assertRaises(subprocess.CalledProcessError):
            self.vm.install_runner(archive, digest, io.BytesIO())
        self.vm._idempotent_powershell.assert_called_once()

    def test_runner_installation_transport_retries_are_bounded(self):
        archive, digest = self.runner_archive()
        self.vm.powershell = Mock(side_effect=subprocess.CalledProcessError(255, ["guest"]))
        self.vm._idempotent_powershell = Mock(
            side_effect=[
                Mock(stdout=b"hit\r\n"),
                Mock(stdout=b"absent\r\n"),
                Mock(stdout=b"absent\r\n"),
                Mock(stdout=b"absent\r\n"),
            ]
        )
        with patch("vm_runner.parallels.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "installation transport failed"):
                self.vm.install_runner(archive, digest, io.BytesIO())
            self.assertEqual(sleep.call_count, 2)
        self.assertEqual(self.vm.powershell.call_count, 3)

    def test_boot_readiness_bounds_transport_and_retries_inside_boot_deadline(self):
        self.receipt["vmIdentity"] = self.vm.identity()
        self.vm.run = Mock()
        self.profile["boot_timeout"] = 12
        now = 100

        def times_out(script, **kwargs):
            nonlocal now
            self.assertLess(script.index("V1 desktop"), script.index("OpenInputDesktop"))
            self.assertEqual(kwargs["deadline"], 110)
            self.assertEqual(kwargs["timeout"], 10)
            self.assertEqual(kwargs["stderr"], subprocess.PIPE)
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

    def test_info_retries_only_guest_transport_and_preserves_policy_failures(self):
        self.profile.update(
            workspace_root="C:\\w",
            work_root="C:\\work",
            tools_root=r"D:\CI tools' [candidate]",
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
        self.assertIn(
            r"Test-Path -LiteralPath 'D:\CI tools'' [candidate]\python\python.exe' -PathType Leaf",
            self.vm.powershell.call_args.args[0],
        )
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

                def invoke(script, *, timeout, deadline, capture_output):
                    nonlocal now
                    self.assertEqual(timeout, 90)
                    self.assertTrue(capture_output)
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

    def recovery_runner(self):
        self.runner_archive()
        directory = str(PureWindowsPath(self.profile["work_root"]) / self.receipt["name"])
        record = {
            "directory": directory,
            "nonce": "fixture",
            "sourceSHA256": hashlib.sha256(RUNNER_SOURCE.read_bytes()).hexdigest(),
        }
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
        self.assertEqual(json.loads(payload), dict(self.receipt["guestRunner"], action="status"))
        self.vm.collect_artifacts.assert_called_once()
        self.assertEqual(self.vm.collect_artifacts.call_args.args, (directory, destination))
        self.assertGreater(self.vm.collect_artifacts.call_args.kwargs["deadline"], 0)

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
            patch("vm_runner.parallels.time.monotonic", side_effect=[0, 31]),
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

    def test_artifact_transfer_reassembles_bounded_chunks_and_rejects_truncation(self):
        self.profile["tools_root"] = "C:\\tools"
        data = b"a" * (1024 * 1024) + b"tail"
        metadata = json.dumps(
            {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        ).encode()
        self.vm.powershell = Mock(
            side_effect=[
                Mock(stdout=metadata),
                Mock(stdout=base64.b64encode(data[: 1024 * 1024])),
                Mock(stdout=base64.b64encode(data[1024 * 1024 :])),
            ]
        )
        output = Path(self.temporary.name) / "artifacts.zip"
        self.vm.collect_artifacts("C:\\job", output)
        self.assertEqual(output.read_bytes(), data)
        output.unlink()
        self.vm.powershell = Mock(
            side_effect=[
                Mock(stdout=metadata),
                Mock(stdout=base64.b64encode(data[: 1024 * 1024])),
                Mock(stdout=b""),
            ]
        )
        with self.assertRaisesRegex(RuntimeError, "truncated"):
            self.vm.collect_artifacts("C:\\job", output)
        self.assertFalse(output.exists())
        self.assertEqual(list(output.parent.glob(".artifact-*")), [])

    def test_artifact_transfer_only_publishes_verified_bytes_to_a_new_path(self):
        self.profile["tools_root"] = "C:\\tools"
        output = Path(self.temporary.name) / "artifact.zip"
        data = b"a" * (1024 * 1024) + b"tail"
        digest = hashlib.sha256(data).hexdigest()

        for checksum, error in [("0" * 64, "checksum"), (digest, "replace")]:
            with self.subTest(error=error):
                self.vm.powershell = Mock(
                    side_effect=[
                        Mock(stdout=json.dumps({"bytes": len(data), "sha256": checksum}).encode()),
                        Mock(stdout=base64.b64encode(data[: 1024 * 1024])),
                        Mock(stdout=base64.b64encode(data[1024 * 1024 :])),
                    ]
                )
                if error == "replace":
                    output.write_bytes(b"retained result")
                with self.assertRaisesRegex(RuntimeError, error):
                    self.vm.collect_artifacts("C:\\job", output)
                if error == "checksum":
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(output.read_bytes(), b"retained result")
                self.assertEqual(list(output.parent.glob(".artifact-*")), [])

    def test_artifact_recovery_deadline_drops_a_partial_transfer(self):
        self.profile["tools_root"] = "C:\\tools"
        data = b"a" * (1024 * 1024) + b"tail"
        metadata = json.dumps(
            {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        ).encode()
        self.vm.powershell = Mock(
            side_effect=[Mock(stdout=metadata), Mock(stdout=base64.b64encode(data[:-4]))]
        )
        output = Path(self.temporary.name) / "artifacts.zip"
        with (
            patch("vm_runner.parallels.time.monotonic", side_effect=[5, 8, 11]),
            self.assertRaisesRegex(TimeoutError, "collection exceeded its deadline"),
        ):
            self.vm.collect_artifacts("C:\\job", output, deadline=10)
        self.assertEqual(self.vm.powershell.call_count, 2)
        self.assertTrue(
            all(call.kwargs["deadline"] == 10 for call in self.vm.powershell.call_args_list)
        )
        self.assertFalse(output.exists())
        self.assertEqual(list(output.parent.glob(".artifact-*")), [])

    def test_artifact_transport_retries_the_same_bounded_read(self):
        self.profile["tools_root"] = "C:\\tools"
        self.vm.log = io.BytesIO()
        data = b"owned artifact"
        metadata = json.dumps(
            {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        ).encode()
        self.vm.powershell = Mock(
            side_effect=[
                Mock(stdout=metadata),
                subprocess.CalledProcessError(255, ["guest"], stderr=b"transport disconnected"),
                Mock(stdout=base64.b64encode(data)),
            ]
        )
        output = Path(self.temporary.name) / "artifact.zip"
        with patch("vm_runner.parallels.time.sleep") as sleep:
            self.vm.collect_artifacts("C:\\job", output)
            sleep.assert_called_once_with(3)
        self.assertEqual(output.read_bytes(), data)
        calls = self.vm.powershell.call_args_list
        self.assertEqual(calls[1].args, calls[2].args)
        self.assertIn("OpenRead", calls[1].args[0])

    def test_pending_artifact_archive_is_bounded_and_never_claimed_complete(self):
        self.profile["tools_root"] = "C:\\tools"
        self.vm.powershell = Mock(return_value=Mock(stdout=b'{"pending":true}'))
        output = Path(self.temporary.name) / "artifact.zip"
        with patch("vm_runner.parallels.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "did not complete"):
                self.vm.collect_artifacts("C:\\job", output)
            self.assertEqual(sleep.call_count, 2)
        self.assertFalse(output.exists())

    def test_artifact_failure_logs_diagnostics_without_encoded_contents(self):
        self.profile["tools_root"] = "C:\\tools"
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
            self.vm.collect_artifacts("C:\\job", Path(self.temporary.name) / "artifacts.zip")
        self.assertNotIn("encoded-artifact", str(raised.exception))
        self.assertEqual(self.vm.log.getvalue(), b"archive failed" * 3)


if __name__ == "__main__":
    unittest.main()
