import io
import json
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tests._receipt_fixture import receipt_binary
from vm_runner.tart import Tart
from vm_runner.vm import (
    Runtime,
    StorageUnavailable,
    TartExecutableError,
    TartSourceArchive,
    TartVM,
    fingerprint,
)


class VMTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(receipt_binary())))

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.tart = self.root / "tart"
        self.tart.write_bytes(b"\xca\xfe\xba\xbe")
        self.tart.chmod(0o700)
        self.host = {"tart": str(self.tart), "tart_home": str(self.root)}
        self.profile = {
            "image": "ghcr.io/example/fixture@sha256:" + "a" * 64,
            "cpu": 2,
            "memory": 2048,
        }
        self.receipt = {"name": "vm-fixture"}
        self.events = []
        self.running = False
        self.partial = False
        self.clock = 0
        self.pid_identity = "fixture pid start time command"
        self.tart_run_help = ""
        self.process = Mock(pid=123)
        self.process.poll.side_effect = lambda: None if self.running else 0
        self.process.wait.side_effect = lambda **options: None

        def popen(command, **options):
            self.events.append(tuple(command[1:]))
            self.running = True
            self.process.returncode = None
            return self.process

        self.runtime = Runtime(
            run=self.run_command,
            popen=popen,
            identity=lambda pid, **_: self.pid_identity,
            monotonic=lambda: self.clock,
            sleep=lambda seconds: setattr(self, "clock", self.clock + seconds),
        )
        self.save = Mock()
        self.vm = TartVM(
            self.host, self.profile, self.receipt, self.save, io.BytesIO(), runtime=self.runtime
        )

    def run_command(self, command, **options):
        arguments = command[1:]
        self.events.append(tuple(arguments))
        output = ""
        if arguments[0] == "list":
            output = json.dumps([{"Name": self.receipt["name"], "Running": self.running}])
        elif arguments[0] == "--version":
            output = "Tart fixture"
        elif arguments == ["run", "--help"]:
            output = self.tart_run_help
        elif arguments[0] == "clone":
            directory = self.root / "vms" / arguments[2]
            directory.mkdir(parents=True)
            if self.partial:
                raise subprocess.TimeoutExpired(command, 1)
            (directory / "config.json").write_text(
                json.dumps({"ecid": arguments[2], "macAddress": "00:01"})
            )
        elif arguments[0] == "stop":
            self.running = False
            self.process.returncode = 0
        elif arguments[0] == "exec" and arguments[2:5] == ["/usr/bin/sudo", "-n", "/sbin/shutdown"]:
            self.running = False
            self.process.returncode = 0
        elif arguments[0] == "delete":
            shutil.rmtree(self.root / "vms" / arguments[1])
        return subprocess.CompletedProcess(command, 0, stdout=output)

    def test_actions_and_local_use_the_same_lifecycle_and_isolated_environment(self):
        for provider in (TartVM, Tart):
            with (
                self.subTest(provider=provider.__name__),
                patch.dict(
                    "os.environ",
                    {
                        "GH_TOKEN": "fixture",
                        "SSH_AUTH_SOCK": "fixture",
                        "SPARKLE_PRIVATE_KEY": "fixture",
                        "TART_HOME": "/ignored-ambient-storage",
                    },
                ),
            ):
                vm = provider(
                    self.host,
                    self.profile,
                    self.receipt,
                    self.save,
                    io.BytesIO(),
                    runtime=self.runtime,
                )
                self.assertFalse(
                    {"GH_TOKEN", "SSH_AUTH_SOCK", "SPARKLE_PRIVATE_KEY"} & vm.env.keys()
                )
                self.assertEqual(vm.env["TART_HOME"], str(self.root))
                self.assertEqual(vm.env["TART_NO_AUTO_PRUNE"], "1")
                vm.create()
                vm.start()
                vm.execute("/usr/bin/printf", "literal ; $(fixture)", input=b"fixture")
                vm.cleanup()
                self.assertFalse(vm.directory.exists())
                self.assertEqual(self.events[-1], ("delete", vm.name))
                self.assertIn(
                    ("exec", "-i", vm.name, "/usr/bin/printf", "literal ; $(fixture)"), self.events
                )
                self.assertIn(
                    (
                        "run",
                        vm.name,
                        "--no-graphics",
                        "--no-audio",
                        "--no-clipboard",
                        "--no-usb-accessories",
                    ),
                    self.events,
                )

    def test_native_admission_rejects_reused_pid_before_guest_execution(self):
        self.vm.create()
        receipt = self.receipt | {"vmProcess": {"pid": os.getpid(), "identity": "reused"}}
        with tempfile.TemporaryFile() as log:
            vm = TartVM(self.host, self.profile, receipt, Mock(), log)
            vm.process = Mock(pid=os.getpid())
            vm.process.poll.return_value = None
            for operation in (
                lambda: vm.execute("/usr/bin/true", stdout=log, stderr=log),
                lambda: vm.execute_stream("/usr/bin/true").__enter__(),
            ):
                with (
                    self.subTest(operation=operation),
                    self.assertRaisesRegex(RuntimeError, "ownership changed"),
                ):
                    operation()

    def test_native_clone_and_start_admission_reject_changed_disk_before_tart(self):
        self.vm.create()
        with tempfile.TemporaryFile() as log:
            save = Mock()
            vm = TartVM(self.host, self.profile, self.receipt, save, log)
            with self.assertRaisesRegex(RuntimeError, "Clone destination already exists"):
                vm.create()
            save.assert_not_called()
            self.receipt["vmIdentity"] = self.receipt["vmIdentity"] | {"ecid": "replaced"}
            with self.assertRaisesRegex(RuntimeError, "VM identity changed"):
                vm.start()
            save.assert_not_called()
            self.assertIsNone(vm.process)

    def test_tart_launcher_is_rejected_before_host_commands_or_clone_receipts(self):
        self.tart.write_text('#!/bin/sh\nexec /some/tart "$@"\n')
        for operation in (self.vm.create, self.vm.require_guest_offline):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(TartExecutableError, "native Tart executable"):
                    operation()
        self.assertEqual(self.events, [])
        self.assertNotIn("cloneAttempted", self.receipt)
        self.assertFalse(self.vm.directory.exists())

    def test_replaced_tart_executable_is_rejected_at_start(self):
        self.vm.create()
        self.events.clear()
        self.tart.write_text('#!/bin/sh\nexec /some/tart "$@"\n')
        with self.assertRaises(TartExecutableError):
            self.vm.start()
        self.assertEqual(self.events, [])
        self.assertNotIn("vmProcess", self.receipt)
        self.vm.cleanup()
        self.assertFalse(self.vm.directory.exists())

    def test_unknown_clone_outcome_never_authorizes_deletion(self):
        self.partial = True
        with self.assertRaises(subprocess.TimeoutExpired):
            self.vm.create()
        self.assertTrue(self.receipt["cloneAttempted"])
        self.assertNotIn("vmIdentity", self.receipt)
        with self.assertRaisesRegex(RuntimeError, "Partial clone"):
            self.vm.cleanup()
        self.assertFalse(any(event[0] in ("delete", "stop") for event in self.events))
        self.assertTrue(self.vm.directory.exists())

    def launch_offline(self, source_share=None):
        self.tart_run_help = "OPTIONS:\n  --net-fd <file descriptor>\n"
        launch = self.runtime.popen

        def inspect(argv, **options):
            (fd,) = options["pass_fds"]
            self.assertEqual(argv[-1], f"--net-fd={fd}")
            sink = self.vm._ethernet
            self.assertEqual(sink.device.fileno(), fd)
            self.assertEqual(sink.device.family, socket.AF_UNIX)
            self.assertEqual(sink.device.type, socket.SOCK_DGRAM)
            self.assertNotEqual(sink.receiver.fileno(), fd)
            self.addCleanup(os.close, os.dup(fd))  # Emulate the child's inherited endpoint.
            self.addCleanup(sink.close)
            self.pid_identity = "fixture Tart " + argv[-1]
            return launch(argv, **options)

        self.runtime.popen = inspect
        self.vm.require_guest_offline()
        self.vm.create()
        self.vm.start(guest_offline=True, source_share=source_share)
        return self.vm._ethernet

    def test_archive_share_is_read_only_and_keeps_the_offline_attachment(self):
        source = self.root / "single archive"
        source.mkdir(mode=0o700)
        payload = source / "source.tar"
        payload.write_bytes(b"sealed fixture")
        payload.chmod(0o400)

        mount = self.root / "empty share"
        mount.mkdir(mode=0o700)
        archive = TartSourceArchive(payload, "a" * 64)
        self.launch_offline(mount)
        (run,) = [arguments for arguments in self.events if arguments[:2] == ("run", self.vm.name)]
        self.assertEqual(
            [part for part in run if part.startswith("--dir")],
            [f"--dir=vm-runner-input:{mount}:ro"],
        )
        self.assertTrue(run[-1].startswith("--net-fd="))
        self.assertEqual(list(mount.iterdir()), [])
        with archive.publish_in(mount):
            self.assertTrue((mount / payload.name).samefile(payload))
        self.assertEqual(list(mount.iterdir()), [])
        archive.verify()
        self.vm.cleanup()

    def test_archive_share_rejects_unsealed_and_replaced_source(self):
        source = self.root / "input"
        source.mkdir(mode=0o700)
        payload = source / "source.tar"
        payload.write_bytes(b"old bytes")
        with self.assertRaisesRegex(ValueError, "sealed archive"):
            TartSourceArchive(payload, "a" * 64)
        payload.chmod(0o400)
        with (source / "outside").open("x"):
            with self.assertRaisesRegex(ValueError, "sealed archive"):
                TartSourceArchive(payload, "a" * 64)
        (source / "outside").unlink()
        archive = TartSourceArchive(payload, "a" * 64)
        payload.unlink()
        payload.write_bytes(b"new bytes")
        payload.chmod(0o400)
        mount = self.root / "empty share"
        mount.mkdir(mode=0o700)
        with (
            self.assertRaisesRegex(ValueError, "changed after validation"),
            archive.publish_in(mount),
        ):
            self.fail("Replaced archive was published")
        self.assertEqual(list(mount.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "Tart uses Unix datagram sockets")
    def test_offline_ethernet_inherits_only_device_fd_and_keeps_guest_agent(self):
        sink = self.launch_offline()
        self.assertEqual(self.events[0], ("run", "--help"))
        self.assertEqual(self.events.count(("run", "--help")), 1)
        self.assertIn(("exec", self.vm.name, "/usr/bin/true"), self.events)
        self.assertEqual(sink.device.fileno(), -1)
        self.assertNotEqual(sink.receiver.fileno(), -1)
        self.assertEqual(self.receipt["guestNetwork"]["mode"], "offline")
        self.vm.cleanup()
        self.assertEqual(sink.receiver.fileno(), -1)
        self.assertFalse(sink.worker.is_alive())
        self.assertTrue(self.receipt["guestNetwork"]["closed"])
        self.assertFalse(self.vm.directory.exists())

    @unittest.skipUnless(os.name == "posix", "Tart uses Unix datagram sockets")
    def test_offline_launch_failure_closes_sockets_without_retry(self):
        self.tart_run_help = "  --net-fd <file descriptor>\n"
        sinks = []

        def fail(*args, **options):
            sinks.append(self.vm._ethernet)
            raise OSError("fixture launch failure")

        self.runtime.popen = Mock(side_effect=fail)
        self.vm.create()
        with self.assertRaisesRegex(OSError, "fixture launch failure"):
            self.vm.start(guest_offline=True)
        self.runtime.popen.assert_called_once()
        (sink,) = sinks
        self.assertEqual(sink.device.fileno(), -1)
        self.assertEqual(sink.receiver.fileno(), -1)
        self.assertFalse(sink.worker.is_alive())
        self.assertNotIn("guestNetwork", self.receipt)
        self.vm.cleanup()

    @unittest.skipUnless(os.name == "posix", "Tart uses Unix datagram sockets")
    def test_offline_cleanup_releases_sink_without_touching_unowned_vm(self):
        sink = self.launch_offline()
        self.pid_identity = "reused pid"
        with self.assertRaisesRegex(RuntimeError, "ownership changed"):
            self.vm.cleanup()
        self.assertEqual(sink.receiver.fileno(), -1)
        self.assertFalse(sink.worker.is_alive())
        self.assertTrue(self.vm.directory.exists())
        self.assertFalse(any(event[0] in ("stop", "delete") for event in self.events))

    def test_changed_disk_or_process_identity_blocks_exec_stop_and_delete(self):
        self.vm.create()
        self.vm.start()
        original = self.receipt["vmIdentity"]
        self.receipt["vmIdentity"] = dict(original, ecid="replaced")
        for operation in (lambda: self.vm.execute("/usr/bin/true"), self.vm.stop, self.vm.cleanup):
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                operation()
        self.receipt["vmIdentity"] = original
        self.pid_identity = "reused pid"
        for operation in (lambda: self.vm.execute("/usr/bin/true"), self.vm.cleanup):
            with self.assertRaisesRegex(RuntimeError, "ownership changed"):
                operation()
        self.assertFalse(any(event[0] in ("stop", "delete") for event in self.events))

    def test_exited_owned_process_blocks_commands_to_the_same_vm_name(self):
        self.vm.create()
        self.vm.start()
        self.process.poll.side_effect = None
        self.process.poll.return_value = 0
        self.events.clear()
        with self.assertRaisesRegex(RuntimeError, "Owned Tart process is not running"):
            self.vm.execute("/usr/bin/true")
        with self.assertRaisesRegex(RuntimeError, "Owned Tart process is not running"):
            with self.vm.execute_stream("/usr/bin/true"):
                self.fail("The exited process must not spawn a stream")
        self.assertFalse(self.events)

    def test_missing_clone_cannot_be_cleaned_while_its_process_is_alive(self):
        self.vm.create()
        self.vm.start()
        moved = self.root / "moved-vm"
        self.vm.directory.rename(moved)
        self.runtime.run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="[]"))
        recovered = TartVM(
            self.host, self.profile, self.receipt, self.save, io.BytesIO(), runtime=self.runtime
        )
        for vm in (self.vm, recovered):
            with (
                self.subTest(recovered=vm is recovered),
                self.assertRaisesRegex(
                    RuntimeError, "VM directory is missing while its process is still running"
                ),
            ):
                vm.cleanup()
        self.assertTrue(self.running)
        self.assertTrue(moved.exists())
        self.runtime.run.assert_not_called()

    def test_runtime_config_state_is_not_identity_but_mac_address_is(self):
        self.vm.create()
        config = self.vm.directory / "config.json"
        data = json.loads(config.read_text())
        config.write_text(json.dumps(data | {"state": "running"}))
        self.vm.verify()
        config.write_text(json.dumps(data | {"macAddress": "different"}))
        with self.assertRaisesRegex(RuntimeError, "identity changed"):
            self.vm.cleanup()
        self.assertFalse(any(event[0] == "delete" for event in self.events))

    def test_existing_directory_and_running_foreign_vm_are_never_modified(self):
        self.vm.directory.mkdir(parents=True)
        (self.vm.directory / "retained").write_bytes(b"saved")
        with self.assertRaisesRegex(RuntimeError, "already exists"):
            self.vm.create()
        self.vm.cleanup()
        self.assertEqual((self.vm.directory / "retained").read_bytes(), b"saved")
        self.assertFalse(self.events)
        shutil.rmtree(self.vm.directory)
        self.running = True
        with self.assertRaisesRegex(RuntimeError, "existing VM"):
            self.vm.create()
        self.vm.cleanup()
        self.assertEqual([event[0] for event in self.events], ["list"])

    def test_replaced_symlink_directory_is_never_followed(self):
        self.vm.create()
        moved = self.root / "retained"
        self.vm.directory.rename(moved)
        self.vm.directory.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "symbolic link"):
            self.vm.cleanup()
        self.assertTrue((moved / "config.json").exists())
        self.assertFalse(any(event[0] == "delete" for event in self.events))

    def test_prepared_clone_requires_the_exact_identity_and_stopped_machine(self):
        profile = self.prepared_profile(os_major=26)
        source = profile["prepared_base"]
        del profile["image"], source["image"]
        receipt = {"name": "vm-from-cache"}
        vm = TartVM(
            self.host,
            profile,
            receipt,
            Mock(),
            io.BytesIO(),
            runtime=self.runtime,
        )
        source["identity"] = dict(source["identity"], ecid="changed")
        with self.assertRaisesRegex(RuntimeError, "identity changed"):
            vm.create()
        self.assertFalse(
            any(event[:3] == ("clone", self.vm.name, vm.name) for event in self.events)
        )
        source["identity"] = self.vm.identity()
        self.running = True
        self.events.clear()
        with self.assertRaisesRegex(RuntimeError, "existing VM"):
            vm.create()
        self.assertEqual([event[0] for event in self.events], ["list"])
        self.assertNotIn("cloneAttempted", receipt)
        self.running = False
        self.events.clear()
        vm.create()
        self.assertEqual([event[0] for event in self.events].count("list"), 1)
        vm.cleanup()
        self.assertTrue(self.vm.directory.exists())
        self.assertEqual(receipt["cloneSource"], source)
        self.assertIn(("clone", self.vm.name, vm.name), self.events)

    def prepared_profile(self, **options):
        self.vm.create()
        source = {
            "name": self.vm.name,
            "identity": self.vm.identity(),
            "image": self.profile["image"],
            "manifest_sha256": "a" * 64,
        }
        return self.profile | {"tools_root": "/tools", "prepared_base": source} | options

    def external_tart(self):
        volumes = self.root.resolve() / "Volumes"
        mount = volumes / "External Disk"
        self.root = mount / "Tart"
        self.root.mkdir(parents=True)
        volume_uuid = "ead54fca-049e-4ef5-86c6-28103a484b35"
        self.host.update(tart_home=str(self.root), tart_volume_uuid=volume_uuid)
        storage = self.enterContext(
            patch("vm_runner.vm._check_storage", return_value=self.root.stat().st_dev)
        )
        self.vm = TartVM(
            self.host, self.profile, self.receipt, self.save, io.BytesIO(), runtime=self.runtime
        )
        return storage

    def test_external_inventory_refuses_a_shadow_directory(self):
        self.host["tart_volume_uuid"] = "ead54fca-049e-4ef5-86c6-28103a484b35"
        with self.assertRaisesRegex(RuntimeError, "not mounted"):
            self.vm.create()
        self.assertFalse(self.events)

    def test_external_inventory_refuses_unavailable_storage(self):
        storage = self.external_tart()
        storage.side_effect = StorageUnavailable("Configured external VM storage is not mounted")
        with self.assertRaisesRegex(RuntimeError, "not mounted"):
            self.vm.create()
        self.assertFalse(self.events)

        storage.side_effect = StorageUnavailable(
            "Tart storage directories must stay on the mounted volume"
        )
        with self.assertRaisesRegex(RuntimeError, "stay on the mounted volume"):
            self.vm.inventory()
        self.assertFalse(self.events)

    def test_external_prepared_base_accepts_only_the_configured_device_renumbering(self):
        storage = self.external_tart()
        profile = self.prepared_profile()
        source = profile["prepared_base"]
        source["identity"]["device"] += 1
        prepared = TartVM(
            self.host, profile, {"name": "prepared"}, self.save, io.BytesIO(), runtime=self.runtime
        )
        source["identity"]["inode"] += 1
        with self.assertRaisesRegex(RuntimeError, "Prepared VM identity changed"):
            prepared.create()
        self.assertNotIn("cloneAttempted", prepared.receipt)
        source["identity"]["inode"] -= 1
        storage.reset_mock()
        prepared.create()
        # Validate the volume for the base identity, inventory, and clone.
        self.assertEqual(storage.call_count, 3)
        self.assertEqual(prepared.receipt["vmIdentity"]["device"], self.root.stat().st_dev)
        prepared.receipt["vmIdentity"]["device"] += 1
        with self.assertRaisesRegex(RuntimeError, "VM identity changed"):
            prepared.cleanup()

    def test_external_cleanup_cannot_count_a_disconnected_volume_as_a_deleted_vm(self):
        storage = self.external_tart()
        self.vm.create()
        self.vm.directory.rename(self.root.parent / "unavailable-vm")
        storage.side_effect = StorageUnavailable("Configured external VM storage is not mounted")
        self.assertFalse(self.vm.directory.exists())
        with self.assertRaisesRegex(RuntimeError, "not mounted"):
            self.vm.cleanup()
        self.assertFalse(any(event[0] == "delete" for event in self.events))

    def test_profile_base_checks_vendor_and_manifest_before_running_project_code(self):
        profile = self.prepared_profile()
        with self.assertRaisesRegex(ValueError, "different vendor"):
            TartVM(
                self.host, profile | {"image": "different"}, {"name": "other"}, Mock(), io.BytesIO()
            )
        for result, error, message in (
            (Mock(stdout="a" * 64 + "  /tools/manifest.json\n"), None, "verified"),
            (Mock(stdout="b" * 64 + "  /tools/manifest.json\n"), RuntimeError, "manifest changed"),
            (
                subprocess.CalledProcessError(1, ["shasum"]),
                RuntimeError,
                "manifest is unavailable",
            ),
            (KeyboardInterrupt("cancelled"), KeyboardInterrupt, "cancelled"),
        ):
            with self.subTest(message=message):
                vm = TartVM(
                    self.host,
                    profile,
                    {"name": "prepared-fixture"},
                    Mock(),
                    io.BytesIO(),
                    runtime=self.runtime,
                )
                vm.create()
                vm.execute = Mock(side_effect=[Mock(), result])
                if error is None:
                    vm.start()
                else:
                    with self.assertRaisesRegex(error, message):
                        vm.start()
                self.assertEqual(vm.execute.call_count, 2)
                self.assertEqual(self.clock, 0)
                vm.cleanup()

    def test_local_prepared_base_refuses_a_changed_identity_without_cloning(self):
        profile = self.prepared_profile(os_major=26)
        del profile["image"], profile["prepared_base"]["image"]
        profile["prepared_base"]["identity"]["inode"] += 1
        vm = Tart(
            self.host,
            profile,
            {"name": "local-fixture"},
            Mock(),
            io.BytesIO(),
            runtime=self.runtime,
        )
        self.events.clear()
        with self.assertRaisesRegex(RuntimeError, "Prepared VM identity changed"):
            vm.create()
        self.assertFalse(any(event[0] in ("clone", "pull", "run") for event in self.events))
        self.assertNotIn("cloneAttempted", vm.receipt)

    def test_macos_runner_exports_job_paths_and_clears_unavailable_metadata(self):
        vendor = self.prepared_profile(os_major=26)
        vendor["tools_root"] = str(self.root / "prepared tool's root")
        vendor["path"] = ["/explicit/python", "/tool's bin"]
        vendor["environment"] = {"EXTRA_TOOL_BIN": "/explicit/tool", "REMOVE": None}
        local = {key: value for key, value in vendor.items() if key != "image"}
        local["prepared_base"] = {
            key: value for key, value in vendor["prepared_base"].items() if key != "image"
        }
        runner = self.root / "runner's work"
        runner.mkdir()
        script = runner / "run.sh"
        variables = [
            "VM_RUNNER_ARTIFACTS_DIR",
            "VM_RUNNER_SOURCE_MANIFEST",
            "VM_RUNNER_TOOLS_ROOT",
            "VM_RUNNER_PREPARED_MANIFEST_SHA256",
        ]
        standard = [
            "PATH",
            "CARGO_HOME",
            "EXTRA_TOOL_BIN",
            "VM_RUNNER_OWNED_VM",
            "REMOVE",
            "GH_TOKEN",
            "GITHUB_TOKEN",
        ]
        args = " ".join(f'"${{{name}-unset}}"' for name in [*variables, *standard])
        script.write_text(f'#!/bin/sh\nprintf "%s\\n" {args}\n')
        script.chmod(0o700)
        base_path = "/usr/bin:/bin"
        inherited = dict.fromkeys(variables, "untrusted-inherited-value") | {
            "PATH": base_path,
            "VM_RUNNER_OWNED_VM": "1",
            "REMOVE": "inherited",
            "GH_TOKEN": "fixture-gh",
            "GITHUB_TOKEN": "fixture-github",
        }
        for profile, expected_source, expected in (
            (vendor, self.vm.name, "a" * 64),
            (local, self.vm.name, "a" * 64),
            (self.profile, self.profile["image"], "unset"),
        ):
            with self.subTest(profile=profile):
                vm = Tart(
                    self.host,
                    profile,
                    {"name": "runner-fixture"},
                    Mock(),
                    io.BytesIO(),
                    runtime=self.runtime,
                )
                vm.create()
                self.assertIn(("clone", expected_source, vm.name), self.events)
                if vm.prepared_base is not None:
                    with self.assertRaisesRegex(RuntimeError, "not verified for this boot"):
                        vm.launch_runner(str(runner), "fixture-jit", vm.log)
                    vm.execute = Mock(side_effect=[Mock(), Mock(stdout=expected + "  /manifest\n")])
                vm.start()
                with patch.object(self.runtime, "popen") as popen:
                    vm.launch_runner(str(runner), "fixture-jit", vm.log)
                    argv = popen.call_args.args[0]
                    self.assertEqual(argv[1:4], ["exec", "-i", vm.name])
                    self.assertNotIn("fixture-jit", " ".join(argv))
                    popen.return_value.stdin.write.assert_called_once_with(b"fixture-jit\n")
                    popen.return_value.stdin.close.assert_called_once_with()
                result = subprocess.run(
                    argv[argv.index("/bin/sh") :],
                    env=inherited,
                    input="fixture-jit\n",
                    text=True,
                    capture_output=True,
                    check=True,
                )
                tools = profile.get("tools_root")
                values = (
                    str(runner / "artifacts"),
                    str(runner / "sources/manifest.json"),
                    tools or "unset",
                    expected,
                )
                expected_standard = [
                    base_path,
                    "unset",
                    "unset",
                    "1",
                    "inherited",
                    "unset",
                    "unset",
                ]
                if tools:
                    expected_standard[0] = ":".join([*profile["path"], base_path])
                    expected_standard[2] = "/explicit/tool"
                    expected_standard[4] = "unset"
                actual = dict(zip(variables + standard, result.stdout.splitlines(), strict=True))
                self.assertEqual(
                    actual,
                    dict(zip(variables, values, strict=True))
                    | dict(zip(standard, expected_standard, strict=True)),
                )
                self.assertEqual(
                    vm.receipt.get("preparedManifestSHA256"),
                    expected if vm.prepared_base is not None else None,
                )
                vm.cleanup()

    def test_macos_runner_checks_current_vm_process_ownership_before_launch(self):
        vm = Tart(
            self.host, self.profile, self.receipt, self.save, io.BytesIO(), runtime=self.runtime
        )
        vm.create()
        vm.start()
        self.pid_identity = "replacement process"
        with (
            patch.object(self.runtime, "popen") as popen,
            self.assertRaisesRegex(RuntimeError, "process ownership changed"),
        ):
            vm.launch_runner("/tmp/runner-fixture", "fixture-jit", vm.log)
        popen.assert_not_called()

    def test_prepared_manifest_probe_consumes_only_remaining_boot_budget(self):
        profile = self.prepared_profile()
        for budget, manifest_timeout, message in (
            (3, 2, "Prepared tool manifest.*boot deadline"),
            (300, 120, "Prepared tool manifest check timed out"),
        ):
            with self.subTest(budget=budget):
                self.clock = 0
                vm = TartVM(
                    self.host,
                    profile | {"boot_timeout": budget},
                    {"name": "prepared-fixture"},
                    Mock(),
                    io.BytesIO(),
                    runtime=self.runtime,
                )
                vm.create()
                timeouts = []

                def run(command, **options):
                    if command[1:3] == ["exec", vm.name]:
                        timeouts.append((command[3], options["timeout"]))
                        if command[3] == "/usr/bin/shasum":
                            self.clock += options["timeout"]
                            raise subprocess.TimeoutExpired(command, options["timeout"])
                        self.clock += 1
                    return self.run_command(command, **options)

                self.runtime.run = run
                with self.assertRaisesRegex(TimeoutError, message):
                    vm.start()
                self.assertEqual(
                    timeouts,
                    [("/usr/bin/true", min(5, budget)), ("/usr/bin/shasum", manifest_timeout)],
                )
                self.assertEqual(self.clock, 1 + manifest_timeout)
                vm.cleanup()

    def test_cache_publication_stops_only_owned_source_and_preserves_retained_clone(self):
        self.vm.create()
        self.vm.start()
        source = self.vm.publish_clone("vm-cache")
        self.assertFalse(self.running)
        self.assertEqual(source["identity"], fingerprint(self.root / "vms/vm-cache"))
        self.vm.cleanup()
        self.assertTrue((self.root / "vms/vm-cache/config.json").exists())
        self.assertFalse(self.vm.directory.exists())
        self.assertEqual(self.receipt["publishedClone"], source)

    def test_base_publication_requires_sync_and_observed_guest_shutdown(self):
        self.vm.create()
        self.vm.start()
        self.vm.publish_clone("synced-base")
        self.assertTrue(self.receipt["guestShutdownCompleted"])
        commands = self.events
        sync = next(
            i
            for i, command in enumerate(commands)
            if command[0] == "exec" and "/bin/sync" in command
        )
        shutdown = next(
            i
            for i, command in enumerate(commands)
            if command[0] == "exec" and command[2:5] == ("/usr/bin/sudo", "-n", "/sbin/shutdown")
        )
        clone = next(
            i
            for i, command in enumerate(commands)
            if command[:3] == ("clone", self.vm.name, "synced-base")
        )
        self.assertLess(sync, shutdown)
        self.assertLess(shutdown, clone)

    def test_shutdown_denial_or_unresponsive_guest_never_publishes(self):
        self.vm.create()
        self.vm.start()
        original = self.vm.execute

        def reject(*command, **kwargs):
            if command[:3] == ("/usr/bin/sudo", "-n", "-l"):
                raise subprocess.CalledProcessError(1, command)
            return original(*command, **kwargs)

        self.vm.execute = reject
        with self.assertRaises(subprocess.CalledProcessError):
            self.vm.publish_clone("denied-base")
        self.vm.execute = Mock()
        with self.assertRaisesRegex(RuntimeError, "shut down cleanly"):
            self.vm.publish_clone("unresponsive-base")
        self.assertFalse(
            any(
                command[0] == "clone" and command[2] in ("denied-base", "unresponsive-base")
                for command in self.events
            )
        )
        self.vm.execute = original
        self.vm.cleanup()

    def test_cache_collision_and_unverified_partial_publication_remain_untouched(self):
        self.vm.create()
        destination = self.root / "vms/vm-cache"
        destination.mkdir()
        (destination / "retained").write_bytes(b"saved")
        with self.assertRaisesRegex(RuntimeError, "already exists"):
            self.vm.publish_clone("vm-cache")
        self.assertEqual((destination / "retained").read_bytes(), b"saved")
        self.partial = True
        with self.assertRaises(subprocess.TimeoutExpired):
            self.vm.publish_clone("vm-partial")
        with self.assertRaisesRegex(RuntimeError, "Partial prepared clone"):
            self.vm.cleanup()
        self.assertFalse(self.vm.directory.exists())
        with self.assertRaisesRegex(RuntimeError, "Partial prepared clone"):
            self.vm.cleanup()
        self.assertTrue((self.root / "vms/vm-partial").exists())
        self.assertEqual(self.receipt["cacheCreateAttempted"], "vm-partial")
        self.assertNotIn("publishedClone", self.receipt)

    def test_boot_readiness_probes_and_retry_sleeps_are_bounded(self):
        self.vm.create()
        self.vm.profile = dict(self.profile, boot_timeout=8)
        probe_timeouts, sleeps = [], []

        def run(command, **options):
            if command[1:] == ["exec", self.vm.name, "/usr/bin/true"]:
                timeout = options["timeout"]
                probe_timeouts.append(timeout)
                if len(probe_timeouts) == 1:
                    self.clock += timeout
                    raise subprocess.TimeoutExpired(command, timeout)
                self.clock += 0.5
                raise OSError("Agent disconnected")
            return self.run_command(command, **options)

        def sleep(seconds):
            sleeps.append(seconds)
            self.clock += seconds

        self.runtime.run = run
        self.runtime.sleep = sleep
        with self.assertRaisesRegex(TimeoutError, "Guest Agent"):
            self.vm.start()
        self.assertEqual(probe_timeouts, [5, 1])
        self.assertEqual(sleeps, [2, 0.5])
        self.assertEqual(self.clock, 8)
        self.vm.cleanup()
        self.assertEqual(self.events[-1][0], "delete")


if __name__ == "__main__":
    unittest.main()
