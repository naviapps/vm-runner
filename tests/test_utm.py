import io
import plistlib
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from vm_runner.utm import UTMWindowsLifecycle, _identity, _validate_policy, bundle_sha256

BASE = "22bb42bd-f057-40c1-9aa1-107749689e71"
CLONE = "db12d8ff-ed9f-43c2-8179-92eac2d14db3"
JOB = "vm-runner-a2c14aa6-b821-4418-8d31-e3265d3b94f3"


def write_bundle(bundle, identifier, name):
    data = bundle / "Data"
    data.mkdir(parents=True)
    (data / "tpmdata").write_bytes(b"virtual TPM state")
    (data / "efi_vars.fd").write_bytes(b"EFI state")
    (data / "windows.qcow2").write_bytes(struct.pack(">4sI", b"QFI\xfb", 3) + bytes(72))
    config = {
        "Backend": "QEMU",
        "Information": {"UUID": identifier.upper(), "Name": name},
        "System": {"Architecture": "aarch64"},
        "QEMU": {
            "Hypervisor": True,
            "UEFIBoot": True,
            "TPMDevice": True,
            "AdditionalArguments": [],
        },
        "Sharing": {"DirectoryShareMode": "None", "ClipboardSharing": False},
        "Input": {"UsbSharing": False},
        "Sound": [],
        "Network": [{"Mode": "Emulated", "PortForward": []}],
        "Drive": [{"ImageName": "windows.qcow2", "ImageType": "Disk", "ReadOnly": False}],
    }
    (bundle / "config.plist").write_bytes(plistlib.dumps(config))


class FakeUTM(UTMWindowsLifecycle):
    def __init__(self, directory):
        self.base = directory / "base.utm"
        self.clone = directory / "clone.utm"
        self.name = JOB
        write_bundle(self.base, BASE, "vm-runner-base")
        self.profile = {
            "home": str(self.base),
            "vm_id": BASE,
            "vm_name": "vm-runner-base",
            "baseline": bundle_sha256(self.base),
            "os_build": 26100,
        }
        self.receipt = {}
        self.saved = []
        self.log = io.BytesIO()
        self.state = {BASE: "stopped"}
        self.events = []
        self.interrupt_clone = False

    def save(self):
        self.saved.append(set(self.receipt))

    def _inventory(self, **_):
        return set(self.state)

    def _details(self, vm_id, **_):
        home, name = (self.base, self.profile["vm_name"]) if vm_id == BASE else (self.clone, JOB)
        return {
            "identity": _identity(vm_id, name, home),
            "backend": "qemu",
            "status": self.state[vm_id],
        }

    def _utm(self, operation, *arguments, **_):
        self.events.append((operation, arguments))
        if operation == "clone":
            assert "windowsCloneAttempt" in self.saved[-1]
            write_bundle(self.clone, CLONE, JOB)
            self.state[CLONE] = "stopped"
            if self.interrupt_clone:
                raise subprocess.TimeoutExpired("utmctl clone", 1)
        elif operation == "start":
            assert "windowsStartAttempted" in self.saved[-1]
            self.state[arguments[-1].lower()] = "started"
        elif operation == "stop":
            assert "windowsStopAttempted" in self.saved[-1]
            self.state[arguments[0].lower()] = "stopped"
        elif operation == "delete":
            assert "windowsDeleteAttempted" in self.saved[-1]
            del self.state[arguments[0].lower()]
            shutil.rmtree(self.clone)
        else:
            raise AssertionError(operation)

    def wait_for_windows_desktop(self, *, deadline):
        assert deadline > 0 and self.is_running()


class UTMLifecycleTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.vm = FakeUTM(Path(directory).resolve())

    def test_discard_mutated_job_clone_and_reverify_complete_stopped_base(self):
        self.vm.create()
        self.assertEqual(self.vm.receipt["baseIdentity"]["id"], BASE)
        self.assertEqual(self.vm.receipt["vmIdentity"]["id"], CLONE)
        self.vm.start()
        (self.vm.clone / "Data" / "tpmdata").write_bytes(b"changed in job")
        self.vm._cleanup_vm()
        self.vm._cleanup_vm()
        self.assertEqual(self.vm.state, {BASE: "stopped"})
        self.assertFalse(self.vm.clone.exists())
        self.assertEqual(self.vm.receipt["discardedWindowsClone"], CLONE)
        self.assertEqual(self.vm.receipt["cleanBaseline"], bundle_sha256(self.vm.base))
        self.assertEqual(
            self.vm.events,
            [
                ("clone", (BASE.upper(), "--name", JOB)),
                ("start", ("--hide", CLONE.upper())),
                ("stop", (CLONE.upper(), "--force")),
                ("delete", (CLONE.upper(),)),
            ],
        )

    def test_interrupted_clone_is_never_guessed_or_recreated(self):
        self.vm.interrupt_clone = True
        with self.assertRaises(subprocess.TimeoutExpired):
            self.vm.create()
        with self.assertRaisesRegex(RuntimeError, "unconfirmed"):
            self.vm._cleanup_vm()
        with self.assertRaisesRegex(RuntimeError, "already attempted"):
            self.vm.create()
        self.assertEqual(self.vm.events, [("clone", (BASE.upper(), "--name", JOB))])
        self.assertNotIn("cleanBaseline", self.vm.receipt)

    def test_externally_started_clone_is_preserved(self):
        self.vm.create()
        self.vm.state[CLONE] = "started"
        with self.assertRaisesRegex(RuntimeError, "started outside"):
            self.vm._cleanup_vm()
        self.assertEqual(self.vm.events, [("clone", (BASE.upper(), "--name", JOB))])

    def test_changed_tpm_state_prevents_claiming_clean_base(self):
        self.vm.create()
        (self.vm.base / "Data" / "tpmdata").write_bytes(b"changed outside the job")
        with self.assertRaisesRegex(RuntimeError, "sealed digest"):
            self.vm._cleanup_vm()
        self.assertNotIn("cleanBaseline", self.vm.receipt)

    def test_rejects_disk_with_external_backing_file(self):
        disk = self.vm.base / "Data" / "windows.qcow2"
        header = bytearray(disk.read_bytes())
        struct.pack_into(">QI", header, 8, 256, 12)
        disk.write_bytes(header)
        with self.assertRaisesRegex(RuntimeError, "self-contained"):
            _validate_policy(self.vm._details(BASE))

    def test_rejects_baseline_symlink(self):
        (self.vm.base / "alias").symlink_to("config.plist")
        with self.assertRaisesRegex(ValueError, "ordinary files"):
            bundle_sha256(self.vm.base)
