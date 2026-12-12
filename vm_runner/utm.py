"""Create an owned Windows job VM from a sealed, stopped UTM base."""

import argparse
import hashlib
import json
import os
import plistlib
import re
import stat
import struct
import subprocess
import time
import uuid
from pathlib import Path

from .job_identity import valid_vm_name
from .vm import DEFAULT_BOOT_TIMEOUT, DEFAULT_COMMAND_TIMEOUT
from .windows_provisioning import is_sha256

_DETAILS = """
on run argv
    set wanted to item 1 of argv
    tell application id "com.utmapp.UTM"
        set vmRef to virtual machine id wanted
        set bundlePath to get file of vmRef
        set vmID to id of vmRef
        set vmName to name of vmRef
        set vmStatus to status of vmRef as text
        set vmBackend to backend of vmRef as text
    end tell
    return vmID & linefeed & vmName & linefeed & vmStatus & linefeed & vmBackend & linefeed & (POSIX path of bundlePath)
end run
"""
_INVENTORY = """
tell application id "com.utmapp.UTM" to set registered to id of every virtual machine
set AppleScript's text item delimiters to linefeed
return registered as text
"""


def _uuid(value):
    return str(uuid.UUID(value))


def validate_utm_machine(profile):
    home = profile.get("home")
    if (
        not isinstance(home, str)
        or "\0" in home
        or not Path(home).is_absolute()
        or ".." in Path(home).parts
        or Path(home).suffix != ".utm"
    ):
        raise ValueError("UTM base home must be an absolute .utm bundle path")
    name = profile.get("vm_name")
    dedicated = profile.get("dedicated", False)
    if (
        type(dedicated) is not bool
        or not isinstance(name, str)
        or name != name.strip()
        or not name
        or re.search(r"[\x00-\x1f\x7f]", name)
        or not (name.startswith("vm-runner-") or dedicated)
    ):
        raise ValueError(
            "UTM requires a designated base name; custom names require dedicated = true"
        )
    try:
        if _uuid(profile.get("vm_id")) != profile["vm_id"]:
            raise ValueError("Noncanonical UTM base UUID")
    except (ValueError, TypeError, AttributeError) as error:
        raise ValueError("UTM requires a canonical lowercase base UUID") from error
    if not is_sha256(profile.get("baseline")):
        raise ValueError("UTM baseline must be the SHA-256 of the stopped base bundle")
    os_build = profile.get("os_build")
    if type(os_build) is not int or os_build <= 0:
        raise ValueError("Windows os_build must be a positive integer")
    clone_timeout = profile.get("clone_timeout", 1800)
    if type(clone_timeout) is not int or not 1 <= clone_timeout <= 86400:
        raise ValueError("UTM clone_timeout must be an integer from 1 to 86400 seconds")


def _file_identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _digest_entry(digest, root, path, observed):
    info = path.lstat()
    observed.append((path, _file_identity(info)))
    name = os.fsencode(path.relative_to(root))
    digest.update(struct.pack(">I", len(name)))
    digest.update(name)
    if stat.S_ISDIR(info.st_mode):
        digest.update(b"D")
        for child in sorted(path.iterdir(), key=lambda child: os.fsencode(child.name)):
            _digest_entry(digest, root, child, observed)
    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
        digest.update(b"F")
        digest.update(struct.pack(">Q", info.st_size))
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            if _file_identity(os.fstat(stream.fileno())) != _file_identity(info):
                raise RuntimeError("UTM baseline changed while reading its bundle")
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    else:
        raise ValueError("UTM baseline must contain only directories and ordinary files")


def bundle_sha256(home):
    """Hash names and bytes of a quiescent .utm bundle, including EFI/TPM data."""
    root = Path(home)
    if root.suffix != ".utm" or not root.is_dir() or root.resolve(strict=True) != root:
        raise ValueError("UTM base must be a canonical .utm bundle directory")
    digest = hashlib.sha256()
    observed = []
    _digest_entry(digest, root, root, observed)
    if any(_file_identity(path.lstat()) != info for path, info in observed):
        raise RuntimeError("UTM baseline changed while reading its bundle")
    return digest.hexdigest()


def _identity(vm_id, vm_name, home):
    root = Path(home)
    info = root.lstat()
    if (
        root.suffix != ".utm"
        or not stat.S_ISDIR(info.st_mode)
        or root.resolve(strict=True) != root
        or info.st_uid != os.getuid()
    ):
        raise RuntimeError("UTM machine must be a canonical bundle owned by the controller user")
    return {
        "id": vm_id,
        "name": vm_name,
        "path": str(root),
        "device": info.st_dev,
        "inode": info.st_ino,
    }


def _ordinary_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise RuntimeError("UTM configuration and machine state must be ordinary files")


def _firmware_digests(home):
    digests = []
    for filename in ("efi_vars.fd", "tpmdata"):
        path = Path(home) / "Data" / filename
        with path.open("rb") as stream:
            digests.append(hashlib.file_digest(stream, "sha256").digest())
    return digests


def _check_disk(home, drive):
    filename = drive.get("ImageName", "")
    if (
        not isinstance(filename, str)
        or Path(filename).name != filename
        or not filename.endswith(".qcow2")
        or drive.get("ImageType") != "Disk"
        or drive.get("ReadOnly") is not False
        or drive.get("Removable", False)
    ):
        raise RuntimeError("UTM Windows disks must be internal writable QCOW2 images")
    path = home / "Data" / filename
    _ordinary_file(path)
    with path.open("rb") as stream:
        header = stream.read(80)
    if len(header) < 80:
        raise RuntimeError("UTM Windows QCOW2 header is incomplete")
    magic, version, backing_offset, backing_size = struct.unpack_from(">4sIQI", header)
    external_data = version == 3 and struct.unpack_from(">Q", header, 72)[0] & (1 << 2)
    if (
        magic != b"QFI\xfb"
        or version not in (2, 3)
        or backing_offset
        or backing_size
        or external_data
    ):
        raise RuntimeError("UTM Windows disk must be a self-contained QCOW2 image")


def _validate_policy(details):
    if details["backend"] != "qemu":
        raise RuntimeError("Windows requires the UTM QEMU backend")
    identity = details["identity"]
    home = Path(identity["path"])
    config_path = home / "config.plist"
    _ordinary_file(config_path)
    with config_path.open("rb") as stream:
        config = plistlib.load(stream)
    info = config["Information"]
    emulator = config["QEMU"]
    sharing = config["Sharing"]
    if (
        config.get("Backend") != "QEMU"
        or _uuid(info["UUID"]) != identity["id"]
        or info["Name"] != identity["name"]
        or config["System"].get("Architecture") != "aarch64"
        or emulator.get("Hypervisor") is not True
        or emulator.get("UEFIBoot") is not True
        or emulator.get("TPMDevice") is not True
    ):
        raise RuntimeError(
            "UTM Windows machine identity, hardware acceleration or firmware changed"
        )
    if (
        emulator.get("AdditionalArguments") != []
        or sharing.get("DirectoryShareMode") != "None"
        or sharing.get("ClipboardSharing") is not False
        or config["Input"].get("UsbSharing") is not False
        or config.get("Sound") != []
    ):
        raise RuntimeError("UTM Windows sharing or host integration policy changed")
    for network in config.get("Network", []):
        if network.get("Mode") != "Emulated" or network.get("PortForward") != []:
            raise RuntimeError(
                "UTM Windows networking requires emulated NAT without port forwarding"
            )
    disks = config.get("Drive", [])
    if not disks or (home / "Data").resolve(strict=True) != home / "Data":
        raise RuntimeError("UTM Windows machine must contain internal disks")
    for drive in disks:
        _check_disk(home, drive)
    for filename in ("efi_vars.fd", "tpmdata"):
        _ordinary_file(home / "Data" / filename)


class UTMWindowsLifecycle:
    """Lifecycle mixin. The Windows guest transport is supplied by the caller."""

    @property
    def vm_id(self):
        return self.receipt["vmIdentity"]["id"]

    def _utm(self, *arguments, **kwargs):
        return subprocess.run(
            [self.host["utmctl"], *arguments],
            env=self.env,
            check=True,
            timeout=kwargs.pop("timeout", DEFAULT_COMMAND_TIMEOUT),
            **kwargs,
        )

    def _apple_script(self, source, *arguments, timeout=DEFAULT_COMMAND_TIMEOUT):
        command = ["/usr/bin/osascript", "-e", source, *arguments]
        deadline = time.monotonic() + timeout
        for attempt in range(3):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command[0], timeout)
            try:
                return subprocess.run(
                    command,
                    env=self.env,
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=remaining,
                ).stdout
            except subprocess.CalledProcessError as error:
                # Read-only App Events can race the GUI dispatching another VM.
                transient = (error.stderr or "").strip().endswith(("(-600)", "(-10004)"))
                if attempt == 2 or not transient:
                    raise
                time.sleep(min(0.25, max(0, deadline - time.monotonic())))

    def _inventory(self, *, timeout=DEFAULT_COMMAND_TIMEOUT):
        values = [
            _uuid(line)
            for line in self._apple_script(_INVENTORY, timeout=timeout).splitlines()
            if line
        ]
        if len(values) != len(set(values)):
            raise RuntimeError("UTM registration inventory contains duplicate identities")
        return set(values)

    def _details(self, vm_id, *, timeout=DEFAULT_COMMAND_TIMEOUT):
        received, name, status, backend, home = self._apple_script(
            _DETAILS, vm_id.upper(), timeout=timeout
        ).splitlines()
        if _uuid(received) != vm_id:
            raise RuntimeError("UTM returned a different machine than requested")
        return {"identity": _identity(vm_id, name, home), "status": status, "backend": backend}

    def _seal_stopped_base(self, details):
        identity = details["identity"]
        if details["status"] != "stopped":
            raise RuntimeError("Designated UTM Windows base is not stopped")
        _validate_policy(details)
        baseline = bundle_sha256(identity["path"])
        if self._details(identity["id"]) != details:
            raise RuntimeError("UTM Windows base changed while checking its digest")
        return baseline

    def _base(self):
        details = self._details(self.profile["vm_id"])
        identity = details["identity"]
        if (
            identity["path"] != self.profile["home"]
            or identity["name"] != self.profile["vm_name"]
            or identity != self.receipt.get("baseIdentity", identity)
        ):
            raise RuntimeError("Designated UTM Windows base changed")
        if self._seal_stopped_base(details) != self.profile["baseline"]:
            raise RuntimeError("UTM Windows base bundle differs from its sealed digest")
        return identity

    def verify(self, *, timeout=None):
        timeout = DEFAULT_COMMAND_TIMEOUT if timeout is None else timeout
        details = self._details(self.vm_id, timeout=timeout)
        if details["identity"] != self.receipt["vmIdentity"] or details["backend"] != "qemu":
            raise RuntimeError("Owned UTM Windows clone identity changed")
        return details

    def create(self):
        validate_utm_machine(self.profile)
        if not valid_vm_name(self.name) or self.name == self.profile["vm_name"]:
            raise ValueError("UTM clone name must be a distinct job name")
        if "windowsCloneAttempt" in self.receipt:
            raise RuntimeError("UTM clone creation already attempted; inspect the recorded receipt")
        base = self._base()
        before = sorted(self._inventory())
        self.receipt.update(
            baseIdentity=base,
            windowsCloneAttempt={"registeredBefore": before, "name": self.name},
        )
        self.save()
        try:
            self._utm(
                "clone",
                base["id"].upper(),
                "--name",
                self.name,
                timeout=self.profile.get("clone_timeout", 1800),
                stdout=self.log,
                stderr=self.log,
            )
        except subprocess.CalledProcessError as error:
            if error.returncode < 0:
                raise
        except subprocess.TimeoutExpired:
            pass
        self._claim_registered_clone()

    def _claim_registered_clone(self):
        attempt = self.receipt["windowsCloneAttempt"]
        before = set(attempt["registeredBefore"])
        if (
            attempt["name"] != self.name
            or not valid_vm_name(self.name)
            or self.profile["vm_id"] not in before
            or "baseIdentity" not in self.receipt
        ):
            raise RuntimeError("UTM clone intent does not belong to this job and base")
        registered = self._inventory()
        new = registered.difference(before)
        if len(new) != 1 or not before.issubset(registered):
            raise RuntimeError(
                "UTM clone creation outcome is ambiguous; inspect the recorded receipt"
            )
        (clone_id,) = new
        base = self._base()
        details = self._details(clone_id)
        clone = details["identity"]
        if (
            clone["id"] != clone_id
            or clone["name"] != self.name
            or clone["path"] == base["path"]
            or (clone["device"], clone["inode"]) == (base["device"], base["inode"])
            or details["status"] != "stopped"
        ):
            raise RuntimeError("UTM did not register the expected stopped job clone")
        _validate_policy(details)
        if _firmware_digests(clone["path"]) != _firmware_digests(base["path"]):
            raise RuntimeError("UTM failed to copy the sealed EFI and TPM state")
        if self._inventory() != registered or self._details(clone_id) != details:
            raise RuntimeError("UTM clone registration changed while proving ownership")
        self.receipt["vmIdentity"] = clone
        self.save()

    def start(self):
        details = self.verify()
        if details["status"] != "stopped" or "windowsStartAttempted" in self.receipt:
            raise RuntimeError("UTM Windows clone must be stopped and unused")
        _validate_policy(details)
        self.receipt["windowsStartAttempted"] = True
        self.save()
        self._utm("start", "--hide", self.vm_id.upper(), stdout=self.log, stderr=self.log)
        self.wait_for_windows_desktop(
            deadline=time.monotonic() + self.profile.get("boot_timeout", DEFAULT_BOOT_TIMEOUT)
        )

    def is_running(self):
        return (
            "vmIdentity" in self.receipt
            and "discardedWindowsClone" not in self.receipt
            and self.verify()["status"] == "started"
        )

    def _wait_status(self, *statuses):
        deadline = time.monotonic() + DEFAULT_COMMAND_TIMEOUT
        while (remaining := deadline - time.monotonic()) > 0:
            status = self.verify(timeout=min(remaining, 10))["status"]
            if status in statuses:
                return status
            time.sleep(min(1, remaining))
        raise TimeoutError("Owned UTM Windows clone did not reach " + " or ".join(statuses))

    def _cleanup_vm(self):
        if "vmIdentity" not in self.receipt:
            if "windowsCloneAttempt" not in self.receipt:
                return
            self._claim_registered_clone()
        identity = self.receipt["vmIdentity"]
        if self.vm_id == self.profile["vm_id"] or identity == self.receipt["baseIdentity"]:
            raise RuntimeError("Refusing to discard the UTM Windows base")
        path = Path(identity["path"])
        registered = self.vm_id in self._inventory()
        if "discardedWindowsClone" in self.receipt and (
            registered or path.exists() or path.is_symlink()
        ):
            raise RuntimeError("Discarded UTM Windows clone reappeared")
        if registered:
            if self.verify()["status"] != "stopped":
                if not self.receipt.get("windowsStartAttempted"):
                    raise RuntimeError("Refusing to stop a UTM clone started outside this job")
                if "windowsStopAttempted" not in self.receipt:
                    status = self._wait_status("started", "paused", "stopped")
                    if status != "stopped":
                        self.receipt["windowsStopAttempted"] = True
                        self.save()
                        self._utm(
                            "stop", self.vm_id.upper(), "--force", stdout=self.log, stderr=self.log
                        )
                self._wait_status("stopped")
            self.receipt["windowsDeleteAttempted"] = True
            self.save()
            self.verify()
            self._utm("delete", self.vm_id.upper(), stdout=self.log, stderr=self.log)
        if self.vm_id in self._inventory() or path.exists() or path.is_symlink():
            raise RuntimeError("Owned UTM Windows clone is still present")
        if not self.receipt.get("windowsDeleteAttempted"):
            raise RuntimeError("Owned UTM Windows clone disappeared before cleanup")
        self.receipt["discardedWindowsClone"] = self.vm_id
        self._base()
        self.receipt["cleanBaseline"] = self.profile["baseline"]
        self.save()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect and seal a stopped UTM Windows base")
    parser.add_argument("uuid", type=_uuid, help="UUID of the designated, fully shut down UTM VM")
    args = parser.parse_args(argv)
    vm = UTMWindowsLifecycle()
    vm.env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR") if key in os.environ}
    try:
        details = vm._details(args.uuid)
        identity = details["identity"]
        baseline = vm._seal_stopped_base(details)
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    print(
        json.dumps(
            dict(
                vm_id=identity["id"],
                vm_name=identity["name"],
                home=identity["path"],
                baseline=baseline,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
