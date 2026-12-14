"""Owned Tart execution shared by local jobs and Actions workers."""

import json
import os
import plistlib
import re
import selectors
import socket
import stat
import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from xml.parsers.expat import ExpatError

from .artifacts import TRANSFER_BYTES
from .guest_environment import reject_reserved_environment
from .job_identity import valid_vm_name
from .state import process_identity

DEFAULT_BOOT_TIMEOUT = 300
DEFAULT_COMMAND_TIMEOUT = 120
DEFAULT_JOB_TIMEOUT = 3600
TART_SOURCE_SHARE = "vm-runner-input"
_VOLUME_ROOT = Path("/Volumes")
_MACH_O_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
}


@dataclass
class Runtime:
    run: object = field(default_factory=lambda: subprocess.run)
    popen: object = field(default_factory=lambda: subprocess.Popen)
    identity: object = field(default_factory=lambda: process_identity)
    monotonic: object = field(default_factory=lambda: time.monotonic)
    sleep: object = field(default_factory=lambda: time.sleep)


class TartExecutableError(ValueError):
    """The configured Tart path cannot be used to launch an owned VM."""


def _private_directory(path):
    entry = path.lstat()
    if (
        not stat.S_ISDIR(entry.st_mode)
        or entry.st_uid != os.getuid()
        or stat.S_IMODE(entry.st_mode) != 0o700
    ):
        raise ValueError("Tart source sharing requires a private owned directory")
    return entry


def _empty_source_share(path):
    _private_directory(path)
    if not path.is_absolute() or ":" in str(path) or list(path.iterdir()):
        raise ValueError("Tart source sharing requires an empty private directory")


@dataclass(frozen=True)
class TartSourceArchive:
    """A sealed file already captured in a caller-owned, single-file directory."""

    path: Path
    sha256: str
    size: int = field(init=False)
    _identity: tuple = field(init=False, repr=False)

    def __post_init__(self):
        path = Path(self.path)
        path = path.parent.resolve(strict=True) / path.name
        if ":" in str(path) or not re.fullmatch(r"[a-f0-9]{64}", self.sha256):
            raise ValueError("Invalid Tart source archive path or SHA-256")
        object.__setattr__(self, "path", path)
        directory, archive = self._stat()
        object.__setattr__(self, "size", archive.st_size)
        object.__setattr__(self, "_identity", self._fingerprint(directory, archive))

    def _stat(self):
        directory = _private_directory(self.path.parent)
        archive = self.path.lstat()
        if (
            not stat.S_ISREG(archive.st_mode)
            or archive.st_uid != os.getuid()
            or stat.S_IMODE(archive.st_mode) != 0o400
            or archive.st_nlink != 1
            or archive.st_size <= 0
            or list(self.path.parent.iterdir()) != [self.path]
        ):
            raise ValueError("Tart requires one sealed archive in a private owned directory")
        return directory, archive

    @staticmethod
    def _fingerprint(*entries):
        # Giving the sealed inode a second name changes ctime without changing its bytes.
        return tuple(
            (
                entry.st_dev,
                entry.st_ino,
                entry.st_uid,
                entry.st_mode,
                entry.st_size,
                entry.st_mtime_ns,
            )
            for entry in entries
        )

    def verify(self):
        if self._fingerprint(*self._stat()) != self._identity:
            raise ValueError("Tart source archive or private directory changed after validation")

    @contextmanager
    def publish_in(self, directory):
        self.verify()
        _empty_source_share(directory)
        link = directory / self.path.name
        os.link(self.path, link, follow_symlinks=False)
        try:
            linked = link.lstat()
            if linked.st_nlink != 2 or self._fingerprint(linked) != self._identity[1:]:
                raise ValueError("Shared Tart archive does not match the sealed file")
            yield
        finally:
            link.unlink()
        self.verify()


def require_native_tart(executable):
    path = Path(executable)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise TartExecutableError(f"host.tart must be an executable file: {path}")
    try:
        with path.open("rb") as stream:
            magic = stream.read(4)
    except OSError as error:
        raise TartExecutableError(f"Cannot read host.tart at {path}: {error.strerror}") from error
    if magic not in _MACH_O_MAGICS:
        raise TartExecutableError(
            "Use the native Tart executable for host.tart or --tart. "
            f"Expected a Mach-O file at {path}. "
            "For Homebrew, use $(brew --prefix tart)/libexec/tart.app/Contents/MacOS/tart."
        )


def vm_name(value):
    if not valid_vm_name(value):
        raise ValueError("VM names must be single path components")
    return value


def _absolute_path(value):
    if not isinstance(value, str) or "\0" in value:
        return False
    path = Path(value)
    return path.is_absolute() and ".." not in path.parts


def validate_tart_source(profile):
    """Validate a pinned vendor image or a configured prepared base."""
    image = profile.get("image")
    prepared = profile.get("prepared_base")
    tools_root = profile.get("tools_root")
    environment = profile.get("environment", {})
    if isinstance(environment, dict):
        reject_reserved_environment(environment)
    if "tools_root" in profile and not _absolute_path(tools_root):
        raise ValueError("macOS tools_root must be absolute")
    if prepared is not None:
        if not isinstance(prepared, dict):
            raise ValueError("Prepared base must be a mapping")
        vm_name(prepared.get("name"))
        if "image" in profile:
            if prepared.get("image") != image:
                raise ValueError("Prepared tool base belongs to a different vendor image")
        else:
            if "image" in prepared:
                raise ValueError("A local prepared base must omit vendor image provenance")
            if type(profile.get("os_major")) is not int or profile["os_major"] < 1:
                raise ValueError("A local prepared base requires an explicit macOS major version")
        identity = prepared.get("identity")
        manifest = prepared.get("manifest_sha256")
        if (
            not _absolute_path(tools_root)
            or not isinstance(manifest, str)
            or not re.fullmatch(r"[a-f0-9]{64}", manifest)
            or not isinstance(identity, dict)
            or set(identity) != {"path", "device", "inode", "ecid", "macAddress"}
            or not _absolute_path(identity["path"])
            or any(
                type(identity[key]) is not int or identity[key] < 0 for key in ("device", "inode")
            )
            or any(
                not isinstance(identity[key], str) or not identity[key]
                for key in ("ecid", "macAddress")
            )
        ):
            raise ValueError(
                "Prepared bases require tools_root, exact disk identity and tool manifest"
            )
    if "image" not in profile and prepared is not None:
        return None
    if not isinstance(image, str) or not re.fullmatch(r"[^\s]+@sha256:[a-f0-9]{64}", image):
        raise ValueError("VM images require an immutable digest or a verified prepared base")
    return image


def validate_tart_resources(profile):
    for key, minimum, maximum in (("cpu", 1, 14), ("memory", 1024, 32768)):
        value = profile.get(key)
        if type(value) is not int or not minimum <= value <= maximum:
            raise ValueError(f"Tart {key} must be an integer between {minimum} and {maximum}")


def fingerprint(directory):
    directory = Path(directory)
    if directory.is_symlink():
        raise RuntimeError("VM directory must not be a symbolic link")
    stat = directory.stat()
    config = json.loads((directory / "config.json").read_text())
    return {
        "path": str(directory.resolve()),
        "device": stat.st_dev,
        "inode": stat.st_ino,
        "ecid": config["ecid"],
        "macAddress": config["macAddress"],
    }


class StorageUnavailable(RuntimeError):
    """Configured VM storage is not ready to accept work."""


def external_mount(path):
    path = Path(path)
    if path != _VOLUME_ROOT and path.is_relative_to(_VOLUME_ROOT):
        return _VOLUME_ROOT / path.relative_to(_VOLUME_ROOT).parts[0]
    return None


def require_external_storage(home, expected_uuid=None):
    home = Path(home)
    mount = external_mount(home)
    unavailable = "Configured external VM storage is not mounted at the expected path"
    try:
        if (
            mount is None
            or not mount.is_mount()
            or home.resolve(strict=True) != home
            or not home.is_dir()
        ):
            raise StorageUnavailable(unavailable)
        device = mount.stat().st_dev
        if home.stat().st_dev != device:
            raise StorageUnavailable(unavailable)
        if expected_uuid is None:
            return device
        result = subprocess.run(
            ["/usr/sbin/diskutil", "info", "-plist", str(mount)],
            capture_output=True,
            check=True,
            timeout=15,
        )
        info = plistlib.loads(result.stdout)
        if (
            not isinstance(info, dict)
            or info.get("MountPoint") != str(mount)
            or info.get("FilesystemType") != "apfs"
            or not isinstance(info.get("VolumeUUID"), str)
            or info["VolumeUUID"].lower() != expected_uuid.lower()
            or mount.stat().st_dev != device
        ):
            raise StorageUnavailable(unavailable)
    except (OSError, ValueError, subprocess.SubprocessError, ExpatError) as error:
        raise StorageUnavailable(unavailable) from error
    return device


def require_tart_volume(host):
    expected_uuid = host.get("tart_volume_uuid")
    if expected_uuid is None:
        return None
    home = Path(host["tart_home"])
    device = require_external_storage(home, expected_uuid)
    try:
        for child in (home / name for name in ("vms", "cache", "tmp")):
            if (
                child.is_symlink()
                or child.exists()
                and (not child.is_dir() or child.stat().st_dev != device)
            ):
                raise StorageUnavailable("Tart storage directories must stay on the mounted volume")
    except OSError as error:
        raise StorageUnavailable(
            "Tart storage directories must stay on the mounted volume"
        ) from error
    return device


class _EthernetSink:
    """Keep Tart's only Ethernet peer local, consuming frames without replying."""

    def __init__(self):
        self.stopping = threading.Event()
        self.frames = 0
        self.receiver, self.device = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.fd = self.device.fileno()
        try:
            self.receiver.settimeout(0.2)
            self.worker = threading.Thread(target=self._discard, daemon=True)
            self.worker.start()
        except BaseException:
            self.device.close()
            self.receiver.close()
            raise

    def _discard(self):
        while not self.stopping.is_set():
            try:
                self.receiver.recv(65536)
            except TimeoutError:
                continue
            except OSError:
                return
            self.frames += 1

    def require_alive(self):
        if not self.worker.is_alive():
            raise RuntimeError("Tart guest Ethernet sink stopped unexpectedly")

    def close(self):
        self.stopping.set()
        try:
            self.device.close()
            self.worker.join(timeout=2)
        finally:
            self.receiver.close()


class TartVM:
    def __init__(self, host, profile, receipt, save, log, *, runtime=None):
        self.host, self.profile, self.receipt = host, profile, receipt
        self.save, self.log, self.process = save, log, None
        self._offline_supported = False
        self._ethernet = None
        self.verified_prepared_manifest_sha256 = None
        self.runtime = runtime or Runtime()
        self.name = vm_name(receipt["name"])
        self.directory = Path(host["tart_home"]) / "vms" / self.name
        self.prepared_base = profile.get("prepared_base")
        if self.prepared_base is not None:
            validate_tart_source(profile)
        # Management and release credentials never enter the VM process environment.
        self.env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR") if key in os.environ}
        self.env.update(TART_HOME=host["tart_home"], TART_NO_AUTO_PRUNE="1")

    def command(self, *arguments):
        return [self.host["tart"], *arguments]

    def run(self, *arguments, **kwargs):
        if arguments and arguments[0] in ("list", "clone"):
            require_tart_volume(self.host)
        return self.runtime.run(
            self.command(*arguments),
            env=self.env,
            check=True,
            timeout=kwargs.pop("timeout", DEFAULT_COMMAND_TIMEOUT),
            **kwargs,
        )

    def identity(self):
        return fingerprint(self.directory)

    def verify(self):
        if self.receipt.get("vmIdentity") != self.identity():
            raise RuntimeError("VM identity changed; refusing to operate on it")

    def inventory(self):
        return json.loads(
            self.run(
                "list", "--source", "local", "--format", "json", capture_output=True, text=True
            ).stdout
        )

    def verify_clone(self):
        name = vm_name(self.prepared_base["name"])
        device = require_tart_volume(self.host)
        actual = fingerprint(self.directory.parent / name)
        expected = self.prepared_base["identity"]
        # Device numbers can change when the UUID-verified volume is remounted.
        if device is not None and actual["device"] == device:
            expected = expected | {"device": device}
        if actual != expected or (device is not None and actual["device"] != device):
            raise RuntimeError("Prepared VM identity changed")
        if any(vm["Name"] == name and vm["Running"] for vm in self.inventory()):
            raise RuntimeError("Prepared VM must remain stopped")
        return name

    def create(self):
        require_native_tart(self.host["tart"])
        if self.directory.exists() or self.directory.is_symlink():
            raise RuntimeError("Clone destination already exists")
        image = validate_tart_source(self.profile)
        existing = self.inventory()
        if any(vm["Running"] for vm in existing):
            raise RuntimeError("An existing VM is running in this storage; leave it to its owner")
        if self.prepared_base is not None:
            image = self.verify_clone()
            self.receipt["cloneSource"] = self.prepared_base
        self.receipt["tartVersion"] = self.run(
            "--version", capture_output=True, text=True
        ).stdout.strip()
        # Unknown/partial clone outcomes remain recorded, never guessed away.
        self.receipt["cloneAttempted"] = True
        self.save()
        self.run(
            "clone",
            image,
            self.name,
            timeout=self.profile.get("clone_timeout", 1800),
            stdout=self.log,
            stderr=self.log,
        )
        self.receipt["vmIdentity"] = self.identity()
        self.save()
        self.verify()
        self.run(
            "set",
            self.name,
            "--cpu",
            str(self.profile["cpu"]),
            "--memory",
            str(self.profile["memory"]),
            stdout=self.log,
            stderr=self.log,
        )

    def _execution_arguments(self, command, *, input_required=False):
        self.verify()
        if not self.is_running():
            raise RuntimeError("Owned Tart process is not running; refusing to execute")
        process = self.receipt.get("vmProcess", {})
        if (
            process.get("pid") != self.process.pid
            or not process.get("identity")
            or self.runtime.identity(process["pid"]) != process["identity"]
        ):
            raise RuntimeError("VM process ownership changed; refusing to execute")
        if self._ethernet is not None:
            self._ethernet.require_alive()
        return (
            "exec",
            *(["-i"] if input_required else []),
            self.name,
            *command,
        )

    def execute(self, *command, **kwargs):
        return self.run(
            *self._execution_arguments(
                command, input_required="input" in kwargs or "stdin" in kwargs
            ),
            **kwargs,
        )

    @contextmanager
    def execute_stream(self, *command, timeout=DEFAULT_COMMAND_TIMEOUT, stderr=subprocess.DEVNULL):
        """Expose binary stdout and its remaining deadline, then require successful exit."""
        argv = self.command(*self._execution_arguments(command))
        deadline = self.runtime.monotonic() + timeout

        def remaining():
            seconds = deadline - self.runtime.monotonic()
            if seconds <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            return seconds

        with self.runtime.popen(
            argv, env=self.env, stdout=subprocess.PIPE, stderr=stderr
        ) as process:
            try:
                yield process, remaining
                status = process.wait(timeout=remaining())
                if status:
                    raise subprocess.CalledProcessError(status, argv)
            except subprocess.TimeoutExpired:
                raise subprocess.TimeoutExpired(argv, timeout) from None
            finally:
                if process.poll() is None:
                    process.kill()

    def execute_chunks(self, *command, timeout=DEFAULT_COMMAND_TIMEOUT, stderr=subprocess.DEVNULL):
        """Yield bounded binary output; callers must close the iterator on early rejection."""
        with (
            self.execute_stream(*command, timeout=timeout, stderr=stderr) as (process, remaining),
            selectors.DefaultSelector() as reader,
        ):
            descriptor = process.stdout.fileno()
            reader.register(descriptor, selectors.EVENT_READ)
            while True:
                if not reader.select(remaining()):
                    raise subprocess.TimeoutExpired(process.args, timeout)
                chunk = os.read(descriptor, TRANSFER_BYTES)
                if not chunk:
                    break
                yield chunk

    def require_guest_offline(self):
        """Check the actual Tart CLI capability without cloning or booting a VM."""
        if not self._offline_supported:
            require_native_tart(self.host["tart"])
            help_text = self.run("run", "--help", capture_output=True, text=True, timeout=15).stdout
            if not re.search(r"(?m)^\s*--net-fd(?:\s|=|$)", help_text):
                raise ValueError("Guest offline mode requires Tart run --net-fd")
            self._offline_supported = True

    def start(self, *, guest_offline=False, source_share=None):
        require_native_tart(self.host["tart"])
        self.verify()
        self.verified_prepared_manifest_sha256 = None
        self.receipt.pop("preparedManifestSHA256", None)
        argv = self.command(
            "run",
            self.name,
            "--no-graphics",
            "--no-audio",
            "--no-clipboard",
            "--no-usb-accessories",
        )
        if source_share is not None:
            source_share = Path(source_share)
            _empty_source_share(source_share)
            argv.append(f"--dir={TART_SOURCE_SHARE}:{source_share}:ro")
        options = dict(env=self.env, stdout=self.log, stderr=self.log)
        sink = None
        if guest_offline:
            self.require_guest_offline()
            if self._ethernet is not None:
                raise RuntimeError("Tart guest Ethernet sink already exists")
            sink = self._ethernet = _EthernetSink()
            argv.append(f"--net-fd={sink.fd}")
            options["pass_fds"] = (sink.fd,)
        try:
            self.process = self.runtime.popen(argv, **options)
            self.receipt["vmProcess"] = {
                "pid": self.process.pid,
                "identity": self.runtime.identity(self.process.pid),
            }
            self.save()
        except BaseException:
            if sink is not None and self.process is None:
                self._close_ethernet()
            raise
        finally:
            if sink is not None:
                # Only the child keeps the virtual-device endpoint after launch.
                sink.device.close()
        identity = self.receipt["vmProcess"]["identity"]
        if not identity:
            raise RuntimeError("VM process identity could not be recorded")
        if sink is not None and not identity.endswith(f" --net-fd={sink.fd}"):
            raise RuntimeError("Owned Tart process lacks the offline Ethernet attachment")
        deadline = self.runtime.monotonic() + self.profile.get("boot_timeout", DEFAULT_BOOT_TIMEOUT)
        while (remaining := deadline - self.runtime.monotonic()) > 0:
            if self.process.poll() is not None:
                raise RuntimeError("Tart exited before the guest became ready")
            try:
                self.execute(
                    "/usr/bin/true",
                    timeout=min(5, remaining),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except (subprocess.SubprocessError, OSError):
                remaining = deadline - self.runtime.monotonic()
                if remaining > 0:
                    self.runtime.sleep(min(2, remaining))
                continue
            remaining = deadline - self.runtime.monotonic()
            if remaining <= 0:
                break
            if self.prepared_base is not None:
                manifest = self.profile["tools_root"] + "/manifest.json"
                deadline_message = "Prepared tool manifest check exceeded the guest boot deadline"
                timeout = min(DEFAULT_COMMAND_TIMEOUT, remaining)
                try:
                    result = self.execute(
                        "/usr/bin/shasum",
                        "-a",
                        "256",
                        manifest,
                        timeout=timeout,
                        capture_output=True,
                        text=True,
                    ).stdout.split()
                except subprocess.TimeoutExpired as error:
                    message = (
                        deadline_message
                        if timeout == remaining
                        else "Prepared tool manifest check timed out"
                    )
                    raise TimeoutError(message) from error
                except (subprocess.SubprocessError, OSError) as error:
                    raise RuntimeError(
                        "Prepared tool manifest is unavailable; rebuild the selected base"
                    ) from error
                if self.runtime.monotonic() >= deadline:
                    raise TimeoutError(deadline_message)
                if not result or result[0] != self.prepared_base["manifest_sha256"]:
                    observed = (
                        result[0]
                        if result and re.fullmatch(r"[a-f0-9]{64}", result[0])
                        else "invalid response"
                    )
                    raise RuntimeError(
                        "Prepared tool manifest changed: expected "
                        + self.prepared_base["manifest_sha256"]
                        + ", observed "
                        + observed
                    )
                self.verified_prepared_manifest_sha256 = result[0]
                self.receipt["preparedManifestSHA256"] = result[0]
            if sink is not None:
                sink.require_alive()
                self.receipt["guestNetwork"] = {
                    "mode": "offline",
                    "ethernet": "private-unix-datagram-drop-all",
                    "agent": "tart-exec",
                }
            if self.prepared_base is not None or sink is not None:
                self.save()
            return
        raise TimeoutError("Guest Agent did not become ready")

    def is_running(self):
        return self.process is not None and self.process.poll() is None

    def stop(self):
        self.verify()
        if self._listed_running() or self.is_running():
            process = self.receipt.get("vmProcess", {})
            if (
                not process.get("identity")
                or self.runtime.identity(process["pid"]) != process["identity"]
            ):
                raise RuntimeError("VM process ownership changed; refusing to stop it")
            self.verify()
            self.run(
                "stop", self.name, "--timeout", "30", timeout=45, stdout=self.log, stderr=self.log
            )
            if self.process is not None:
                self.process.wait(timeout=15)

    def _listed_running(self):
        return any(vm["Name"] == self.name and vm["Running"] for vm in self.inventory())

    def publish_clone(self, name):
        name = vm_name(name)
        destination = self.directory.parent / name
        if (
            destination.exists()
            or destination.is_symlink()
            or any(vm["Name"] == name for vm in self.inventory())
        ):
            raise RuntimeError("Prepared VM destination already exists; leave it untouched")
        if self.is_running():
            # Tart stop terminates the virtual machine, not the guest OS. A base
            # must include the guest's last buffered writes before it is cloned.
            self.execute(
                "/usr/bin/sudo",
                "-n",
                "-l",
                "/sbin/shutdown",
                "-h",
                "now",
                stdout=self.log,
                stderr=self.log,
                timeout=15,
            )
            self.execute("/bin/sync", stdout=self.log, stderr=self.log)
            self.receipt["guestShutdownRequested"] = True
            self.save()
            try:
                self.execute(
                    "/usr/bin/sudo",
                    "-n",
                    "/sbin/shutdown",
                    "-h",
                    "now",
                    stdout=self.log,
                    stderr=self.log,
                    timeout=30,
                )
            except (subprocess.SubprocessError, OSError):
                # Shutdown may close the agent before its response arrives.
                # Only observed clean VM termination permits publication.
                self.receipt["shutdownAcknowledgementLost"] = True
            deadline = self.runtime.monotonic() + 120
            while self.is_running() and self.runtime.monotonic() < deadline:
                self.runtime.sleep(0.2)
            if self.is_running() or self.process.returncode != 0:
                raise RuntimeError("Guest did not shut down cleanly; refusing to publish a base")
            self.receipt["guestShutdownCompleted"] = True
            self.save()
        self.stop()
        self.receipt["cacheCreateAttempted"] = name
        self.save()
        self.verify()
        self.run("clone", self.name, name, timeout=600, stdout=self.log, stderr=self.log)
        source = {"name": name, "identity": fingerprint(destination)}
        self.receipt["publishedClone"] = source
        self.save()
        return source

    def _close_ethernet(self):
        if self._ethernet is not None:
            sink, self._ethernet = self._ethernet, None
            sink.close()
            if "guestNetwork" in self.receipt:
                self.receipt["guestNetwork"].update(closed=True, discardedFrames=sink.frames)

    def cleanup(self):
        try:
            self._cleanup_owned()
        finally:
            self._close_ethernet()

    def _cleanup_owned(self):
        if self.receipt.get("cloneAttempted") or "vmIdentity" in self.receipt:
            # An absent path on a detached volume does not prove VM removal.
            require_tart_volume(self.host)
        if "vmIdentity" not in self.receipt:
            if self.receipt.get("cloneAttempted") and (
                self.directory.exists() or self.directory.is_symlink()
            ):
                raise RuntimeError("Partial clone needs inspection; identity was never verified")
        elif self.directory.exists() or self.directory.is_symlink():
            self.stop()
            self.verify()
            self.run("delete", self.name, stdout=self.log, stderr=self.log)
        else:
            process = self.receipt.get("vmProcess", {})
            recorded_running = (
                self.process is None
                and bool(process.get("identity"))
                and self.runtime.identity(process["pid"], require_observation=True)
                == process["identity"]
            )
            if self.is_running() or recorded_running or self._listed_running():
                raise RuntimeError("VM directory is missing while its process is still running")
        if self.receipt.get("cacheCreateAttempted") and not self.receipt.get("publishedClone"):
            partial = self.directory.parent / vm_name(self.receipt["cacheCreateAttempted"])
            if partial.exists() or partial.is_symlink():
                raise RuntimeError(
                    "Partial prepared clone needs inspection; identity was never verified"
                )
