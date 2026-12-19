"""Owned Tart execution shared by local jobs and Actions workers."""

import json
import os
import re
import selectors
import socket
import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import InitVar, dataclass, field
from pathlib import Path

from .archive_tool import _archive_tool, _ArchiveTool
from .job_identity import valid_vm_name
from .state import process_identity

DEFAULT_BOOT_TIMEOUT = 300
DEFAULT_COMMAND_TIMEOUT = 120
DEFAULT_JOB_TIMEOUT = 3600
TART_SOURCE_SHARE = "vm-runner-input"
_VOLUME_ROOT = Path("/Volumes")


@dataclass
class Runtime:
    run: object = field(default_factory=lambda: subprocess.run)
    popen: object = field(default_factory=lambda: subprocess.Popen)
    identity: object = field(default_factory=lambda: process_identity)
    monotonic: object = field(default_factory=lambda: time.monotonic)
    sleep: object = field(default_factory=lambda: time.sleep)


class TartExecutableError(ValueError):
    """The configured Tart path cannot be used to launch an owned VM."""


def _tart_host(operation, *arguments, companion=None, protocol_cache=None, **options):
    return json.loads(
        (companion or _archive_tool(protocol_cache=protocol_cache))
        .run(
            ["--tart-host-v1", operation, *arguments],
            failure="Tart host validation failed",
            **options,
        )
        .stdout
    )


def _empty_source_share(path):
    _tart_host("empty-share", path)


@dataclass(frozen=True)
class TartSourceArchive:
    """A sealed file already captured in a caller-owned, single-file directory."""

    path: Path
    sha256: str
    size: int = field(init=False)
    _identity: str = field(init=False, repr=False)
    _companion: _ArchiveTool | None = field(default=None, kw_only=True, repr=False, compare=False)
    _captured: InitVar[tuple | None] = field(default=None, kw_only=True)

    def __post_init__(self, _captured):
        path = Path(self.path)
        path = path.parent.resolve(strict=True) / path.name
        companion = self._companion or _archive_tool()
        if _captured is None:
            identity = _tart_host("source", path, self.sha256, companion=companion)
        else:
            stage, captured = _captured
            identity = _tart_host(
                "captured-source",
                path,
                self.sha256,
                stage,
                json.dumps(captured),
                companion=companion,
            )
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "size", identity["archive"]["size"])
        object.__setattr__(self, "_identity", json.dumps(identity))
        object.__setattr__(self, "_companion", companion)

    def verify(self):
        _tart_host(
            "verify-source", self.path, self.sha256, self._identity, companion=self._companion
        )

    @contextmanager
    def open_verified(self):
        """Open the sealed file and verify the descriptor before and after use."""
        descriptor = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:

            def verify_open(*previous):
                return _tart_host(
                    "open-source",
                    self.path,
                    self.sha256,
                    self._identity,
                    *previous,
                    stdin=stream,
                    companion=self._companion,
                )

            before = verify_open()
            yield stream
            verify_open(json.dumps(before))

    @contextmanager
    def publish_in(self, directory):
        self.verify()
        _tart_host("empty-share", directory, companion=self._companion)
        link = directory / self.path.name
        os.link(self.path, link, follow_symlinks=False)
        try:
            _tart_host("verify-link", link, self._identity, companion=self._companion)
            yield
        finally:
            link.unlink()
        self.verify()


def require_native_tart(executable, *, protocol_cache=None):
    try:
        _tart_host("native-executable", executable, protocol_cache=protocol_cache)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise TartExecutableError(str(error)) from error


def vm_name(value):
    if not valid_vm_name(value):
        raise ValueError("VM names must be single path components")
    return value


def validate_tart_source(profile):
    """Validate a pinned vendor image or a configured prepared base."""
    from .config import _policy

    return _policy("tart-source", profile)


def validate_tart_resources(profile):
    from .config import _policy

    _policy("tart-resources", profile)


def fingerprint(directory):
    try:
        return _tart_host("fingerprint", directory)
    except ValueError as error:
        raise RuntimeError(str(error)) from error


class StorageUnavailable(RuntimeError):
    """Configured VM storage is not ready to accept work."""


def external_mount(path):
    path = Path(path)
    if path != _VOLUME_ROOT and path.is_relative_to(_VOLUME_ROOT):
        return _VOLUME_ROOT / path.relative_to(_VOLUME_ROOT).parts[0]
    return None


def _check_storage(operation, home, expected_uuid, *, protocol_cache=None):
    try:
        return _tart_host(
            operation,
            home,
            *(() if expected_uuid is None else (expected_uuid,)),
            protocol_cache=protocol_cache,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise StorageUnavailable(str(error)) from error


def require_external_storage(home, expected_uuid=None, *, protocol_cache=None):
    return _check_storage("storage", home, expected_uuid, protocol_cache=protocol_cache)


def require_tart_volume(host, *, protocol_cache=None):
    expected_uuid = host.get("tart_volume_uuid")
    if expected_uuid is not None:
        return _check_storage(
            "tart-volume", host["tart_home"], expected_uuid, protocol_cache=protocol_cache
        )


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
        self._native_runtime = runtime is None
        self._runtime_companion = None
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

    def _native_context(self, *, source_share=None):
        return {
            "tart": self.host["tart"],
            "home": self.host["tart_home"],
            "volumeUuid": self.host.get("tart_volume_uuid"),
            "name": self.name,
            "image": self.profile.get("image"),
            "preparedBase": self.prepared_base,
            "vmIdentity": self.receipt.get("vmIdentity"),
            "vmProcess": self.receipt.get("vmProcess"),
            "sourceShare": str(source_share) if source_share is not None else None,
        }

    def _native_tool(self):
        if self._runtime_companion is None:
            self._runtime_companion = _archive_tool()
        return self._runtime_companion

    @staticmethod
    def _admission_failure(message):
        if "native Tart executable" in message or "host.tart" in message:
            return TartExecutableError(message)
        if "storage" in message or "mounted volume" in message:
            return StorageUnavailable(message)
        return RuntimeError(message)

    def _native_prepare(self, operation, **context):
        try:
            result = self._native_tool().run(
                ["--tart-runtime-v1", operation],
                input=json.dumps(self._native_context(**context)).encode(),
                failure="Tart admission failed",
                timeout=2 * DEFAULT_COMMAND_TIMEOUT + 30,
            )
        except ValueError as error:
            raise self._admission_failure(str(error)) from error
        return json.loads(result.stdout)

    @contextmanager
    def _native_launch(self, arguments, options):
        tool = self._native_tool()
        tool.verify()
        reader, writer = os.pipe()
        try:
            argv = [
                tool.path,
                "--tart-runtime-v1",
                "launch",
                str(writer),
                json.dumps(self._native_context()),
                *arguments,
            ]
            options["pass_fds"] = (*options.get("pass_fds", ()), writer)
            yield argv, reader, writer
        finally:
            os.close(reader)
            # The launch caller closes its writer before reading the native admission.
            if writer in options.get("pass_fds", ()):
                os.close(writer)

    @staticmethod
    def _close_admission_writer(writer, options):
        os.close(writer)
        options["pass_fds"] = tuple(fd for fd in options["pass_fds"] if fd != writer)

    def _read_admission(self, reader):
        with selectors.DefaultSelector() as readable:
            readable.register(reader, selectors.EVENT_READ)
            if not readable.select(DEFAULT_COMMAND_TIMEOUT):
                raise TimeoutError("Tart admission did not complete before its deadline")
        diagnostic = os.read(reader, 2048)
        if diagnostic:
            raise self._admission_failure(diagnostic.decode(errors="replace"))

    def run(self, *arguments, **kwargs):
        options = {
            "env": self.env,
            "check": True,
            "timeout": kwargs.pop("timeout", DEFAULT_COMMAND_TIMEOUT),
            **kwargs,
        }
        if not self._native_runtime:
            if arguments and arguments[0] in ("list", "clone"):
                require_tart_volume(self.host)
            return self.runtime.run(self.command(*arguments), **options)
        with self._native_launch(arguments, options) as (argv, reader, writer):
            try:
                result = self.runtime.run(argv, **options)
            except subprocess.CalledProcessError:
                self._close_admission_writer(writer, options)
                self._read_admission(reader)
                raise
            else:
                self._close_admission_writer(writer, options)
                self._read_admission(reader)
                return result

    def popen_owned(self, *arguments, **options):
        if not self._native_runtime:
            return self.runtime.popen(self.command(*arguments), **options)
        with self._native_launch(arguments, options) as (argv, reader, writer):
            process = self.runtime.popen(argv, **options)
            try:
                self._close_admission_writer(writer, options)
                self._read_admission(reader)
                return process
            except BaseException:
                if process.poll() is None:
                    process.kill()
                process.wait()
                raise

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

    def _verify_prepared_base(self):
        name = vm_name(self.prepared_base["name"])
        device = require_tart_volume(self.host)
        actual = fingerprint(self.directory.parent / name)
        expected = self.prepared_base["identity"]
        # Device numbers can change when the UUID-verified volume is remounted.
        if device is not None and actual["device"] == device:
            expected = expected | {"device": device}
        if actual != expected or (device is not None and actual["device"] != device):
            raise RuntimeError("Prepared VM identity changed")
        return name

    def create(self):
        if self._native_runtime:
            # The native admission runs before the clone-intent checkpoint.
            validate_tart_source(self.profile)
            plan = self._native_prepare("prepare-clone")
            image, version = plan["image"], plan["version"]
        else:
            require_native_tart(self.host["tart"])
            if self.directory.exists() or self.directory.is_symlink():
                raise RuntimeError("Clone destination already exists")
            image = validate_tart_source(self.profile)
            if self.prepared_base is not None:
                image = self._verify_prepared_base()
            if any(vm["Running"] for vm in self.inventory()):
                raise RuntimeError(
                    "An existing VM is running in this storage; leave it to its owner"
                )
            version = self.run("--version", capture_output=True, text=True).stdout.strip()
        if self.prepared_base is not None:
            self.receipt["cloneSource"] = self.prepared_base
        self.receipt["tartVersion"] = version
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
        if not self._native_runtime:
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
        if not self._native_runtime:
            self.verify()
        if not self.is_running():
            raise RuntimeError("Owned Tart process is not running; refusing to execute")
        process = self.receipt.get("vmProcess", {})
        if (
            process.get("pid") != self.process.pid
            or not process.get("identity")
            or (
                not self._native_runtime
                and self.runtime.identity(process["pid"]) != process["identity"]
            )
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
        arguments = self._execution_arguments(command)
        argv = self.command(*arguments)
        deadline = self.runtime.monotonic() + timeout

        def remaining():
            seconds = deadline - self.runtime.monotonic()
            if seconds <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            return seconds

        with self.popen_owned(
            *arguments, env=self.env, stdout=subprocess.PIPE, stderr=stderr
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

    def require_guest_offline(self):
        """Check the actual Tart CLI capability without cloning or booting a VM."""
        if not self._offline_supported:
            require_native_tart(self.host["tart"])
            help_text = self.run("run", "--help", capture_output=True, text=True, timeout=15).stdout
            if not re.search(r"(?m)^\s*--net-fd(?:\s|=|$)", help_text):
                raise ValueError("Guest offline mode requires Tart run --net-fd")
            self._offline_supported = True

    def start(self, *, guest_offline=False, source_share=None):
        if self._native_runtime:
            argv = self.command(*self._native_prepare("prepare-start", source_share=source_share))
        else:
            require_native_tart(self.host["tart"])
            self.verify()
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
        self.verified_prepared_manifest_sha256 = None
        self.receipt.pop("preparedManifestSHA256", None)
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
            # The native admission pipe closes on exec, so Popen still represents the
            # actual Tart process when its identity is recorded.
            self.process = self.popen_owned(*argv[1:], **options)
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
            except subprocess.SubprocessError, OSError:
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
            if not self._native_runtime:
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
            except subprocess.SubprocessError, OSError:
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
            if not self._native_runtime:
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
