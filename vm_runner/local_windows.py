"""Local sessions composed with the designated Parallels provider, without a runner."""

import base64
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from itertools import chain, islice
from pathlib import Path, PureWindowsPath
from typing import BinaryIO, Callable

from .archive_paths import MAXIMUM_BYTES
from .archive_tool import _archive_tool, _ArchiveTool
from .artifacts import TRANSFER_BYTES
from .guest_environment import (
    environment_values,
    validate_guest_path,
    windows_path,
    windows_tool_path,
)
from .parallels import (
    WINDOWS_GUEST_FILES,
    _windows_helper_script,
    _windows_helper_stdin,
    prepare_windows_source_helper,
    private_directory_acl,
    python_stdin_script,
    validate_machine,
)
from .sources import _require_source_identity, _upload_remaining
from .state import _private_file, kill_process_group, state_directory
from .vm import DEFAULT_JOB_TIMEOUT
from .workspace_source import _identity

REQUIRED_GUEST_PATHS = ("python", "work_root", "workspace_root")
OPTIONAL_GUEST_PATHS = ("git", "runner_cache", "tools_root")
GUEST_SOURCE = Path(__file__).with_name("windows_local_guest.py")
SOURCE_UPLOAD_TIMEOUT = 300
SOURCE_CHUNK_BYTES = 8 * 1024 * 1024
# Match the Windows receiver's allowance for JSON fields and escaped paths.
SOURCE_FRAME_LIMIT = (SOURCE_CHUNK_BYTES + 2) // 3 * 4 + 512 * 1024
EXTRACT_NOT_STARTED = 75
EXTRACT_INCOMPLETE = 76
MAXIMUM_SELECTED_ZIP_BYTES = 4 * 1024 * 1024
MAXIMUM_SELECTED_ZIP_NAMES = 64
MAXIMUM_SELECTED_ZIP_NAME_BYTES = 16 * 1024


def local_guest_source():
    return b"\n".join(path.read_bytes() for path in (WINDOWS_GUEST_FILES, GUEST_SOURCE))


@dataclass(frozen=True)
class _ValidatedSource:
    """Private ZIP bytes that already passed the host path and size checks."""

    stream: BinaryIO
    size: int
    sha256: str
    _check: Callable[[], None] | None = None
    _companion: _ArchiveTool | None = field(default=None, kw_only=True, repr=False, compare=False)

    def verify(self):
        if self._check is not None:
            self._check()


@dataclass(frozen=True)
class _VerifiedGitSources(_ValidatedSource):
    """Private Git source ZIP bound to the manifest verified by the host companion."""

    manifest_sha256: str = field(kw_only=True)

    def __post_init__(self):
        if not isinstance(self.manifest_sha256, str) or not re.fullmatch(
            r"[0-9a-f]{64}", self.manifest_sha256
        ):
            raise ValueError("Invalid verified Git source manifest checksum")

    @classmethod
    def detached(cls, stream, size, digest, identity, manifest_sha256, *, companion):
        check = partial(
            _require_source_identity,
            stream,
            identity,
            "Verified Windows source archive changed before upload",
        )
        return cls(
            stream, size, digest, check, _companion=companion, manifest_sha256=manifest_sha256
        )


@contextmanager
def _source_frames(companion, source, work, lease, deadline):
    """Read bounded native frames without buffering a ZIP's entire encoded transfer."""
    command = "--frame-windows-source-chunks-v1"
    timeout = "Source archive framing exceeded its deadline"
    invalid = "Invalid Windows source upload frame stream"
    companion.verify()
    _upload_remaining(deadline)
    reader, writer = socket.socketpair()
    with (
        reader,
        writer,
        subprocess.Popen(
            [companion.path, command, work, lease, str(source.size)],
            stdin=source.stream,
            stdout=writer,
            stderr=subprocess.PIPE,
            start_new_session=True,
        ) as process,
    ):
        writer.close()

        def finish(until):
            try:
                status = process.wait(timeout=_upload_remaining(until))
            except subprocess.TimeoutExpired:
                raise TimeoutError(timeout) from None
            os.set_blocking(process.stderr.fileno(), False)
            try:
                companion.require_success(
                    status,
                    process.stderr.read1(16 * 1024),
                    failure="Cannot frame Windows source upload",
                )
            except ValueError as error:
                if str(error) != f"Unrecognized argument {command}":
                    raise
                raise ValueError(
                    "Install the matching host vm-runner-receipt or set VM_RUNNER_RECEIPT_BIN "
                    "for Windows source upload"
                ) from None

        def read_frame_part(size, until):
            output = bytearray(size)
            view = memoryview(output)
            while view:
                reader.settimeout(_upload_remaining(until))
                count = reader.recv_into(view)
                if not count:
                    finish(until)
                    raise ValueError(invalid)
                view = view[count:]
            return bytes(output)

        def frames():
            try:
                for offset in range(0, source.size, SOURCE_CHUNK_BYTES):
                    until = min(deadline, time.monotonic() + 60)
                    size = int.from_bytes(read_frame_part(4, until), "big")
                    if not 0 < size <= SOURCE_FRAME_LIMIT:
                        raise ValueError(invalid)
                    frame = read_frame_part(size, until)
                    if offset + SOURCE_CHUNK_BYTES >= source.size:
                        reader.settimeout(_upload_remaining(until))
                        if reader.recv(1):
                            raise ValueError(invalid)
                        finish(until)
                    elif offset == 0:
                        companion.verify()
                    yield offset, frame
            except TimeoutError:
                raise TimeoutError(timeout) from None

        try:
            yield frames()
        finally:
            if process.returncode is None:
                try:
                    kill_process_group(process)
                except PermissionError:
                    # Darwin can reject group signals while the last member exits.
                    process.kill()
                process.wait()


@contextmanager
def _source_snapshot(payload, *, deadline):
    """Freeze and validate the bytes before acquiring guest workspace ownership."""
    from .local import _capture_file_to

    path = Path(payload).resolve(strict=True)
    with tempfile.TemporaryFile(buffering=0) as snapshot:
        try:
            companion = _archive_tool(timeout=_upload_remaining(deadline))
            receipt = _capture_file_to(
                path,
                snapshot,
                MAXIMUM_BYTES,
                companion,
                label="Source archive",
                timeout=_upload_remaining(deadline),
                options=["--source-zip"],
            )
        except subprocess.TimeoutExpired:
            raise TimeoutError("Source archive preflight exceeded its deadline") from None
        _upload_remaining(deadline)
        snapshot.seek(0)
        yield _ValidatedSource(snapshot, receipt["bytes"], receipt["sha256"], _companion=companion)


def _source_guard(path, stream):
    """Check that an open archive remains private, named, and unchanged."""
    initial = os.fstat(stream.fileno())
    if not _private_file(initial):
        raise ValueError("Expected a private regular Windows source archive")
    if initial.st_size > MAXIMUM_BYTES:
        raise ValueError("Source archive exceeds size limit")
    check = partial(
        _require_source_identity,
        stream,
        _identity(initial),
        "Owned Windows source archive changed after opening",
        path=path,
    )
    check()
    return initial, check


def _prepare_source_zip(path, stream, read_members):
    try:
        companion = _archive_tool()
        result = companion.run(
            [
                "--prepare-owned-source-zip-v1",
                path,
                str(MAXIMUM_BYTES),
                *read_members,
            ],
            stdin=stream,
            timeout=30,
            failure="Invalid source ZIP",
        )
    except subprocess.TimeoutExpired:
        raise TimeoutError("Source archive preflight exceeded its deadline") from None
    stream.seek(0)
    invalid = "Invalid prepared source ZIP receipt"
    try:
        receipt = json.loads(result.stderr)
    except ValueError as error:
        raise ValueError(invalid) from error
    if (
        not isinstance(receipt, dict)
        or type(size := receipt.get("bytes")) is not int
        or not 0 < size <= MAXIMUM_BYTES
        or not isinstance(digest := receipt.get("sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or not isinstance(sizes := receipt.get("sizes"), list)
        or len(sizes) != len(read_members)
        or any(type(value) is not int or value < 0 for value in sizes)
        or sum(sizes) != len(result.stdout)
        or len(result.stdout) > MAXIMUM_SELECTED_ZIP_BYTES
        or not isinstance(identity := receipt.get("stagedIdentity"), list)
        or len(identity) != 6
        or any(type(value) is not int for value in identity)
        or identity[3] != size
    ):
        raise ValueError(invalid)
    members = {}
    offset = 0
    for name, length in zip(read_members, sizes, strict=True):
        members[name] = result.stdout[offset : offset + length]
        offset += length
    check = partial(
        _require_source_identity,
        stream,
        tuple(identity),
        "Owned Windows source archive changed after opening",
        path=path,
    )
    check()
    return members, _ValidatedSource(stream, size, digest, check, _companion=companion)


@contextmanager
def prepare_owned_source_archive(payload, *, read_members=()):
    """Validate a retained ZIP created in a private directory for this job.

    Yield the requested members as bytes and the prepared source. Pass the
    prepared source to `WindowsSession.upload_archive` while this context is
    open. Use a path directly with `upload_archive` when the caller cannot
    keep it private.
    """
    if isinstance(read_members, (str, bytes)):
        raise ValueError("Select distinct source ZIP files by exact path")
    read_members = tuple(islice(read_members, MAXIMUM_SELECTED_ZIP_NAMES + 1))
    if len(read_members) > MAXIMUM_SELECTED_ZIP_NAMES:
        raise ValueError("Source ZIP member selection exceeds size limit")
    if any(not isinstance(name, str) or "\0" in name for name in read_members):
        raise ValueError("Select distinct source ZIP files by exact path")
    if sum(len(name.encode()) for name in read_members) > MAXIMUM_SELECTED_ZIP_NAME_BYTES:
        raise ValueError("Source ZIP member selection exceeds size limit")
    path = Path(payload)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with (
        state_directory(None, path.parent, owned=True, private=True) as (directory, _),
        os.fdopen(os.open(path.name, flags, dir_fd=directory), "rb") as stream,
    ):
        yield _prepare_source_zip(path, stream, read_members)


def validate(host, profile):
    """Validate static settings and return the normalized guest paths."""
    if not Path(host["prlctl"]).is_absolute():
        raise ValueError("Parallels executable must be absolute")
    validate_machine(profile)
    paths = {}
    for key in REQUIRED_GUEST_PATHS + OPTIONAL_GUEST_PATHS:
        if key in OPTIONAL_GUEST_PATHS and key not in profile:
            continue
        try:
            paths[key] = windows_path(profile.get(key))
        except ValueError as error:
            raise ValueError(f"{key}: {error}") from error
    work, workspace = (PureWindowsPath(paths[key]) for key in ("work_root", "workspace_root"))
    if work.is_relative_to(workspace) or workspace.is_relative_to(work):
        raise ValueError("Windows work and workspace roots must not overlap")
    for key in ("python", *OPTIONAL_GUEST_PATHS):
        if key not in paths:
            continue
        path = PureWindowsPath(paths[key])
        if key in ("python", "git") and path.suffix.lower() != ".exe":
            raise ValueError(f"{key}: Windows tools require an absolute .exe path")
        if any(
            path.is_relative_to(root) or root.is_relative_to(path) for root in (work, workspace)
        ):
            raise ValueError(f"{key}: Windows tools must not overlap work or workspace roots")
    validate_guest_path(profile.get("path", []))
    for key in ("boot_timeout", "job_timeout"):
        timeout = profile.get(key, 300)
        if type(timeout) is not int or not 1 <= timeout <= 86400:
            raise ValueError(
                f"{key}: Windows execution deadlines must be integers from 1 to 86400 seconds"
            )
    return paths


class WindowsSession:
    """Transport only. Parallels retains all VM identity, policy and baseline logic."""

    def __init__(self, directory, receipt, save, vm, log):
        self.directory, self.receipt, self.save, self.vm, self.log = (
            directory,
            receipt,
            save,
            vm,
            log,
        )
        self.uploaded = False
        self._python_script = None

    @property
    def lease(self):
        return self.receipt["lease"]

    @property
    def guest(self):
        return str(PureWindowsPath(self.vm.profile["workspace_root"]) / self.receipt["name"])

    @property
    def work(self):
        return str(PureWindowsPath(self.vm.profile["work_root"]) / self.receipt["name"])

    @property
    def artifacts(self):
        return str(PureWindowsPath(self.work) / "artifacts")

    def _transport(self, script, **options):
        if options.get("text") or "encoding" in options or "errors" in options:
            raise ValueError("Windows transport returns bytes; decode captured output explicitly")
        if not options.get("capture_output"):
            options.setdefault("stdout", self.log)
            options.setdefault("stderr", self.log)
        return self.vm.powershell(script, require_running=True, **options)

    def _python(self, action, value, *, timeout, **options):
        # All retries in this lease must use the same guest helper program.
        if self._python_script is None:
            self._python_script = python_stdin_script(
                self.vm.profile, local_guest_source(), isolated=False
            )
        return self._transport(
            self._python_script,
            input=json.dumps(dict(value, action=action)).encode(),
            timeout=timeout,
            **options,
        )

    def _initialize(self, timeout=120, *, deadline=None):
        if self.uploaded:
            return
        if deadline is None:
            deadline = time.monotonic() + timeout
        self.receipt["workspaceAttempted"] = {"work": self.work, "workspace": self.guest}
        self.save()

        def remaining():
            value = deadline - time.monotonic()
            if value <= 0:
                raise TimeoutError("Workspace initialization exceeded its deadline")
            return value

        owner = {"work": self.work, "workspace": self.guest, "lease": self.lease}
        for creation_attempt in range(3):
            try:
                self._python("initialize", owner, timeout=remaining(), deadline=deadline)
                break
            except subprocess.CalledProcessError as error:
                if error.returncode != 255:
                    raise
                complete = False
                for probe_attempt in range(3):
                    try:
                        self._python("initialized", owner, timeout=remaining(), deadline=deadline)
                        complete = True
                        break
                    except subprocess.CalledProcessError as inspection:
                        if inspection.returncode == 75:
                            # Both exact job roots are provably absent. Never
                            # repeat creation for partial or foreign work.
                            break
                        if inspection.returncode != 255 or probe_attempt == 2:
                            raise
                        time.sleep(min(1, remaining()))
                if complete:
                    self.receipt["initializationAcknowledgmentRecovered"] = True
                    self.save()
                    break
                if creation_attempt == 2:
                    raise
                self.receipt.setdefault("initializationNotStartedRetries", []).append(
                    creation_attempt + 1
                )
                self.save()
                time.sleep(min(1, remaining()))
        # Use the same per-job ACL as the existing runner installation; no global policy changes.
        script = private_directory_acl(
            owner["work"], owner["workspace"], failure="Private local job ACL failed"
        )
        ownership_retried = False
        for attempt in range(3):
            # Only this identical, scoped ACL replacement is safe to repeat after
            # transport loss. Never replay initialization or another native effect.
            try:
                self._python("source-owned", owner, timeout=remaining(), deadline=deadline)
            except subprocess.CalledProcessError as error:
                if error.returncode != 255 or ownership_retried:
                    raise
                ownership_retried = self.receipt["ownershipTransportRetried"] = True
                self.save()
                time.sleep(min(1, remaining()))
                self._python("source-owned", owner, timeout=remaining(), deadline=deadline)
            try:
                self._transport(script, timeout=remaining(), deadline=deadline)
                break
            except subprocess.CalledProcessError as error:
                if error.returncode != 255 or attempt == 2:
                    raise
                time.sleep(min(1, remaining()))
        remaining()
        self.uploaded = True
        self.save()

    def _extract(self, script, value, *, deadline):
        def request(action):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Source extraction exceeded its deadline")
            self._transport(
                script,
                input=json.dumps(dict(value, action=action)).encode(),
                timeout=remaining,
                deadline=deadline,
            )

        receipt = self.receipt["sourceArchive"]
        for attempt in range(2):
            try:
                request("extract")
                return
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                if isinstance(error, subprocess.CalledProcessError) and (
                    error.returncode != 255
                    and not (attempt and error.returncode == EXTRACT_INCOMPLETE)
                ):
                    raise
            try:
                request("extracted")
            except subprocess.CalledProcessError as inspection:
                if inspection.returncode != EXTRACT_NOT_STARTED or attempt:
                    raise RuntimeError(
                        "Source extraction could not be verified; restore the owned baseline"
                    ) from None
                receipt["extractionRecovery"] = "retried"
                self.save()
            else:
                receipt["extractionRecovery"] = "completed"
                self.save()
                return

    def upload_archive(self, payload, *, timeout=SOURCE_UPLOAD_TIMEOUT):
        if not 0 < timeout <= 86400:
            raise ValueError("Upload timeout must be between 0 and 86400 seconds")
        deadline = time.monotonic() + timeout
        if isinstance(payload, _ValidatedSource):
            self._upload_snapshot(payload, deadline=deadline)
            return
        with _source_snapshot(payload, deadline=deadline) as source:
            self._upload_snapshot(source, deadline=deadline)

    def _upload_snapshot(self, source, *, deadline=None, helper_args=None):
        """Send an already validated private source ZIP."""
        snapshot, size, digest = source.stream, source.size, source.sha256
        if deadline is None:
            deadline = time.monotonic() + SOURCE_UPLOAD_TIMEOUT

        def remaining():
            return _upload_remaining(deadline)

        remaining()
        source.verify()
        try:
            companion = source._companion or _archive_tool(timeout=remaining())
        except subprocess.TimeoutExpired:
            raise TimeoutError("Source archive framing exceeded its deadline") from None
        helper = None
        if helper_args is None:
            if "windowsHelper" in self.receipt:
                helper_args = self.vm._windows_helper_args(self.work)
            else:
                helper = prepare_windows_source_helper(
                    self.vm.host, companion=companion, timeout=min(30, remaining())
                )

        with _source_frames(companion, source, self.work, self.lease, deadline) as frames:
            frames = chain((next(frames),), frames)
            source.verify()
            remaining()
            self.receipt["sourceArchive"] = {"bytes": size, "sha256": digest, "complete": False}
            self.save()
            self._initialize(deadline=deadline)
            if helper is not None:
                remaining()
                self.vm.install_windows_helper(self.work, helper, deadline=deadline)
                helper_args = self.vm._windows_helper_args(self.work)
            script = _windows_helper_script(
                *helper_args, _windows_helper_stdin("--windows-source-upload-v2")
            )
            for offset, frame in frames:
                source.verify()
                for attempt in range(3):
                    try:
                        self._transport(
                            script, input=frame, timeout=min(60, remaining()), deadline=deadline
                        )
                        break
                    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                        if (
                            isinstance(error, subprocess.CalledProcessError)
                            and error.returncode not in (75, 255)
                            or attempt == 2
                        ):
                            raise
                        self.receipt["sourceArchive"].setdefault("transportRetries", []).append(
                            {"offset": offset, "attempt": attempt + 1}
                        )
                        self.save()
                        time.sleep(min(1, remaining()))
        if os.fstat(snapshot.fileno()).st_size != size:
            raise ValueError("Windows source archive size changed during upload")
        source.verify()
        self._extract(
            script,
            {
                "work": self.work,
                "workspace": self.guest,
                "lease": self.lease,
                "bytes": size,
                "sha256": digest,
            },
            deadline=deadline,
        )
        source.verify()
        remaining()
        self.receipt["sourceArchive"]["complete"] = True
        self.save()

    def execute(self, command, *, cwd=None, env=None, input=None, timeout=None, **options):
        if (
            not isinstance(command, (list, tuple))
            or not command
            or any(not isinstance(value, str) or "\0" in value for value in command)
        ):
            raise ValueError("Native Windows commands require an explicit argv")
        executable = windows_path(command[0])
        if not executable.lower().endswith((".exe", ".com")):
            raise ValueError(
                "Native execution requires an absolute .exe/.com; use powershell for scripts"
            )
        timeout = (
            self.vm.profile.get("job_timeout", DEFAULT_JOB_TIMEOUT) if timeout is None else timeout
        )
        if not 0 < timeout <= 86400:
            raise ValueError("Native command timeout must be between 0 and 86400 seconds")
        environment = environment_values(self.vm.profile.get("environment", {}))
        environment.update(environment_values({} if env is None else env))
        directory = windows_path(cwd or self.guest)
        if input is not None and (not isinstance(input, bytes) or len(input) > TRANSFER_BYTES):
            raise ValueError("Native stdin must be at most one transfer chunk of bytes")
        self._initialize()
        if options.get("capture_output"):
            if "stdout" in options or "stderr" in options:
                raise ValueError("capture_output cannot be combined with stdout/stderr")
            options.update(stdout=None, stderr=None)
        try:
            return self._python(
                "execute",
                {
                    "argv": [executable, *command[1:]],
                    "cwd": directory,
                    "environment": environment,
                    "path": windows_tool_path(self.vm.profile),
                    "timeout": timeout,
                    "input": base64.b64encode(input).decode() if input is not None else None,
                },
                timeout=timeout + 15,
                **options,
            )
        except subprocess.CalledProcessError as error:
            self.receipt["windowsNativeExecutionFailure"] = {
                "kind": "exit",
                "exitStatus": error.returncode,
            }
            raise
        except subprocess.TimeoutExpired:
            self.receipt["windowsNativeExecutionFailure"] = {"kind": "timeout"}
            raise

    def powershell(self, script, *, timeout=3600, **options):
        if not isinstance(script, str) or not script or not 0 < timeout <= 86400:
            raise ValueError("An explicit PowerShell script and bounded timeout are required")
        self._initialize()
        # Caller PowerShell has its own explicit environment/cwd/exit policy.
        return self._transport(script, timeout=timeout, **options)

    def collect_artifacts(self, *, timeout=300, protocol_cache=None):
        if type(timeout) is not int or not 1 <= timeout <= 86400:
            raise ValueError("Windows artifact collection timeout must be 1..86400 seconds")
        destination = self.directory / "artifacts.zip"
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("Refusing to replace retained artifacts")
        if not self.vm.is_running():
            raise RuntimeError("Windows VM process ownership changed; refusing artifact collection")
        deadline = time.monotonic() + timeout
        options = {} if protocol_cache is None else {"protocol_cache": protocol_cache}
        result = self.vm.collect_artifacts(self.work, destination, deadline=deadline, **options)
        if result is None:
            return None
        self.receipt["artifactArchive"] = {
            "file": destination.name,
            "bytes": result["bytes"],
            "sha256": result["sha256"],
        }
        return result
