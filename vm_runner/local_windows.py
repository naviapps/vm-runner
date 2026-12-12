"""Local sessions composed with the designated Parallels provider, without a runner."""

import base64
import hashlib
import json
import re
import subprocess
import tempfile
import time
import zipfile
from contextlib import contextmanager
from functools import partial
from pathlib import Path, PureWindowsPath

from .artifacts import MAXIMUM_BYTES, TRANSFER_BYTES, copy_with_digest
from .local_receipt import validate_windows_build_evidence
from .parallels import (
    private_directory_acl,
    python_stdin_script,
    validate_machine,
)
from .providers import WINDOWS_HOST_PATHS
from .vm import DEFAULT_JOB_TIMEOUT
from .windows_local_guest import (
    EXTRACT_INCOMPLETE,
    EXTRACT_NOT_STARTED,
    SOURCE_CHUNK_BYTES,
    source_members,
)
from .windows_provisioning import GUEST_ROOT_FIELDS, is_sha256

GUEST_SOURCE = Path(__file__).with_name("windows_local_guest.py")
SOURCE_UPLOAD_TIMEOUT = 300


def _upload_remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("Source upload exceeded its deadline")
    return value


@contextmanager
def _source_snapshot(payload, *, deadline=None):
    """Freeze the host bytes once, independently of the caller's source path."""
    after_chunk = partial(_upload_remaining, deadline) if deadline is not None else None
    with tempfile.TemporaryFile() as snapshot:
        with Path(payload).open("rb") as source:
            size, digest = copy_with_digest(
                source, snapshot, maximum_bytes=MAXIMUM_BYTES, after_chunk=after_chunk
            )
        snapshot.seek(0)
        yield snapshot, size, digest


def windows_path(value):
    if not isinstance(value, str) or "\0" in value:
        raise ValueError("Windows paths must be strings without NUL")
    path = PureWindowsPath(value)
    if (
        not path.is_absolute()
        or not re.fullmatch(r"[A-Za-z]:", path.drive)
        or ".." in path.parts
        or len(path.parts) < 2
    ):
        raise ValueError("Windows paths must be absolute local-drive paths below the drive root")
    return str(path)


def validate_guest_path(paths):
    if not isinstance(paths, list):
        raise ValueError("Guest path must be an explicit list")
    for path in paths:
        windows_path(path)


def environment_values(value):
    if not isinstance(value, dict) or any(
        not isinstance(key, str)
        or not key
        or "=" in key
        or "\0" in key
        or item is not None
        and (not isinstance(item, str) or "\0" in item)
        for key, item in value.items()
    ):
        raise ValueError("Guest environment must map names to string values or null")
    if len({key.upper() for key in value}) != len(value):
        raise ValueError("Windows environment names must be unique without regard to case")
    return {key.upper(): item for key, item in value.items()}


def validate(host, profile):
    """Validate static settings and return the normalized guest roots."""
    provider = profile.get("provider", "parallels")
    path_key = WINDOWS_HOST_PATHS.get(provider)
    if path_key is None or not Path(host.get(path_key, "")).is_absolute():
        raise ValueError("Windows VM provider executable must be absolute")
    if provider == "utm":
        from .utm import validate_utm_machine

        validate_utm_machine(profile)
        validate_windows_build_evidence(profile)
        if "provisioning_sha256" in profile and not is_sha256(profile["provisioning_sha256"]):
            raise ValueError("UTM provisioning receipt requires a full lowercase SHA-256")
    else:
        validate_machine(profile)
    roots = {}
    for key in GUEST_ROOT_FIELDS:
        try:
            roots[key] = windows_path(profile.get(key))
        except ValueError as error:
            raise ValueError(f"{key}: {error}") from error
    paths = [PureWindowsPath(root) for root in roots.values()]
    if any(
        a.is_relative_to(b) or b.is_relative_to(a)
        for index, a in enumerate(paths)
        for b in paths[index + 1 :]
    ):
        raise ValueError("Windows tools, work and workspace roots must not overlap")
    environment_values(profile.get("environment", {}))
    validate_guest_path(profile.get("path", []))
    for key in ("boot_timeout", "job_timeout"):
        timeout = profile.get(key, 300)
        if type(timeout) is not int or not 1 <= timeout <= 86400:
            raise ValueError(
                f"{key}: Windows execution deadlines must be integers from 1 to 86400 seconds"
            )
    return roots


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
        if not self.vm.is_running():
            raise RuntimeError("Windows VM process ownership changed; refusing local transport")
        return self.vm.powershell(script, **options)

    def _python(self, action, value, *, timeout, **options):
        # All retries in this lease must use the same guest helper program.
        if self._python_script is None:
            self._python_script = python_stdin_script(
                self.vm.profile, GUEST_SOURCE.read_bytes(), isolated=False
            )
        return self._transport(
            self._python_script,
            input=json.dumps(dict(value, action=action)).encode(),
            timeout=timeout,
            **options,
        )

    def _initialize(self, timeout=120):
        if self.uploaded:
            return
        self.receipt["workspaceAttempted"] = {"work": self.work, "workspace": self.guest}
        self.save()
        deadline = time.monotonic() + timeout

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

    def _extract(self, value, *, deadline):
        def request(action):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Source extraction exceeded its deadline")
            self._python(action, value, timeout=remaining, deadline=deadline)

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
        with _source_snapshot(payload, deadline=deadline) as (snapshot, size, digest):
            self._upload_snapshot(snapshot, size, digest, deadline=deadline)

    def _upload_snapshot(self, snapshot, size, digest, *, deadline=None):
        """Validate and send the same owned bytes that supplied size and digest."""
        if deadline is None:
            deadline = time.monotonic() + SOURCE_UPLOAD_TIMEOUT

        def remaining():
            return _upload_remaining(deadline)

        remaining()
        with zipfile.ZipFile(snapshot) as archive:
            source_members(archive, reserve_ownership=True)
        remaining()
        self.receipt["sourceArchive"] = {"bytes": size, "sha256": digest, "complete": False}
        self.save()
        self._initialize(timeout=remaining())
        archive_path = str(PureWindowsPath(self.work) / "payload.zip")
        snapshot.seek(0)
        offset = 0
        while chunk := snapshot.read(SOURCE_CHUNK_BYTES):
            value = {
                "work": self.work,
                "lease": self.lease,
                "offset": offset,
                "data": base64.b64encode(chunk).decode(),
                "sha256": hashlib.sha256(chunk).hexdigest(),
            }
            for attempt in range(3):
                try:
                    self._python("chunk", value, timeout=min(60, remaining()), deadline=deadline)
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
            offset += len(chunk)
        self._extract(
            {
                "archive": archive_path,
                "workspace": self.guest,
                "lease": self.lease,
                "bytes": size,
                "sha256": digest,
                "chunks": True,
            },
            deadline=deadline,
        )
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
                    "path": self.vm.profile.get("path", []),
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

    def collect_artifacts(self, *, timeout=300):
        if type(timeout) is not int or not 1 <= timeout <= 86400:
            raise ValueError("Windows artifact collection timeout must be 1..86400 seconds")
        destination = self.directory / "artifacts.zip"
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("Refusing to replace retained artifacts")
        if not self.vm.is_running():
            raise RuntimeError("Windows VM process ownership changed; refusing artifact collection")
        deadline = time.monotonic() + timeout
        result = self.vm.collect_artifacts(self.work, destination, deadline=deadline)
        if result is None:
            return None
        self.receipt["artifactArchive"] = {
            "file": destination.name,
            "bytes": result["bytes"],
            "sha256": result["sha256"],
        }
        return result
