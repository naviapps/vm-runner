"""Exclusive ownership and durable, credential-free job receipts."""

import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager, suppress
from itertools import islice
from pathlib import Path

from .job_identity import local_job_lease, valid_vm_name

MAX_RECEIPT_BYTES = 1024 * 1024
ACTIVE_LOCAL_RECEIPT = "active-lease.json"


class ExecutionInterrupted(BaseException):
    """An owned execution received a shutdown signal."""


@contextmanager
def interruptible(owner="Controller"):
    """Route termination through the execution owner's cleanup and restore handlers."""

    def interrupt(number, _):
        # Keep both subprocess retry and KeyboardInterrupt's short wait out of cleanup.
        raise ExecutionInterrupted(f"{owner} received signal {number}")

    previous = {
        number: signal.signal(number, interrupt) for number in (signal.SIGTERM, signal.SIGINT)
    }
    try:
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


@contextmanager
def defer_termination():
    """Finish an in-flight publication before applying the caller's signal handler."""
    requested = None

    def defer(number, _):
        nonlocal requested
        if requested is None:
            requested = number

    previous = {}
    try:
        for number in (signal.SIGTERM, signal.SIGINT):
            previous[number] = signal.getsignal(number)
            signal.signal(number, defer)
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
        if requested is not None:
            signal.raise_signal(requested)


def controller_fingerprint(directory=None):
    """Identify the exact Python module bytes used by an Actions controller."""
    directory = Path(__file__).parent if directory is None else Path(directory)
    fingerprint = hashlib.sha256()
    for module in sorted(directory.glob("*.py")):
        fingerprint.update(module.name.encode() + b"\0" + module.read_bytes() + b"\0")
    return fingerprint.hexdigest()


def local_host_settings(host, provider):
    keys = ("state", "prlctl") if provider == "parallels" else ("state", "tart_home", "tart")
    settings = {key: host[key] for key in keys}
    for key, value in settings.items():
        if not Path(value).is_absolute():
            raise ValueError(f"host.{key} must be absolute")
    if provider == "tart" and "tart_volume_uuid" in host:
        settings["tart_volume_uuid"] = host["tart_volume_uuid"]
    return settings


def _identity(info):
    return info.st_dev, info.st_ino


def _version(info):
    return _identity(info), info.st_ctime_ns, info.st_mtime_ns, info.st_size


@contextmanager
def state_directory(parent, name, *, owned=False, private=False):
    descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        info = os.fstat(descriptor)
        if owned and (info.st_uid != os.getuid() or info.st_mode & (0o077 if private else 0o022)):
            raise ValueError("Unsafe state directory")
        yield descriptor, info
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISDIR(current.st_mode) or _identity(current) != _identity(info):
            raise ValueError("State directory changed")
    finally:
        os.close(descriptor)


@contextmanager
def absolute_state_directory(path, *, private):
    if path.anchor != "/" or len(path.parts) < 2 or ".." in path.parts:
        raise ValueError("Expected a canonical absolute state path")
    with ExitStack() as stack:
        descriptor, _ = stack.enter_context(state_directory(None, "/"))
        for part in path.parts[1:-1]:
            descriptor, _ = stack.enter_context(state_directory(descriptor, part))
        yield stack.enter_context(
            state_directory(descriptor, path.name, owned=True, private=private)
        )


def _exists(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _private_file(info):
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and not info.st_mode & 0o077
        and info.st_nlink == 1
    )


def read_state_json(directory, name, *, maximum_bytes=MAX_RECEIPT_BYTES):
    """Read one private JSON file through its directory and verify its identity."""
    initial = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if (
        not _private_file(initial)
        or initial.st_size <= 0
        or maximum_bytes is not None
        and initial.st_size > maximum_bytes
    ):
        raise ValueError("Unsafe state file")
    # O_NONBLOCK also prevents hanging if a regular file is replaced with a FIFO.
    version = _version(initial)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        if _version(os.fstat(stream.fileno())) != version:
            raise ValueError("State file changed before reading")
        data = stream.read(initial.st_size + 1)
        if (
            len(data) != initial.st_size
            or _version(os.fstat(stream.fileno())) != version
            or _version(os.stat(name, dir_fd=directory, follow_symlinks=False)) != version
        ):
            raise ValueError("State file changed while reading")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("Invalid state document")
    return value


def require_stable_directory(descriptor, initial):
    if _version(os.fstat(descriptor)) != _version(initial):
        raise ValueError("State directory entries changed while reading")


def validate_local_receipt(host, name, receipt):
    backend, profile, owner = receipt["backend"], receipt["vmProfile"], receipt["owner"]
    if (
        type(receipt["schema"]) is not int
        or receipt["schema"] != 1
        or backend not in ("tart", "parallels")
        or receipt["name"] != name
        or receipt["lease"] != local_job_lease(name)
        or receipt["host"] != local_host_settings(host, backend)
        or profile.get("provider", "tart") != backend
        or receipt["vmName"] != (profile["vm_name"] if backend == "parallels" else name)
        or not isinstance(receipt["state"], str)
        or type(owner["pid"]) is not int
        or owner["pid"] <= 0
        or not valid_process_identity(owner["identity"], allow_digest=backend == "tart")
    ):
        raise ValueError("Invalid canonical local job receipt")


@contextmanager
def job_inventory(state_path, *, maximum_jobs=None):
    """Hold the jobs directory stable while collecting a bounded diagnosis or full recovery snapshot."""
    configured = Path(state_path)
    if not configured.is_absolute() or ".." in configured.parts or configured.is_symlink():
        raise ValueError("Expected an absolute, ordinary local host state directory")
    path = configured.resolve(strict=True)
    with absolute_state_directory(path, private=maximum_jobs is not None) as (state, initial):
        if _exists(state, "local-job.json"):
            raise ValueError("Recover the legacy local job with its previous VM Runner version")
        with ExitStack() as opened:
            try:
                jobs, before = opened.enter_context(state_directory(state, "jobs", owned=True))
            except FileNotFoundError:
                if maximum_jobs is not None:
                    raise
                yield path / "jobs", None, []
            else:
                with os.scandir(jobs) as entries:
                    if maximum_jobs is None:
                        names = sorted(
                            entry.name
                            for entry in entries
                            if not entry.is_file(follow_symlinks=False)
                            or local_job_lease(entry.name) is not None
                        )
                    else:
                        names = sorted(entry.name for entry in islice(entries, maximum_jobs + 1))
                if maximum_jobs is not None and len(names) > maximum_jobs:
                    raise ValueError("Too many job directories for bounded diagnosis")
                yield path / "jobs", jobs, names
                require_stable_directory(jobs, before)
        require_stable_directory(state, initial)
        if _identity(os.stat(configured, follow_symlinks=False)) != _identity(initial):
            raise ValueError("Configured state directory changed")


def read_job_receipt(jobs, name, *, filename=None, maximum_bytes=None):
    """Select one journal without following paths or treating mixed ownership as terminal."""
    result = None
    with state_directory(jobs, name, owned=True, private=filename is None) as (job, initial):
        found = [
            entry
            for entry in (ACTIVE_LOCAL_RECEIPT, "receipt.json", "lease.json")
            if _exists(job, entry)
        ]
        if (found or filename is None) and not valid_vm_name(name):
            raise ValueError("Invalid job directory name")
        if len(found) > 1:
            raise ValueError("Job directory contains conflicting recovery receipts")
        selected = found[0] if found else None
        if filename is None and selected == "lease.json":
            if not _private_file(os.stat(selected, dir_fd=job, follow_symlinks=False)):
                raise ValueError("Invalid terminal local job receipt")
        elif filename is None and selected is None:
            raise ValueError("Job directory has no receipt")
        elif selected is not None and (filename is None or filename == selected):
            if selected == ACTIVE_LOCAL_RECEIPT and (
                local_job_lease(name) is None or initial.st_mode & 0o077
            ):
                raise ValueError("Active local receipt requires its private job directory")
            receipt = read_state_json(job, selected, maximum_bytes=maximum_bytes)
            if (filename is None or "name" in receipt) and receipt.get("name") != name:
                raise ValueError("Receipt directory identity differs")
            result = selected, receipt
        require_stable_directory(job, initial)
    return result


def unfinished_action_receipts(directory):
    """Read all unfinished receipts under the lease before starting any recovery effects."""
    pending = []
    with job_inventory(directory) as (_, jobs, names):
        for name in names:
            row = read_job_receipt(jobs, name, filename="receipt.json")
            if row is not None and row[1]["state"] != "finished":
                pending.append((Path(directory) / "jobs" / name / row[0], row[1]))
    return pending


def require_finished_actions(directory):
    for path, _ in unfinished_action_receipts(directory):
        raise RuntimeError("Unfinished Actions receipt requires CI service recovery: " + str(path))


def unfinished_local_receipts(host, *, maximum_bytes=None):
    """Read active local receipts confined to the private host state tree."""
    pending = []
    with job_inventory(host["state"]) as (root, jobs, names):
        for name in names:
            row = read_job_receipt(
                jobs, name, filename=ACTIVE_LOCAL_RECEIPT, maximum_bytes=maximum_bytes
            )
            if row is not None:
                validate_local_receipt(host, name, row[1])
                pending.append((root / name / row[0], row[1]))
    return pending


def digest_process_identity(identity):
    return {"sha256": hashlib.sha256(identity.encode()).hexdigest()}


def valid_process_identity(identity, *, allow_digest=False):
    if isinstance(identity, str):
        return bool(identity)
    return (
        allow_digest
        and isinstance(identity, dict)
        and identity.keys() == {"sha256"}
        and isinstance(identity["sha256"], str)
        and re.fullmatch(r"[a-f0-9]{64}", identity["sha256"]) is not None
    )


def process_matches_identity(observed, expected):
    if isinstance(expected, dict) and observed is not None:
        observed = digest_process_identity(observed)
    return observed == expected


def process_identity(pid, *, require_observation=False, timeout=None):
    result = subprocess.run(
        ["/bin/ps", "-p", str(pid), "-o", "uid=,lstart=,command="],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    identity = result.stdout.strip()
    if require_observation:
        if result.returncode == 1 and not identity and not result.stderr.strip():
            return None  # ps found no process with this PID.
        if result.returncode != 0 or not identity or result.stderr.strip():
            raise RuntimeError("Recorded local job owner identity could not be observed")
    return identity if result.returncode == 0 else None


def kill_process_group(process):
    # A descendant can retain the pipes after the session leader exits.
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)


def run_cancellable(
    command,
    cancel,
    *,
    timeout,
    cancel_message,
    input=None,
    env=None,
    text=False,
    kill_group_on_failure=False,
    stdout=subprocess.PIPE,
    extend_timeout=None,
):
    """Read a subprocess with a deadline and reap its process group on interruption."""
    if cancel.is_set():
        raise InterruptedError(cancel_message)
    process = subprocess.Popen(
        command,
        env=env,
        stdin=subprocess.PIPE if input is not None else None,
        stdout=stdout,
        stderr=subprocess.PIPE,
        text=text,
        start_new_session=True,
    )
    started = time.monotonic()

    try:
        while not cancel.is_set():
            remaining = started + timeout - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                output, stderr = process.communicate(input=input, timeout=min(0.1, remaining))
            except subprocess.TimeoutExpired:
                input = None
                if extend_timeout is not None and (extended := extend_timeout()) is not None:
                    timeout = extended
                    extend_timeout = None
                continue
            if kill_group_on_failure and process.returncode:
                kill_process_group(process)
            return subprocess.CompletedProcess(command, process.returncode, output, stderr)
        raise InterruptedError(cancel_message)
    except BaseException:
        kill_process_group(process)
        process.communicate()
        raise


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def sync_parent_directories(path):
    for parent in path.parents:
        sync_directory(parent)


def write_json(path, value):
    path = Path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(value, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        raise
    sync_directory(path.parent)


@contextmanager
def phase(receipt, name):
    step = {"name": name, "started": time.time(), "status": "running"}
    receipt.setdefault("timings", []).append(step)
    start = time.monotonic()
    try:
        yield
        step["status"] = "completed"
    except BaseException:
        step["status"] = "failed"
        raise
    finally:
        step["seconds"] = time.monotonic() - start


class LeaseBusy(RuntimeError):
    """An existing owner holds the requested host resource."""


class Lease:
    def __init__(self, directory, *, daemon=False):
        self.directory = Path(directory)
        self.filename = "daemon.lock" if daemon else "controller.lock"
        self.stream = None

    def __enter__(self):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.is_symlink() or self.directory.stat().st_uid != os.getuid():
            raise RuntimeError("State directory must be owned by the controller user")
        os.chmod(self.directory, 0o700)
        self.stream = (self.directory / self.filename).open("a")
        try:
            fcntl.flock(self.stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.stream.close()
            raise LeaseBusy(
                "Another controller or local execution owns this host: " + self.filename
            ) from None
        return self

    def __exit__(self, *_):
        self.stream.close()
