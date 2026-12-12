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
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .job_identity import local_job_lease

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


def controller_fingerprint(directory=None):
    """Identify the exact Python module bytes used by an Actions controller."""
    directory = Path(__file__).parent if directory is None else Path(directory)
    fingerprint = hashlib.sha256()
    for module in sorted(directory.glob("*.py")):
        fingerprint.update(module.name.encode() + b"\0" + module.read_bytes() + b"\0")
    return fingerprint.hexdigest()


def unfinished_action_receipts(directory):
    """Read the recovery queue in order while the caller holds the execution lease."""
    for path in sorted(Path(directory).glob("jobs/*/receipt.json")):
        receipt = json.loads(path.read_text())
        if receipt["state"] != "finished":
            yield path, receipt


def require_finished_actions(directory):
    for path, _ in unfinished_action_receipts(directory):
        raise RuntimeError("Unfinished Actions receipt requires CI service recovery: " + str(path))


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
def absolute_state_directory(path):
    if path.anchor != "/" or len(path.parts) < 2 or ".." in path.parts:
        raise ValueError("Expected a canonical absolute state path")
    with ExitStack() as stack:
        descriptor, _ = stack.enter_context(state_directory(None, "/"))
        for part in path.parts[1:-1]:
            descriptor, _ = stack.enter_context(state_directory(descriptor, part))
        yield stack.enter_context(state_directory(descriptor, path.name, owned=True, private=True))


def read_state_json(directory, name, *, absent=False, maximum_bytes=MAX_RECEIPT_BYTES):
    """Read one private JSON file through its directory and verify its identity."""
    try:
        initial = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        if absent:
            return None
        raise
    if (
        not stat.S_ISREG(initial.st_mode)
        or initial.st_uid != os.getuid()
        or initial.st_mode & 0o077
        or initial.st_nlink != 1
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


def _require_local_identity(host, name, receipt):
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


def unfinished_local_receipts(host, *, maximum_bytes=None):
    """Read active local receipts confined to the private host state tree."""
    root = Path(host["state"])
    if not root.is_absolute() or ".." in root.parts:
        raise ValueError("Local host state must be an absolute path")
    if root.is_symlink():
        raise ValueError("Local host state directory must not be a symbolic link")
    receipts = []
    # The configured state root may have an existing ancestor alias (such as macOS /var).
    root = root.resolve(strict=True)
    with state_directory(None, root, owned=True) as (state, initial):
        try:
            os.stat("local-job.json", dir_fd=state, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("Recover the legacy local job with its previous VM Runner version")
        try:
            jobs = state_directory(state, "jobs", owned=True)
            with jobs as (directory, jobs_initial):
                for name in sorted(os.listdir(directory)):
                    if local_job_lease(name) is None:
                        continue
                    with state_directory(directory, name, owned=True) as (
                        job,
                        job_initial,
                    ):
                        receipt = read_state_json(
                            job, ACTIVE_LOCAL_RECEIPT, absent=True, maximum_bytes=maximum_bytes
                        )
                        if receipt is not None:
                            if job_initial.st_mode & 0o077:
                                raise ValueError("Active local job directory is not private")
                            _require_local_identity(host, name, receipt)
                            receipts.append((root / "jobs" / name / ACTIVE_LOCAL_RECEIPT, receipt))
                        require_stable_directory(job, job_initial)
                require_stable_directory(directory, jobs_initial)
        except FileNotFoundError as error:
            # A fresh host has no jobs directory. A disappearing job is ambiguous.
            if error.filename != "jobs":
                raise
        require_stable_directory(state, initial)
    return receipts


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


def run_cancellable(command, cancel, *, timeout, cancel_message, input=None, env=None, text=False):
    """Read a subprocess with a deadline and reap its process group on interruption."""
    if cancel.is_set():
        raise InterruptedError(cancel_message)
    process = subprocess.Popen(
        command,
        env=env,
        stdin=subprocess.PIPE if input is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        start_new_session=True,
    )
    deadline = time.monotonic() + timeout
    try:
        while not cancel.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                stdout, stderr = process.communicate(input=input, timeout=min(0.1, remaining))
            except subprocess.TimeoutExpired:
                input = None
                continue
            return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        raise InterruptedError(cancel_message)
    except BaseException:
        # A helper can hold the output pipes even after the main process exits.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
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
