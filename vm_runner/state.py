"""Exclusive ownership and durable, credential-free job receipts."""

import fcntl
import hashlib
import json
import os
import re
import signal
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .job_identity import local_job_lease

LOCAL_RECEIPT_IDENTITY_FIELDS = ("schema", "name", "lease", "backend", "host", "owner")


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
    if provider == "parallels":
        return {key: host[key] for key in ("state", "prlctl")}
    settings = {key: host[key] for key in ("state", "tart_home", "tart")}
    if "tart_volume_uuid" in host:
        settings["tart_volume_uuid"] = host["tart_volume_uuid"]
    return settings


def registered_local_receipt_path(host, pointer):
    """Validate the persisted pointer before opening an external result directory."""
    name, lease, backend = pointer["name"], pointer["lease"], pointer["backend"]
    path = Path(pointer["path"])
    if (
        type(pointer["schema"]) is not int
        or pointer["schema"] != 1
        or pointer["state"] != "registered"
        or backend not in ("tart", "parallels")
        or not isinstance(lease, str)
        or local_job_lease(name) != lease
        or not path.is_absolute()
        or path.name != "lease.json"
        or path.parent.name != name
        or str(path) != pointer["path"]
        or pointer["host"] != local_host_settings(host, backend)
    ):
        raise ValueError("Invalid local receipt pointer")
    return path


def local_receipt_matches_pointer(receipt, pointer, path):
    if any(receipt[key] != pointer[key] for key in LOCAL_RECEIPT_IDENTITY_FIELDS):
        return False
    backend, profile = pointer["backend"], receipt["vmProfile"]
    return (
        receipt["receiptPath"] == str(path)
        and profile.get("provider", "tart") == backend
        and receipt["vmName"] == (profile["vm_name"] if backend == "parallels" else pointer["name"])
    )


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
