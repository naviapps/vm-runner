"""Exclusive ownership and durable, credential-free job receipts."""

import hashlib
import json
import os
import selectors
import signal
import socket
import stat
import subprocess
import threading
import time
from contextlib import contextmanager, nullcontext, suppress
from pathlib import Path

from .archive_tool import _ARCHIVE_PROTOCOL, _ARCHIVE_TOOL_HINT, _archive_tool_candidate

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


def _private_file(info):
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and not info.st_mode & 0o077
        and info.st_nlink == 1
    )


def read_job_inventory(state_path, selection, *bounds, host=None):
    """Stream receipt snapshots from the companion without acquiring the execution lease.

    The Actions selection may omit finished receipts.
    """
    companion = _archive_tool_candidate()
    arguments = [
        companion.path,
        "--read-job-inventory-v1",
        "--protocol",
        Path(state_path),
        selection,
        *map(str, bounds),
    ]
    if selection == "local":
        if host is None:
            raise ValueError("Missing receipt inventory host settings")
        arguments.append(
            json.dumps(
                {
                    key: host[key]
                    for key in ("state", "prlctl", "tart_home", "tart", "tart_volume_uuid")
                    if key in host
                }
            )
        )
    with subprocess.Popen(
        arguments,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        try:
            # The companion flushes the protocol before opening state. Bound this admission
            # separately from scanning and leave the following receipt bytes in the pipe.
            protocol = _ARCHIVE_PROTOCOL + b"\n"
            with selectors.DefaultSelector() as ready:
                ready.register(process.stdout, selectors.EVENT_READ)
                if not ready.select(5):
                    raise subprocess.TimeoutExpired(arguments, 5)
            if process.stdout.read1(len(protocol)) != protocol:
                raise ValueError(f"{_ARCHIVE_TOOL_HINT}: incompatible archive protocol")
            header = process.stdout.readline()
            if header:
                jobs = Path(os.fsdecode(bytes(json.loads(header))))
                for line in process.stdout:
                    row = json.loads(line)
                    name, filename, size = row
                    data = process.stdout.read(size)
                    if len(data) != size:
                        raise ValueError("Incomplete job receipt inventory")
                    path = jobs / name / filename
                    receipt = _decode_job_receipt(path, data)
                    acknowledgement = b"\n"
                    if selection == "local":
                        # Recover the original Python-encoded document, including opaque legacy
                        # fields. Only canonical identity fields are checked by the Rust inventory.
                        identity = {
                            key: receipt[key]
                            for key in (
                                "schema",
                                "name",
                                "lease",
                                "backend",
                                "host",
                                "vmProfile",
                                "vmName",
                                "state",
                                "owner",
                            )
                            if key in receipt
                        }
                        for key, fields in (
                            ("vmProfile", ("provider", "vm_name")),
                            ("owner", ("pid", "identity")),
                        ):
                            if isinstance(identity.get(key), dict):
                                identity[key] = {
                                    field: identity[key][field]
                                    for field in fields
                                    if field in identity[key]
                                }
                        acknowledgement = json.dumps(identity).encode() + b"\n"
                    process.stdin.write(acknowledgement)
                    process.stdin.flush()
                    stable = json.loads(process.stdout.readline())
                    if stable:
                        yield path, receipt
            stderr = process.stderr.read()
            companion.require_success(
                process.wait(), stderr, failure="Could not read job receipt inventory"
            )
            if not header:
                raise ValueError("Missing job receipt inventory")
        finally:
            if process.poll() is None:
                process.kill()


def _decode_job_receipt(path, data):
    receipt = json.loads(data)
    if not isinstance(receipt, dict):
        raise ValueError("Invalid state document")
    if "name" in receipt and receipt.get("name") != path.parent.name:
        raise ValueError("Receipt directory identity differs")
    return receipt


def unfinished_action_receipts(directory):
    """Read all unfinished receipts under the lease before starting any recovery effects."""
    pending = []
    for path, receipt in read_job_inventory(directory, "actions"):
        # Legacy receipts may still need Python decoding before their state is known.
        if receipt["state"] != "finished":
            pending.append((Path(directory) / "jobs" / path.parent.name / path.name, receipt))
    return pending


def require_finished_actions(directory):
    for path, _ in unfinished_action_receipts(directory):
        raise RuntimeError("Unfinished Actions receipt requires CI service recovery: " + str(path))


def unfinished_local_receipts(host, *, maximum_bytes=None):
    """Read active local receipts confined to the private host state tree."""
    bounds = () if maximum_bytes is None else (maximum_bytes,)
    return list(read_job_inventory(host["state"], "local", *bounds, host=host))


def digest_process_identity(identity):
    return {"sha256": hashlib.sha256(identity.encode()).hexdigest()}


def process_matches_identity(observed, expected):
    if isinstance(expected, dict) and observed is not None:
        observed = digest_process_identity(observed)
    return observed == expected


def _native_process_observation(pid, require_observation, timeout):
    command = ["/bin/ps", "-p", str(pid), "-o", "uid=,lstart=,command="]
    deadline = None if timeout is None else time.monotonic() + timeout
    companion = _archive_tool_candidate()
    remaining = None if deadline is None else deadline - time.monotonic()
    if remaining is not None and remaining <= 0:
        raise subprocess.TimeoutExpired(command, timeout)
    request = {"pid": str(pid), "require_observation": require_observation, "timeout": remaining}
    try:
        result = subprocess.run(
            [companion.path, "--process-identity-v1"],
            input=json.dumps(request).encode(),
            capture_output=True,
            check=False,
            # The companion kills and reaps ps itself. Leave a short grace period
            # for that cleanup before treating a stalled companion as a failure.
            timeout=None if remaining is None else remaining + 0.25,
        )
    except subprocess.TimeoutExpired:
        raise subprocess.TimeoutExpired(command, timeout) from None
    companion.require_success(result.returncode, result.stderr, failure="Could not observe process")
    response = json.loads(result.stdout)
    if response["protocol"].encode() != _ARCHIVE_PROTOCOL:
        raise ValueError(f"{_ARCHIVE_TOOL_HINT}: incompatible archive protocol")
    observation = response["observation"]
    if observation["status"] == "timeout" or (
        deadline is not None and time.monotonic() >= deadline
    ):
        raise subprocess.TimeoutExpired(command, timeout)
    return observation


def process_identity(pid, *, require_observation=False, timeout=None):
    observation = _native_process_observation(pid, require_observation, timeout)
    match observation["status"]:
        case "identity":
            return observation["identity"]
        case "absent":
            return None
        case _:
            raise RuntimeError("Recorded local job owner identity could not be observed")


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


def _state_journal(operation, path, *, input=None):
    companion = _archive_tool_candidate()
    defer = (
        defer_termination()
        if threading.current_thread() is threading.main_thread()
        else nullcontext()
    )
    try:
        # Complete the atomic native checkpoint before applying a shutdown signal.
        with defer:
            companion.run(
                ["--state-journal-v1", _ARCHIVE_PROTOCOL.decode(), operation, path],
                failure="Could not update the host job journal",
                input=input,
                start_new_session=True,
            )
    except ValueError as error:
        raise OSError(str(error)) from error


def sync_parent_directories(path):
    _state_journal("sync-parents", Path(path))


def write_json(path, value):
    # Preserve the exact receipt encoding accepted by legacy recovery.
    data = (json.dumps(value, indent=2) + "\n").encode()
    _state_journal("write", Path(path), input=data)


def finalize_local_receipt(path):
    try:
        _state_journal("finish-local", Path(path))
    except OSError as error:
        if str(error) == "Local job already has a terminal receipt":
            raise FileExistsError(str(error)) from error
        raise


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
        companion = _archive_tool_candidate()
        parent, child = socket.socketpair()
        with parent, child:
            result = subprocess.run(
                [
                    companion.path,
                    "--state-journal-v1",
                    _ARCHIVE_PROTOCOL.decode(),
                    "lease",
                    self.directory,
                    self.filename,
                ],
                stdin=child,
                capture_output=True,
                check=False,
            )
            child.close()
            protocol, descriptors, flags, _ = socket.recv_fds(parent, 16, 1)
            try:
                try:
                    companion.require_success(
                        result.returncode,
                        result.stderr,
                        failure="Could not acquire host execution lease",
                    )
                except ValueError as error:
                    if str(error).startswith(
                        "Another controller or local execution owns this host:"
                    ):
                        raise LeaseBusy(str(error)) from None
                    raise RuntimeError(str(error)) from error
                if (
                    flags & socket.MSG_CTRUNC
                    or protocol != _ARCHIVE_PROTOCOL
                    or len(descriptors) != 1
                ):
                    raise RuntimeError("Could not receive acquired host execution lease")
                os.set_inheritable(descriptors[0], False)
                self.stream = os.fdopen(descriptors[0], "a")
                descriptors.clear()
            finally:
                for descriptor in descriptors:
                    os.close(descriptor)
        return self

    def __exit__(self, *_):
        self.stream.close()
