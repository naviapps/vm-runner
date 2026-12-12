"""Read-only evidence of local controller execution; never reserve the host."""

import json
import os
import stat
import subprocess
from contextlib import ExitStack, contextmanager
from pathlib import Path

from vm_runner.job_identity import valid_vm_name
from vm_runner.state import (
    local_receipt_matches_pointer,
    process_identity,
    process_matches_identity,
    registered_local_receipt_path,
    valid_process_identity,
)

MAX_RECEIPT_BYTES = 1024 * 1024
MAX_JOB_DIRECTORIES = 4096
_UNKNOWN_PROCESS = object()
_STATES = {
    "preparing",
    "creating",
    "booting",
    "registering",
    "running",
    "collecting",
    "cancelling",
    "cleanup-required",
    "finished",
}
_OUTCOMES = {
    "action_required",
    "cancelled",
    "controller-failed",
    "controller-lost",
    "diagnostic-collected",
    "diagnostics-collected",
    "failed",
    "failure",
    "image-prepared",
    "neutral",
    "no-longer-queued",
    "passed",
    "probe-completed",
    "skipped",
    "stale",
    "startup_failure",
    "storage-unavailable",
    "success",
    "timed_out",
}


def _identity(info):
    return info.st_dev, info.st_ino


def _version(info):
    return _identity(info), info.st_ctime_ns, info.st_mtime_ns, info.st_size


@contextmanager
def _directory(parent, name, *, owned=False, private=False):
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
def _absolute_directory(path):
    if path.anchor != "/" or len(path.parts) < 2 or ".." in path.parts:
        raise ValueError("Expected a canonical absolute state path")
    with ExitStack() as stack:
        descriptor, _ = stack.enter_context(_directory(None, "/"))
        for part in path.parts[1:-1]:
            descriptor, _ = stack.enter_context(_directory(descriptor, part))
        yield stack.enter_context(_directory(descriptor, path.name, owned=True, private=True))


def _read_json(directory, name, *, absent=False):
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
        or not 0 < initial.st_size <= MAX_RECEIPT_BYTES
    ):
        raise ValueError("Unsafe state file")
    # O_NONBLOCK also prevents hanging if a regular file is replaced with a FIFO.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        if _version(os.fstat(stream.fileno())) != _version(initial):
            raise ValueError("State file changed before reading")
        data = stream.read(MAX_RECEIPT_BYTES + 1)
        if (
            len(data) != initial.st_size
            or _version(os.fstat(stream.fileno())) != _version(initial)
            or _version(os.stat(name, dir_fd=directory, follow_symlinks=False)) != _version(initial)
        ):
            raise ValueError("State file changed while reading")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("Invalid state document")
    return value


def _stable_directory(descriptor, initial):
    if _version(os.fstat(descriptor)) != _version(initial):
        raise ValueError("State directory entries changed while reading")


def _positive_int(value):
    return type(value) is int and 0 < value <= 2**63 - 1


def _observed_process(pid):
    try:
        return process_identity(pid, require_observation=True, timeout=2)
    except (OSError, RuntimeError, subprocess.SubprocessError, UnicodeError):
        return _UNKNOWN_PROCESS


def _owner_status(owner, observations, *, allow_digest=False):
    if not isinstance(owner, dict):
        return "unknown"
    pid, expected = owner.get("pid"), owner.get("identity")
    if (
        not _positive_int(pid)
        or pid > 2**31 - 1
        or not valid_process_identity(expected, allow_digest=allow_digest)
    ):
        return "unknown"
    if pid not in observations:
        if len(observations) >= 16:
            return "unknown"
        observations[pid] = _observed_process(pid)
    actual = observations[pid]
    if actual is _UNKNOWN_PROCESS:
        return "unknown"
    return "current" if process_matches_identity(actual, expected) else "stale"


def _summary(receipt):
    state, outcome = receipt.get("state"), receipt.get("outcome")
    if type(receipt.get("schema")) is not int or receipt["schema"] != 1:
        raise ValueError("Invalid receipt schema")
    if not isinstance(state, str) or state not in _STATES:
        raise ValueError("Invalid receipt state")
    # An unfamiliar future outcome is not printed verbatim.
    outcome = outcome if isinstance(outcome, str) and outcome in _OUTCOMES else None
    return {"job_id": None, "state": state, "outcome": outcome}


def _action_receipt(jobs, name):
    if not valid_vm_name(name):
        raise ValueError("Invalid job directory name")
    with _directory(jobs, name, owned=True, private=True) as (descriptor, initial):
        receipt = _read_json(descriptor, "receipt.json")
        if receipt.get("name") != name:
            raise ValueError("Receipt directory identity differs")
        summary = _summary(receipt)
        if any(key in receipt for key in ("repository", "runID", "jobID")):
            repository = receipt.get("repository")
            if (
                not isinstance(repository, str)
                or not repository
                or not all(_positive_int(receipt.get(key)) for key in ("runID", "attempt", "jobID"))
            ):
                raise ValueError("Invalid Actions receipt identity")
            summary["job_id"] = receipt["jobID"]
        elif "attempt" in receipt and (
            summary["state"] != "finished" or not _positive_int(receipt["attempt"])
        ):
            # Historical local diagnostics can have a terminal attempt number
            # without GitHub routing fields. They cannot identify a target run.
            raise ValueError("Invalid standalone receipt attempt")
        _stable_directory(descriptor, initial)
    return receipt, summary


def _local_receipt(pointer, host):
    # Validate the registered directory identity before inspecting an external result path.
    path = registered_local_receipt_path(host, pointer)
    with _absolute_directory(path.parent) as (descriptor, initial):
        if pointer.get("directoryIdentity") != {"device": initial.st_dev, "inode": initial.st_ino}:
            raise ValueError("Local receipt directory identity differs")
        receipt = _read_json(descriptor, path.name)
        if not local_receipt_matches_pointer(receipt, pointer, path):
            raise ValueError("Local receipt does not match its pointer")
        summary = _summary(receipt)
        _stable_directory(descriptor, initial)
    return receipt, summary


_READ_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)


def observe_host(config, repository, run_id, attempt):
    """Summarize observed receipts without opening a lease or declaring the host idle."""
    target_receipts, active = [], []
    observations = {}
    uncertain = False
    try:
        host = config["host"]
        with _absolute_directory(Path(host["state"])) as (state, state_initial):
            pointer = _read_json(state, "local-job.json", absent=True)
            if pointer is not None:
                receipt, summary = _local_receipt(pointer, host)
                active.append(
                    dict(
                        summary,
                        kind="local",
                        owner=_owner_status(
                            receipt.get("owner"),
                            observations,
                            allow_digest=receipt["backend"] == "tart",
                        ),
                    )
                )
            with _directory(state, "jobs", owned=True) as (jobs, jobs_initial):
                names = sorted(os.listdir(jobs))
                if len(names) > MAX_JOB_DIRECTORIES:
                    raise ValueError("Too many job directories for bounded diagnosis")
                for name in names:
                    try:
                        receipt, summary = _action_receipt(jobs, name)
                    except _READ_ERRORS:
                        uncertain = True
                        continue
                    if (
                        receipt.get("repository"),
                        receipt.get("runID"),
                        receipt.get("attempt"),
                    ) == (
                        repository,
                        run_id,
                        attempt,
                    ):
                        target_receipts.append(summary)
                    if summary["state"] != "finished":
                        active.append(
                            dict(
                                summary,
                                kind="actions",
                                owner=_owner_status(receipt.get("owner"), observations),
                            )
                        )
                _stable_directory(jobs, jobs_initial)
            _stable_directory(state, state_initial)
    except _READ_ERRORS:
        uncertain = True

    if uncertain or any(item["owner"] == "unknown" for item in active):
        status = "unknown"
    elif any(item["owner"] == "current" and item["state"] != "cleanup-required" for item in active):
        status = "busy"
    elif active:
        status = "recovery_pending"
    else:
        status = "no_active_execution_observed"
    return {"status": status, "target_receipts": target_receipts, "active": active}
