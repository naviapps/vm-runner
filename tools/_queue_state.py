"""Read-only evidence of local controller execution; never reserve the host."""

import os
import stat
import subprocess
from pathlib import Path

from vm_runner.job_identity import valid_vm_name
from vm_runner.state import (
    MAX_RECEIPT_BYTES,
    absolute_state_directory,
    process_identity,
    process_matches_identity,
    read_state_json,
    require_stable_directory,
    state_directory,
    unfinished_local_receipts,
    valid_process_identity,
)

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
    with state_directory(jobs, name, owned=True, private=True) as (descriptor, initial):
        receipt = read_state_json(descriptor, "receipt.json", absent=True)
        if receipt is None:
            terminal = os.stat("lease.json", dir_fd=descriptor, follow_symlinks=False)
            if (
                not stat.S_ISREG(terminal.st_mode)
                or terminal.st_uid != os.getuid()
                or terminal.st_mode & 0o077
                or terminal.st_nlink != 1
            ):
                raise ValueError("Invalid terminal local job receipt")
            require_stable_directory(descriptor, initial)
            return None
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
        require_stable_directory(descriptor, initial)
    return receipt, summary


_READ_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)


def observe_host(config, repository, run_id, attempt):
    """Summarize observed receipts without opening a lease or declaring the host idle."""
    target_receipts, active = [], []
    observations = {}
    uncertain = False
    try:
        host = config["host"]
        with absolute_state_directory(Path(host["state"])) as (state, state_initial):
            with state_directory(state, "jobs", owned=True) as (jobs, jobs_initial):
                names = sorted(os.listdir(jobs))
                if len(names) > MAX_JOB_DIRECTORIES:
                    raise ValueError("Too many job directories for bounded diagnosis")
                local_names = set()
                for path, receipt in unfinished_local_receipts(
                    host, maximum_bytes=MAX_RECEIPT_BYTES
                ):
                    local_names.add(path.parent.name)
                    active.append(
                        dict(
                            _summary(receipt),
                            kind="local",
                            owner=_owner_status(
                                receipt.get("owner"),
                                observations,
                                allow_digest=receipt["backend"] == "tart",
                            ),
                        )
                    )
                for name in names:
                    if name in local_names:
                        continue
                    try:
                        result = _action_receipt(jobs, name)
                    except _READ_ERRORS:
                        uncertain = True
                        continue
                    if result is None:
                        continue
                    receipt, summary = result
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
                require_stable_directory(jobs, jobs_initial)
            require_stable_directory(state, state_initial)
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
