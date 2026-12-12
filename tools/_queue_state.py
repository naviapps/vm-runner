"""Read-only evidence of local controller execution; never reserve the host."""

import subprocess

from vm_runner.state import (
    ACTIVE_LOCAL_RECEIPT,
    MAX_RECEIPT_BYTES,
    job_inventory,
    process_identity,
    process_matches_identity,
    read_job_receipt,
    valid_process_identity,
    validate_local_receipt,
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


def _action_summary(receipt):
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
        # Historical terminal local diagnostics can have an attempt without a GitHub job.
        raise ValueError("Invalid standalone receipt attempt")
    return summary


_READ_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)


def observe_host(config, repository, run_id, attempt):
    """Summarize observed receipts without opening a lease or declaring the host idle."""
    target_receipts, local, actions = [], [], []
    observations = {}
    uncertain = False
    try:
        host = config["host"]
        with job_inventory(host["state"], maximum_jobs=MAX_JOB_DIRECTORIES) as (_, jobs, names):
            for name in names:
                try:
                    row = read_job_receipt(jobs, name, maximum_bytes=MAX_RECEIPT_BYTES)
                    if row is None:
                        continue
                    filename, receipt = row
                    if filename == ACTIVE_LOCAL_RECEIPT:
                        validate_local_receipt(host, name, receipt)
                        local.append(
                            (
                                _summary(receipt) | {"kind": "local"},
                                receipt["owner"],
                                receipt["backend"] == "tart",
                            )
                        )
                    else:
                        summary = _action_summary(receipt)
                        if (
                            receipt.get("repository"),
                            receipt.get("runID"),
                            receipt.get("attempt"),
                        ) == (repository, run_id, attempt):
                            target_receipts.append(summary)
                        if summary["state"] != "finished":
                            actions.append(
                                (summary | {"kind": "actions"}, receipt.get("owner"), False)
                            )
                except _READ_ERRORS:
                    uncertain = True
    except _READ_ERRORS:
        uncertain = True

    active = [
        summary | {"owner": _owner_status(owner, observations, allow_digest=digest)}
        for summary, owner, digest in local + actions
    ]
    if uncertain or any(item["owner"] == "unknown" for item in active):
        status = "unknown"
    elif any(item["owner"] == "current" and item["state"] != "cleanup-required" for item in active):
        status = "busy"
    elif active:
        status = "recovery_pending"
    else:
        status = "no_active_execution_observed"
    return {"status": status, "target_receipts": target_receipts, "active": active}
