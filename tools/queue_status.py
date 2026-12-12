"""Compare a known Actions run with the self-hosted controller's queue, without acting on it."""

import argparse
import datetime
import json
import sys
from urllib.parse import urlencode

from tools._queue_state import observe_host
from vm_runner.config import load, match_profile, repository_policy
from vm_runner.github import QUEUE_DISCOVERY_STATUSES, GitHub, GitHubError

PAGE_SIZE = 100
MAX_PAGES = 3


def scan(github, endpoint, key, *, target=None):
    separator = "&" if "?" in endpoint else "?"
    seen, rows, total = set(), [], None
    for page in range(1, MAX_PAGES + 1):
        response = github.request(f"{endpoint}{separator}per_page={PAGE_SIZE}&page={page}")
        items, reported = response[key], response["total_count"]
        ids = {item["id"] for item in items}
        if (
            type(reported) is not int
            or reported < 0
            or (total is not None and reported != total)
            or len(items) > PAGE_SIZE
            or len(ids) != len(items)
            or seen & ids
        ):
            return rows, {"pages": page, "complete": False, "reason": "pagination_changed"}
        seen.update(ids)
        rows.extend(item for item in items if target is None or item["id"] == target)
        total = reported
        if len(seen) > total or (len(items) < PAGE_SIZE and len(seen) != total):
            return rows, {"pages": page, "complete": False, "reason": "pagination_changed"}
        if len(seen) == total:
            return rows, {"pages": page, "complete": True}
    return rows, {"pages": MAX_PAGES, "complete": False, "reason": "page_limit"}


def scope_reason(run, expected_id, identity):
    branch, _, events = repository_policy(identity)
    if run["id"] != expected_id:
        return "run_identity_mismatch"
    if (run.get("repository") or {}).get("id") != identity["id"]:
        return "repository_identity_mismatch"
    if (run.get("head_repository") or {}).get("id") != identity["id"]:
        return "head_repository_mismatch"
    if run["head_branch"] != branch:
        return "branch_not_allowed"
    if run["event"] not in events:
        return "event_not_supported"
    if run["path"] not in identity["workflows"]:
        return "workflow_not_allowed"
    return None


def summarize_jobs(config, repository, run, jobs):
    reports = []
    for job in sorted(jobs, key=lambda item: item["id"]):
        assigned = bool(job.get("runner_id"))
        profile = None
        if (job["run_id"], job["run_attempt"]) != (run["id"], run["run_attempt"]):
            reason = "job_identity_mismatch"
        elif job["status"] != "queued":
            reason = "job_not_queued"
        elif assigned:
            reason = "runner_already_assigned"
        else:
            profile = match_profile(config, repository, run, job)
            reason = None if profile else "job_profile_not_allowed"
        reports.append(
            {
                "job_id": job["id"],
                "status": job["status"],
                "conclusion": job.get("conclusion"),
                "runner_assigned": assigned,
                "profile": profile,
                "reason": reason,
            }
        )
    return reports


def job_signature(jobs):
    return sorted(
        (
            job["id"],
            job["run_id"],
            job["run_attempt"],
            job["status"],
            job.get("conclusion"),
            job.get("runner_id") or 0,
            tuple(sorted(job["labels"])),
        )
        for job in jobs
    )


def summarize_run(run):
    return {
        "attempt": run["run_attempt"],
        "status": run["status"],
        "conclusion": run.get("conclusion"),
        "created_at": run.get("created_at"),
        "updated_at": run.get("updated_at"),
    }


def diagnose(config, repository, run_id, github):
    started_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    identity = config["repositories"].get(repository)
    if not identity or not identity.get("enabled"):
        raise ValueError("Repository is not enabled in the supplied controller configuration")
    github.verify_repository(repository, identity)
    branch, _, _ = repository_policy(identity)
    endpoint = f"repos/{repository}/actions/runs"
    run_endpoint = f"{endpoint}/{run_id}"
    run = github.request(run_endpoint)
    attempt = run["run_attempt"]
    if type(attempt) is not int or attempt < 1:
        raise ValueError("Invalid Actions run attempt")
    run_fields = ("id", "run_attempt", "status", "conclusion", "head_sha", "updated_at")
    initial = tuple(run.get(key) for key in run_fields)
    scope = scope_reason(run, run_id, identity)
    jobs_endpoint = f"{run_endpoint}/attempts/{attempt}/jobs"
    jobs, job_scan = scan(github, jobs_endpoint, "jobs") if not scope else ([], None)
    indexes = {}
    indexed = []
    for status in QUEUE_DISCOVERY_STATUSES:
        query = urlencode({"status": status, "branch": branch})
        rows, summary = scan(github, f"{endpoint}?{query}", "workflow_runs", target=run_id)
        summary["entries"] = [
            {
                "attempt": row["run_attempt"],
                "status": row["status"],
                "reason": scope_reason(row, run_id, identity),
            }
            for row in rows
        ]
        indexes[status] = summary
        indexed.extend(summary["entries"])

    # Bracket the independent list reads. Never diagnose an omission based on a
    # run that finished, was retried, or changed runner assignment during sampling.
    final_jobs, final_job_scan = scan(github, jobs_endpoint, "jobs") if not scope else ([], None)
    current = github.request(run_endpoint)
    jobs_complete = job_scan is not None and job_scan["complete"] and final_job_scan["complete"]
    jobs_changed = job_signature(jobs) != job_signature(final_jobs) if jobs_complete else None
    changed = (
        tuple(current.get(key) for key in run_fields) != initial
        or scope_reason(current, run_id, identity) != scope
        or jobs_changed
    )
    host = observe_host(config, repository, run_id, attempt)
    job_reports = summarize_jobs(config, repository, run, jobs)
    eligible = {job["job_id"] for job in job_reports if job["profile"]}
    reasons = {job["reason"] for job in job_reports}

    if changed:
        finding = "snapshot_changed"
    elif scope:
        finding = scope
    elif run["status"] == "completed":
        finding = "run_completed"
    elif run["status"] not in QUEUE_DISCOVERY_STATUSES:
        finding = "run_status_not_scanned"
    elif not jobs_complete:
        finding = "job_snapshot_incomplete"
    elif not eligible:
        finding = next(
            (
                reason
                for reason in (
                    "job_identity_mismatch",
                    "runner_already_assigned",
                    "job_profile_not_allowed",
                )
                if reason in reasons
            ),
            "no_queued_jobs",
        )
    elif not all(summary["complete"] for summary in indexes.values()):
        finding = "index_snapshot_incomplete"
    elif not indexed:
        finding = "not_in_controller_index"
    elif any(
        row["attempt"] != attempt or row["status"] != run["status"] or row["reason"]
        for row in indexed
    ):
        finding = "index_entry_differs"
    elif host["status"] == "busy":
        handling = any(
            row.get("job_id") in eligible and row.get("owner") == "current"
            for row in host["active"]
        )
        finding = "controller_already_handling" if handling else "worker_busy"
    else:
        finding = {
            "recovery_pending": "host_recovery_pending",
            "unknown": "host_state_unknown",
            "no_active_execution_observed": "eligible_waiting",
        }[host["status"]]

    return {
        "started_at": started_at,
        "observed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repository": repository,
        "run_id": run_id,
        "run": summarize_run(run),
        "run_after": summarize_run(current) if changed else None,
        "jobs_changed": jobs_changed,
        "jobs": job_reports,
        "job_scan": {"first": job_scan, "last": final_job_scan},
        "indexes": indexes,
        "host": host,
        "finding": finding,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("repository", metavar="OWNER/REPO")
    parser.add_argument("run_id", type=int, metavar="RUN_ID")
    args = parser.parse_args(argv)
    if args.run_id < 1:
        parser.error("RUN_ID must be a positive integer")
    try:
        config = load(args.config)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        parser.error("Cannot read a valid controller configuration")
    if not config["repositories"].get(args.repository, {}).get("enabled"):
        parser.error("Repository is not enabled in the supplied controller configuration")
    try:
        result = diagnose(
            config, args.repository, args.run_id, GitHub(config["host"].get("gh", "gh"))
        )
    except GitHubError as error:
        print(
            f"Queue diagnosis failed: GitHub HTTP status {error.status or 'unavailable'}",
            file=sys.stderr,
        )
        return 1
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError):
        print(
            "Queue diagnosis failed: could not verify GitHub identity or read a valid snapshot",
            file=sys.stderr,
        )
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
