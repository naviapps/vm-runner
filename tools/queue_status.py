"""Compare a known Actions run with the self-hosted controller's queue, without acting on it."""

import argparse
import datetime
import json
import sys

from tools._queue_state import observe_host
from vm_runner.config import load
from vm_runner.github import (
    GitHub,
    GitHubError,
    GitHubPaginationChanged,
    GitHubPaginationLimit,
    _github_policy,
    attempt_jobs_endpoint,
    queue_indexes,
    run_scope_reason,
)

MAX_PAGES = 3


def scan(github, endpoint, key, *, target=None):
    rows = []
    batches = github.page_batches(endpoint, key, queue_discovery=True, limit=MAX_PAGES)
    try:
        for page, items in enumerate(batches, 1):
            rows.extend(item for item in items if target is None or item["id"] == target)
    except GitHubPaginationChanged as error:
        return rows, {"pages": error.page, "complete": False, "reason": "pagination_changed"}
    except GitHubPaginationLimit:
        return rows, {"pages": MAX_PAGES, "complete": False, "reason": "page_limit"}
    return rows, {"pages": page, "complete": True}


def diagnose(config, repository, run_id, github):
    started_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    identity = config["repositories"].get(repository)
    if not identity or not identity.get("enabled"):
        raise ValueError("Repository is not enabled in the supplied controller configuration")
    github.verify_repository(repository, identity)
    run_endpoint = f"repos/{repository}/actions/runs/{run_id}"
    run = github.request(run_endpoint)
    attempt = run["run_attempt"]
    if type(attempt) is not int or attempt < 1:
        raise ValueError("Invalid Actions run attempt")
    protocol_cache = set()
    scope = run_scope_reason(run, identity, expected_id=run_id, protocol_cache=protocol_cache)
    jobs_endpoint = attempt_jobs_endpoint(repository, run)
    jobs, job_scan = scan(github, jobs_endpoint, "jobs") if not scope else ([], None)
    indexes = {}
    for status, endpoint in queue_indexes(repository, identity, protocol_cache=protocol_cache):
        rows, summary = scan(github, endpoint, "workflow_runs", target=run_id)
        indexes[status] = {"rows": rows, "summary": summary}

    # Bracket the independent list reads before taking the host observation.
    final_jobs, final_job_scan = scan(github, jobs_endpoint, "jobs") if not scope else ([], None)
    current = github.request(run_endpoint)
    host = observe_host(config, repository, run_id, attempt)
    report = _github_policy(
        "diagnose",
        protocol_cache=protocol_cache,
        config=config,
        repository=repository,
        run_id=run_id,
        run=run,
        current=current,
        jobs=jobs,
        final_jobs=final_jobs,
        job_scan=job_scan,
        final_job_scan=final_job_scan,
        indexes=indexes,
        host=host,
    )
    return {
        "started_at": started_at,
        "observed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repository": repository,
        "run_id": run_id,
        **report,
        "host": host,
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
    except OSError, ValueError, TypeError, KeyError, AttributeError:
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
    except OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError:
        print(
            "Queue diagnosis failed: could not verify GitHub identity or read a valid snapshot",
            file=sys.stderr,
        )
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
