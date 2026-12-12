"""Host-only GitHub CLI authentication; never export management credentials."""

import json
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlencode

from .config import enabled_repositories, repository_policy
from .state import run_cancellable

QUEUE_DISCOVERY_STATUSES = ("queued", "in_progress", "pending")
PAGE_SIZE = 100


def queue_indexes(repository, identity):
    branch, _, _ = repository_policy(identity)
    for status in QUEUE_DISCOVERY_STATUSES:
        query = urlencode({"status": status, "branch": branch})
        yield status, f"repos/{repository}/actions/runs?{query}"


def attempt_jobs_endpoint(repository, run):
    return f"repos/{repository}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs"


def job_attempt(run, job):
    # Exact-attempt listings may omit attempt metadata. Explicit conflicts
    # still disqualify a job, including on later reads from its job endpoint.
    return job.get("run_id", run["id"]), job.get("run_attempt", run["run_attempt"])


def queued_job_reason(run, job, *, expected_id=None):
    if (expected_id is not None and job.get("id", expected_id) != expected_id) or job_attempt(
        run, job
    ) != (run["id"], run["run_attempt"]):
        return "job_identity_mismatch"
    if job["status"] != "queued":
        return "job_not_queued"
    if job.get("runner_id"):
        return "runner_already_assigned"
    return None


def run_scope_reason(run, identity):
    branch, _, events = repository_policy(identity)
    for field, reason in (
        ("repository", "repository_identity_mismatch"),
        ("head_repository", "head_repository_mismatch"),
    ):
        repository = run.get(field)
        if not isinstance(repository, dict) or repository.get("id") != identity["id"]:
            return reason
    if run.get("head_branch") != branch:
        return "branch_not_allowed"
    if run.get("event") not in events:
        return "event_not_supported"
    if run.get("path") not in identity["workflows"]:
        return "workflow_not_allowed"
    return None


class GitHubError(RuntimeError):
    def __init__(self, method, endpoint, status, returncode):
        self.status = status
        super().__init__(f"GitHub {method} {endpoint} failed (HTTP {status}, exit {returncode})")


class GitHubPaginationChanged(RuntimeError):
    def __init__(self, endpoint, page, reason):
        self.page = page
        super().__init__(
            f"GitHub pagination {reason} for {endpoint} (page {page}); "
            "refusing an incomplete inventory"
        )


class GitHubPaginationLimit(RuntimeError):
    pass


class GitHub:
    def __init__(self, executable="gh"):
        self.executable = executable
        self._discovery = threading.local()

    def request(self, endpoint, method="GET", body=None, missing_ok=False):
        command = [
            self.executable,
            "api",
            "--hostname",
            "github.com",
            "--method",
            method,
            "-H",
            "Accept: application/vnd.github+json",
            endpoint,
        ]
        if body is not None:
            command.extend(["--input", "-"])
        payload = json.dumps(body) if body is not None else None
        cancel = getattr(self._discovery, "cancel", None) if method == "GET" else None

        def retry_delay(seconds):
            if cancel is None:
                time.sleep(seconds)
            elif cancel.wait(seconds):
                raise InterruptedError("GitHub discovery cancelled")

        for attempt in range(3 if method == "GET" else 1):
            try:
                if cancel is None:
                    result = subprocess.run(
                        command,
                        input=payload,
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                else:
                    result = run_cancellable(
                        command,
                        cancel,
                        timeout=60,
                        cancel_message="GitHub discovery cancelled",
                        input=payload,
                        text=True,
                    )
            except subprocess.TimeoutExpired:
                if method == "GET" and attempt < 2:
                    retry_delay(attempt + 1)
                    continue
                raise RuntimeError(f"GitHub {method} {endpoint} timed out") from None
            if result.returncode == 0:
                return json.loads(result.stdout) if result.stdout.strip() else None
            match = re.search(r"HTTP (\d{3})", result.stderr)
            status = int(match[1]) if match else None
            if missing_ok and status == 404:
                return None
            if (
                method == "GET"
                and attempt < 2
                and (status is None or status in (429, 500, 502, 503, 504))
            ):
                retry_delay(attempt + 1)
                continue
            # Bodies can contain a JIT configuration; retain status, never body or credentials.
            raise GitHubError(method, endpoint, status, result.returncode)

    def pages(self, endpoint, key, *, queue_discovery=False):
        for batch in self.page_batches(endpoint, key, queue_discovery=queue_discovery):
            yield from batch

    def page_batches(self, endpoint, key, *, queue_discovery=False, limit=100):
        separator = "&" if "?" in endpoint else "?"
        count = 0
        expected = None
        seen = set()
        for page in range(1, limit + 1):
            response = self.request(f"{endpoint}{separator}per_page={PAGE_SIZE}&page={page}")
            items = response[key]
            count += len(items)
            last_page = len(items) < PAGE_SIZE
            if queue_discovery:
                if len(items) > PAGE_SIZE:
                    raise GitHubPaginationChanged(endpoint, page, "exceeded the page size")
                reported = response.get("total_count")
                if type(reported) is not int or reported < 0:
                    raise GitHubPaginationChanged(endpoint, page, "has an invalid total_count")
                if expected is not None and expected != reported:
                    raise GitHubPaginationChanged(endpoint, page, "total changed")
                expected = reported
                for item in items:
                    identity = item["id"]
                    if identity in seen:
                        raise GitHubPaginationChanged(endpoint, page, "repeated an item")
                    seen.add(identity)
                if count > expected:
                    raise GitHubPaginationChanged(endpoint, page, "exceeded the reported total")
                if last_page and count < expected:
                    raise GitHubPaginationChanged(endpoint, page, "truncated")
            elif last_page and count < response.get("total_count", count):
                raise RuntimeError("GitHub pagination truncated; refusing an incomplete inventory")
            yield items
            if last_page or count == expected:
                return
        raise GitHubPaginationLimit(
            "GitHub pagination limit exceeded; refusing an incomplete inventory"
        )

    def verify_repository(self, repository, expected):
        branch, private, _ = repository_policy(expected)
        actual = self.request(f"repos/{repository}")
        if (
            actual["id"] != expected["id"]
            or actual["full_name"] != repository
            or actual["private"] is not private
            or actual["default_branch"] != branch
            or actual.get("archived")
        ):
            raise RuntimeError(
                f"Repository identity or configured trust boundary changed: {repository}"
            )

    def queued(self, config):
        # Never combine a partial discovery with a later view of the queue.
        try:
            candidates = self._scan_queue(config)
        except GitHubPaginationChanged:
            candidates = self._scan_queue(config)
        # Finish every page and observe every failure before the caller can execute.
        # Oldest runs win across repositories, independently of request completion.
        yield from sorted(
            candidates,
            key=lambda candidate: (
                candidate[1].get("created_at", ""),
                candidate[1]["id"],
                candidate[2]["id"],
                candidate[0],
            ),
        )

    def _scan_queue(self, config):
        cancel = threading.Event()
        candidates = []
        pool = ThreadPoolExecutor(max_workers=4)
        try:
            futures = [
                pool.submit(self._queued_repository, repository, identity, cancel)
                for repository, identity in enabled_repositories(config)
            ]
            for future in as_completed(futures):
                candidates.extend(future.result())
        except GitHubPaginationChanged:
            # Do not treat a concurrent, already observed fatal error as churn.
            for future in futures:
                if future.done() and not future.cancelled():
                    error = future.exception()
                    if error is not None and not isinstance(error, GitHubPaginationChanged):
                        raise error
            raise
        finally:
            # Signal before joining: active GETs and retry delays must stop promptly.
            cancel.set()
            pool.shutdown(wait=True, cancel_futures=True)
        return candidates

    def _queued_repository(self, repository, identity, cancel):
        self._discovery.cancel = cancel
        try:
            runs = {}
            for _, endpoint in queue_indexes(repository, identity):
                for run in self.pages(endpoint, "workflow_runs", queue_discovery=True):
                    if run_scope_reason(run, identity) is not None:
                        continue
                    # A run can move between status queries, or be rerun mid-poll.
                    previous = runs.get(run["id"])
                    if previous is None or run["run_attempt"] >= previous["run_attempt"]:
                        runs[run["id"]] = run
            candidates = []
            for run in runs.values():
                for job in self.pages(
                    attempt_jobs_endpoint(repository, run),
                    "jobs",
                    queue_discovery=True,
                ):
                    if queued_job_reason(run, job) is None:
                        candidates.append((repository, run, job))
            # Idle repositories need no metadata request. Never yield a candidate
            # without checking canonical identity and the configured trust boundary.
            if candidates:
                self.verify_repository(repository, identity)
            return candidates
        finally:
            del self._discovery.cancel

    def jit(self, repository, name, labels, work_folder="_work"):
        return self.request(
            f"repos/{repository}/actions/runners/generate-jitconfig",
            "POST",
            {
                "name": name,
                "runner_group_id": 1,
                "labels": labels,
                "work_folder": work_folder,
            },
        )

    def remove(self, repository, name, runner_id=None):
        if runner_id is None:
            matches = [
                runner
                for runner in self.pages(f"repos/{repository}/actions/runners", "runners")
                if runner["name"] == name
            ]
        else:
            runner = self.request(
                f"repos/{repository}/actions/runners/{runner_id}", missing_ok=True
            )
            matches = [] if runner is None else [runner]
        for runner in matches:
            if runner["name"] != name:
                raise RuntimeError("Runner identity changed; refusing deregistration")
            for _ in range(15):
                if not runner.get("busy", False):
                    break
                time.sleep(2)
                runner = self.request(
                    f"repos/{repository}/actions/runners/{runner['id']}", missing_ok=True
                )
                if runner is None:
                    break
                if runner["name"] != name:
                    raise RuntimeError("Runner identity changed during deregistration")
            if runner is None:
                continue
            if runner.get("busy", False):
                raise RuntimeError("Runner remains busy; keep this receipt for recovery")
            self.request(
                f"repos/{repository}/actions/runners/{runner['id']}", "DELETE", missing_ok=True
            )
