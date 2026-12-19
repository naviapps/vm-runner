"""Host-only GitHub CLI authentication; never export management credentials."""

import json
import subprocess
import threading
from contextlib import nullcontext, suppress
from urllib.parse import urlencode

from .archive_tool import _ARCHIVE_PROTOCOL, _archive_tool, _archive_tool_candidate
from .config import repository_policy
from .state import defer_termination

QUEUE_DISCOVERY_STATUSES = ("queued", "in_progress", "pending")


def _github_policy(operation, *, protocol_cache=None, **snapshot):
    helper = _archive_tool(protocol_cache=protocol_cache)
    result = helper.run(
        ["--github-policy-v1", operation],
        failure="GitHub queue policy failed",
        input=json.dumps(snapshot).encode(),
        timeout=60,
    )
    return json.loads(result.stdout)


def queue_indexes(repository, identity, *, protocol_cache=None):
    branch, _, _ = repository_policy(identity, protocol_cache=protocol_cache)
    for status in QUEUE_DISCOVERY_STATUSES:
        query = urlencode({"status": status, "branch": branch})
        yield status, f"repos/{repository}/actions/runs?{query}"


def attempt_jobs_endpoint(repository, run):
    return f"repos/{repository}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs"


def queued_job_reason(run, job, *, expected_id=None, protocol_cache=None):
    return _github_policy(
        "job-reason", run=run, job=job, expected_id=expected_id, protocol_cache=protocol_cache
    )


def run_scope_reason(run, identity, *, expected_id=None, protocol_cache=None):
    return _github_policy(
        "run-scope",
        run=run,
        identity=identity,
        expected_id=expected_id,
        protocol_cache=protocol_cache,
    )


def match_profiles(config, candidates):
    return (
        _github_policy("match-profiles", config=config, candidates=candidates) if candidates else []
    )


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


def _raise_runtime_error(error):
    match error["kind"]:
        case "http":
            raise GitHubError(
                error["method"], error["endpoint"], error["status"], error["returncode"]
            )
        case "pagination_changed":
            raise GitHubPaginationChanged(error["endpoint"], error["page"], error["reason"])
        case "pagination_limit":
            raise GitHubPaginationLimit(
                "GitHub pagination limit exceeded; refusing an incomplete inventory"
            )
        case "cancelled":
            raise InterruptedError("GitHub discovery cancelled")
        case "policy":
            raise ValueError(error["message"])
        case "runtime":
            raise RuntimeError(error["message"])
        case _:
            raise RuntimeError("Unknown GitHub runtime failure")


class GitHub:
    def __init__(self, executable="gh"):
        self.executable = executable

    def _reply(self, operation, **request):
        helper = _archive_tool_candidate()
        payload = json.dumps(
            {
                "protocol": _ARCHIVE_PROTOCOL.decode(),
                "operation": operation,
                "executable": str(self.executable),
                **request,
            }
        ).encode()
        with subprocess.Popen(
            [helper.path, "--github-runtime-v1"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        ) as process:
            try:
                stdout, stderr = process.communicate(payload)
            except BaseException:
                # The native helper handles SIGTERM, cancels its GitHub CLI
                # process groups, and reaps them before exiting.
                defer = (
                    defer_termination()
                    if threading.current_thread() is threading.main_thread()
                    else nullcontext()
                )
                with defer:
                    with suppress(ProcessLookupError):
                        process.terminate()
                    try:
                        process.communicate(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate()
                raise
        helper.require_success(process.returncode, stderr, failure="GitHub runtime failed")
        return json.loads(stdout)

    def _run(self, operation, **request):
        reply = self._reply(operation, **request)
        if not reply["ok"]:
            _raise_runtime_error(reply["error"])
        return reply["value"]

    def request(self, endpoint, method="GET", body=None, missing_ok=False):
        return self._run(
            "request", endpoint=endpoint, method=method, body=body, missing_ok=missing_ok
        )

    def pages(self, endpoint, key, *, queue_discovery=False):
        for batch in self.page_batches(endpoint, key, queue_discovery=queue_discovery):
            yield from batch

    def page_batches(self, endpoint, key, *, queue_discovery=False, limit=100):
        reply = self._reply(
            "pages", endpoint=endpoint, key=key, queue_discovery=queue_discovery, limit=limit
        )
        yield from reply["batches"]
        if not reply["ok"]:
            _raise_runtime_error(reply["error"])

    def verify_repository(self, repository, expected):
        self._run("verify_repository", repository=repository, expected=expected)

    def queued(self, config):
        # Native discovery finishes and rechecks every inventory before yielding.
        for candidate in self._run("queued", config=config):
            yield tuple(candidate)

    def jit(self, repository, name, labels, work_folder="_work"):
        return self._run(
            "jit", repository=repository, name=name, labels=labels, work_folder=work_folder
        )

    def remove(self, repository, name, runner_id=None):
        self._run("remove", repository=repository, name=name, runner_id=runner_id)
