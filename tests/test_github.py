import copy
import json
import os
import shlex
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from tests._receipt_fixture import receipt_binary
from vm_runner.github import GitHub, GitHubError, GitHubPaginationChanged


def fake_github(test_case):
    """Exercise native transport against a private executable fixture, with Python test replies."""
    temporary = tempfile.TemporaryDirectory(prefix="vmr-gh-", dir="/tmp")
    test_case.addCleanup(temporary.cleanup)
    root = Path(temporary.name)
    socket_path = root / "gh.sock"
    script = root / "gh.py"
    script.write_text(
        """
import json
import socket
import sys

args = sys.argv[1:]
assert args[:3] == ['api', '--hostname', 'github.com']
method = args[args.index('--method') + 1]
endpoint = args[args.index('-H') + 2]
body = json.load(sys.stdin) if '--input' in args else None
with socket.socket(socket.AF_UNIX) as client:
    client.connect(sys.argv[0].replace('gh.py', 'gh.sock'))
    client.sendall(json.dumps([endpoint, method, body]).encode() + b'\\n')
    with client.makefile('r') as stream:
        result = json.load(stream)
if result['returncode']:
    print(result['stdout'], file=sys.stdout)
    print(result['stderr'], file=sys.stderr)
else:
    print(json.dumps(result['value']))
sys.exit(result['returncode'])
"""
    )
    executable = root / "gh"
    executable.write_text(f'#!/bin/sh\nexec {shlex.join([sys.executable, str(script)])} "$@"\n')
    executable.chmod(0o755)
    github = GitHub(executable)
    github.request = Mock()
    fixture_errors = []

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            endpoint, method, body = json.loads(self.rfile.readline())
            try:
                if method == "GET" and body is None:
                    value = github.request(endpoint)
                elif body is None:
                    value = github.request(endpoint, method)
                else:
                    value = github.request(endpoint, method, body)
                if isinstance(value, subprocess.CompletedProcess):
                    result = {
                        "returncode": value.returncode,
                        "stdout": value.stdout,
                        "stderr": value.stderr,
                    }
                    if not value.returncode:
                        result["value"] = json.loads(value.stdout) if value.stdout.strip() else None
                else:
                    result = {"returncode": 0, "value": value}
            except GitHubError as error:
                result = {
                    "returncode": 1,
                    "stdout": "response-token",
                    "stderr": f"HTTP {error.status} stderr-token",
                }
            except BaseException as error:
                fixture_errors.append(error)
                result = {
                    "returncode": 1,
                    "stdout": "",
                    "stderr": f"HTTP 403 fixture error: {error}",
                }
            try:
                self.wfile.write(json.dumps(result).encode())
            except BrokenPipeError:
                pass  # Native cancellation can terminate an in-flight fixture read.

    server = socketserver.ThreadingUnixStreamServer(str(socket_path), Handler)
    server.daemon_threads = True
    worker = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.03}, daemon=True
    )
    worker.start()
    test_case.addCleanup(server.server_close)
    test_case.addCleanup(server.shutdown)
    test_case.addCleanup(lambda: test_case.assertEqual(fixture_errors, []))
    return github


class RequestErrorTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}))

    def test_settlement_http_status_survives_without_response_or_mutation_retry(self):
        for status in (409, 403, 503):
            with self.subTest(status=status):
                failure = subprocess.CompletedProcess(
                    [], 1, "response-token", f"HTTP {status} stderr-token"
                )
                github = fake_github(self)
                github.request.return_value = failure
                with self.assertRaises(RuntimeError) as raised:
                    GitHub.request(github, "repos/test/repo/actions/runs/1/cancel", "POST")
                error = raised.exception
                self.assertEqual(getattr(error, "status", None), status)
                self.assertNotEqual(type(error), RuntimeError)
                self.assertEqual(vars(error), {"status": status})
                self.assertIn(f"HTTP {status}", str(error))
                self.assertNotIn("token", str(error))
                self.assertNotIn("token", repr(vars(error)))
                github.request.assert_called_once()


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}))
        self.identity = {"enabled": True, "id": 7, "workflows": [".github/workflows/check.yml"]}
        self.config = {"repositories": {"test/repo": self.identity}}
        self.run = {
            "id": 123,
            "run_attempt": 2,
            "head_repository": {"id": 7},
            "repository": {"id": 7},
            "path": ".github/workflows/check.yml",
            "head_branch": "main",
            "event": "push",
            "created_at": "2026-10-30T00:00:00Z",
        }
        self.job = {"id": 456, "run_id": 123, "run_attempt": 2, "status": "queued"}
        self.metadata = {
            "id": 7,
            "full_name": "test/repo",
            "private": True,
            "default_branch": "main",
            "archived": False,
        }

    def github(self, runs=None, jobs=None, metadata=None):
        runs = runs if runs is not None else {("test/repo", "pending", 1): [self.run]}
        jobs = jobs if jobs is not None else {("test/repo", 123, 2, 1): [self.job]}
        metadata = metadata if metadata is not None else {"test/repo": self.metadata}

        def reply(endpoint):
            parsed = urlsplit(endpoint)
            parts = parsed.path.split("/")
            repository = "/".join(parts[1:3])
            query = parse_qs(parsed.query)
            page = int(query.get("page", [1])[0])
            if len(parts) == 3:
                response = metadata[repository]
                if isinstance(response, BaseException):
                    raise response
                return response
            self.assertEqual(query["per_page"], ["100"])
            if parts[-1] == "runs":
                self.assertEqual(query["branch"], [self.identity.get("default_branch", "main")])
                inventory, selection = runs, (repository, query["status"][0])
                key = "workflow_runs"
            else:
                self.assertEqual(parts[6:9:2], ["attempts", "jobs"])
                inventory, selection = jobs, (repository, int(parts[5]), int(parts[7]))
                key = "jobs"
            response = inventory.get((*selection, page), [])
            if isinstance(response, BaseException):
                raise response
            if isinstance(response, dict):
                return response
            total = sum(
                len(rows)
                for k, rows in inventory.items()
                if k[:-1] == selection and isinstance(rows, list)
            )
            return {key: response, "total_count": total}

        github = fake_github(self)
        github.request = Mock(side_effect=reply)
        return github

    def test_idle_discovery_bounds_concurrent_requests_and_skips_metadata(self):
        config = {
            "repositories": {f"test/repo-{index}": dict(self.identity) for index in range(12)}
        }
        config["repositories"]["test/disabled"] = dict(self.identity, enabled=False)
        lock = threading.Lock()
        barrier = threading.Barrier(4)
        active = peak = 0
        endpoints = []

        def reply(endpoint):
            nonlocal active, peak
            with lock:
                endpoints.append(endpoint)
                active += 1
                peak = max(peak, active)
            try:
                if "status=queued&" in endpoint:
                    barrier.wait(timeout=3)
                return {"workflow_runs": [], "total_count": 0}
            finally:
                with lock:
                    active -= 1

        github = fake_github(self)
        github.request = Mock(side_effect=reply)
        self.assertEqual(list(github.queued(config)), [])
        self.assertEqual(peak, 4)
        self.assertEqual(active, 0)
        self.assertEqual(len(endpoints), 36)
        self.assertTrue(all("/actions/runs?" in endpoint for endpoint in endpoints))
        self.assertFalse(any("disabled" in endpoint for endpoint in endpoints))

    def test_run_and_job_pagination_finish_before_candidates_are_returned(self):
        wrong_workflow = dict(self.run, path=".github/workflows/other.yml")
        runs = {
            ("test/repo", "queued", 1): [wrong_workflow | {"id": i} for i in range(1, 101)],
            ("test/repo", "queued", 2): [self.run],
        }
        completed = dict(self.job, status="completed")
        jobs = {
            ("test/repo", 123, 2, 1): [completed | {"id": i} for i in range(1, 101)],
            ("test/repo", 123, 2, 2): [self.job],
        }
        github = self.github(runs, jobs)
        self.assertEqual(list(github.queued(self.config)), [("test/repo", self.run, self.job)])
        endpoints = [call.args[0] for call in github.request.call_args_list]
        self.assertIn(
            "repos/test/repo/actions/runs?status=queued&branch=main&per_page=100&page=2", endpoints
        )
        self.assertIn(
            "repos/test/repo/actions/runs/123/attempts/2/jobs?per_page=100&page=2", endpoints
        )

    def test_later_page_failure_never_exposes_an_earlier_candidate(self):
        jobs = {
            ("test/repo", 123, 2, 1): {
                "jobs": [self.job | {"id": i} for i in range(1, 101)],
                "total_count": 101,
            },
            ("test/repo", 123, 2, 2): GitHubError("GET", "jobs", 403, 1),
        }
        github = self.github(jobs=jobs)
        with self.assertRaisesRegex(GitHubError, "HTTP 403"):
            next(github.queued(self.config))
        endpoints = [call.args[0] for call in github.request.call_args_list]
        self.assertEqual(sum("page=2" in endpoint for endpoint in endpoints), 1)

    def test_reported_total_cannot_be_silently_truncated(self):
        jobs = {("test/repo", 123, 2, 1): {"jobs": [self.job], "total_count": 101}}
        github = self.github(jobs=jobs)
        with self.assertRaisesRegex(GitHubPaginationChanged, "incomplete inventory"):
            next(github.queued(self.config))
        endpoints = [call.args[0] for call in github.request.call_args_list]
        self.assertEqual(sum("/attempts/2/jobs?" in endpoint for endpoint in endpoints), 2)

    def test_jobs_without_a_reported_total_cannot_authorize_a_run(self):
        jobs = {("test/repo", 123, 2, 1): {"jobs": [self.job]}}
        with self.assertRaisesRegex(GitHubPaginationChanged, "invalid total_count"):
            next(self.github(jobs=jobs).queued(self.config))

    def test_reported_complete_full_page_does_not_request_an_empty_page(self):
        jobs = [self.job | {"id": i} for i in range(1, 101)]
        github = fake_github(self)
        github.request = Mock(return_value={"jobs": jobs, "total_count": len(jobs)})
        self.assertEqual(list(github.pages("jobs", "jobs", queue_discovery=True)), jobs)
        github.request.assert_called_once_with("jobs?per_page=100&page=1")

    def test_incomplete_run_list_restarts_all_repositories_without_reusing_a_candidate(self):
        config = copy.deepcopy(self.config)
        config["repositories"]["test/older"] = dict(self.identity, id=8)
        older = self.run | {
            "id": 122,
            "head_repository": {"id": 8},
            "repository": {"id": 8},
            "created_at": "2026-10-29T23:59:59Z",
        }
        older_job = self.job | {"id": 455, "run_id": 122}
        github = self.github(
            runs={("test/repo", "queued", 1): [self.run]},
            jobs={
                ("test/repo", 123, 2, 1): [self.job],
                ("test/older", 122, 2, 1): [older_job],
            },
            metadata={
                "test/repo": self.metadata,
                "test/older": self.metadata | {"id": 8, "full_name": "test/older"},
            },
        )
        reply = github.request.side_effect
        older_seen = threading.Event()
        older_scans = primary_scans = 0

        def changing_inventory(endpoint):
            nonlocal older_scans, primary_scans
            if endpoint.startswith("repos/test/older/actions/runs?status=queued&"):
                older_scans += 1
                items = [older] if older_scans == 1 else []
                return {"workflow_runs": items, "total_count": len(items)}
            if endpoint == "repos/test/older":
                older_seen.set()
            if endpoint.startswith("repos/test/repo/actions/runs?status=pending&"):
                primary_scans += 1
                if primary_scans == 1:
                    self.assertTrue(older_seen.wait(3))
                    return {"workflow_runs": [], "total_count": 1}
            return reply(endpoint)

        github.request.side_effect = changing_inventory
        self.assertEqual(list(github.queued(config)), [("test/repo", self.run, self.job)])
        self.assertEqual((older_scans, primary_scans), (2, 2))

    def test_total_shrink_and_duplicate_between_pages_are_incomplete(self):
        first = {"jobs": [{"id": i} for i in range(1, 101)], "total_count": 101}
        for second, reason in (
            ({"jobs": [], "total_count": 100}, "total changed"),
            ({"jobs": [{"id": 100}], "total_count": 101}, "repeated an item"),
        ):
            with self.subTest(reason=reason):
                github = fake_github(self)
                github.request = Mock(side_effect=[first, second])
                with self.assertRaisesRegex(GitHubPaginationChanged, reason):
                    list(
                        github.pages(
                            "repos/test/repo/actions/runs/123/attempts/2/jobs",
                            "jobs",
                            queue_discovery=True,
                        )
                    )

    def test_runner_inventory_keeps_existing_pagination_behavior(self):
        runners = [{"id": i} for i in range(1, 101)]
        github = fake_github(self)
        github.request = Mock(
            side_effect=[
                {"runners": runners, "total_count": 101},
                {"runners": [], "total_count": 100},
            ]
        )
        self.assertEqual(list(github.pages("repos/test/repo/actions/runners", "runners")), runners)
        self.assertEqual(github.request.call_count, 2)

    def test_pagination_ceiling_is_an_error(self):
        github = fake_github(self)

        def reply(endpoint):
            page = int(parse_qs(urlsplit(endpoint).query)["page"][0])
            return {"jobs": [{"id": 100 * page + i} for i in range(100)], "total_count": 10001}

        github.request = Mock(side_effect=reply)
        with self.assertRaisesRegex(RuntimeError, "pagination limit exceeded") as raised:
            list(
                github.pages(
                    "repos/test/repo/actions/runs/123/attempts/2/jobs", "jobs", queue_discovery=True
                )
            )
        self.assertNotIsInstance(raised.exception, GitHubPaginationChanged)
        self.assertEqual(github.request.call_count, 100)

    def test_wrong_source_repository_workflow_branch_and_event_are_not_candidates(self):
        for mutation in (
            {"head_repository": {"id": 8}},
            {"repository": {"id": 8}},
            {"repository": None},
            {"path": ".github/workflows/unapproved.yml"},
            {"head_branch": "feature"},
            {"event": "pull_request"},
        ):
            with self.subTest(mutation=mutation):
                runs = {("test/repo", "queued", 1): [self.run | mutation]}
                github = self.github(runs=runs)
                self.assertEqual(list(github.queued(self.config)), [])
                endpoints = [call.args[0] for call in github.request.call_args_list]
                self.assertTrue(all("/actions/runs?" in endpoint for endpoint in endpoints))

    def test_canonical_private_main_boundary_is_verified_before_first_candidate(self):
        for mutation in (
            {"id": 8},
            {"full_name": "test/renamed"},
            {"private": False},
            {"private": "true"},
            {"default_branch": "other"},
            {"archived": True},
        ):
            with self.subTest(mutation=mutation):
                github = self.github(metadata={"test/repo": self.metadata | mutation})
                with self.assertRaisesRegex(RuntimeError, "boundary changed"):
                    next(github.queued(self.config))

    def test_explicit_public_repository_branch_and_scheduled_event_are_honored(self):
        self.identity.update(
            default_branch="release/stable", visibility="public", events=["schedule"]
        )
        self.run.update(head_branch="release/stable", event="schedule")
        self.metadata.update(default_branch="release/stable", private=False)
        github = self.github()
        self.assertEqual(list(github.queued(self.config)), [("test/repo", self.run, self.job)])
        endpoints = [call.args[0] for call in github.request.call_args_list]
        self.assertIn(
            "repos/test/repo/actions/runs?status=queued&branch=release%2Fstable&per_page=100&page=1",
            endpoints,
        )
        for mutation in (
            {"head_repository": {"id": 8}},
            {"head_branch": "main"},
            {"event": "push"},
            {"event": "pull_request"},
            {"event": "pull_request_target"},
            {"event": "workflow_run"},
        ):
            with self.subTest(mutation=mutation):
                github = self.github(runs={("test/repo", "queued", 1): [self.run | mutation]})
                self.assertEqual(list(github.queued(self.config)), [])

    def test_missing_repository_branch_or_event_never_authorizes_a_run(self):
        for field in ("repository", "head_branch", "event"):
            with self.subTest(field=field):
                run = dict(self.run)
                del run[field]
                github = self.github(runs={("test/repo", "queued", 1): [run]})
                self.assertEqual(list(github.queued(self.config)), [])

    def test_deleted_or_absent_fork_metadata_does_not_interrupt_trusted_discovery(self):
        ignored = []
        for index, event in enumerate(("pull_request", "pull_request_target", "push")):
            null_head = self.run | {"id": 100 + index * 2, "event": event, "head_repository": None}
            absent_head = dict(null_head, id=101 + index * 2)
            del absent_head["head_repository"]
            ignored.extend((null_head, absent_head))
        github = self.github(runs={("test/repo", "queued", 1): [*ignored, self.run]})
        self.assertEqual(list(github.queued(self.config)), [("test/repo", self.run, self.job)])
        endpoints = [call.args[0] for call in github.request.call_args_list]
        job_queries = [endpoint for endpoint in endpoints if "/attempts/" in endpoint]
        self.assertEqual(
            job_queries,
            ["repos/test/repo/actions/runs/123/attempts/2/jobs?per_page=100&page=1"],
        )

    def test_dependency_repository_can_explicitly_select_public_visibility_and_branch(self):
        github = fake_github(self)
        github.request = Mock(
            return_value={
                "id": 42,
                "full_name": "other/library",
                "private": False,
                "default_branch": "trunk",
                "archived": False,
            }
        )
        github.verify_repository(
            "other/library", {"id": 42, "visibility": "public", "default_branch": "trunk"}
        )
        with self.assertRaisesRegex(RuntimeError, "boundary changed"):
            github.verify_repository("other/library", {"id": 42})

    def test_job_status_and_run_attempt_are_authoritative(self):
        jobs = {
            ("test/repo", 123, 2, 1): [
                self.job | {"id": 1, "status": "in_progress"},
                self.job | {"id": 2, "run_id": 124},
                self.job | {"id": 3, "run_attempt": 1},
                self.job,
            ]
        }
        for status in ("queued", "in_progress", "pending"):
            with self.subTest(status=status):
                runs = {("test/repo", status, 1): [self.run | {"status": status}]}
                result = list(self.github(runs=runs, jobs=jobs).queued(self.config))
                self.assertEqual([candidate[2] for candidate in result], [self.job])

    def test_moving_runs_are_deduplicated_and_only_newest_observed_attempt_is_used(self):
        runs = {
            ("test/repo", "queued", 1): [self.run | {"run_attempt": 1}],
            ("test/repo", "in_progress", 1): [self.run],
            ("test/repo", "pending", 1): [self.run],
        }
        github = self.github(runs=runs)
        self.assertEqual(list(github.queued(self.config)), [("test/repo", self.run, self.job)])
        endpoints = [call.args[0] for call in github.request.call_args_list]
        self.assertEqual(sum("/attempts/2/jobs?" in endpoint for endpoint in endpoints), 1)
        self.assertFalse(any("/attempts/1/" in endpoint for endpoint in endpoints))

    def test_oldest_run_wins_across_repositories_regardless_of_completion_order(self):
        config = copy.deepcopy(self.config)
        config["repositories"]["test/older"] = dict(self.identity, id=8)
        older = self.run | {
            "id": 122,
            "head_repository": {"id": 8},
            "repository": {"id": 8},
            "created_at": "2026-10-29T23:59:59Z",
        }
        older_job = self.job | {"id": 455, "run_id": 122}
        runs = {("test/repo", "queued", 1): [self.run], ("test/older", "queued", 1): [older]}
        jobs = {
            ("test/repo", 123, 2, 1): [self.job | {"id": 457}, self.job],
            ("test/older", 122, 2, 1): [older_job],
        }
        metadata = {
            "test/repo": self.metadata,
            "test/older": self.metadata | {"id": 8, "full_name": "test/older"},
        }
        for delayed in ("test/repo", "test/older"):
            with self.subTest(delayed=delayed):
                github = self.github(runs, jobs, metadata)
                reply = github.request.side_effect
                ready = threading.Event()

                def ordered_reply(endpoint):
                    if endpoint == "repos/" + delayed:
                        self.assertTrue(ready.wait(3))
                    elif endpoint in ("repos/test/repo", "repos/test/older"):
                        ready.set()
                    return reply(endpoint)

                github.request.side_effect = ordered_reply
                result = list(github.queued(config))
                self.assertEqual(
                    [(repository, job["id"]) for repository, _, job in result],
                    [("test/older", 455), ("test/repo", 456), ("test/repo", 457)],
                )

    def test_failure_in_any_repository_is_observed_before_the_first_candidate(self):
        config = copy.deepcopy(self.config)
        config["repositories"]["test/failed"] = dict(self.identity)
        runs = {
            ("test/repo", "queued", 1): [self.run],
            ("test/failed", "pending", 1): GitHubError(
                "GET", "repos/test/failed/actions/runs", 403, 1
            ),
        }
        github = self.github(runs=runs)
        with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
            next(github.queued(config))

    def test_concurrent_auth_failure_is_not_hidden_by_a_pagination_retry(self):
        config = copy.deepcopy(self.config)
        config["repositories"]["test/failed"] = dict(self.identity)
        ready = threading.Barrier(2)
        github = fake_github(self)

        def reply(endpoint):
            ready.wait(3)
            if endpoint.startswith("repos/test/failed/"):
                raise GitHubError("GET", endpoint, 403, 1)
            time.sleep(0.1)
            return {"workflow_runs": [], "total_count": 1}

        github.request = Mock(side_effect=reply)
        with self.assertRaisesRegex(GitHubError, "HTTP 403"):
            next(github.queued(config))

    def test_idle_sigterm_reaps_real_read_processes_without_waiting_for_network_timeout(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "gh"
            script = root / "fake-gh.py"
            script.write_text(
                """
import os
from pathlib import Path
import signal
import socketserver
import sys
import time

assert sys.argv[sys.argv.index('--method') + 1] == 'GET'
signal.signal(signal.SIGTERM, signal.SIG_IGN)
Path(os.environ['FAKE_GH_PIDS'], str(os.getpid())).write_text('ready')
time.sleep(60)
"""
            )
            command = shlex.join([sys.executable, str(script)])
            executable.write_text(f'#!/bin/sh\nexec {command} "$@"\n')
            executable.chmod(0o755)
            pids = root / "pids"
            pids.mkdir()
            code = """
import json
import signal
import socketserver
import sys
from vm_runner.controller import interruptible
from vm_runner.github import GitHub
from vm_runner.state import ExecutionInterrupted

try:
    with interruptible():
        list(GitHub().queued(json.loads(sys.argv[1])))
except ExecutionInterrupted as error:
    if str(error) != f"Controller received signal {signal.SIGTERM}":
        raise
    print('stopped')
else:
    raise SystemExit('Discovery unexpectedly completed')
"""
            config = {"repositories": {f"test/repo-{index}": self.identity for index in range(12)}}
            process = subprocess.Popen(
                [sys.executable, "-c", code, json.dumps(config)],
                cwd=Path(__file__).resolve().parents[1],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=os.environ
                | {
                    "PATH": str(root) + os.pathsep + os.environ.get("PATH", ""),
                    "FAKE_GH_PIDS": str(pids),
                },
            )
            try:
                deadline = time.monotonic() + 5
                while (
                    len(list(pids.iterdir())) < 4
                    and time.monotonic() < deadline
                    and process.poll() is None
                ):
                    time.sleep(0.01)
                self.assertEqual(
                    len(list(pids.iterdir())),
                    4,
                    "Four read subprocesses must be active before stopping",
                )
                started = time.monotonic()
                process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=3)
                self.stop_seconds = time.monotonic() - started
                self.assertEqual(process.returncode, 0, stderr)
                self.assertEqual(stdout.strip(), "stopped")
                self.assertLess(self.stop_seconds, 2)
                self.assertEqual(
                    len(list(pids.iterdir())),
                    4,
                    "Pending repositories must not start new subprocesses",
                )
                for path in pids.iterdir():
                    with self.assertRaises(ProcessLookupError):
                        os.kill(int(path.name), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=3)
                for path in pids.iterdir():
                    try:
                        os.kill(int(path.name), signal.SIGKILL)
                    except ProcessLookupError:
                        pass


if __name__ == "__main__":
    unittest.main()
