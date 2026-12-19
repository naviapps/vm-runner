import os
import unittest
from collections import Counter
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from tests._receipt_fixture import receipt_binary
from tests.test_github import fake_github
from tools.queue_status import diagnose


class QueueStatusTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}))
        self.repository = "test/repo"
        self.base = f"repos/{self.repository}"
        self.actions = f"{self.base}/actions/runs"
        self.run_id = 123
        self.profile = "macos-26"
        self.workflow = ".github/workflows/check.yml"
        self.config = {
            "repositories": {
                self.repository: {
                    "id": 7,
                    "enabled": True,
                    "workflows": [self.workflow],
                    "profiles": [self.profile],
                }
            },
            "profiles": {self.profile: {"provider": "tart", "enabled": True}},
        }
        self.metadata = {
            "id": 7,
            "full_name": self.repository,
            "private": True,
            "default_branch": "main",
            "archived": False,
        }
        self.run = {
            "id": self.run_id,
            "run_attempt": 1,
            "status": "queued",
            "conclusion": None,
            "head_sha": "1" * 40,
            "head_branch": "main",
            "path": self.workflow,
            "event": "push",
            "repository": self.metadata,
            "head_repository": self.metadata,
            "created_at": "2026-11-04T17:45:50Z",
            "updated_at": "2026-11-04T17:45:51Z",
        }
        self.job = {
            "id": 456,
            "run_id": self.run_id,
            "run_attempt": 1,
            "status": "queued",
            "conclusion": None,
            "runner_id": None,
            "labels": [
                "self-hosted",
                "ARM64",
                "macOS",
                "vm-runner",
                self.profile,
                f"vm-runner-run-{self.run_id}-1-{self.profile}",
            ],
        }

    def github(self, *, direct=None, jobs=None, index=None, metadata=None):
        counts = Counter()
        direct = (self.run,) if direct is None else direct
        jobs = (self.job,) if jobs is None else jobs
        index = {} if index is None else index
        metadata = self.metadata if metadata is None else metadata

        def request(endpoint, method="GET", body=None, **kwargs):
            self.assertEqual(method, "GET")
            self.assertIsNone(body)
            parsed = urlsplit(endpoint)
            query = parse_qs(parsed.query)
            path = parsed.path
            if path == self.base:
                return metadata
            if path == f"{self.actions}/{self.run_id}":
                read = counts["direct"]
                counts["direct"] += 1
                return direct[min(read, len(direct) - 1)]
            self.assertEqual(query["per_page"], ["100"])
            page = int(query["page"][0])
            if path == self.actions:
                branch = self.config["repositories"][self.repository].get("default_branch", "main")
                self.assertEqual(query["branch"], [branch])
                status = query["status"][0]
                self.assertIn(status, ("queued", "in_progress", "pending"))
                counts[status, page] += 1
                return index.get((status, page), {"total_count": 0, "workflow_runs": []})
            if path == f"{self.actions}/{self.run_id}/attempts/1/jobs":
                self.assertEqual(page, 1)
                read = counts["jobs"]
                counts["jobs"] += 1
                result = jobs[min(read, len(jobs) - 1)]
                return result if "jobs" in result else {"total_count": 1, "jobs": [result]}
            self.fail(f"Unexpected GitHub endpoint: {endpoint}")

        github = fake_github(self)
        github.request = Mock(side_effect=request)
        return github, counts

    def inspect(self, github, host=None):
        if host is None:
            host = {"status": "no_active_execution_observed", "target_receipts": [], "active": []}
        with patch("tools.queue_status.observe_host", return_value=host):
            return diagnose(self.config, self.repository, self.run_id, github)

    def queued_index(self):
        return {("queued", 1): {"total_count": 1, "workflow_runs": [self.run]}}

    def test_stable_eligible_job_absent_from_all_complete_indexes(self):
        github, counts = self.github()

        report = self.inspect(github)

        self.assertEqual(report["finding"], "not_in_controller_index")
        self.assertEqual(counts["direct"], 2)
        self.assertEqual(counts["jobs"], 2)
        for status in ("queued", "in_progress", "pending"):
            self.assertGreaterEqual(counts[status, 1], 1)

    def test_visible_eligible_job_can_wait_while_the_host_is_busy(self):
        github, _ = self.github(index=self.queued_index())
        host = {
            "status": "busy",
            "target_receipts": [],
            "active": [
                {
                    "repository": "test/other",
                    "run_id": 234,
                    "attempt": 1,
                    "job_id": 567,
                    "state": "running",
                }
            ],
        }

        self.assertEqual(self.inspect(github, host)["finding"], "worker_busy")

    def test_active_receipt_for_target_job_shows_that_controller_is_already_handling_it(self):
        github, _ = self.github(index=self.queued_index())
        receipt = {"job_id": self.job["id"], "state": "preparing", "owner": "current"}
        host = {"status": "busy", "target_receipts": [receipt], "active": [receipt]}

        self.assertEqual(self.inspect(github, host)["finding"], "controller_already_handling")

    def test_visible_job_with_a_different_run_label_is_not_eligible(self):
        wrong_labels = [*self.job["labels"][:-1], f"vm-runner-run-999-1-{self.profile}"]
        github, _ = self.github(
            jobs=(self.job | {"labels": wrong_labels},), index=self.queued_index()
        )

        self.assertEqual(self.inspect(github)["finding"], "job_profile_not_allowed")

    def test_diagnosis_and_discovery_agree_on_exact_attempt_and_runner_assignment(self):
        cases = (
            (self.job | {"runner_id": 78}, "runner_already_assigned"),
            (self.job | {"run_attempt": 2}, "job_identity_mismatch"),
            (self.job | {"run_id": 999}, "job_identity_mismatch"),
            ({key: value for key, value in self.job.items() if key != "run_attempt"}, None),
        )
        for job, reason in cases:
            with self.subTest(job=job):
                github, _ = self.github(jobs=(job,), index=self.queued_index())
                report = self.inspect(github)
                candidates = list(github.queued(self.config))
                self.assertEqual(report["jobs"][0]["reason"], reason)
                self.assertEqual(candidates, [] if reason else [(self.repository, self.run, job)])

    def test_rerun_during_observation_is_not_reported_as_an_index_omission(self):
        github, _ = self.github(direct=(self.run, self.run | {"run_attempt": 2}))

        self.assertEqual(self.inspect(github)["finding"], "snapshot_changed")

    def test_runner_assignment_during_observation_is_not_reported_as_an_index_omission(self):
        changed = self.job | {"status": "in_progress", "runner_id": 78}
        github, _ = self.github(jobs=(self.job, changed))

        self.assertEqual(self.inspect(github)["finding"], "snapshot_changed")

    def test_partial_jobs_scan_is_not_evidence_that_jobs_changed(self):
        partial = {"total_count": 1, "jobs": []}
        github, _ = self.github(jobs=(partial, self.job), index=self.queued_index())

        self.assertEqual(self.inspect(github)["finding"], "job_snapshot_incomplete")

    def test_truncated_index_cannot_prove_that_the_run_is_absent(self):
        index = {("queued", 1): {"total_count": 1, "workflow_runs": []}}
        github, _ = self.github(index=index)

        self.assertEqual(self.inspect(github)["finding"], "index_snapshot_incomplete")

    def test_target_on_second_page_is_visible_to_the_controller(self):
        index = {
            ("queued", 1): {
                "total_count": 101,
                "workflow_runs": [self.run | {"id": 1000 + i} for i in range(100)],
            },
            ("queued", 2): {"total_count": 101, "workflow_runs": [self.run]},
        }
        github, _ = self.github(index=index)

        self.assertEqual(self.inspect(github)["finding"], "eligible_waiting")

    def test_large_index_stops_at_the_page_budget_without_claiming_omission(self):
        index = {
            ("queued", page): {
                "total_count": 301,
                "workflow_runs": [self.run | {"id": 1000 + page * 100 + i} for i in range(100)],
            }
            for page in range(1, 4)
        }
        github, counts = self.github(index=index)

        self.assertEqual(self.inspect(github)["finding"], "index_snapshot_incomplete")
        pages = {key[1] for key in counts if isinstance(key, tuple) and key[0] == "queued"}
        self.assertTrue(pages)
        self.assertLessEqual(max(pages), 3)

    def test_cancelled_run_is_not_a_current_queue_omission(self):
        terminal = {"status": "completed", "conclusion": "cancelled"}
        github, _ = self.github(direct=(self.run | terminal,), jobs=(self.job | terminal,))

        self.assertEqual(self.inspect(github)["finding"], "run_completed")

    def test_repository_that_is_now_public_is_rejected_before_run_reads(self):
        github, counts = self.github(metadata=self.metadata | {"private": False})

        with self.assertRaises(RuntimeError):
            self.inspect(github)
        self.assertEqual(counts["direct"], 0)

    def test_configured_public_branch_schedule_and_runner_namespace_are_eligible(self):
        branch = "release/été+preview&ready#1"
        self.config["repositories"][self.repository].update(
            default_branch=branch, visibility="public", events=["schedule"]
        )
        self.config["host"] = {"runner_label": "team-ci", "run_label_prefix": "team-run"}
        self.metadata.update(private=False, default_branch=branch)
        self.run.update(head_branch=branch, event="schedule")
        self.job["labels"][3] = "team-ci"
        self.job["labels"][-1] = f"team-run-{self.run_id}-1-{self.profile}"
        github, counts = self.github(index=self.queued_index())

        report = self.inspect(github)

        self.assertEqual(report["finding"], "eligible_waiting")
        self.assertEqual(report["jobs"][0]["profile"], self.profile)
        self.assertEqual(counts["jobs"], 2)

    def test_public_policy_still_rejects_untrusted_branches_events_and_foreign_heads(self):
        self.config["repositories"][self.repository].update(
            default_branch="release", visibility="public", events=["schedule"]
        )
        self.metadata.update(private=False, default_branch="release")
        self.run.update(head_branch="release", event="schedule")
        for changed, finding in (
            ({"head_branch": "other"}, "branch_not_allowed"),
            ({"event": "push"}, "event_not_supported"),
            ({"event": "pull_request"}, "event_not_supported"),
            ({"head_repository": self.metadata | {"id": 8}}, "head_repository_mismatch"),
        ):
            with self.subTest(changed=changed):
                github, counts = self.github(direct=(self.run | changed,))

                self.assertEqual(self.inspect(github)["finding"], finding)
                self.assertEqual(counts["jobs"], 0)
