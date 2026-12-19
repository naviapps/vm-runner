import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from tests._receipt_fixture import receipt_binary
from tools.controller_release import ACTIVE_RUN_STATES, hold_idle, main
from vm_runner.state import Lease, LeaseBusy, write_json


class ReleaseGuardTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(receipt_binary())))
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name).resolve()
        self.config = {
            "host": {"state": str(self.state)},
            "repositories": {
                "example/fixture": {"id": 42, "enabled": True},
                "example/disabled": {"id": 43, "enabled": False},
            },
        }
        self.github = Mock()
        self.github.request.return_value = {"total_count": 0}

    def test_holds_only_execution_lease_until_operator_releases_it(self):
        def wait(_):
            with self.assertRaises(LeaseBusy), Lease(self.state):
                self.fail("Execution lease must remain held")
            with Lease(self.state, daemon=True):
                pass

        with redirect_stdout(io.StringIO()):
            hold_idle(self.config, self.github, wait)
        with Lease(self.state):
            pass
        self.github.verify_repository.assert_called_once_with(
            "example/fixture", {"id": 42, "enabled": True}
        )
        self.assertEqual(
            [call.args[0] for call in self.github.request.call_args_list],
            [
                f"repos/example/fixture/actions/runs?branch=main&status={state}&per_page=1"
                for state in ACTIVE_RUN_STATES
            ],
        )

    def test_refuses_unfinished_local_and_actions_jobs_and_busy_execution(self):
        wait = Mock()
        with (
            patch("tools.controller_release.unfinished_local_receipts", return_value=[(None, {})]),
            self.assertRaisesRegex(RuntimeError, "local job still owns recovery"),
        ):
            hold_idle(self.config, self.github, wait)
        receipt = self.state / "jobs/fixture/receipt.json"
        receipt.parent.mkdir(parents=True)
        write_json(receipt, {"state": "cleanup-required"})
        with self.assertRaisesRegex(RuntimeError, "Unfinished Actions receipt"):
            hold_idle(self.config, self.github, wait)
        with Lease(self.state):
            with self.assertRaises(LeaseBusy):
                hold_idle(self.config, self.github, wait)
        self.github.request.assert_not_called()
        wait.assert_not_called()

    def test_public_repository_uses_its_configured_branch_without_query_injection(self):
        branch = "release/été+preview&ready#1"
        identity = self.config["repositories"]["example/fixture"]
        identity.update(default_branch=branch, visibility="public", events=["schedule"])
        wait = Mock()

        with redirect_stdout(io.StringIO()):
            hold_idle(self.config, self.github, wait)

        wait.assert_called_once()
        self.github.verify_repository.assert_called_once_with("example/fixture", identity)
        queries = [
            parse_qs(urlsplit(call.args[0]).query) for call in self.github.request.call_args_list
        ]
        self.assertEqual(
            queries,
            [
                {"branch": [branch], "status": [status], "per_page": ["1"]}
                for status in ACTIVE_RUN_STATES
            ],
        )

    def test_invalid_event_policy_cannot_bypass_the_idle_guard(self):
        self.config["repositories"]["example/fixture"]["events"] = ["pull_request"]
        wait = Mock()

        with self.assertRaisesRegex(ValueError, "events must select"):
            hold_idle(self.config, self.github, wait)

        self.github.verify_repository.assert_not_called()
        self.github.request.assert_not_called()
        wait.assert_not_called()

    def test_pending_or_unreliable_github_response_fails_before_prompt(self):
        wait = Mock()
        for response, pattern in (
            ({"total_count": 1}, "active run"),
            ({"total_count": False}, "Cannot establish"),
            ({}, "Cannot establish"),
            (None, "Cannot establish"),
        ):
            with self.subTest(response=response):
                self.github.request.return_value = response
                with self.assertRaisesRegex(RuntimeError, pattern):
                    hold_idle(self.config, self.github, wait)
                with Lease(self.state):
                    pass
        wait.assert_not_called()

    def test_requires_a_terminal_before_acquiring_the_lease(self):
        with (
            patch("tools.controller_release.sys.stdin.isatty", return_value=False),
            patch("tools.controller_release.load") as load,
            patch("sys.stderr", new=io.StringIO()),
            self.assertRaises(SystemExit),
        ):
            main(["hold-idle", "--config", "unread.toml"])
        load.assert_not_called()
