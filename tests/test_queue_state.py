import hashlib
import json
import os
import subprocess
import tempfile
import unittest
import uuid
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from unittest.mock import patch

from tools import _queue_state as state
from vm_runner import state as runtime_state
from vm_runner.state import ACTIVE_LOCAL_RECEIPT

REPO = "sample/private"
OWNER = {"pid": 122, "identity": "private process identity"}


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    path.chmod(0o600)


class QueueStateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.jobs = self.state / "jobs"
        self.jobs.mkdir()
        self.host = {"state": str(self.state), "prlctl": str(self.root / "prlctl")}

    def observe(self):
        return state.observe_host({"host": self.host}, REPO, 72, 2)

    def action(self, name="vm-runner-test", **changes):
        directory = self.jobs / name
        directory.mkdir(mode=0o700, exist_ok=True)
        path = directory / "receipt.json"
        record = {
            "schema": 1,
            "name": name,
            "repository": REPO,
            "runID": 72,
            "attempt": 2,
            "jobID": 76,
            "state": "finished",
            "outcome": "success",
            "owner": OWNER,
        } | changes
        write_json(path, record)
        return path

    def local(self, **changes):
        lease = str(uuid.uuid4())
        name = f"workspace-{lease}"
        directory = self.jobs / name
        directory.mkdir(mode=0o700)
        path = directory / ACTIVE_LOCAL_RECEIPT
        tart = changes.get("backend") == "tart"
        record = {
            "schema": 1,
            "name": name,
            "lease": lease,
            "backend": "parallels",
            "host": self.host,
            "owner": OWNER,
            "state": "running",
            "vmProfile": {"provider": "tart"}
            if tart
            else {"provider": "parallels", "vm_name": "private VM name"},
            "vmName": name if tart else "private VM name",
        } | changes
        write_json(path, record)
        return path

    def test_exact_finished_receipt_and_legacy_terminal_attempt_do_not_imply_idle(self):
        exact = self.action(error="not a diagnostic field")
        self.action("different-attempt", attempt=1, jobID=75)
        legacy = self.jobs / "legacy-diagnostic"
        legacy.mkdir(mode=0o700)
        write_json(
            legacy / "receipt.json",
            {
                "schema": 1,
                "name": legacy.name,
                "state": "finished",
                "attempt": 1,
                "outcome": "diagnostics-collected",
                "owner": OWNER,
            },
        )
        before = exact.read_bytes()
        with patch.object(state, "_observed_process") as probe:
            self.assertEqual(
                self.observe(),
                {
                    "status": "no_active_execution_observed",
                    "target_receipts": [{"job_id": 76, "state": "finished", "outcome": "success"}],
                    "active": [],
                },
            )
            probe.assert_not_called()
        self.assertEqual(exact.read_bytes(), before)
        self.assertFalse((self.state / "controller.lock").exists())

    def test_current_actions_owner_is_busy_and_summaries_only_include_allowed_fields(self):
        self.action(state="running", outcome="untrusted outcome", error="secret token")
        self.action("other-job", state="booting", outcome=None, jobID=81, runID=88)
        with patch.object(state, "_observed_process", return_value=OWNER["identity"]) as probe:
            result = self.observe()
        self.assertEqual(result["status"], "busy")
        self.assertEqual(
            result["target_receipts"], [{"job_id": 76, "state": "running", "outcome": None}]
        )
        self.assertIn(
            {
                "job_id": 76,
                "state": "running",
                "outcome": None,
                "kind": "actions",
                "owner": "current",
            },
            result["active"],
        )
        self.assertNotIn("secret", json.dumps(result))
        self.assertNotIn(OWNER["identity"], json.dumps(result))
        probe.assert_called_once_with(OWNER["pid"])

    def test_dead_or_reused_action_owner_is_pending_recovery(self):
        self.action(state="running", outcome=None)
        for actual in (None, "another process identity"):
            with (
                self.subTest(actual=actual),
                patch.object(state, "_observed_process", return_value=actual),
            ):
                result = self.observe()
                self.assertEqual(result["status"], "recovery_pending")
                self.assertEqual(result["active"][0]["owner"], "stale")

    def test_explicit_cleanup_required_is_pending_even_with_current_owner(self):
        self.action(state="cleanup-required", outcome="controller-failed")
        with patch.object(state, "_observed_process", return_value=OWNER["identity"]):
            result = self.observe()
        self.assertEqual(result["status"], "recovery_pending")
        self.assertEqual(result["active"][0]["owner"], "current")

    def test_unreadable_process_is_unknown_and_not_stale(self):
        self.action(state="running", outcome=None)
        for status, stdout in ((1, ""), (0, OWNER["identity"])):
            response = subprocess.CompletedProcess(["ps"], status, stdout, "denied")
            with (
                self.subTest(status=status),
                patch("vm_runner.state.subprocess.run", return_value=response) as probe,
            ):
                result = self.observe()
                self.assertEqual(result["status"], "unknown")
                self.assertEqual(result["active"][0]["owner"], "unknown")
                self.assertEqual(probe.call_args.kwargs["timeout"], 2)
                self.assertNotIn("denied", json.dumps(result))

    def test_registered_tart_owner_digest_preserves_busy_and_recovery_classification(self):
        del self.host["prlctl"]
        self.host.update(tart="/fixture/tart", tart_home=str(self.root / "tart"))
        raw = OWNER["identity"]
        owner = {
            "pid": OWNER["pid"],
            "identity": {"sha256": hashlib.sha256(raw.encode()).hexdigest()},
        }
        self.local(backend="tart", owner=owner)
        for actual, status, ownership in (
            (raw, "busy", "current"),
            (raw + " reused", "recovery_pending", "stale"),
            (state._UNKNOWN_PROCESS, "unknown", "unknown"),
        ):
            with (
                self.subTest(status=status),
                patch.object(state, "_observed_process", return_value=actual),
            ):
                result = self.observe()
            self.assertEqual(result["status"], status)
            self.assertEqual(result["active"][0]["owner"], ownership)

    def test_active_local_receipt_is_observed_without_altering_it(self):
        receipt = self.local(error="private detail")
        prior = receipt.read_bytes()
        with patch.object(state, "_observed_process", return_value=OWNER["identity"]):
            self.assertEqual(
                self.observe(),
                {
                    "status": "busy",
                    "target_receipts": [],
                    "active": [
                        {
                            "job_id": None,
                            "state": "running",
                            "outcome": None,
                            "kind": "local",
                            "owner": "current",
                        }
                    ],
                },
            )
        with patch.object(state, "_observed_process", return_value=None):
            self.assertEqual(self.observe()["status"], "recovery_pending")
        self.assertEqual(receipt.read_bytes(), prior)

    def test_existing_parent_alias_identifies_the_same_state_but_a_linked_root_is_unknown(self):
        self.action()
        expected = self.observe()
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.host["state"] = str(alias / "state")
        self.assertEqual(self.observe(), expected)
        link = self.root / "linked-state"
        link.symlink_to(self.state, target_is_directory=True)
        self.host["state"] = str(link)
        self.assertEqual(self.observe(), {"status": "unknown", "target_receipts": [], "active": []})

    def test_local_receipt_with_wrong_directory_identity_is_unknown(self):
        receipt = self.local()
        value = json.loads(receipt.read_bytes())
        write_json(receipt, dict(value, name=f"workspace-{uuid.uuid4()}"))
        with patch.object(state, "_observed_process") as probe:
            self.assertEqual(self.observe()["status"], "unknown")
            probe.assert_not_called()

    def test_large_local_receipt_is_unknown_to_bounded_observation(self):
        receipt = self.local(context={"inventory": "x" * 1024**2})
        before = receipt.read_bytes()
        with patch.object(state, "_observed_process") as probe:
            self.assertEqual(self.observe()["status"], "unknown")
            probe.assert_not_called()
        self.assertEqual(receipt.read_bytes(), before)

    def test_missing_or_malformed_state_is_unknown(self):
        path = self.action()
        path.write_text("not JSON", encoding="utf-8")
        self.assertEqual(self.observe()["status"], "unknown")
        self.host["state"] = str(self.root / "missing")
        self.assertEqual(self.observe(), {"status": "unknown", "target_receipts": [], "active": []})

    def test_one_inventory_keeps_valid_local_and_actions_evidence_with_a_broken_job(self):
        broken = self.local()
        broken.write_text("not JSON", encoding="utf-8")
        broken.parent.rename(self.jobs / ("000-broken-" + broken.parent.name))
        self.action("action-first", state="running", outcome=None)
        self.local()
        jobs = self.jobs.stat()
        scans = 0

        def listing(operation, path="."):
            nonlocal scans
            if os.path.samestat(os.stat(path), jobs):
                scans += 1
            return operation(path)

        with (
            patch("os.listdir", side_effect=partial(listing, os.listdir)),
            patch("os.scandir", side_effect=partial(listing, os.scandir)),
            patch.object(state, "_observed_process", return_value=OWNER["identity"]) as probe,
        ):
            result = self.observe()
        summary = {"job_id": 76, "state": "running", "outcome": None}
        self.assertEqual(scans, 1)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["target_receipts"], [summary])
        self.assertEqual(
            result["active"],
            [
                summary | {"job_id": None, "kind": "local", "owner": "current"},
                summary | {"kind": "actions", "owner": "current"},
            ],
        )
        probe.assert_called_once_with(OWNER["pid"])

    def test_oversized_inventory_stops_after_the_first_extra_directory(self):
        for index in range(5):
            self.action(f"job-{index}")
        jobs = self.jobs.stat()
        scandir = os.scandir
        names = []

        def record(entries):
            for entry in entries:
                names.append(entry.name)
                yield entry

        @contextmanager
        def counted_scandir(path):
            with scandir(path) as entries:
                yield record(entries) if os.path.samestat(os.stat(path), jobs) else entries

        with (
            patch.object(state, "MAX_JOB_DIRECTORIES", 2),
            patch("os.scandir", side_effect=counted_scandir),
            patch.object(state, "_observed_process") as probe,
        ):
            self.assertEqual(
                self.observe(), {"status": "unknown", "target_receipts": [], "active": []}
            )
            probe.assert_not_called()
        self.assertEqual(len(names), 3)

    def test_mixed_local_and_actions_markers_are_unknown_without_an_owner_probe(self):
        local = self.local()
        self.action(local.parent.name, state="running", outcome=None)
        with patch.object(state, "_observed_process") as probe:
            self.assertEqual(
                self.observe(), {"status": "unknown", "target_receipts": [], "active": []}
            )
            probe.assert_not_called()

    def test_unsafe_symlink_or_hardlinked_receipt_is_not_read(self):
        path = self.action()
        external = self.root / "external.json"
        path.rename(external)
        for link in (lambda: path.symlink_to(external), lambda: os.link(external, path)):
            with self.subTest(link=link):
                link()
                result = self.observe()
                self.assertEqual(result, {"status": "unknown", "target_receipts": [], "active": []})
                path.unlink()

    def test_atomic_receipt_replacement_is_not_reported_as_stable(self):
        path = self.action()
        original = runtime_state.read_state_json

        def replace_after_read(directory, name, **options):
            result = original(directory, name, **options)
            if name == "receipt.json":
                replacement = path.with_name("next.json")
                write_json(replacement, dict(result, state="running"))
                replacement.replace(path)
            return result

        with patch.object(runtime_state, "read_state_json", side_effect=replace_after_read):
            self.assertEqual(
                self.observe(), {"status": "unknown", "target_receipts": [], "active": []}
            )

    def test_incomplete_actions_identity_never_masquerades_as_legacy_attempt(self):
        path = self.action()
        record = json.loads(path.read_bytes())
        del record["jobID"]
        write_json(path, record)
        self.assertEqual(self.observe()["status"], "unknown")


if __name__ == "__main__":
    unittest.main()
