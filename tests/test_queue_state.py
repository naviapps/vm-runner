import hashlib
import json
import os
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from tools import _queue_state as state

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
        directory.mkdir(mode=0o700)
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
        directory = self.root / name
        directory.mkdir(mode=0o700)
        path = directory / "lease.json"
        tart = changes.get("backend") == "tart"
        record = {
            "schema": 1,
            "name": name,
            "lease": lease,
            "backend": "parallels",
            "host": self.host,
            "owner": OWNER,
            "state": "running",
            "receiptPath": str(path),
            "vmProfile": {"provider": "tart"}
            if tart
            else {"provider": "parallels", "vm_name": "private VM name"},
            "vmName": name if tart else "private VM name",
        } | changes
        write_json(path, record)
        info = directory.stat()
        pointer = self.state / "local-job.json"
        write_json(
            pointer,
            {key: record[key] for key in ("schema", "name", "lease", "backend", "host", "owner")}
            | {
                "state": "registered",
                "path": str(path),
                "directoryIdentity": {"device": info.st_dev, "inode": info.st_ino},
            },
        )
        return pointer, path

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

    def test_registered_local_receipt_is_observed_without_altering_its_pointer(self):
        pointer, receipt = self.local(error="private detail")
        prior = (pointer.read_bytes(), receipt.read_bytes())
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
        self.assertEqual((pointer.read_bytes(), receipt.read_bytes()), prior)

    def test_local_pointer_with_wrong_directory_identity_is_unknown(self):
        pointer, _ = self.local()
        value = json.loads(pointer.read_bytes())
        value["directoryIdentity"]["inode"] += 1
        write_json(pointer, value)
        with patch.object(state, "_observed_process") as probe:
            self.assertEqual(self.observe()["status"], "unknown")
            probe.assert_not_called()

    def test_large_local_receipt_is_unknown_to_bounded_observation(self):
        pointer, receipt = self.local(context={"inventory": "x" * 1024**2})
        before = (pointer.read_bytes(), receipt.read_bytes())
        with patch.object(state, "_observed_process") as probe:
            self.assertEqual(self.observe()["status"], "unknown")
            probe.assert_not_called()
        self.assertEqual((pointer.read_bytes(), receipt.read_bytes()), before)

    def test_missing_or_malformed_state_is_unknown(self):
        path = self.action()
        path.write_text("not JSON", encoding="utf-8")
        self.assertEqual(self.observe()["status"], "unknown")
        self.host["state"] = str(self.root / "missing")
        self.assertEqual(self.observe(), {"status": "unknown", "target_receipts": [], "active": []})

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
        original = state.read_state_json

        def replace_after_read(directory, name, **options):
            result = original(directory, name, **options)
            if name == "receipt.json":
                replacement = path.with_name("next.json")
                write_json(replacement, dict(result, state="running"))
                replacement.replace(path)
            return result

        with patch.object(state, "read_state_json", side_effect=replace_after_read):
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
