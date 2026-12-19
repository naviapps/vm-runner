import json
import math
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

from tests._receipt_fixture import receipt_binary
from vm_runner import state as job_state
from vm_runner.state import unfinished_action_receipts, unfinished_local_receipts, write_json


class ActionInventoryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(receipt_binary())))
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def receipt(self, root, index, **values):
        name = f"vm-runner-00000000-0000-4000-8000-{index:012x}"
        directory = root / "jobs" / name
        directory.mkdir(mode=0o700, parents=True)
        path = directory / "receipt.json"
        receipt = {
            "schema": 1,
            "name": name,
            "state": "running",
            "owner": {"pid": 7, "identity": "fixture"},
        }
        write_json(path, receipt | values)
        return path

    def test_fresh_state_has_no_jobs(self):
        self.assertEqual(list(unfinished_action_receipts(self.root)), [])
        self.assertFalse((self.root / "jobs").exists())

    def test_final_state_component_must_be_a_directory(self):
        state = self.root / "state"
        state.mkdir(mode=0o700)
        alias = self.root / "state-alias"
        alias.symlink_to(state, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "ordinary local host state directory"):
            unfinished_action_receipts(alias)

    def test_large_receipts_are_recoverable_in_job_order(self):
        last = self.receipt(self.root, 3)
        self.receipt(self.root, 2, state="finished")
        errors = ["operation failed " * 128] * 512
        first = self.receipt(self.root, 1, state="cleanup-required", cleanupErrors=errors)
        (self.root / "jobs" / ".DS_Store").write_bytes(b"metadata")
        self.assertGreater(first.stat().st_size, 1024 * 1024)
        with patch.object(
            job_state, "_decode_job_receipt", wraps=job_state._decode_job_receipt
        ) as decode:
            rows = unfinished_action_receipts(self.root)
        self.assertEqual([path for path, _ in rows], [first, last])
        self.assertEqual(rows[0][1]["cleanupErrors"], errors)
        self.assertEqual(
            decode.call_args_list,
            [call(path, path.read_bytes()) for path in (first, last)],
        )

    def test_utf16_finished_receipt_keeps_python_json_compatibility(self):
        path = self.receipt(self.root, 1, state="finished")
        data = path.read_text(encoding="utf-8").encode("utf-16")
        path.write_bytes(data)
        with patch.object(
            job_state, "_decode_job_receipt", wraps=job_state._decode_job_receipt
        ) as decode:
            self.assertEqual(unfinished_action_receipts(self.root), [])
        decode.assert_called_once_with(path, data)

    def test_local_identity_validation_keeps_opaque_legacy_receipt_fields(self):
        lease = "00000000-0000-4000-8000-000000000001"
        name = "workspace-" + lease
        directory = self.root / "jobs" / name
        directory.mkdir(mode=0o700, parents=True)
        path = directory / job_state.ACTIVE_LOCAL_RECEIPT
        host = {"state": str(self.root), "tart_home": "/fixture/tart-home", "tart": "/fixture/tart"}
        data = json.dumps(
            {
                "schema": 1,
                "name": name,
                "lease": lease,
                "backend": "tart",
                "host": host,
                "vmName": name,
                "vmProfile": {"provider": "tart", "legacyValue": float("nan")},
                "owner": {"pid": 7, "identity": "fixture", "legacyValue": float("nan")},
                "state": "running",
                "context": {"integer": 2**128, "legacyValue": float("nan")},
            }
        ).encode("utf-16")
        path.write_bytes(data)
        path.chmod(0o600)

        [(found, receipt)] = unfinished_local_receipts(host)
        self.assertEqual(found, path)
        self.assertEqual(receipt["context"]["integer"], 2**128)
        self.assertTrue(math.isnan(receipt["context"]["legacyValue"]))
        self.assertTrue(math.isnan(receipt["vmProfile"]["legacyValue"]))
        self.assertTrue(math.isnan(receipt["owner"]["legacyValue"]))
        self.assertEqual(path.read_bytes(), data)

    def test_invalid_later_job_prevents_any_partial_recovery(self):
        for kind in ("symlink", "hardlink", "linked-job", "corrupt", "wrong-name"):
            with self.subTest(kind=kind):
                state = self.root / kind
                state.mkdir(mode=0o700)
                first = self.receipt(state, 1)
                original = first.read_bytes()
                later = self.receipt(state, 2)
                external = self.root / (kind + "-external")
                if kind == "linked-job":
                    later.parent.rename(external)
                    later.parent.symlink_to(external, target_is_directory=True)
                elif kind in ("symlink", "hardlink"):
                    later.rename(external)
                    if kind == "symlink":
                        later.symlink_to(external)
                    else:
                        os.link(external, later)
                elif kind == "corrupt":
                    later.write_text(
                        json.dumps({"name": later.parent.name, "state": "finished"})[:-1] + ","
                    )
                else:
                    write_json(
                        later,
                        json.loads(later.read_bytes())
                        | {"name": first.parent.name, "state": "finished"},
                    )

                with self.assertRaises((OSError, ValueError, RuntimeError)):
                    for path, receipt in unfinished_action_receipts(state):
                        write_json(path, receipt | {"state": "finished"})
                self.assertEqual(first.read_bytes(), original)
