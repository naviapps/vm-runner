import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

from tests._receipt_fixture import receipt_binary
from vm_runner import state as job_state
from vm_runner.state import unfinished_action_receipts, write_json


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
            [call(path, path.read_bytes(), diagnostic=False) for path in (first, last)],
        )

    def test_utf16_finished_receipt_keeps_python_json_compatibility(self):
        path = self.receipt(self.root, 1, state="finished")
        data = path.read_text(encoding="utf-8").encode("utf-16")
        path.write_bytes(data)
        with patch.object(
            job_state, "_decode_job_receipt", wraps=job_state._decode_job_receipt
        ) as decode:
            self.assertEqual(unfinished_action_receipts(self.root), [])
        decode.assert_called_once_with(path, data, diagnostic=False)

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
