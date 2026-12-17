import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests._receipt_fixture import receipt_binary
from vm_runner.workspace_source import SOURCE_FILES_NAME

ROOT = Path(__file__).resolve().parents[1]


class MinimalProjectTests(unittest.TestCase):
    def test_independent_project_runs_without_controller_imports_or_private_dependencies(self):
        project = ROOT / "examples/minimal/source"
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "sample.json"
            subprocess.run(
                [sys.executable, "-I", "-B", "check.py", "--result", str(result)],
                cwd=project,
                check=True,
                stdout=subprocess.PIPE,
            )
            report = json.loads(result.read_text())
            self.assertEqual(report["result"], "passed")
            self.assertEqual(report["cases"], 3)
            self.assertEqual(len(report["sourceSha256"]), 64)


class QualityInputTests(unittest.TestCase):
    def run_checker(self, root, manifest):
        tools = root / "tools"
        tools.mkdir()
        shutil.copyfile(ROOT / "tools/quality.py", tools / "quality.py")
        (root / "vm_runner").symlink_to(ROOT / "vm_runner", target_is_directory=True)
        digest = (
            "0" * 64 if manifest.is_fifo() else hashlib.sha256(manifest.read_bytes()).hexdigest()
        )
        environment = os.environ | {
            "VM_RUNNER_RECEIPT_BIN": str(receipt_binary()),
            "VM_RUNNER_SOURCE_FILES": str(manifest),
            "VM_RUNNER_SOURCE_FILES_SHA256": digest,
        }
        return subprocess.run(
            [sys.executable, "-E", "-s", "-B", "-m", "tools.quality", "format"],
            cwd=root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=5,
        )

    def test_format_rejects_a_linked_source_parent_without_rewriting_the_target(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            root = work / "source"
            root.mkdir()
            outside = work / "outside"
            outside.mkdir()
            target = outside / "check.py"
            original = "answer= 42\n"
            target.write_text(original)
            (root / "linked").symlink_to(outside, target_is_directory=True)
            manifest = root / SOURCE_FILES_NAME
            manifest.write_text(json.dumps({"version": 1, "files": ["linked/check.py"]}))
            result = self.run_checker(root, manifest)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("regular files", result.stderr)
            self.assertEqual(target.read_text(), original)

    def test_format_requires_an_integer_selection_version(self):
        for version in (True, 1.0):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = root / "check.py"
                original = "answer= 42\n"
                target.write_text(original)
                manifest = root / SOURCE_FILES_NAME
                manifest.write_text(json.dumps({"version": version, "files": [target.name]}))
                result = self.run_checker(root, manifest)
                self.assertEqual(result.returncode, 1)
                self.assertIn("Invalid source selection manifest", result.stderr)
                self.assertEqual(target.read_text(), original)

    def test_nonregular_selection_is_rejected_before_a_blocking_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / SOURCE_FILES_NAME
            os.mkfifo(manifest)
            result = self.run_checker(root, manifest)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Source selection must be an ordinary file", result.stderr)


if __name__ == "__main__":
    unittest.main()
