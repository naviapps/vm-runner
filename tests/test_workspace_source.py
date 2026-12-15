import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vm_runner import workspace_source


@unittest.skipUnless(os.name == "posix", "The selected source guard uses POSIX directory FDs")
class SelectedSourceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve() / "source"
        self.root.mkdir()
        (self.root / "src").mkdir()
        self.executable = self.root / "src/main"
        self.executable.write_bytes(b"fixture")
        self.executable.chmod(0o755)
        (self.root / "current").symlink_to("src/main")
        records = {}
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for name in ("current", "src/main"):
                records[name] = workspace_source._read(descriptor, name, 1024, "sha1")
        finally:
            os.close(descriptor)
        self.selection = self.root / workspace_source.SOURCE_FILES_NAME
        self.selection.write_text(
            json.dumps({"version": 1, "files": sorted(records)}, separators=(",", ":")) + "\n"
        )
        self.arguments = {
            "commit": "a" * 40,
            "content_sha256": workspace_source._digest(records),
            "selection_sha256": hashlib.sha256(self.selection.read_bytes()).hexdigest(),
            "maximum_bytes": sum(row["bytes"] for row in records.values()),
        }
        self.env = {
            "VM_RUNNER_SOURCE_COMMIT": self.arguments["commit"],
            "VM_RUNNER_SOURCE_FINGERPRINT": self.arguments["content_sha256"],
            "VM_RUNNER_SOURCE_FILES_SHA256": self.arguments["selection_sha256"],
            "VM_RUNNER_SOURCE_FILES": str(self.selection),
        }

    def guard(self, *generated):
        with patch.dict(os.environ, self.env, clear=True):
            return workspace_source.verify_selected_source(
                self.root, generated_roots=generated, **self.arguments
            )

    def test_source_guard_rejects_missing_or_changed_provenance(self):
        original = self.env.copy()
        for key in original.keys() - {"VM_RUNNER_SOURCE_FILES"}:
            for value in (None, "different"):
                with self.subTest(key=key, value=value):
                    self.env = original.copy()
                    if value is None:
                        del self.env[key]
                    else:
                        self.env[key] = value
                    with self.assertRaisesRegex(
                        ValueError, "Workspace source environment differs: " + key
                    ):
                        self.guard()

    def test_only_the_explicit_generated_subtree_is_allowed(self):
        before = self.guard()
        (self.root / ".build").mkdir()
        (self.root / ".build/result").write_text("generated")
        with self.assertRaisesRegex(ValueError, "Unexpected source entry: .build"):
            self.guard()
        self.assertEqual(self.guard(".build"), before)
        (self.root / ".build-old").mkdir()
        with self.assertRaisesRegex(ValueError, "Unexpected source entry: .build-old"):
            self.guard(".build")

    def test_generated_root_must_be_ordinary_and_cannot_cover_source(self):
        with self.assertRaisesRegex(ValueError, "Generated roots overlap selected source"):
            self.guard("src")
        outside = self.root.parent / "outside"
        outside.mkdir()
        (self.root / ".build").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "Expected an ordinary source directory"):
            self.guard(".build")

    def test_selected_mode_change_is_still_rejected_with_generated_outputs(self):
        (self.root / ".build").mkdir()
        self.guard(".build")
        self.executable.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "Selected source digest differs"):
            self.guard(".build")

    def test_selection_is_bound_to_the_expected_digest_and_unique_sorted_names(self):
        self.selection.write_text('{"version":1,"files":["src/main","current"]}\n')
        with self.assertRaisesRegex(ValueError, "Source selection SHA-256"):
            self.guard()
        digest = hashlib.sha256(self.selection.read_bytes()).hexdigest()
        self.arguments["selection_sha256"] = self.env["VM_RUNNER_SOURCE_FILES_SHA256"] = digest
        with self.assertRaisesRegex(ValueError, "Source selection names must be sorted and unique"):
            self.guard()

    def test_selection_with_matching_digest_still_rejects_duplicate_keys(self):
        self.selection.write_text('{"version":2,"version":1,"files":["current","src/main"]}\n')
        digest = hashlib.sha256(self.selection.read_bytes()).hexdigest()
        self.arguments["selection_sha256"] = self.env["VM_RUNNER_SOURCE_FILES_SHA256"] = digest
        with self.assertRaisesRegex(ValueError, "Duplicate key in source selection"):
            self.guard()


if __name__ == "__main__":
    unittest.main()
