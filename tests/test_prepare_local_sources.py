import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from tests._git_fixtures import git as fixture_git
from vm_runner.prepare_local_sources import _pack, main
from vm_runner.sources import SOURCE_REF, _offline_git, validate_archive


class PrepareLocalSourcesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.source_fixture = source
        cls.git(source, "init", "--template=")
        payload = source / "payload.txt"
        payload.write_text("pinned bytes", encoding="utf-8")
        cls.git(source, "add", "payload.txt")
        cls.git(source, "commit", "-m", "Pinned fixture")
        cls.revision = cls.git(source, "rev-parse", "HEAD").strip()
        payload.write_text("newer commit", encoding="utf-8")
        cls.git(source, "commit", "-am", "Unpinned fixture")
        payload.write_text("dirty checkout", encoding="utf-8")
        cls.git(source, "config", "remote.origin.url", "https://example.invalid/source.git")
        cls.git(source, "replace", cls.revision, "HEAD")

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = self.root / "local dependency=checkout"
        shutil.copytree(self.source_fixture, self.source)
        self.workspace = self.root / "consumer"
        (self.workspace / "tools").mkdir(parents=True)
        self.pin = self.workspace / "tools/tooling-sources.json"
        self.output = self.root / "sources.zip"
        self.pin.write_text(json.dumps({"test/tooling": self.revision}), encoding="utf-8")

    @staticmethod
    def git(root, *arguments):
        return fixture_git(root, *arguments, text=True)

    def arguments(self, *mappings):
        return [
            str(self.workspace),
            "--output",
            str(self.output),
            *[part for mapping in mappings for part in ("--repository", mapping)],
        ]

    def git_metadata(self):
        git = self.source / ".git"
        return {
            path.relative_to(git): path.read_bytes() for path in git.rglob("*") if path.is_file()
        }

    def test_only_bundle_git_admits_local_file_transport(self):
        options = ("-c", "protocol.file.allow=always", "-C", self.source)
        command = dict(path="/usr/bin:/bin", timeout=30, error="Git operation refused")
        with patch.dict(os.environ, {"GIT_ALLOW_PROTOCOL": "file"}):
            metadata = _offline_git(*options, metadata_only=True, **command)
            self.assertTrue(metadata("ls-files", "-z").endswith(b"\0"))
            with self.assertRaisesRegex(ValueError, "Git operation refused"):
                metadata("ls-remote", self.source.as_uri(), "HEAD")
        bundle = _offline_git(*options, **command)
        self.assertTrue(bundle("ls-remote", self.source.as_uri(), "HEAD").endswith("\tHEAD"))

    def test_exports_the_pinned_commit_without_reading_dirty_or_replaced_content(self):
        metadata = self.git_metadata()
        stdout = io.StringIO()
        with (
            contextlib.redirect_stdout(stdout),
            patch.dict(os.environ, {"GIT_ALLOW_PROTOCOL": "", "GIT_CONFIG_COUNT": "5"}),
        ):
            main(self.arguments(f"test/tooling={self.source}"))
        self.assertEqual(stdout.getvalue().strip(), str(self.output))
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.git_metadata(), metadata)
        self.assertEqual(
            (self.source / "payload.txt").read_text(encoding="utf-8"), "dirty checkout"
        )
        destination = self.root / "validated.zip"
        destination.write_bytes(b"previous archive")
        with self.assertRaises(FileExistsError):
            validate_archive(self.output, self.workspace, destination)
        self.assertEqual(destination.read_bytes(), b"previous archive")
        destination.unlink()
        verified = validate_archive(self.output, self.workspace, destination)
        (source,) = verified["manifest"]
        self.assertEqual(source["repository"], "test/tooling")
        self.assertEqual(source["revision"], self.revision)
        bundle = self.root / "tooling.bundle"
        with zipfile.ZipFile(self.output) as packed:
            bundle.write_bytes(packed.read(source["bundle"]))
        self.assertEqual(source["sha256"], hashlib.sha256(bundle.read_bytes()).hexdigest())
        imported = self.root / "imported"
        self.git(self.root, "clone", "--no-checkout", bundle, imported)
        self.assertEqual(self.git(imported, "show", "HEAD:payload.txt"), "pinned bytes")

    def test_missing_pinned_commit_leaves_the_checkout_and_output_unchanged(self):
        self.pin.write_text(json.dumps({"test/tooling": "a" * 40}), encoding="utf-8")
        metadata = self.git_metadata()
        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
            main(self.arguments(f"test/tooling={self.source}"))
        self.assertIn("Cannot export the pinned local commit for test/tooling", stderr.getvalue())
        self.assertEqual(self.git_metadata(), metadata)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_offline_source_fetch_rejects_a_bundle_with_missing_prerequisites(self):
        revision = self.git(self.source, "rev-parse", "HEAD").strip()
        self.pin.write_text(json.dumps({"test/tooling": revision}), encoding="utf-8")
        bundle = self.root / "partial.bundle"
        self.git(self.source, "bundle", "create", bundle, self.revision + "..HEAD")
        data = bundle.read_bytes()
        record = {
            "repository": "test/tooling",
            "revision": revision,
            "url": "https://github.com/test/tooling.git",
            "bundle": "0.bundle",
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        with zipfile.ZipFile(self.output, "w") as archive:
            archive.writestr("manifest.json", json.dumps([record]))
            archive.writestr(record["bundle"], data)
        verified = self.root / "verified.zip"
        with self.assertRaisesRegex(ValueError, "Offline source bundle verification failed"):
            validate_archive(self.output, self.workspace, verified)
        self.assertFalse(verified.exists())
        self.assertFalse(list(self.root.glob(".source-intake-*")))

    def test_rejects_a_pending_archive_whose_members_differ_from_its_manifest(self):
        def add_member(expected, repositories, pending):
            _pack(expected, repositories, pending)
            with zipfile.ZipFile(pending, "a") as packed:
                packed.writestr("unlisted.bundle", b"unlisted content")

        with (
            patch("vm_runner.prepare_local_sources._pack", side_effect=add_member),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
            self.assertRaises(SystemExit),
        ):
            main(self.arguments(f"test/tooling={self.source}"))
        self.assertIn("Source archive members differ from its manifest", stderr.getvalue())
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def cargo_lock(self, repositories):
        (self.workspace / "Cargo.lock").write_text(
            "version = 4\n"
            + "".join(
                f'\n[[package]]\nname = "{name.partition("/")[2]}"\nversion = "0.1.0"\n'
                f'source = "git+https://github.com/{name}.git?rev={revision}#{revision}"\n'
                for name, revision in repositories.items()
            ),
            encoding="utf-8",
        )

    def test_regular_tools_file_needs_no_pin_directory_and_links_are_still_refused(self):
        tools = self.workspace / "tools"
        outside = self.root / "unrelated-tools"
        tools.rename(outside)
        tools.symlink_to(outside, target_is_directory=True)
        self.cargo_lock({"test/dependency": self.revision})
        arguments = self.arguments(f"test/dependency={self.source}")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as rejected:
            main(arguments)
        self.assertEqual(rejected.exception.code, 2)
        self.assertFalse(self.output.exists())

        tools.unlink()
        tools.write_bytes(b"unrelated build tool")
        with contextlib.redirect_stdout(io.StringIO()):
            main(arguments)
        verified = validate_archive(self.output, self.workspace, self.root / "validated.zip")
        (source,) = verified["manifest"]
        self.assertEqual(
            (source["repository"], source["revision"]), ("test/dependency", self.revision)
        )
        self.assertEqual(tools.read_bytes(), b"unrelated build tool")

    def test_cargo_only_exports_every_locked_local_commit_with_exact_receipts(self):
        locked = {
            "test/first-sdk": self.revision,
            "test/second-sdk": self.git(self.source, "rev-parse", "HEAD").strip(),
        }
        self.cargo_lock(locked)
        (self.workspace / "tools/swift-packages.json").write_text("unrelated pin policy")
        metadata = self.git_metadata()
        with (
            contextlib.redirect_stdout(io.StringIO()) as stdout,
            patch("vm_runner.prepare_local_sources.bundle") as remote_bundle,
        ):
            main(
                [
                    *self.arguments(*(f"{name}={self.source}" for name in locked)),
                    "--cargo-only",
                ]
            )
        self.assertEqual(stdout.getvalue().strip(), str(self.output))
        remote_bundle.assert_not_called()
        self.assertEqual(self.git_metadata(), metadata)
        cargo_only = self.root / "cargo-only"
        cargo_only.mkdir()
        (cargo_only / "Cargo.lock").write_bytes((self.workspace / "Cargo.lock").read_bytes())
        scratch_counts = []
        run = subprocess.run

        def observe_import(command, **kwargs):
            result = run(command, **kwargs)
            if command[-1] == "HEAD" and command[-2].endswith(".bundle"):
                staging = Path(command[-2]).parent.parent
                scratch_counts.append(
                    (len(list(staging.rglob("*.bundle"))), len(list(staging.rglob("*.git"))))
                )
            return result

        with patch("vm_runner.sources.subprocess.run", side_effect=observe_import):
            verified = validate_archive(self.output, cargo_only, self.root / "verified.zip")
        self.assertEqual(scratch_counts, [(1, 1), (1, 1)])
        manifest = verified["manifest"]
        self.assertEqual({source["repository"]: source["revision"] for source in manifest}, locked)
        with zipfile.ZipFile(self.output) as archive:
            for source in manifest:
                name = source["bundle"]
                payload = archive.read(name)
                self.assertEqual(source["sha256"], hashlib.sha256(payload).hexdigest())
                bundle = self.root / name
                bundle.write_bytes(payload)
                imported = self.root / Path(name).stem
                self.git(self.root, "clone", "--no-checkout", bundle, imported)
                self.assertEqual(
                    self.git(imported, "rev-parse", "HEAD").strip(), source["revision"]
                )

    def test_cargo_only_rejects_missing_pins_and_unrelated_mappings_before_export(self):
        mapping = f"test/first-sdk={self.source}"
        for locked, mappings, error in (
            ({}, (mapping,), "Cargo.lock must identify"),
            (
                {"test/first-sdk": self.revision, "test/second-sdk": self.revision},
                (mapping,),
                "include every captured Cargo Git pin",
            ),
            (
                {"test/first-sdk": self.revision},
                (mapping, f"test/tooling={self.source}"),
                "match a captured pin",
            ),
        ):
            self.cargo_lock(locked)
            with (
                self.subTest(error=error),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
                patch("vm_runner.prepare_local_sources._pack") as pack,
                self.assertRaises(SystemExit),
            ):
                main([*self.arguments(*mappings), "--cargo-only"])
            self.assertIn(error, stderr.getvalue())
            pack.assert_not_called()
            self.assertFalse(self.output.exists())

    def test_fetch_reads_exact_workspace_pins_without_local_mappings(self):
        (self.workspace / "tools/swift-packages.json").write_text(
            json.dumps({"test/swift": self.revision}), encoding="utf-8"
        )
        fetches = []
        popen = subprocess.Popen

        def transport(arguments, **kwargs):
            if "fetch" in arguments and arguments[-2].startswith("https://github.com/"):
                fetches.append(tuple(arguments[-2:]))
                arguments = [*arguments[:-2], str(self.source), arguments[-1]]
            return popen(arguments, **kwargs)

        metadata = self.git_metadata()
        with (
            contextlib.redirect_stdout(io.StringIO()),
            patch("vm_runner.sources.subprocess.Popen", side_effect=transport),
        ):
            main(self.arguments() + ["--fetch"])
        self.assertEqual(
            fetches,
            [
                ("https://github.com/test/swift.git", f"{self.revision}:{SOURCE_REF}"),
                ("https://github.com/test/tooling.git", f"{self.revision}:{SOURCE_REF}"),
            ],
        )
        result = validate_archive(self.output, self.workspace, self.root / "validated.zip")
        self.assertEqual(
            [source["repository"] for source in result["manifest"]],
            ["test/swift", "test/tooling"],
        )
        self.assertEqual(self.git_metadata(), metadata)

    def test_fetch_failure_leaves_no_archive_and_does_not_expose_transport_output(self):
        with (
            patch(
                "vm_runner.prepare_local_sources.bundle",
                side_effect=RuntimeError("private transport detail"),
            ),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
            self.assertRaises(SystemExit),
        ):
            main(self.arguments() + ["--fetch"])
        self.assertIn("Cannot fetch the pinned commit for test/tooling", stderr.getvalue())
        self.assertNotIn("private transport detail", stderr.getvalue())
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_requires_explicit_pinned_mappings_and_never_replaces_existing_output(self):
        mapping = f"test/tooling={self.source}"
        swift = self.workspace / "tools/swift-packages.json"
        swift.write_text(json.dumps({"test/swift": self.revision}), encoding="utf-8")
        for mappings, error in (
            ((f"test/swift={self.source}",), "include every captured tooling pin"),
            ((mapping, f"test/extra={self.source}"), "match a captured pin"),
            ((mapping, mapping), "Supply each local source once"),
        ):
            with (
                self.subTest(error=error),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
                self.assertRaises(SystemExit),
            ):
                main(self.arguments(*mappings))
            self.assertIn(error, stderr.getvalue())
            self.assertFalse(self.output.exists())

        self.output.write_bytes(b"previous archive")
        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
            main(self.arguments(mapping))
        self.assertIn("output already exists", stderr.getvalue())
        self.assertEqual(self.output.read_bytes(), b"previous archive")

    def test_rejects_outputs_in_checkouts_before_creating_any_staging(self):
        for directory in (self.workspace, self.source):
            self.output = directory / "untracked-sources.zip"
            with (
                self.subTest(directory=directory),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
                patch("vm_runner.prepare_local_sources.staged_output") as staging,
                self.assertRaises(SystemExit),
            ):
                main(self.arguments(f"test/tooling={self.source}"))
            self.assertIn(
                "output must be outside the workspace and dependencies", stderr.getvalue()
            )
            staging.assert_not_called()
            self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
