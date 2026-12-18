import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from tests._git_fixtures import git as fixture_git
from tests._git_fixtures import restore_pack
from tests._receipt_fixture import receipt_binary
from vm_runner.prepare_local_sources import prepare, prepare_windows
from vm_runner.sources import (
    MAXIMUM_PIN_BYTES,
    _open_verified_source_archive,
    _source_zip,
    validate_archive,
)


class PrepareLocalSourcesTests(unittest.TestCase):
    source_manifest = "deps/git.json"
    tooling_url = "https://git.example.test/team/tooling.git"

    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(
            patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())})
        )
        source = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.source_fixture = source
        cls.git(source, "init", "--template=")
        payload = source / "payload.txt"
        payload.write_text("ancestor bytes", encoding="utf-8")
        cls.git(source, "add", "payload.txt")
        cls.git(source, "commit", "-m", "Ancestor fixture")
        cls.ancestor = cls.git(source, "rev-parse", "HEAD").strip()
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
        self.pin = self.workspace / self.source_manifest
        self.pin.parent.mkdir(parents=True)
        self.output = self.root / "sources.zip"
        self.pin.write_text(json.dumps({self.tooling_url: self.revision}), encoding="utf-8")

    @staticmethod
    def git(root, *arguments):
        return fixture_git(root, *arguments, text=True)

    def arguments(self, *mappings):
        return [
            str(self.workspace),
            "--source-manifest",
            self.source_manifest,
            "--output",
            str(self.output),
            *[part for mapping in mappings for part in ("--repository", mapping)],
        ]

    def run_cli(self, *mappings, legacy=False):
        command = (
            [sys.executable, "-B", "-m", "vm_runner.prepare_local_sources"]
            if legacy
            else [receipt_binary(), "prepare-local-sources"]
        )
        return subprocess.run(
            [*command, *self.arguments(*mappings)],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def git_metadata(self):
        git = self.source / ".git"
        return {
            path.relative_to(git): path.read_bytes() for path in git.rglob("*") if path.is_file()
        }

    def before_publication(self, change):
        def open_archive(path, receipt, identity, **options):
            change(path, receipt)
            return _open_verified_source_archive(path, receipt, identity, **options)

        return patch("vm_runner.prepare_local_sources._open_verified_source_archive", open_archive)

    def test_exports_the_pinned_commit_without_reading_dirty_or_replaced_content(self):
        metadata = self.git_metadata()
        with patch.dict(os.environ, {"GIT_ALLOW_PROTOCOL": "", "GIT_CONFIG_COUNT": "5"}):
            cli = self.run_cli(f"{self.tooling_url}={self.source}")
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertEqual(cli.stdout.strip(), str(self.output))
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.git_metadata(), metadata)
        self.assertEqual(
            (self.source / "payload.txt").read_text(encoding="utf-8"), "dirty checkout"
        )
        destination = self.root / "validated.zip"
        destination.write_bytes(b"previous archive")
        with self.assertRaises(FileExistsError):
            validate_archive(
                self.output, self.workspace, destination, source_manifest=self.source_manifest
            )
        self.assertEqual(destination.read_bytes(), b"previous archive")
        destination.unlink()
        verified = validate_archive(
            self.output, self.workspace, destination, source_manifest=self.source_manifest
        )
        (source,) = verified["manifest"]
        self.assertEqual(source["url"], self.tooling_url)
        self.assertEqual(source["revision"], self.revision)
        with zipfile.ZipFile(self.output) as packed:
            self.assertEqual(packed.namelist(), ["0.pack", "manifest.json"])
            mirror = self.restore_mirror(packed, source)
        self.assertEqual(self.git(mirror, "show", "HEAD:payload.txt"), "pinned bytes")
        self.assertEqual(self.git(mirror, "rev-list", "--all"), self.revision + "\n")
        self.assertEqual(self.git(mirror, "rev-parse", "--is-shallow-repository").strip(), "true")

    def test_legacy_module_command_invokes_the_native_cli(self):
        cli = self.run_cli(f"{self.tooling_url}={self.source}", legacy=True)
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertEqual(cli.stdout.strip(), str(self.output))
        self.assertTrue(self.output.is_file())

    def test_prepare_returns_a_receipt_for_the_published_archive(self):
        repositories = {self.tooling_url: self.source}
        with patch("subprocess.run", wraps=subprocess.run) as run:
            receipt = prepare(
                self.workspace, repositories, self.output, source_manifest=self.source_manifest
            )
        self.assertEqual(
            [call.args[0][1] for call in run.call_args_list], ["--tart-extractor-protocol"]
        )
        content = self.output.read_bytes()
        with zipfile.ZipFile(self.output) as packed:
            encoded = packed.read("manifest.json")
            self.assertEqual(receipt["manifest"], json.loads(encoded))
            self.assertEqual(receipt["manifestSHA256"], hashlib.sha256(encoded).hexdigest())
            expanded_bytes = sum(member.file_size for member in packed.infolist())
        self.assertEqual(receipt["bytes"], len(content))
        self.assertEqual(receipt["sha256"], hashlib.sha256(content).hexdigest())
        limited = self.root / "limited.zip"
        with self.assertRaisesRegex(ValueError, "^Source archive exceeds size limit$"):
            prepare(
                self.workspace,
                repositories,
                limited,
                source_manifest=self.source_manifest,
                maximum_bytes=expanded_bytes,
            )
        self.assertFalse(limited.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_windows_preparation_retains_the_same_validated_archive_for_upload(self):
        repositories = {self.tooling_url: self.source}
        with prepare_windows(
            self.workspace, repositories, self.output, source_manifest=self.source_manifest
        ) as (receipt, snapshot):
            snapshot.verify()
            self.assertEqual(self.output.stat().st_ino, os.fstat(snapshot.stream.fileno()).st_ino)
            content = self.output.read_bytes()
            self.assertEqual(snapshot.stream.read(), content)
            self.assertEqual(receipt["sha256"], hashlib.sha256(content).hexdigest())
            self.assertEqual((snapshot.size, snapshot.sha256), (len(content), receipt["sha256"]))
            self.assertEqual(snapshot.manifest_sha256, receipt["manifestSHA256"])
            self.assertEqual(self.output.stat().st_nlink, 1)
            self.output.rename(self.output.with_suffix(".original"))
            self.output.write_bytes(content)
            with self.assertRaisesRegex(ValueError, "Owned Windows source archive changed"):
                snapshot.verify()
        self.assertTrue(snapshot.stream.closed)
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_import_caps_expanded_bytes_before_git_restore(self):
        with zipfile.ZipFile(self.output, "w", compression=zipfile.ZIP_DEFLATED) as packed:
            packed.writestr("0.pack", bytes(4096))
        limit = self.output.stat().st_size
        self.assertLess(limit, 4096)
        destination = self.root / "validated.zip"
        with self.assertRaisesRegex(ValueError, "Expanded source archive exceeds size limit"):
            validate_archive(
                self.output,
                self.workspace,
                destination,
                source_manifest=self.source_manifest,
                maximum_bytes=limit,
            )
        self.assertFalse(destination.exists())

    def restore_mirror(self, archive, source):
        name = source["pack"]
        payload = archive.read(name)
        self.assertEqual(source["sha256"], hashlib.sha256(payload).hexdigest())
        pack = self.root / name
        pack.write_bytes(payload)
        mirror = pack.with_suffix(".git")
        with pack.open("rb") as stream:
            stream.read(1)
            stream.seek(0)
            restore_pack(stream, mirror, source["revision"])
        return mirror

    def test_missing_pinned_commit_leaves_the_checkout_and_output_unchanged(self):
        valid = [f"https://git.example.test/engine/{i}.git" for i in range(5)]
        pins = dict.fromkeys(valid, self.revision)
        pins[self.tooling_url] = "a" * 40
        self.pin.write_text(json.dumps(pins), encoding="utf-8")
        metadata = self.git_metadata()
        cli = self.run_cli(*(f"{url}={self.source}" for url in pins))
        self.assertEqual(cli.returncode, 2)
        self.assertIn("Cannot export the pinned local commit for " + self.tooling_url, cli.stderr)
        self.assertEqual(self.git_metadata(), metadata)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_pack_refuses_missing_and_unrelated_objects_and_trailing_bytes(self):
        tree = self.git(self.source, "rev-parse", self.revision + "^{tree}").strip()
        blob = self.git(self.source, "rev-parse", self.revision + ":payload.txt").strip()
        ancestor_tree = self.git(self.source, "rev-parse", self.ancestor + "^{tree}").strip()
        ancestor_blob = self.git(self.source, "rev-parse", self.ancestor + ":payload.txt").strip()

        def pack_objects(*objects):
            return subprocess.check_output(
                ["/usr/bin/git", "-C", self.source, "pack-objects", "--stdout"],
                input=("\n".join(objects) + "\n").encode("ascii"),
                env={
                    "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_NO_REPLACE_OBJECTS": "1",
                },
                stderr=subprocess.PIPE,
                timeout=30,
            )

        verified = self.root / "verified.zip"
        snapshot = (self.revision, tree, blob)
        for payload in (
            pack_objects(self.revision, tree),
            pack_objects(*snapshot, self.ancestor, ancestor_tree, ancestor_blob),
            pack_objects(*snapshot, ancestor_tree, ancestor_blob),
            pack_objects(*snapshot) + b"trailing bytes",
        ):
            with self.subTest(payload_size=len(payload)):
                record = {
                    "repository": self.tooling_url,
                    "revision": self.revision,
                    "url": self.tooling_url,
                    "pack": "0.pack",
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }
                with zipfile.ZipFile(self.output, "w") as archive:
                    archive.writestr("manifest.json", json.dumps([record]))
                    archive.writestr(record["pack"], payload)
                with self.assertRaises(ValueError):
                    validate_archive(
                        self.output, self.workspace, verified, source_manifest=self.source_manifest
                    )
                self.assertFalse(verified.exists())
                self.assertFalse(list(self.root.glob(".source-intake-*")))

    def test_rejects_a_pending_archive_whose_members_differ_from_its_manifest(self):
        def add_member(pending, _receipt):
            with zipfile.ZipFile(pending, "a") as packed:
                packed.writestr("unlisted.pack", b"unlisted content")

        with (
            self.before_publication(add_member),
            self.assertRaisesRegex(ValueError, "Source archive changed after writing"),
        ):
            prepare(
                self.workspace,
                {self.tooling_url: self.source},
                self.output,
                source_manifest=self.source_manifest,
            )
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_import_rejects_member_mismatch_and_pack_digest_drift_before_git(self):
        payload = b"unverified pack bytes"
        entry = {
            "repository": self.tooling_url,
            "revision": self.revision,
            "url": self.tooling_url,
            "pack": "0.pack",
            "sha256": hashlib.sha256(b"other pack bytes").hexdigest(),
        }
        destination = self.root / "verified.zip"
        for members, expected_error in (
            (("0.pack", "extra.pack"), "Source archive members differ from its manifest"),
            (("other.pack",), "Source archive members differ from its manifest"),
            (("0.pack",), "Source pack checksum changed"),
        ):
            with zipfile.ZipFile(self.output, "w", zipfile.ZIP_DEFLATED) as packed:
                packed.writestr("manifest.json", json.dumps([entry]))
                for name in members:
                    packed.writestr(name, payload)
            with (
                self.subTest(members=members),
                self.assertRaisesRegex(ValueError, expected_error),
            ):
                validate_archive(
                    self.output,
                    self.workspace,
                    destination,
                    source_manifest=self.source_manifest,
                )
            self.assertFalse(destination.exists())
            self.assertFalse(list(self.root.glob(".source-intake-*")))

    def test_rejects_same_size_archive_corruption_with_or_without_rewritten_manifest(self):
        for rewrite in (False, True):

            def change_archive(pending, verified):
                original = pending.stat()
                raw = pending.read_bytes()
                with zipfile.ZipFile(pending) as packed:
                    content = packed.read("0.pack")
                changed = b"!" + content[1:]
                raw = raw.replace(content, changed, 1)
                if rewrite:
                    old = verified["manifest"][0]["sha256"].encode()
                    raw = raw.replace(old, hashlib.sha256(changed).hexdigest().encode(), 1)
                pending.write_bytes(raw)
                os.utime(pending, ns=(original.st_atime_ns, original.st_mtime_ns))

            with (
                self.subTest(rewrite=rewrite),
                self.before_publication(change_archive),
                self.assertRaisesRegex(ValueError, "Source archive changed after writing"),
            ):
                prepare(
                    self.workspace,
                    {self.tooling_url: self.source},
                    self.output,
                    source_manifest=self.source_manifest,
                )
            self.assertFalse(self.output.exists())

    def test_linked_manifest_directory_is_refused_before_export(self):
        outside = self.root / "unrelated-dependencies"
        self.pin.parent.rename(outside)
        self.pin.parent.symlink_to(outside, target_is_directory=True)
        cli = self.run_cli(f"{self.tooling_url}={self.source}")
        self.assertEqual(cli.returncode, 2)
        self.assertFalse(self.output.exists())

    def test_oversized_pin_file_is_rejected_before_git_export(self):
        with self.pin.open("r+b") as pins:
            pins.truncate(MAXIMUM_PIN_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "Source manifest exceeds size limit"):
            prepare(
                self.workspace,
                {self.tooling_url: self.source},
                self.output,
                source_manifest=self.source_manifest,
            )
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_companion_preserves_pin_document_encodings_and_canonical_identity(self):
        url = "https://github.com/Test/Tooling.git"
        document = json.dumps({url: self.revision})
        for encoding in (
            "utf-8",
            "utf-8-sig",
            "utf-16",
            "utf-16-be",
            "utf-16-le",
            "utf-32",
            "utf-32-be",
            "utf-32-le",
        ):
            with self.subTest(encoding=encoding):
                self.pin.write_bytes(document.encode(encoding))
                receipt = prepare(
                    self.workspace,
                    {url: self.source},
                    self.root / f"{encoding}.zip",
                    source_manifest=self.source_manifest,
                )
                self.assertEqual(
                    [
                        (item["url"], item["repository"], item["revision"])
                        for item in receipt["manifest"]
                    ],
                    [(url, "Test/Tooling", self.revision)],
                )
                verified = validate_archive(
                    self.root / f"{encoding}.zip",
                    self.workspace,
                    self.root / f"{encoding}.verified.zip",
                    source_manifest=self.source_manifest,
                )
                self.assertEqual(verified, receipt)

    def test_companion_rejects_escaped_duplicate_pins_before_publishing(self):
        self.pin.write_text(
            f'{{"{self.tooling_url}":"{self.revision}",'
            f'"\\u0068{self.tooling_url[1:]}":"{self.revision}"}}'
        )
        with self.assertRaisesRegex(ValueError, "Duplicate URL in source manifest"):
            prepare(
                self.workspace,
                {self.tooling_url: self.source},
                self.output,
                source_manifest=self.source_manifest,
            )
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_exports_local_repositories_across_batches_in_url_order(self):
        other_source = self.root / "other checkout"
        other_source.mkdir()
        self.git(other_source, "init", "--template=")
        (other_source / "payload.txt").write_text("other source")
        self.git(other_source, "add", ".")
        self.git(other_source, "commit", "-m", "Other project's input")
        other_url = "https://forge.example.test/team/tooling.git"
        repositories = {
            self.tooling_url: self.source,
            other_url: other_source,
            **{f"https://git.example.test/team/{i}.git": self.source for i in range(3)},
        }
        locked = dict.fromkeys(repositories, self.revision)
        locked[other_url] = self.git(other_source, "rev-parse", "HEAD").strip()
        self.pin.write_text(json.dumps(locked))
        (self.workspace / "Cargo.lock").write_text("unrelated project file")
        metadata = self.git_metadata()

        cli = self.run_cli(*(f"{url}={path}" for url, path in repositories.items()))
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertEqual(cli.stdout.strip(), str(self.output))
        self.assertEqual(self.git_metadata(), metadata)
        self.assertFalse(list(self.root.glob(".local-sources-*")))
        destination = self.root / "verified.zip"
        # Batch completion and input order must preserve the same ZIP bytes.
        self.pin.write_bytes(json.dumps(dict(reversed(locked.items()))).encode("utf-16"))
        repeated = self.root / "repeated.zip"
        prepare(
            self.workspace,
            dict(reversed(repositories.items())),
            repeated,
            source_manifest=self.source_manifest,
        )
        self.assertEqual(repeated.read_bytes(), self.output.read_bytes())
        verified = validate_archive(
            self.output, self.workspace, destination, source_manifest=self.source_manifest
        )
        content = destination.read_bytes()
        self.assertEqual(content, self.output.read_bytes())
        self.assertEqual(verified["bytes"], len(content))
        self.assertEqual(verified["sha256"], hashlib.sha256(content).hexdigest())
        manifest = verified["manifest"]
        self.assertEqual([source["url"] for source in manifest], sorted(repositories))
        self.assertEqual([source["pack"] for source in manifest], [f"{i}.pack" for i in range(5)])
        self.assertEqual({source["url"]: source["revision"] for source in manifest}, locked)
        with zipfile.ZipFile(destination) as archive:
            for source in manifest:
                imported = self.restore_mirror(archive, source)
                self.assertEqual(
                    self.git(imported, "rev-parse", "HEAD").strip(), source["revision"]
                )

    def test_companion_change_after_writing_leaves_no_output(self):
        launcher = self.root / "vm-runner-receipt"
        command = f'#!/bin/sh\nexec {shlex.quote(str(receipt_binary()))} "$@"\n'
        launcher.write_text(command + "# A\n")
        launcher.chmod(0o700)

        def change_companion(_pending, _receipt):
            launcher.write_text(command + "# B\n")

        with (
            patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(launcher)}),
            self.before_publication(change_companion),
            self.assertRaisesRegex(
                ValueError, "VM Runner archive executable changed after preflight"
            ),
        ):
            prepare(
                self.workspace,
                {self.tooling_url: self.source},
                self.output,
                source_manifest=self.source_manifest,
            )
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_companion_replacement_after_approval_does_not_invalidate_publication(self):
        launcher = self.root / "vm-runner-receipt"
        command = f'#!/bin/sh\nexec {shlex.quote(str(receipt_binary()))} "$@"\n'
        launcher.write_text(command)
        launcher.chmod(0o700)

        @contextmanager
        def replace_after_approval(*arguments, **options):
            with _source_zip(*arguments, **options) as transport:
                yield transport
                launcher.write_text(command + "# Replaced after approval\n")

        with (
            patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(launcher)}),
            patch("vm_runner.prepare_local_sources._source_zip", replace_after_approval),
        ):
            receipt = prepare(
                self.workspace,
                {self.tooling_url: self.source},
                self.output,
                source_manifest=self.source_manifest,
            )
        self.assertEqual(receipt["sha256"], hashlib.sha256(self.output.read_bytes()).hexdigest())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_manifest_drift_leaves_no_output(self):
        def change_manifest(_pending, _receipt):
            original = self.pin.stat()
            self.pin.write_text(json.dumps({self.tooling_url: self.ancestor}))
            os.utime(self.pin, ns=(original.st_atime_ns, original.st_mtime_ns))

        with (
            self.before_publication(change_manifest),
            self.assertRaisesRegex(ValueError, "Workspace pins changed"),
        ):
            prepare(
                self.workspace,
                {self.tooling_url: self.source},
                self.output,
                source_manifest=self.source_manifest,
            )
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_manifest_parent_cannot_be_replaced_with_a_link_to_the_same_pins(self):
        def link_pins(_pending, _receipt):
            real_directory = self.pin.parent.with_name("original")
            self.pin.parent.rename(real_directory)
            self.pin.parent.symlink_to(real_directory, target_is_directory=True)

        with (
            self.before_publication(link_pins),
            self.assertRaisesRegex(ValueError, "Workspace pins changed"),
        ):
            prepare(
                self.workspace,
                {self.tooling_url: self.source},
                self.output,
                source_manifest=self.source_manifest,
            )
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_published_pack_keeps_its_fixed_commit_when_dependency_head_moves(self):
        previous_head = self.git(self.source, "rev-parse", "HEAD")

        def advance_head(_pending, _receipt):
            self.git(self.source, "commit", "--allow-empty", "-qm", "Advance dependency HEAD")

        with self.before_publication(advance_head):
            receipt = prepare(
                self.workspace,
                {self.tooling_url: self.source},
                self.output,
                source_manifest=self.source_manifest,
            )
        self.assertNotEqual(self.git(self.source, "rev-parse", "HEAD"), previous_head)
        with zipfile.ZipFile(self.output) as packed:
            (source,) = receipt["manifest"]
            mirror = self.restore_mirror(packed, source)
        self.assertEqual(self.git(mirror, "rev-list", "--all"), self.revision + "\n")
        self.assertEqual(self.git(mirror, "show", "HEAD:payload.txt"), "pinned bytes")

    def test_does_not_replace_an_output_created_before_publication(self):
        def create_output(_pending, _receipt):
            self.output.write_bytes(b"previous archive")

        with (
            self.before_publication(create_output),
            self.assertRaisesRegex(ValueError, "Source archive output already exists"),
        ):
            prepare(
                self.workspace,
                {self.tooling_url: self.source},
                self.output,
                source_manifest=self.source_manifest,
            )
        self.assertEqual(self.output.read_bytes(), b"previous archive")
        self.assertFalse(list(self.root.glob(".local-sources-*")))

    def test_requires_explicit_pinned_mappings_and_never_replaces_existing_output(self):
        mapping = f"{self.tooling_url}={self.source}"
        swift_url = "https://forge.example.test/test/swift.git"
        self.pin.write_text(json.dumps({swift_url: self.revision, self.tooling_url: self.revision}))
        for mappings, error in (
            ((f"{swift_url}={self.source}",), "match the source manifest exactly"),
            (
                (mapping, f"https://forge.example.test/test/extra.git={self.source}"),
                "match the source manifest exactly",
            ),
            ((mapping, mapping), "Supply each local source once"),
        ):
            with self.subTest(error=error):
                cli = self.run_cli(*mappings)
                self.assertEqual(cli.returncode, 2)
                self.assertIn(error, cli.stderr)
                self.assertFalse(self.output.exists())

        self.output.write_bytes(b"previous archive")
        cli = self.run_cli(mapping)
        self.assertEqual(cli.returncode, 2)
        self.assertIn("output already exists", cli.stderr)
        self.assertEqual(self.output.read_bytes(), b"previous archive")

        self.output.unlink()
        self.output.symlink_to("absent")
        cli = self.run_cli(mapping)
        self.assertEqual(cli.returncode, 2)
        self.assertIn("output already exists", cli.stderr)
        self.assertEqual(os.readlink(self.output), "absent")

    def test_rejects_outputs_in_checkouts_before_creating_any_staging(self):
        alias = self.root / "checkout alias"
        alias.symlink_to(self.source, target_is_directory=True)
        for directory in (self.workspace, self.source, alias):
            self.output = directory / "untracked-sources.zip"
            with self.subTest(directory=directory):
                previous = list(directory.iterdir())
                cli = self.run_cli(f"{self.tooling_url}={self.source}")
                self.assertEqual(cli.returncode, 2)
                self.assertIn("output must be outside the workspace and dependencies", cli.stderr)
                self.assertCountEqual(directory.iterdir(), previous)


if __name__ == "__main__":
    unittest.main()
