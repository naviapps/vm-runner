import argparse
import base64
import copy
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
import uuid
import zipfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tests._git_fixtures import export_pack
from tests._git_fixtures import git as fixture_git
from tests._receipt_fixture import receipt_binary
from vm_runner import local, workspace, workspace_snapshot
from vm_runner.state import ACTIVE_LOCAL_RECEIPT, Lease, LeaseBusy


class WorkspaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(
            patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())})
        )
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        source = root / "repository"
        source.mkdir()
        cls.source_fixture = source
        fixture_git(source, "init", "-q", "--template=")
        (source / ".gitignore").write_text("ignored/\n.env\n")
        (source / "tracked.txt").write_bytes(b"committed bytes\n")
        (source / "script.py").write_text("raise AssertionError('must never run on host')\n")
        (source / "removed.txt").write_text("removed after commit")
        fixture_git(source, "add", ".")
        fixture_git(source, "commit", "-qm", "fixture")
        cls.commit = fixture_git(source, "rev-parse", "HEAD").decode().strip()
        pack = root / "tooling.pack"
        export_pack(source, pack, cls.commit)
        cls.source_pack = pack.read_bytes()

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = self.root / "repository"
        shutil.copytree(self.source_fixture, self.source)
        self.results = self.root / "results"
        self.config = {
            "host": {
                "state": str(self.root / "state"),
                "tart_home": str(self.root / "tart"),
                "tart": "/fixture/tart",
                "prlctl": "/fixture/prlctl",
            },
            "profiles": {
                "macos": {
                    "provider": "tart",
                    "cpu": 2,
                    "memory": 2048,
                    "image": "ghcr.io/example/fixture@sha256:" + "a" * 64,
                },
                "windows": {
                    "provider": "parallels",
                    "vm_name": "vm-runner-fixture",
                    "vm_id": "12345678-1234-1234-1234-123456789abc",
                    "baseline": "{87654321-4321-4321-4321-cba987654321}",
                    "home": str(self.root / "fixture.pvm"),
                    "os_build": 26300,
                    "tools_root": r"C:\Tools",
                    "python": r"C:\Tools\python\python.exe",
                    "git": r"C:\Tools\git\cmd\git.exe",
                    "work_root": r"C:\jobs",
                    "workspace_root": r"C:\w",
                },
            },
        }
        self.events, self.uploads, self.argv = [], [], []
        self.command_inputs = []
        self.payloads, self.tart_transfers, self.tart_commands = [], [], []
        self.failure = None
        self.source_installs, self.provider_factories = [], []
        self.source_setup_failure = None
        test = self

        class Provider:
            def __init__(self, host, profile, receipt, save, log, **kwargs):
                self.profile, self.receipt = profile, receipt
                self.source_bytes = bytearray()
                test.events.append("construct")

            def create(self):
                test.events.append("create")

            def start(self):
                test.events.append("start")

            def info(self):
                return {"fixture": True}

            def is_running(self):
                return True

            def cleanup(self):
                test.events.append("cleanup")

            def install_sources(self, directory, archive, digest, log, *, verified_archive=None):
                with test.assertRaises(LeaseBusy), Lease(test.config["host"]["state"]):
                    test.fail("Source installation escaped the execution lease")
                test.events.append("install-sources")
                if self.profile["provider"] == "parallels":
                    stream = verified_archive.stream
                    size, checksum = verified_archive.size, verified_archive.sha256
                    test.assertFalse(stream.writable())
                    test.assertFalse(archive.exists())
                    data = stream.read()
                    test.assertEqual(size, len(data))
                    test.assertEqual(checksum, digest)
                else:
                    test.assertIsNone(verified_archive)
                    data = archive.read_bytes()
                test.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                test.source_installs.append(
                    (directory, data, copy.deepcopy(self.receipt["gitSources"]))
                )
                test.payloads.append(archive)
                if test.source_setup_failure:
                    raise test.source_setup_failure

            def execute(self, *command, **options):
                test.tart_commands.append(command)
                if command[:3] == ("/bin/sh", "-c", local.TART_SOURCE_SETUP):
                    stream = options["stdin"]
                    test.tart_transfers.append(stream)
                    # Match the subprocess contract: consume the OS descriptor, not a Python buffer.
                    with os.fdopen(os.dup(stream.fileno()), "rb") as source:
                        test.uploads.append(source.read())
                if command[:1] == ("/usr/bin/env",):
                    test.argv.append((list(command), options))
                    test.command_inputs.append(
                        options["stdin"].read() if "stdin" in options else None
                    )
                    if test.failure:
                        raise test.failure
                return subprocess.CompletedProcess(command, 0)

            @contextmanager
            def execute_stream(self, *command, timeout, stderr):
                test.assertEqual(command[:2], ("/usr/bin/tar", "-cf"))
                with tempfile.TemporaryFile() as output:
                    with tarfile.open(fileobj=output, mode="w") as archive:
                        member = tarfile.TarInfo("artifacts/result.txt")
                        member.size = 7
                        archive.addfile(member, io.BytesIO(b"fixture"))
                    output.seek(0)
                    yield SimpleNamespace(stdout=output), lambda: timeout

            def powershell(self, script, **options):
                if script.startswith("$OutputEncoding="):
                    spec = json.loads(options["input"])
                    if spec["action"] == "chunk":
                        chunk = base64.b64decode(spec["data"], validate=True)
                        test.assertEqual(spec["offset"], len(self.source_bytes))
                        test.assertEqual(spec["sha256"], hashlib.sha256(chunk).hexdigest())
                        self.source_bytes.extend(chunk)
                    elif spec["action"] == "extract":
                        test.assertEqual(spec["bytes"], len(self.source_bytes))
                        test.assertEqual(
                            spec["sha256"], hashlib.sha256(self.source_bytes).hexdigest()
                        )
                        test.uploads.append(bytes(self.source_bytes))
                    elif spec["action"] == "execute":
                        test.argv.append((spec, options))
                        if test.failure:
                            raise test.failure
                return subprocess.CompletedProcess([], 0)

            def collect_artifacts(self, work, path, *, deadline):
                path.write_bytes(b"opaque fixture artifacts")
                return {
                    "bytes": path.stat().st_size,
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                }

        execute = local.execute_job

        def run(*args, **kwargs):
            test.provider_factories.append(kwargs.pop("provider_factory", None))
            return execute(*args, **kwargs, provider_factory=Provider)

        self.execution = self.enterContext(
            patch.object(workspace.local, "execute_job", side_effect=run)
        )
        self.enterContext(patch("vm_runner.github.GitHub", side_effect=AssertionError("No GitHub")))
        self.enterContext(patch("vm_runner.vm.TartVM.create", side_effect=AssertionError("No VM")))
        self.enterContext(
            patch("vm_runner.parallels.Parallels.create", side_effect=AssertionError("No VM"))
        )

    def git(self, *args):
        return fixture_git(self.source, *args)

    def verify(self, profile="macos", command=None, **kwargs):
        return workspace.verify_workspace(
            self.config,
            profile,
            self.source,
            command
            or (
                [r"{tools_root}\python\python.exe", "script.py"]
                if profile == "windows"
                else ["/usr/bin/python3", "script.py"]
            ),
            self.results,
            **kwargs,
        )

    def source_archive(self):
        data = self.source_pack
        item = {
            "repository": "https://forge.example.test/team/tooling.git",
            "revision": self.commit,
            "url": "https://forge.example.test/team/tooling.git",
            "pack": "0.pack",
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        (self.source / "source-pins.json").write_text(
            json.dumps({"https://forge.example.test/team/tooling.git": self.commit})
        )
        archive = self.root / "sources.zip"
        with zipfile.ZipFile(archive, "w") as packed:
            packed.writestr("manifest.json", json.dumps([item]))
            packed.writestr(item["pack"], data)
        return archive, item, data

    def test_source_provenance_is_available_without_copying_git_metadata(self):
        for dirty in (False, True):
            if dirty:
                (self.source / "tracked.txt").write_text("working edit")
            directory, receipt = self.verify(profile="windows")
            self.assertEqual(receipt["exitCode"], 0)
            source = receipt["workspace"]["source"]
            env = self.argv[-1][0]["environment"]
            self.assertEqual(env["VM_RUNNER_SOURCE_COMMIT"], self.commit)
            self.assertEqual(env["VM_RUNNER_SOURCE_FINGERPRINT"], source["contentSha256"])
            self.assertEqual(source["dirty"], dirty)
            self.assertNotIn("snapshotSha256", source)

    def test_snapshot_cli_matches_the_next_tart_capture_without_packaging(self):
        renamed = self.root / "repository with trailing space and newline \n"
        self.source.rename(renamed)
        self.source = renamed
        (self.source / "tracked.txt").write_text("working edit")
        (self.source / "new.txt").write_text("untracked source")
        (self.source / ".env").write_text("ignored fixture")
        index = self.source / ".git/index"
        original_index = index.read_bytes()
        with (
            patch("sys.stdout", io.StringIO()) as output,
            patch.object(workspace, "_payload") as payload,
        ):
            workspace_snapshot.main([str(self.source)])
            payload.assert_not_called()
        plan = json.loads(output.getvalue())
        self.execution.assert_not_called()
        self.assertFalse(self.results.exists())
        self.assertEqual(index.read_bytes(), original_index)
        self.assertTrue(plan["dirty"])

        _, receipt = self.verify(expect_snapshot_sha256=plan["snapshotSha256"])
        source = receipt["workspace"]["source"]
        self.assertEqual(
            plan,
            {
                "commit": source["commit"],
                "dirty": source["dirty"],
                "contentSha256": source["contentSha256"],
                "snapshotSha256": source["snapshotSha256"],
                "fileCount": len(source["files"]),
                "sourceBytes": source["bytes"],
                "sourceFiles": source["sourceFiles"],
            },
        )

    def test_local_git_replacements_do_not_change_the_capture(self):
        (self.source / "tracked.txt").write_text("different source")
        self.git("commit", "-qam", "replacement fixture")
        replacement = self.git("rev-parse", "HEAD").decode().strip()
        self.git("update-ref", "HEAD", self.commit)
        expected = workspace.snapshot_workspace(self.source)
        self.assertTrue(expected["dirty"])

        self.git("replace", self.commit, replacement)
        self.assertEqual(workspace.snapshot_workspace(self.source), expected)
        _, receipt = self.verify()
        source = receipt["workspace"]["source"]
        self.assertEqual(source["commit"], self.commit)
        self.assertEqual(source["contentSha256"], expected["contentSha256"])
        self.assertTrue(source["dirty"])
        self.assertTrue(source["indexDirty"])

    def test_sha256_git_capture_matches_git_for_executable_and_link(self):
        self.source = self.root / "sha256-repository"
        self.source.mkdir()
        self.git("init", "-q", "--template=", "--object-format=sha256")
        executable = self.source / "executable"
        executable.write_bytes(b"workspace bytes\n" * 5000)
        executable.chmod(0o755)
        (self.source / "alias").symlink_to(executable.name)
        self.git("add", ".")
        self.git("commit", "-qm", "SHA-256 fixture")

        snapshot = workspace.snapshot_workspace(self.source)
        _, receipt = self.verify(expect_snapshot_sha256=snapshot["snapshotSha256"])
        self.assertFalse(snapshot["dirty"])
        files = receipt["workspace"]["source"]["files"]
        for name, mode in (("executable", "100755"), ("alias", "120000")):
            self.assertEqual(files[name]["mode"], mode)
            self.assertEqual(
                files[name]["gitBlob"], self.git("rev-parse", f"HEAD:{name}").decode().strip()
            )

    def test_snapshot_digest_binds_the_commit_but_content_digest_allows_an_empty_commit(self):
        original = workspace.snapshot_workspace(self.source)
        self.git("commit", "--allow-empty", "-qm", "same source files")
        current = workspace.snapshot_workspace(self.source)
        self.assertEqual(original["contentSha256"], current["contentSha256"])
        self.assertNotEqual(original["commit"], current["commit"])
        self.assertNotEqual(original["snapshotSha256"], current["snapshotSha256"])
        with (
            patch.object(workspace, "_payload") as payload,
            self.assertRaisesRegex(ValueError, "Workspace snapshot SHA-256 differs: expected"),
        ):
            self.verify(expect_snapshot_sha256=original["snapshotSha256"])
        payload.assert_not_called()
        self.execution.assert_not_called()
        self.assertFalse(self.results.exists())

        _, receipt = self.verify(expect_content_sha256=original["contentSha256"])
        self.assertEqual(receipt["exitCode"], 0)
        self.assertEqual(
            receipt["workspace"]["source"]["snapshotSha256"], current["snapshotSha256"]
        )

    def test_snapshot_digest_binds_staging_only_changes_before_packaging(self):
        original = workspace.snapshot_workspace(self.source)
        self.assertFalse(original["dirty"])
        self.git("update-index", "--chmod=+x", "tracked.txt")
        current = workspace.snapshot_workspace(self.source)
        self.assertEqual(original["commit"], current["commit"])
        self.assertEqual(original["contentSha256"], current["contentSha256"])
        self.assertTrue(current["dirty"])
        self.assertNotEqual(original["snapshotSha256"], current["snapshotSha256"])
        with (
            patch.object(workspace, "_payload") as payload,
            self.assertRaisesRegex(ValueError, "Workspace snapshot SHA-256 differs: expected"),
        ):
            self.verify(expect_snapshot_sha256=original["snapshotSha256"])
        payload.assert_not_called()
        self.execution.assert_not_called()
        self.assertFalse(self.results.exists())

    def test_snapshot_digest_rejects_invalid_options_before_capture(self):
        snapshot = workspace.snapshot_workspace(self.source)
        with patch.object(workspace, "_capture") as capture:
            for invalid in ("a" * 63, "A" * 64):
                with (
                    self.subTest(invalid=invalid),
                    self.assertRaisesRegex(
                        ValueError, "--expect-snapshot-sha256 requires a lowercase SHA-256 digest"
                    ),
                ):
                    self.verify(expect_snapshot_sha256=invalid)
            with self.assertRaisesRegex(ValueError, "--expect-snapshot-sha256 is for Tart"):
                self.verify(profile="windows", expect_snapshot_sha256=snapshot["snapshotSha256"])
            with self.assertRaises(ValueError):
                self.verify(
                    expect_snapshot_sha256=snapshot["snapshotSha256"],
                    expect_content_sha256=snapshot["contentSha256"],
                )
        capture.assert_not_called()
        self.execution.assert_not_called()
        self.assertFalse(self.results.exists())

    def test_snapshot_digest_from_a_failed_receipt_allows_an_explicit_new_command_and_input(self):
        first_input = self.root / "first-input"
        first_input.write_bytes(b"input from the first command")
        self.failure = subprocess.CalledProcessError(7, ["first-command"])
        first_dir, first = self.verify(guest_stdin=first_input)
        self.assertEqual((first["state"], first["exitCode"]), ("finished", 1))
        previous = first_dir / "lease.json"
        original = previous.read_bytes()
        snapshot_digest = json.loads(original)["workspace"]["source"]["snapshotSha256"]
        self.failure = None
        self.execution.reset_mock()
        command = ["/usr/bin/python3", "retry.py"]
        next_input = self.root / "next-input"
        next_input.write_bytes(b"input chosen for the retry")

        _, second = self.verify(
            command=command, guest_stdin=next_input, expect_snapshot_sha256=snapshot_digest
        )

        self.execution.assert_called_once()
        self.assertEqual(second["exitCode"], 0)
        self.assertEqual(second["workspace"]["command"], command)
        self.assertEqual(second["workspace"]["source"], first["workspace"]["source"])
        self.assertNotEqual(first["workspace"]["commandInput"], second["workspace"]["commandInput"])
        self.assertEqual(self.command_inputs, [first_input.read_bytes(), next_input.read_bytes()])
        self.assertEqual(previous.read_bytes(), original)

    def test_expected_content_allows_the_same_dirty_snapshot(self):
        (self.source / "tracked.txt").write_text("working edit")
        _, first = self.verify()
        selected = first["workspace"]["source"]
        self.assertTrue(selected["dirty"])
        self.execution.reset_mock()

        _, next_receipt = self.verify(expect_content_sha256=selected["contentSha256"])

        self.execution.assert_called_once()
        self.assertEqual(next_receipt["exitCode"], 0)
        self.assertEqual(
            next_receipt["workspace"]["source"]["contentSha256"], selected["contentSha256"]
        )

    def test_provenance_fingerprint_and_changed_content_are_rejected_before_packaging(self):
        _, first = self.verify()
        selected = first["workspace"]["source"]
        self.execution.reset_mock()
        self.results = self.root / "rejected-results"
        with patch.object(workspace, "_payload") as payload:
            with self.assertRaisesRegex(ValueError, "Use workspace.source.contentSha256"):
                self.verify(expect_content_sha256=selected["fingerprint"])
            (self.source / "tracked.txt").write_text("changed after the first capture")
            with self.assertRaisesRegex(ValueError, "Workspace content SHA-256 differs"):
                self.verify(expect_content_sha256=selected["contentSha256"])
            payload.assert_not_called()
        self.execution.assert_not_called()
        self.assertFalse(self.results.exists())

    def test_source_file_manifest_matches_capture_on_both_profiles_without_changing_host(self):
        name = ".vm-runner-source-files.json"
        (self.source / "ignored").mkdir()
        (self.source / "ignored/tracked.py").write_text("tracked despite ignore\n")
        (self.source / "ignored/untracked.py").write_text("not selected\n")
        self.git("add", "--force", "ignored/tracked.py")
        (self.source / "tracked.txt").write_bytes(b"staged bytes\n")
        self.git("add", "tracked.txt")
        (self.source / "tracked.txt").write_bytes(b"working bytes\n")
        (self.source / "removed.txt").unlink()
        (self.source / "new 日本語.py").write_text("new selected source\n")
        paths = [
            ".gitignore",
            "tracked.txt",
            "script.py",
            "ignored/tracked.py",
            "ignored/untracked.py",
            "new 日本語.py",
        ]

        def host_state():
            result = {}
            for relative in paths:
                path = self.source / relative
                info = path.stat()
                result[relative] = (
                    path.read_bytes(),
                    info.st_mode,
                    info.st_uid,
                    info.st_gid,
                    info.st_mtime_ns,
                    info.st_ctime_ns,
                )
            return result

        before = host_state()
        index = (self.source / ".git/index").read_bytes()
        fingerprints = []
        for profile in ("macos", "windows"):
            with self.subTest(profile=profile):
                _, receipt = self.verify(profile=profile)
                source = receipt["workspace"]["source"]
                fingerprints.append(source["contentSha256"])
                if profile == "windows":
                    with zipfile.ZipFile(io.BytesIO(self.uploads[-1])) as archive:
                        data = archive.read(name)
                    spec = self.argv[-1][0]
                    environment = spec["environment"]
                    expected_path = spec["cwd"] + "\\" + name
                else:
                    with tarfile.open(fileobj=io.BytesIO(self.uploads[-1])) as archive:
                        data = archive.extractfile("source/" + name).read()
                    environment = dict(
                        value.split("=", 1) for value in self.argv[-1][0][1:] if "=" in value
                    )
                    expected_path = "/tmp/" + receipt["name"] + "/source/" + name
                manifest = json.loads(data)
                self.assertEqual(manifest, {"version": 1, "files": sorted(source["files"])})
                self.assertIn("ignored/tracked.py", manifest["files"])
                self.assertIn("new 日本語.py", manifest["files"])
                self.assertNotIn("ignored/untracked.py", manifest["files"])
                self.assertNotIn("removed.txt", manifest["files"])
                self.assertNotIn(name, manifest["files"])
                self.assertNotIn(name, source["files"])
                self.assertEqual(source["missing"], ["removed.txt"])
                self.assertTrue(source["indexDirty"])
                self.assertEqual(
                    source["files"]["tracked.txt"]["sha256"],
                    hashlib.sha256(b"working bytes\n").hexdigest(),
                )
                self.assertEqual(environment["VM_RUNNER_SOURCE_FILES"], expected_path)
                self.assertEqual(
                    environment["VM_RUNNER_SOURCE_FILES_SHA256"], hashlib.sha256(data).hexdigest()
                )
                self.assertEqual(
                    source["sourceFiles"],
                    {"file": name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)},
                )
                self.assertFalse((self.source / name).exists())
                self.assertFalse((self.source / "removed.txt").exists())
                self.assertEqual(host_state(), before)
                self.assertEqual((self.source / ".git/index").read_bytes(), index)
                self.assertEqual(self.git("rev-parse", "HEAD").decode().strip(), self.commit)
        self.assertEqual(fingerprints[0], fingerprints[1])

    def test_source_file_manifest_is_selection_metadata_not_a_later_content_attestation(self):
        _, first = self.verify()
        with tarfile.open(fileobj=io.BytesIO(self.uploads[-1])) as archive:
            original = archive.extractfile("source/.vm-runner-source-files.json").read()
        (self.source / "tracked.txt").write_bytes(b"later working bytes\n")
        _, second = self.verify()
        with tarfile.open(fileobj=io.BytesIO(self.uploads[-1])) as archive:
            current = archive.extractfile("source/.vm-runner-source-files.json").read()
        self.assertEqual(original, current)
        self.assertEqual(
            first["workspace"]["source"]["sourceFiles"],
            second["workspace"]["source"]["sourceFiles"],
        )
        self.assertNotEqual(
            first["workspace"]["source"]["contentSha256"],
            second["workspace"]["source"]["contentSha256"],
        )
        self.assertNotEqual(first["name"], second["name"])
        self.assertEqual(len(self.argv), 2)

    def test_source_file_manifest_root_collisions_fail_even_when_ignored_or_parent_directories(
        self,
    ):
        original_ignore = (self.source / ".gitignore").read_text()
        for name in (".vm-runner-source-files.json", ".VM-RUNNER-SOURCE-FILES.JSON"):
            for directory in (False, True):
                for ignored in (False, True):
                    with self.subTest(name=name, directory=directory, ignored=ignored):
                        target = self.source / name
                        if directory:
                            target.mkdir()
                            (target / "child.py").write_text("reserved parent\n")
                        else:
                            target.write_text("reserved file\n")
                        (self.source / ".gitignore").write_text(
                            original_ignore + (name + "\n" if ignored else "")
                        )
                        try:
                            with self.assertRaisesRegex(ValueError, "ownership record"):
                                self.verify()
                        finally:
                            if directory:
                                (target / "child.py").unlink()
                                target.rmdir()
                            else:
                                target.unlink()
                            (self.source / ".gitignore").write_text(original_ignore)
        self.execution.assert_not_called()
        self.assertEqual(self.events, [])

    def test_source_file_manifest_size_limit_precedes_vm_construction(self):
        with (
            patch.object(workspace, "MAXIMUM_SOURCE_FILES_BYTES", 64),
            self.assertRaisesRegex(ValueError, "Source file selection exceeds size limit"),
        ):
            self.verify()
        self.execution.assert_not_called()
        self.assertEqual(self.events, [])

    def test_source_file_manifest_archive_tampering_precedes_vm_construction(self):
        changed = b'{"version":1,"files":[]}\n'
        for profile in ("macos", "windows"):
            with (
                self.subTest(profile=profile),
                patch.object(workspace, "_source_files_manifest", return_value=changed),
                self.assertRaisesRegex(ValueError, "Source file selection metadata changed"),
            ):
                self.verify(profile=profile)
        self.execution.assert_not_called()
        self.assertEqual(self.events, [])

    def test_tart_source_archive_rejects_ambiguous_directory_names_before_vm_construction(self):
        capture = workspace._capture
        for names in (("Report", "report"), ("caf\u00e9", "cafe\u0301")):

            def add_aliased_names(*args):
                provenance, boundary = capture(*args)
                # Check the inventory even on filesystems that merge alias spellings.
                for name in names:
                    provenance["files"][f"{name}/fixture.txt"] = provenance["files"]["tracked.txt"]
                return provenance, boundary

            with (
                self.subTest(names=names),
                patch.object(workspace, "_capture", add_aliased_names),
                self.assertRaisesRegex(ValueError, "archive has ambiguous member names"),
            ):
                self.verify()
        self.execution.assert_not_called()
        self.assertEqual(self.events, [])

    def test_offline_sources_install_before_commands_under_same_lease_on_both_platforms(self):
        archive, item, _ = self.source_archive()
        original = archive.read_bytes()
        for profile in ("macos", "windows"):
            with (
                self.subTest(profile=profile),
                patch.dict(os.environ, {"GH_TOKEN": "host-management-sentinel"}),
            ):
                directory, receipt = self.verify(
                    profile=profile, sources=archive, source_manifest="source-pins.json"
                )
                self.assertEqual(receipt["exitCode"], 0)
                self.assertEqual(receipt["gitSources"], [item])
                self.assertEqual(
                    receipt["sourceArchiveSHA256"], hashlib.sha256(original).hexdigest()
                )
                self.assertEqual(receipt["workspace"]["sources"]["manifest"], [item])
                self.assertEqual(self.source_installs[-1][1], original)
                installed = self.source_installs[-1][0]
                if profile == "windows":
                    self.assertEqual(installed, "C:\\jobs\\" + receipt["name"])
                    env = self.argv[-1][0]["environment"]
                    self.assertEqual(env["GIT_CONFIG_GLOBAL"], installed + "\\gitconfig")
                    self.assertEqual(
                        env["VM_RUNNER_SOURCE_MANIFEST"], installed + "\\sources\\manifest.json"
                    )
                    self.assertIsNone(self.provider_factories[-1])
                else:
                    self.assertEqual(installed, "/tmp/" + receipt["name"])
                    env = dict(
                        value.split("=", 1) for value in self.argv[-1][0][1:] if "=" in value
                    )
                    self.assertEqual(env["GIT_CONFIG_GLOBAL"], installed + "/gitconfig")
                    self.assertEqual(
                        env["VM_RUNNER_SOURCE_MANIFEST"], installed + "/sources/manifest.json"
                    )
                    self.assertIs(self.provider_factories[-1], workspace.Tart)
                self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
                self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
                self.assertNotIn("CARGO_NET_GIT_FETCH_WITH_CLI", env)
                self.assertNotIn("host-management-sentinel", repr(self.argv[-1]))
                self.assertEqual(
                    json.loads((directory / "workspace.json").read_text()), receipt["workspace"]
                )
        self.assertEqual(
            self.events, ["construct", "create", "start", "install-sources", "cleanup"] * 2
        )
        self.assertEqual(len(self.argv), 2)
        self.assertTrue(all(not path.exists() for path in self.payloads))

    def test_workspace_requires_both_archive_and_manifest_before_execution(self):
        for options in ({"sources": self.root / "archive.zip"}, {"source_manifest": "pins.json"}):
            with (
                self.subTest(options=options),
                self.assertRaisesRegex(ValueError, "supplied together"),
            ):
                self.verify(**options)
        self.execution.assert_not_called()

    def test_offline_source_rejections_precede_vm_construction(self):
        archive, item, data = self.source_archive()
        cases = [
            ([item | {"revision": "a" * 40}], {"0.pack": data}),
            (
                [item | {"url": "https://credential@github.com/test/tooling.git"}],
                {"0.pack": data},
            ),
            ([item], {"0.pack": b"changed"}),
            ([item], {"0.pack": data, "../escape": b"foreign"}),
            ([item], {"0.pack": data, "unexpected": b"foreign"}),
            ([item, item | {"pack": "1.pack"}], {"0.pack": data, "1.pack": data}),
            ([], {}),
            ([item], {}),
        ]
        for manifest, members in cases:
            with zipfile.ZipFile(archive, "w") as packed:
                packed.writestr("manifest.json", json.dumps(manifest))
                for name, content in members.items():
                    packed.writestr(name, content)
            with (
                self.subTest(manifest=manifest, members=list(members)),
                self.assertRaises((ValueError, RuntimeError)),
            ):
                self.verify(sources=archive, source_manifest="source-pins.json")
            self.execution.assert_not_called()
        self.assertEqual(self.events, [])

    def test_legacy_bundle_is_refused_before_vm_construction(self):
        archive, item, _ = self.source_archive()
        bundle = self.root / "0.bundle"
        self.git("bundle", "create", bundle, "HEAD")
        data = bundle.read_bytes()
        record = {key: value for key, value in item.items() if key != "pack"}
        record.update(bundle=bundle.name, sha256=hashlib.sha256(data).hexdigest())
        with zipfile.ZipFile(archive, "w") as packed:
            packed.writestr("manifest.json", json.dumps([record]))
            packed.writestr(bundle.name, data)
        with self.assertRaisesRegex(ValueError, "Source manifest identity changed"):
            self.verify(sources=archive, source_manifest="source-pins.json")
        self.execution.assert_not_called()

    def test_offline_pack_actual_commit_must_match_the_captured_pin(self):
        archive, item, data = self.source_archive()
        revision = "a" * 40
        (self.source / "source-pins.json").write_text(
            json.dumps({"https://forge.example.test/team/tooling.git": revision})
        )
        with zipfile.ZipFile(archive, "w") as packed:
            packed.writestr("manifest.json", json.dumps([item | {"revision": revision}]))
            packed.writestr(item["pack"], data)
        with self.assertRaisesRegex(ValueError, "Offline source pack verification failed"):
            self.verify(sources=archive, source_manifest="source-pins.json")
        self.execution.assert_not_called()

    def test_offline_archive_must_include_every_declared_pin(self):
        archive, _, _ = self.source_archive()
        (self.source / "source-pins.json").write_text(
            json.dumps(
                {
                    "https://forge.example.test/team/tooling.git": self.commit,
                    "https://git.example.test/team/tooling.git": self.commit,
                }
            )
        )
        with self.assertRaises(ValueError):
            self.verify(sources=archive, source_manifest="source-pins.json")
        self.execution.assert_not_called()

    def test_source_validation_uses_captured_pin_bytes_and_freezes_archive_before_execution(self):
        archive, _, _ = self.source_archive()
        original = archive.read_bytes()
        validate = workspace.validate_pinned_archive

        def validate_captured(*args, **kwargs):
            (self.source / "source-pins.json").write_text(
                '{"https://forge.example.test/team/tooling.git":"main"}'
            )
            return validate(*args, **kwargs)

        execute = self.execution.side_effect

        def execute_frozen(*args, **kwargs):
            archive.write_bytes(b"cache changed after validation")
            return execute(*args, **kwargs)

        self.execution.side_effect = execute_frozen
        with patch.object(workspace, "validate_pinned_archive", side_effect=validate_captured):
            _, receipt = self.verify(sources=archive, source_manifest="source-pins.json")
        self.assertEqual(receipt["exitCode"], 0)
        self.assertEqual(self.source_installs[0][1], original)

    def test_source_pin_bytes_must_match_the_selected_record(self):
        archive, _, _ = self.source_archive()
        original = (self.source / "source-pins.json").read_bytes()
        with (
            patch.object(workspace, "read_pins", return_value=b"x" * len(original)),
            patch.object(workspace, "_payload") as payload,
            self.assertRaisesRegex(ValueError, "Source manifest changed"),
        ):
            self.verify(sources=archive, source_manifest="source-pins.json")
        payload.assert_not_called()
        self.execution.assert_not_called()

    def test_source_install_failure_does_not_execute_sdk_and_still_cleans_up(self):
        archive, _, _ = self.source_archive()
        self.source_setup_failure = RuntimeError("source setup incomplete")
        for profile in ("macos", "windows"):
            with self.subTest(profile=profile):
                _, receipt = self.verify(
                    profile=profile, sources=archive, source_manifest="source-pins.json"
                )
                self.assertEqual(receipt["exitCode"], 1)
                self.assertEqual(receipt["state"], "finished")
                self.assertEqual(receipt["error"], "source setup incomplete")
                self.assertEqual(self.events[-1], "cleanup")
        self.assertEqual(self.argv, [])
        self.assertEqual(len(self.source_installs), 2)
        self.assertTrue(all(not path.exists() for path in self.payloads))

    def test_offline_archive_compressed_and_expanded_limits_precede_vm_operations(self):
        archive, item, data = self.source_archive()
        with zipfile.ZipFile(archive, "a") as packed:
            packed.comment = b"x" * 40000
        with self.assertRaisesRegex(ValueError, "Source archive exceeds size limit"):
            self.verify(sources=archive, source_manifest="source-pins.json", maximum_bytes=32768)
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as packed:
            packed.writestr("manifest.json", json.dumps([item]))
            packed.writestr(item["pack"], b"x" * 40000)
        with self.assertRaisesRegex(ValueError, "Expanded source archive exceeds size limit"):
            self.verify(sources=archive, source_manifest="source-pins.json", maximum_bytes=32768)
        self.execution.assert_not_called()

    def test_dirty_snapshot_contains_actual_tracked_and_unignored_bytes_without_changing_index(
        self,
    ):
        (self.source / "tracked.txt").write_bytes(b"staged bytes\n")
        self.git("add", "tracked.txt")
        (self.source / "tracked.txt").write_bytes(b"working bytes\n")
        (self.source / "removed.txt").unlink()
        (self.source / "new 日本語.txt").write_bytes(b"new source\n")
        (self.source / "ignored").mkdir()
        (self.source / "ignored/secret.key").write_bytes(b"must not export")
        (self.source / ".env").write_bytes(b"ignored secret")
        index = (self.source / ".git/index").read_bytes()
        directory, receipt = self.verify()
        source = receipt["workspace"]["source"]
        self.assertEqual(source["commit"], self.commit)
        self.assertTrue(source["dirty"])
        self.assertEqual(source["indexSha256"], hashlib.sha256(index).hexdigest())
        self.assertEqual(source["missing"], ["removed.txt"])
        self.assertEqual(source["untracked"], ["new 日本語.txt"])
        self.assertEqual((self.source / ".git/index").read_bytes(), index)
        self.assertEqual((self.source / "tracked.txt").read_bytes(), b"working bytes\n")
        with tarfile.open(fileobj=io.BytesIO(self.uploads[0])) as archive:
            self.assertEqual(archive.extractfile("source/tracked.txt").read(), b"working bytes\n")
            self.assertEqual(archive.extractfile("source/new 日本語.txt").read(), b"new source\n")
            self.assertFalse(
                any(
                    ".git/" in name or "/ignored/" in name or name.endswith("/.env")
                    for name in archive.getnames()
                )
            )
        self.assertEqual(receipt["exitCode"], 0)
        self.assertEqual(
            json.loads((directory / "workspace.json").read_text()), receipt["workspace"]
        )
        self.assertEqual(json.loads((directory / "lease.json").read_text()), receipt)
        self.assertEqual((directory / "artifacts/result.txt").read_bytes(), b"fixture")
        self.assertEqual(len(self.tart_transfers), 1)
        self.assertTrue(self.tart_transfers[0].closed)
        self.assertEqual(source["archive"]["sha256"], hashlib.sha256(self.uploads[0]).hexdigest())
        self.assertEqual(source["archive"]["bytes"], len(self.uploads[0]))

    def test_tart_snapshot_metadata_is_zip_compatible_without_changing_host_files(self):
        nested = self.source / "nested"
        nested.mkdir()
        (nested / "data.bin").write_bytes(b"\x00\xffcaptured bytes\n")
        (nested / "alias").symlink_to("../tracked.txt")
        (self.source / "tracked.txt").chmod(0o640)
        (self.source / "script.py").chmod(0o750)
        (nested / "data.bin").chmod(0o600)
        names = [
            ".gitignore",
            "tracked.txt",
            "script.py",
            "removed.txt",
            "nested",
            "nested/data.bin",
            "nested/alias",
        ]
        for offset, name in enumerate(names):
            stamp = 1_700_000_000_000_000_000 + offset * 1_000_000_000
            os.utime(self.source / name, ns=(stamp, stamp), follow_symlinks=False)

        def host_metadata():
            result = {}
            for name in names:
                path = self.source / name
                info = path.lstat()
                # Reading source may update atime; capture must not change these fields.
                result[name] = (
                    stat.S_IMODE(info.st_mode),
                    info.st_uid,
                    info.st_gid,
                    info.st_mtime_ns,
                    info.st_ctime_ns,
                    os.readlink(path) if path.is_symlink() else None,
                )
            return result

        before = host_metadata()
        index = (self.source / ".git/index").read_bytes()
        self.verify()
        self.assertEqual(host_metadata(), before)
        self.assertEqual((self.source / ".git/index").read_bytes(), index)
        with tarfile.open(fileobj=io.BytesIO(self.uploads[0])) as archive:
            for member in archive.getmembers():
                with self.subTest(member=member.name):
                    self.assertEqual(member.mtime, 946684800)
                    self.assertEqual((member.uid, member.gid), (0, 0))
                    self.assertEqual((member.uname, member.gname), ("", ""))
            for name, mode in (
                ("tracked.txt", 0o644),
                ("script.py", 0o755),
                ("nested/data.bin", 0o644),
            ):
                member = archive.getmember("source/" + name)
                self.assertTrue(member.isfile())
                self.assertEqual(member.mode, mode)
                self.assertEqual(
                    archive.extractfile(member).read(), (self.source / name).read_bytes()
                )
            alias = archive.getmember("source/nested/alias")
            self.assertTrue(alias.issym())
            self.assertEqual(alias.linkname, "../tracked.txt")
            self.assertTrue(archive.getmember("source/nested").isdir())
            extracted = self.root / "extracted"
            archive.extractall(extracted, filter="data")
        self.assertEqual(os.readlink(extracted / "source/nested/alias"), "../tracked.txt")
        repacked = self.root / "repacked.zip"
        with zipfile.ZipFile(repacked, "x") as archive:
            for name in ("tracked.txt", "script.py", "nested/data.bin"):
                archive.write(extracted / "source" / name, name)
        with zipfile.ZipFile(repacked) as archive:
            for name in archive.namelist():
                self.assertEqual(archive.read(name), (self.source / name).read_bytes())
        self.assertEqual(host_metadata(), before)

    def test_source_selection_preserves_tag_like_names_and_the_linked_worktree_index(self):
        renamed = self.root / "repository\nwith newline"
        self.source.rename(renamed)
        self.source = renamed
        linked = self.root / "linked workspace"
        self.git("worktree", "add", "-q", "--detach", str(linked))
        self.source = linked
        (linked / "ignored").mkdir()
        (linked / "ignored/tracked.txt").write_text("tracked despite ignore")
        self.git("add", "--force", "ignored/tracked.txt")
        (linked / "ignored/untracked.txt").write_text("excluded")
        untracked = "H 100644 " + self.commit + " 0 staged.txt"
        (linked / untracked).write_text("untracked despite name")
        index = Path(os.fsdecode(self.git("rev-parse", "--git-path", "index").rstrip(b"\n")))
        _, receipt = self.verify()
        source = receipt["workspace"]["source"]
        self.assertEqual(source["commit"], self.commit)
        self.assertEqual(source["indexSha256"], hashlib.sha256(index.read_bytes()).hexdigest())
        self.assertEqual(source["untracked"], [untracked])
        self.assertIn("ignored/tracked.txt", source["indexEntries"])
        self.assertNotIn("ignored/untracked.txt", source["files"])
        self.assertEqual(source["archive"]["sha256"], hashlib.sha256(self.uploads[0]).hexdigest())
        with tarfile.open(fileobj=io.BytesIO(self.uploads[0])) as archive:
            self.assertEqual(
                archive.extractfile("source/" + untracked).read(), b"untracked despite name"
            )

    def test_index_symlink_is_rejected_before_execution(self):
        index = self.source / ".git/index"
        external = self.root / "external-index"
        index.rename(external)
        index.symlink_to(external)
        with self.assertRaisesRegex(ValueError, "ordinary Git index file"):
            self.verify()
        self.execution.assert_not_called()

    def test_clean_snapshot_and_every_retry_execute_again_with_new_content_identity(self):
        first, receipt = self.verify()
        self.assertFalse(receipt["workspace"]["source"]["dirty"])
        second, same = self.verify()
        self.assertNotEqual(first, second)
        self.assertEqual(
            receipt["workspace"]["source"]["fingerprint"],
            same["workspace"]["source"]["fingerprint"],
        )
        self.assertEqual(self.uploads[0], self.uploads[1])
        self.assertEqual(
            receipt["workspace"]["source"]["archive"]["sha256"],
            same["workspace"]["source"]["archive"]["sha256"],
        )
        (self.source / "tracked.txt").write_bytes(b"fix\n")
        (self.source / "token.rs").write_text("// A source filename, not a credential file.\n")
        third, fixed = self.verify()
        self.assertNotEqual(second, third)
        self.assertNotEqual(
            same["workspace"]["source"]["contentSha256"],
            fixed["workspace"]["source"]["contentSha256"],
        )
        self.assertIn("token.rs", fixed["workspace"]["source"]["files"])
        with tarfile.open(fileobj=io.BytesIO(self.uploads[2])) as archive:
            selection = json.loads(
                archive.extractfile("source/.vm-runner-source-files.json").read()
            )
        self.assertIn("token.rs", selection["files"])
        self.assertNotEqual(
            same["workspace"]["source"]["sourceFiles"]["sha256"],
            fixed["workspace"]["source"]["sourceFiles"]["sha256"],
        )
        self.assertEqual(len(self.argv), 3)
        self.assertEqual(self.events.count("cleanup"), 3)

    def test_guest_failure_collects_diagnostics_and_fix_retry_never_reuses_success(self):
        self.failure = subprocess.CalledProcessError(17, ["guest-fixture"])
        directory, receipt = self.verify()
        self.assertEqual(receipt["exitCode"], 1)
        self.assertTrue((directory / "artifacts/result.txt").exists())
        self.failure = None
        (self.source / "tracked.txt").write_text("fixed source")
        _, retried = self.verify()
        self.assertEqual(retried["exitCode"], 0)
        self.assertEqual(len(self.argv), 2)
        self.assertEqual(self.events.count("cleanup"), 2)

    def test_staged_changes_are_recorded_even_when_working_bytes_match_the_commit(self):
        original = (self.source / "tracked.txt").read_bytes()
        (self.source / "tracked.txt").write_text("index-only change")
        self.git("add", "tracked.txt")
        (self.source / "tracked.txt").write_bytes(original)
        _, receipt = self.verify()
        source = receipt["workspace"]["source"]
        self.assertTrue(source["dirty"])
        self.assertTrue(source["indexDirty"])
        self.assertEqual(
            source["files"]["tracked.txt"]["sha256"], hashlib.sha256(original).hexdigest()
        )

    def test_result_collision_never_overwrites_an_earlier_job_or_replays_it(self):
        job_id = uuid.UUID("12345678-1234-1234-1234-123456789abc")
        with patch.object(local.uuid, "uuid4", return_value=job_id):
            directory, _ = self.verify()
            receipt = (directory / "lease.json").read_bytes()
            with self.assertRaises(FileExistsError):
                self.verify()
        self.assertEqual((directory / "lease.json").read_bytes(), receipt)
        self.assertEqual(len(self.argv), 1)
        self.assertEqual(self.events.count("construct"), 1)

    def test_idle_daemon_allows_direct_job_but_execution_lease_blocks_before_vm_construction(self):
        with Lease(self.config["host"]["state"], daemon=True):
            _, receipt = self.verify()
        self.assertEqual(receipt["exitCode"], 0)
        with Lease(self.config["host"]["state"]), self.assertRaises(LeaseBusy):
            self.verify()
        self.assertEqual(self.events.count("construct"), 1)
        self.assertEqual(len(self.argv), 1)

    def test_guest_environment_keys_are_reserved_before_provider_construction(self):
        for profile, key in (
            ("macos", "VM_RUNNER_ARTIFACTS_DIR"),
            ("macos", "VM_RUNNER_PREPARED_MANIFEST_SHA256"),
            ("windows", "vm_runner_source_files"),
        ):
            with self.subTest(profile=profile, key=key):
                self.config["profiles"][profile]["environment"] = {key: "user override"}
                with self.assertRaisesRegex(ValueError, key + " is reserved for VM Runner"):
                    self.verify(profile=profile)
        self.assertNotIn("construct", self.events)

    def test_tart_argv_is_data_with_guest_cwd_artifacts_and_copied_profile_overrides(self):
        self.config["profiles"]["macos"].update(
            tools_root="/provisioned",
            path=["/explicit/bin"],
            environment={
                "VALUE": 'literal $(never) "quoted"',
                "REMOVE": None,
                "VM_RUNNER_OWNED_VM": "1",
            },
        )
        before = copy.deepcopy(self.config)
        command = [
            "{tools_root}/python/bin/python3",
            "{workspace}/script.py",
            "",
            'quoted "arg"',
            "$(literal); &",
            "{artifacts}",
        ]
        _, receipt = self.verify(command=command, timeout=19)
        argv, options = self.argv[0]
        guest = "/tmp/" + receipt["name"]
        self.assertEqual(
            argv[-6:],
            [
                "/provisioned/python/bin/python3",
                guest + "/source/script.py",
                "",
                'quoted "arg"',
                "$(literal); &",
                guest + "/artifacts",
            ],
        )
        shell_flag = argv.index("-c")
        script = argv[shell_flag + 1]
        self.assertEqual(len(self.tart_commands), 2)
        self.assertEqual(argv[shell_flag + 4], guest + "/artifacts")
        self.assertIn('/bin/mkdir -m 700 "$2" && cd "$1" || exit;', script)
        self.assertIn('exec "$@"', script)
        self.assertIn("VM_RUNNER_ARTIFACTS_DIR=" + guest + "/artifacts", argv)
        self.assertIn("VM_RUNNER_OWNED_VM=1", argv)
        unset = [value for index, value in enumerate(argv) if index and argv[index - 1] == "-u"]
        self.assertIn("VM_RUNNER_SOURCE_MANIFEST", unset)
        self.assertIn('VALUE=literal $(never) "quoted"', argv)
        self.assertIn("-u", argv)
        self.assertIn("PATH=/explicit/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin", argv)
        self.assertFalse(any(value.startswith("CARGO_HOME=") for value in argv))
        self.assertNotIn(".cargo", script)
        self.assertNotIn("DOTNET", script)
        self.assertEqual(options["timeout"], 19)
        self.assertNotIn("stdin", options)
        self.assertNotIn("commandInput", receipt["workspace"])
        self.assertIsInstance(receipt["owner"]["identity"], str)
        self.assertEqual(self.config, before)

    def test_tart_guest_stdin_freezes_bytes_before_lease_and_preserves_literal_argv(self):
        input_file = self.root / "guest check.txt"
        data = b"stdin-only fixture\r\n\x00\xff{workspace}\n"
        input_file.write_bytes(data)
        command = ["/usr/bin/python3", "-", "", "$(literal); &", 'quoted "arg"', "{workspace}"]
        snapshot = workspace.snapshot_workspace(self.source)
        owner_identity = f"501 Tue Nov 8 20:30:00 2026 python --guest-stdin {input_file}"
        owner_digest = {"sha256": hashlib.sha256(owner_identity.encode()).hexdigest()}

        def replace_original(directory):
            (registry,) = (Path(self.config["host"]["state"]) / "jobs").glob(
                "*/" + ACTIVE_LOCAL_RECEIPT
            )
            self.assertEqual(json.loads(registry.read_bytes())["owner"]["identity"], owner_digest)
            self.assertNotIn(os.fsencode(input_file), registry.read_bytes())
            input_file.unlink()
            input_file.write_bytes(b"changed after capture")

        with patch.object(local, "process_identity", return_value=owner_identity):
            directory, receipt = self.verify(
                command=command,
                guest_stdin=input_file,
                expect_content_sha256=snapshot["contentSha256"],
                on_job_ready=replace_original,
            )
        self.assertEqual(receipt["exitCode"], 0)
        self.assertEqual(receipt["owner"], {"pid": os.getpid(), "identity": owner_digest})
        self.assertEqual(self.command_inputs, [data])
        self.assertEqual(
            self.argv[0][0][-len(command) :], [*command[:-1], f"/tmp/{receipt['name']}/source"]
        )
        record = receipt["workspace"]
        self.assertEqual(record["command"], command)
        self.assertEqual(record["source"]["contentSha256"], snapshot["contentSha256"])
        self.assertEqual(
            record["commandInput"], {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        )
        self.assertEqual(json.loads((directory / "workspace.json").read_bytes()), record)
        for name in ("workspace.json", "lease.json"):
            persisted = (directory / name).read_bytes()
            self.assertNotIn(os.fsencode(input_file), persisted)
            self.assertNotIn(b"stdin-only fixture", persisted)

    def test_invalid_guest_stdin_is_rejected_before_capture_or_lease(self):
        input_file = self.root / "stdin"
        input_file.write_bytes(b"ab")
        symlink = self.root / "symlink"
        symlink.symlink_to(input_file)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for path in (self.root / "missing", self.root, symlink, fifo):
            with (
                self.subTest(path=path.name),
                patch.object(workspace, "_capture") as capture,
                self.assertRaisesRegex(
                    ValueError, "--guest-stdin requires a readable regular file"
                ),
            ):
                self.verify(guest_stdin=path)
            capture.assert_not_called()
        for options, expected in (
            ({"maximum_bytes": 1}, "--guest-stdin exceeds --maximum-bytes=1"),
            ({"profile": "windows"}, "--guest-stdin requires Tart"),
        ):
            with (
                self.subTest(options=options),
                patch.object(workspace, "_capture") as capture,
                self.assertRaisesRegex(ValueError, expected),
            ):
                self.verify(guest_stdin=input_file, **options)
            capture.assert_not_called()
        with self.assertRaisesRegex(ValueError, "Workspace content SHA-256 differs"):
            self.verify(guest_stdin=input_file, expect_content_sha256="f" * 64)
        self.execution.assert_not_called()
        self.assertFalse(self.results.exists())

    def test_tart_prepared_base_is_forwarded_and_explicit_cargo_home_is_preserved(self):
        base = {
            "name": "prepared-fixture",
            "identity": {
                "path": str(Path(self.config["host"]["tart_home"]) / "vms/prepared-fixture"),
                "device": 41,
                "inode": 42,
                "ecid": "fixture-ecid",
                "macAddress": "00:00:00:00:00:01",
            },
            "image": self.config["profiles"]["macos"]["image"],
            "manifest_sha256": "c" * 64,
        }
        profile = self.config["profiles"]["macos"]
        profile.update(tools_root="/Users/admin/vm-runner-tools", prepared_base=base)
        for value in ("/explicit/cargo", None):
            profile["environment"] = {"CARGO_HOME": value}
            _, receipt = self.verify()
            self.assertEqual(receipt["vmProfile"]["prepared_base"], base)
            argv = self.argv[-1][0]
            script = argv[argv.index("-c") + 1]
            self.assertNotIn("export CARGO_HOME=", script)
            if value is not None:
                self.assertIn("CARGO_HOME=" + value, argv)

    def test_windows_uses_zip_existing_session_guest_workspace_and_artifact_contract(self):
        self.config["profiles"]["windows"]["environment"] = {
            "CARGO_HOME": r"C:\Tools\cargo",
            "VM_RUNNER_OWNED_VM": "1",
        }
        (self.source / "tracked.txt").chmod(0o600)
        (self.source / "script.py").chmod(0o751)
        with (
            patch.object(workspace, "_payload", wraps=workspace._payload) as build_payload,
            patch(
                "vm_runner.local_windows._validate_source_zip",
                side_effect=AssertionError("Workspace ZIP is already validated"),
            ),
            patch.object(hashlib, "file_digest", wraps=hashlib.file_digest) as file_digest,
            patch(
                "vm_runner.local_windows._source_snapshot",
                side_effect=AssertionError("Workspace ZIP is already private"),
            ),
        ):

            def check_archive_unlinked(_):
                stream = build_payload.call_args.args[1]
                self.assertEqual(os.fstat(stream.fileno()).st_nlink, 0)

            _, receipt = self.verify(
                profile="windows",
                command=[r"{tools_root}\python\python.exe", "script.py", "{workspace}", "{lease}"],
                on_job_ready=check_archive_unlinked,
            )
        payload = build_payload.call_args.args[1]
        build_payload.assert_called_once()
        self.assertFalse(any(call.args[0] is payload for call in file_digest.call_args_list))
        spec, options = self.argv[0]
        self.assertEqual(spec["argv"][0], r"C:\Tools\python\python.exe")
        self.assertEqual(spec["cwd"], "C:\\w\\" + receipt["name"])
        self.assertEqual(spec["argv"][2], spec["cwd"])
        self.assertEqual(spec["argv"][3], receipt["lease"])
        env = spec["environment"]
        self.assertEqual(
            env["VM_RUNNER_ARTIFACTS_DIR"], "C:\\jobs\\" + receipt["name"] + "\\artifacts"
        )
        self.assertEqual(env["VM_RUNNER_OWNED_VM"], "1")
        self.assertIsNone(env["VM_RUNNER_SOURCE_MANIFEST"])
        self.assertEqual(env["CARGO_HOME"], r"C:\Tools\cargo")
        self.assertIn(r"C:\Tools\git\cmd", spec["path"])
        self.assertNotIn(r"C:\Tools\cargo\bin", spec["path"])
        self.assertNotIn("DOTNET_BIN", env)
        registered = receipt["workspace"]["source"]["archive"]
        self.assertEqual(registered["format"], "zip")
        self.assertEqual(
            receipt["sourceArchive"],
            {
                "complete": True,
                "bytes": registered["bytes"],
                "sha256": registered["sha256"],
            },
        )
        self.assertEqual(registered["bytes"], len(self.uploads[0]))
        self.assertEqual(registered["sha256"], hashlib.sha256(self.uploads[0]).hexdigest())
        with zipfile.ZipFile(io.BytesIO(self.uploads[0])) as archive:
            self.assertEqual(archive.read("tracked.txt"), b"committed bytes\n")
            self.assertFalse(any(name.startswith("source/") for name in archive.namelist()))
            self.assertEqual(archive.getinfo("tracked.txt").external_attr >> 16 & 0o777, 0o644)
            self.assertEqual(archive.getinfo("script.py").external_attr >> 16 & 0o777, 0o755)

    def test_windows_rejects_workspace_ownership_names_before_vm_construction(self):
        for name in ("LEASE.JSON", ".ſource-upload.json.pending"):
            target = self.source / name
            target.write_text("reserved root")
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(ValueError, "workspace ownership record"),
            ):
                self.verify(profile="windows")
            target.unlink()
        self.execution.assert_not_called()
        self.assertEqual(self.events, [])

    def framework(self):
        root = self.source / "Artifacts/F.framework"
        version = root / "Versions/A"
        for name in ("F", "Headers/f.h", "Modules/module.modulemap", "Resources/notice.txt"):
            path = version / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture " + name.encode())
        links = {
            "F": "Versions/Current/F",
            "Headers": "Versions/Current/Headers",
            "Modules": "Versions/Current/Modules",
            "Resources": "Versions/Current/Resources",
            "Versions/Current": "A",
        }
        for name, target in links.items():
            (root / name).symlink_to(target)
        self.git("add", "Artifacts")
        self.git("commit", "-qm", "tracked versioned framework")
        return root, links

    def test_tart_preserves_tracked_framework_link_topology_and_link_hashes(self):
        root, links = self.framework()
        # The first symlink needs both long non-ASCII fields in the native TAR.
        target = "resource-" + "検" * 40
        long_link = "0-link-" + "先" * 40
        (root / target).write_bytes(b"long link target")
        (root / long_link).symlink_to(target)
        links[long_link] = target
        self.git("add", "Artifacts")
        self.git("commit", "-qm", "tracked long framework link")
        with patch.object(workspace, "_check_links", wraps=workspace._check_links) as check_links:
            _, receipt = self.verify()
        source = receipt["workspace"]["source"]
        check_links.assert_called_once_with(source["files"])
        self.assertFalse(source["dirty"])
        self.assertEqual(source["archive"]["omittedLinks"], [])
        with tarfile.open(fileobj=io.BytesIO(self.uploads[0])) as archive:
            for name, target in links.items():
                relative = "Artifacts/F.framework/" + name
                member = archive.getmember("source/" + relative)
                self.assertTrue(member.issym())
                self.assertEqual(member.linkname, target)
                record = source["files"][relative]
                self.assertEqual(record["mode"], "120000")
                self.assertEqual(
                    record["sha256"], hashlib.sha256(("symlink:" + target).encode()).hexdigest()
                )
        destination = self.root / "extracted"
        subprocess.run(
            [
                "/bin/sh",
                "-c",
                local.TART_SOURCE_SETUP,
                "fixture",
                destination,
                json.dumps({"lease": receipt["lease"]}),
                "tar",
            ],
            input=self.uploads[0],
            check=True,
        )
        copied = destination / "source/Artifacts/F.framework"
        for name, target in links.items():
            self.assertEqual(os.readlink(copied / name), target)
        self.assertEqual((copied / "Headers/f.h").read_bytes(), (root / "Headers/f.h").read_bytes())
        self.assertEqual((copied / "F").read_bytes(), (root / "F").read_bytes())
        self.assertEqual((copied / long_link).read_bytes(), b"long link target")

    def test_archive_rejects_changed_source_link_even_when_windows_omits_it(self):
        self.framework()
        capture = workspace._capture
        link = self.source / "Artifacts/F.framework/F"
        original = os.readlink(link)

        def replace_link(*args):
            result = capture(*args)
            link.unlink()
            link.symlink_to("Versions/Current/Headers/f.h")
            return result

        for profile in ("macos", "windows"):
            with (
                self.subTest(profile=profile),
                patch.object(workspace, "_capture", replace_link),
                self.assertRaisesRegex(ValueError, "Source archive link changed"),
            ):
                self.verify(profile=profile)
            link.unlink()
            link.symlink_to(original)
        self.execution.assert_not_called()
        self.assertEqual(self.events, [])

    def test_archive_rejects_changed_source_data_and_closes_its_partial_output(self):
        capture = workspace._capture
        tracked = self.source / "tracked.txt"
        original = tracked.read_bytes()
        mode = tracked.stat().st_mode

        def replace_data(*args):
            result = capture(*args)
            tracked.write_bytes(b"x" * len(original))
            return result

        def replace_mode(*args):
            result = capture(*args)
            tracked.chmod(0o755)
            return result

        for profile in ("macos", "windows"):
            for mutate, rejection in ((replace_data, "contents"), (replace_mode, "metadata")):
                with (
                    self.subTest(profile=profile, rejection=rejection),
                    patch.object(workspace, "_capture", mutate),
                    patch.object(workspace, "_payload", wraps=workspace._payload) as payload,
                    self.assertRaisesRegex(ValueError, f"Source archive file {rejection} changed"),
                ):
                    self.verify(profile=profile)
                self.assertTrue(payload.call_args.args[1].closed)
                tracked.write_bytes(original)
                tracked.chmod(stat.S_IMODE(mode))
        self.execution.assert_not_called()
        self.assertEqual(self.events, [])

    def test_windows_omits_only_framework_links_and_records_exact_omissions(self):
        _, links = self.framework()
        _, receipt = self.verify(profile="windows")
        expected = sorted("Artifacts/F.framework/" + name for name in links)
        self.assertNotIn("CARGO_HOME", self.argv[0][0]["environment"])
        self.assertEqual(receipt["workspace"]["source"]["archive"]["omittedLinks"], expected)
        with zipfile.ZipFile(io.BytesIO(self.uploads[0])) as archive:
            self.assertFalse(set(expected) & set(archive.namelist()))
            self.assertEqual(archive.read("Artifacts/F.framework/Versions/A/F"), b"fixture F")
            selection = json.loads(archive.read(".vm-runner-source-files.json"))
        self.assertEqual(
            selection["files"],
            sorted(receipt["workspace"]["source"]["files"].keys() - set(expected)),
        )
        self.assertFalse(set(expected) & set(selection["files"]))

    def test_relative_links_are_bounded_and_unsafe_chains_are_never_transferred(self):
        folder = self.source / "folder"
        folder.mkdir()
        link = folder / "alias"
        link.symlink_to("../tracked.txt")
        _, receipt = self.verify()
        self.assertEqual(
            receipt["workspace"]["source"]["files"]["folder/alias"]["link"], "../tracked.txt"
        )
        link.unlink()
        for target in (
            "../../outside",
            "../.env",
            "../.git/config",
            "missing",
            "alias",
            ".",
            "directory/../tracked.txt",
        ):
            link.symlink_to(target)
            self.execution.reset_mock()
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.verify()
            self.execution.assert_not_called()
            link.unlink()
        link.symlink_to("other")
        (folder / "other").symlink_to("alias")
        with self.assertRaisesRegex(ValueError, "Cyclic"):
            self.verify()
        link.unlink()
        (folder / "other").unlink()
        link.symlink_to("../tracked.txt")
        self.execution.reset_mock()
        with self.assertRaisesRegex(ValueError, "outside macOS frameworks"):
            self.verify(profile="windows")
        self.execution.assert_not_called()
        link.unlink()
        for index in range(41):
            (folder / ("chain" + str(index))).symlink_to(
                "chain" + str(index + 1) if index < 40 else "../tracked.txt"
            )
        with self.assertRaisesRegex(ValueError, "chain exceeds"):
            self.verify()
        self.execution.assert_not_called()

    def test_link_parent_and_link_target_edits_are_rejected(self):
        files = {"alias": {"link": "real"}, "alias/child": {}, "real/child": {}}
        with self.assertRaisesRegex(ValueError, "symlink parent"):
            workspace._check_links(files)
        link = self.source / "alias"
        link.symlink_to("tracked.txt")
        capture = workspace._capture

        def mutate(*args, **options):
            result = capture(*args, **options)
            if not options:
                link.unlink()
                link.symlink_to("removed.txt")
            return result

        with (
            patch.object(workspace, "_capture", side_effect=mutate),
            self.assertRaisesRegex(ValueError, "Source changed"),
        ):
            workspace.snapshot_workspace(self.source)
        self.execution.assert_not_called()

    def test_preview_confirms_source_bytes_independently(self):
        capture = workspace._capture

        def mutate(*args, **options):
            result = capture(*args, **options)
            if not options:
                path = self.source / "tracked.txt"
                path.write_bytes(b"x" * path.stat().st_size)
            return result

        with (
            patch.object(workspace, "_capture", side_effect=mutate),
            self.assertRaisesRegex(ValueError, "Source changed"),
        ):
            workspace.snapshot_workspace(self.source)
        self.execution.assert_not_called()

    def test_git_selection_change_after_writing_archive_stops_execution(self):
        payload = workspace._payload

        def add_source(*args):
            result = payload(*args)
            (self.source / "added.txt").write_text("new source")
            return result

        with (
            patch.object(workspace, "_payload", side_effect=add_source),
            self.assertRaisesRegex(ValueError, "changed while capturing"),
        ):
            self.verify()
        self.execution.assert_not_called()

    def test_ignored_ownership_marker_created_during_packaging_stops_execution(self):
        payload = workspace._payload
        marker = self.source / workspace.SOURCE_FILES_NAME.upper()
        exclude = self.source / ".git/info/exclude"
        exclude.parent.mkdir(exist_ok=True)
        exclude.write_text(f"/{marker.name}\n")

        def add_marker(*args):
            result = payload(*args)
            marker.write_text("unexpected ownership record")
            return result

        with (
            patch.object(workspace, "_payload", side_effect=add_marker),
            self.assertRaisesRegex(ValueError, "workspace ownership record"),
        ):
            self.verify()
        self.execution.assert_not_called()

    def test_capture_rejects_a_replaced_source_directory_even_with_equal_bytes(self):
        capture = workspace._capture

        def replace_root(*args):
            previous = self.root / "previous"
            self.source.rename(previous)
            shutil.copytree(previous, self.source)
            return capture(*args)

        with (
            patch.object(workspace, "_payload") as payload,
            patch.object(workspace, "_capture", side_effect=replace_root),
            self.assertRaisesRegex(ValueError, "Workspace source directory changed"),
        ):
            self.verify()
        payload.assert_not_called()
        self.execution.assert_not_called()

    def test_missing_tracked_file_leaves_no_partial_archive_member(self):
        nested = self.source / "nested"
        nested.mkdir()
        target = nested / "tracked.bin"
        target.write_bytes(b"tracked source")
        self.git("add", "nested/tracked.bin")
        target.unlink()
        nested.rmdir()
        _, receipt = self.verify()
        self.assertEqual(receipt["workspace"]["source"]["missing"], ["nested/tracked.bin"])
        with tarfile.open(fileobj=io.BytesIO(self.uploads[0])) as archive:
            self.assertFalse(any(name.startswith("source/nested") for name in archive.getnames()))

    def test_archive_rejects_a_replaced_source_directory_even_with_equal_bytes(self):
        payload = workspace._payload

        def replace_root(*args):
            previous = self.root / "previous"
            self.source.rename(previous)
            shutil.copytree(previous, self.source)
            return payload(*args)

        with (
            patch.object(workspace, "_payload", side_effect=replace_root),
            self.assertRaisesRegex(ValueError, "[Ss]ource .*changed"),
        ):
            self.verify()
        self.execution.assert_not_called()

    def test_archive_rejects_a_missing_tracked_file_that_reappears(self):
        payload = workspace._payload
        missing = self.source / "removed.txt"
        original = missing.read_bytes()
        missing.unlink()

        def restore_file(*args):
            missing.write_bytes(original)
            return payload(*args)

        with (
            patch.object(workspace, "_payload", side_effect=restore_file),
            self.assertRaisesRegex(ValueError, "Missing workspace source appeared"),
        ):
            self.verify()
        self.execution.assert_not_called()

    def test_host_git_queries_never_invoke_project_filters_or_fsmonitor(self):
        marker = self.root / "must-not-exist"
        (self.source / ".gitattributes").write_text("*.txt filter=host-code\n")
        self.git("add", ".gitattributes")
        self.git("commit", "-qm", "attributes before registering filter")
        self.git("config", "filter.host-code.clean", "touch " + str(marker) + "; cat")
        hook = self.root / "fsmonitor"
        hook.write_text("#!/bin/sh\ntouch '" + str(marker) + "'\n")
        hook.chmod(0o755)
        self.git("config", "core.fsmonitor", str(hook))
        (self.source / "tracked.txt").write_text("dirty source")
        self.verify()
        self.assertFalse(marker.exists())

    def test_links_special_files_secrets_and_ownership_collisions_never_reach_execution(self):
        outside = self.root / "outside"
        outside.write_text("private bytes")
        for name in (
            ".env.local",
            "credentials.json",
            "nested/secret.txt",
            "id_ed25519",
            "private.pem",
            "private.p8",
            "release.env",
            "sparkle_private_key",
            "Signing.local.xcconfig",
            "lease.json",
            ".source-upload.json",
        ):
            target = self.source / name
            target.parent.mkdir(exist_ok=True)
            target.write_text("must not export")
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.verify()
            target.unlink()
        for target in (outside, self.source / "tracked.txt"):
            link = self.source / "link"
            link.symlink_to(target)
            with self.subTest(target=target), self.assertRaises((ValueError, OSError)):
                self.verify()
            link.unlink()
        hardlink = self.source / "hardlink"
        os.link(outside, hardlink)
        with self.assertRaisesRegex(ValueError, "regular files"):
            self.verify()
        hardlink.unlink()
        fifo = self.source / "tracked.txt"
        fifo.unlink()
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, "regular files"):
            self.verify()
        self.execution.assert_not_called()

    def test_parent_symlink_and_tracked_ignored_secret_are_not_exported(self):
        folder = self.source / "folder"
        folder.mkdir()
        (folder / "child.txt").write_text("tracked")
        self.git("add", "folder")
        (folder / "child.txt").unlink()
        folder.rmdir()
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "child.txt").write_text("private")
        folder.symlink_to(outside, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            self.verify()
        folder.unlink()
        (self.source / ".env").write_text("tracked ignored secret")
        self.git("add", "-f", ".env")
        with self.assertRaisesRegex(ValueError, "Secret"):
            self.verify()
        self.execution.assert_not_called()

    def test_size_path_and_argument_validation_precedes_execution(self):
        for options in (
            {"maximum_bytes": 1},
            {"expect_content_sha256": "a" * 63},
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.verify(**options)
        for command in ([], [""], ["fixture", "nul\0arg"], "host shell command"):
            with self.subTest(command=command), self.assertRaises(ValueError):
                workspace.verify_workspace(self.config, "macos", self.source, command, self.results)
        self.results = self.source / "output"
        with self.assertRaisesRegex(ValueError, "overlap"):
            self.verify()
        self.results = self.root / "retained-file"
        self.results.write_text("retained")
        with self.assertRaises(FileExistsError):
            self.verify()
        self.assertEqual(self.results.read_text(), "retained")
        self.execution.assert_not_called()

    def test_rejected_bounds_identify_the_flag_value_and_limit_before_capture(self):
        requested_bytes = 138 * 1024 * 1024
        for options, expected in (
            (
                {"maximum_bytes": requested_bytes},
                f"--maximum-bytes={requested_bytes} is outside the supported range: "
                "1..67108864 bytes (64 MiB maximum)",
            ),
            (
                {"timeout": 86401},
                "--timeout=86401 is outside the supported range: 1..86400 seconds",
            ),
            (
                {"timeout": 0},
                "--timeout=0 is outside the supported range: 1..86400 seconds",
            ),
        ):
            with (
                self.subTest(options=options),
                patch.object(workspace, "_capture") as capture,
                self.assertRaises(ValueError) as error,
            ):
                self.verify(**options)
            self.assertEqual(str(error.exception), expected)
            capture.assert_not_called()
        self.execution.assert_not_called()
        self.assertFalse(self.results.exists())

    def test_windows_invalid_archive_paths_are_rejected_before_transport(self):
        for name in ("CON.txt", "trailing.", "colon:name"):
            target = self.source / name
            target.write_text("source")
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.verify(profile="windows")
            target.unlink()
        self.execution.assert_not_called()

    def test_invalid_windows_command_and_missing_tools_placeholder_precede_execution(self):
        for command in (
            ["python.exe", "script.py"],
            [r"C:\Tools\script.cmd"],
            [r"\\host\share\tool.exe"],
        ):
            with self.subTest(command=command), self.assertRaises(ValueError):
                self.verify(profile="windows", command=command)
        with self.assertRaisesRegex(ValueError, "tools_root"):
            self.verify(command=["{tools_root}/python3"])
        self.execution.assert_not_called()

    def test_guest_offline_rejects_windows_before_any_capture(self):
        with (
            patch.object(workspace, "_capture") as capture,
            self.assertRaisesRegex(ValueError, "--guest-offline requires Tart"),
        ):
            self.verify(profile="windows", guest_offline=True)
        capture.assert_not_called()
        self.execution.assert_not_called()

    def test_cli_helper_leaves_config_loading_and_dispatch_to_parent(self):
        parser = argparse.ArgumentParser()
        workspace.add_parser(parser.add_subparsers(dest="command", required=True))
        args = parser.parse_args(
            [
                "verify-workspace",
                "macos",
                "--workspace",
                str(self.source),
                "--results",
                str(self.results),
                "--timeout",
                "23",
                "--sources",
                str(self.root / "sources.zip"),
                "--source-manifest",
                "ci/pins.json",
                "--expect-snapshot-sha256",
                "a" * 64,
                "--guest-offline",
                "--guest-stdin",
                str(self.root / "stdin"),
                "--",
                "/usr/bin/python3",
                "script.py",
                "--caller-option",
            ]
        )
        with patch.object(workspace, "verify_workspace", return_value=("result", {})) as verify:
            self.assertEqual(workspace.run_from_args(self.config, args), ("result", {}))
        self.assertEqual(
            verify.call_args.args,
            (
                self.config,
                "macos",
                self.source,
                ["/usr/bin/python3", "script.py", "--caller-option"],
                self.results,
            ),
        )
        self.assertEqual(verify.call_args.kwargs["timeout"], 23)
        self.assertEqual(verify.call_args.kwargs["sources"], self.root / "sources.zip")
        self.assertEqual(verify.call_args.kwargs["source_manifest"], "ci/pins.json")
        self.assertEqual(verify.call_args.kwargs["expect_snapshot_sha256"], "a" * 64)
        self.assertIsNone(verify.call_args.kwargs["expect_content_sha256"])
        self.assertIs(verify.call_args.kwargs["guest_offline"], True)
        self.assertEqual(verify.call_args.kwargs["guest_stdin"], self.root / "stdin")
        self.assertIsNone(verify.call_args.kwargs["on_job_ready"])

    def test_cli_help_displays_source_size_and_command_timeout_limits(self):
        parser = argparse.ArgumentParser()
        workspace.add_parser(parser.add_subparsers(dest="command", required=True))
        output = io.StringIO()
        with patch("sys.stdout", output), self.assertRaises(SystemExit) as exit:
            parser.parse_args(["verify-workspace", "--help"])
        self.assertEqual(exit.exception.code, 0)
        help_text = " ".join(output.getvalue().split())
        self.assertIn("Guest command timeout (1..86400 seconds)", help_text)
        self.assertIn(
            "Size limit for source, offline archive, and guest stdin (1..67108864 bytes (64 MiB maximum))",
            help_text,
        )
        self.assertIn("--guest-stdin FILE", help_text)

    def test_announce_job_directory_flushes_after_saving_receipt_and_before_vm_create(self):
        parser = argparse.ArgumentParser()
        workspace.add_parser(parser.add_subparsers(dest="command", required=True))
        args = parser.parse_args(
            [
                "verify-workspace",
                "macos",
                "--workspace",
                str(self.source),
                "--results",
                str(self.results),
                "--announce-job-directory",
                "--",
                "/usr/bin/python3",
                "script.py",
            ]
        )
        test = self

        class Terminal(io.StringIO):
            broken = False

            def flush(self):
                test.assertEqual(test.events, ["construct"])
                location = Path(self.getvalue().removeprefix("Job directory: ").strip())
                receipt = json.loads((location / ACTIVE_LOCAL_RECEIPT).read_text())
                test.assertEqual(receipt["state"], "preparing")
                test.assertEqual(receipt["workspace"]["source"]["commit"], test.commit)
                test.assertTrue((location / "vm.log").is_file())
                if self.broken:
                    raise BrokenPipeError("Progress reader closed")

        for broken in (False, True):
            self.events.clear()
            terminal = Terminal()
            terminal.broken = broken
            with (
                self.subTest(broken=broken),
                patch("sys.stderr", terminal),
                patch("sys.stdout", io.StringIO()) as stdout,
            ):
                directory, receipt = workspace.run_from_args(self.config, args)
                self.assertEqual(stdout.getvalue(), "")
                active = Path(self.config["host"]["state"]) / "jobs" / receipt["name"]
                self.assertEqual(terminal.getvalue(), f"Job directory: {active}\n")
                self.assertEqual(directory, self.results / receipt["name"])
                self.assertEqual(receipt["exitCode"], 0)
                self.assertIn("create", self.events)


if __name__ == "__main__":
    unittest.main()
