import base64
import copy
import hashlib
import json
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

from tests._git_fixtures import git_line as fixture_git
from tests._git_fixtures import restore_pack
from tests._receipt_fixture import receipt_binary
from vm_runner import sources as source_inputs
from vm_runner.config import load
from vm_runner.local import _export_source_git_pack
from vm_runner.sources import (
    _source_zip,
    _write_archive,
    capture_pinned_archive,
    pack_source,
    prepared,
    validate_archive,
    validate_pinned_archive,
)
from vm_runner.windows_guest_files import MAXIMUM_RECORD_BYTES
from vm_runner.workspace_source import _identity


class SourceArchiveProcessTests(unittest.TestCase):
    def test_source_writer_reads_buffered_responses_without_waiting_for_more_bytes(self):
        program = r"""
import sys
print('null\n{"bytes":1}', flush=True)
sys.stdin.read()
"""
        companion = Mock(path=sys.executable)
        with _source_zip(companion, "-B", "-c", program) as (commands, _, receive):
            self.assertIsNone(receive(timeout=2))
            self.assertEqual(receive(timeout=2), {"bytes": 1})
            commands.close()

    def test_partial_source_writer_response_times_out_after_its_leader_exits(self):
        program = r"""
import os, subprocess, sys
from pathlib import Path
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
Path(sys.argv[1]).write_text(str(os.getpid()))
sys.stdout.write('null\n{"bytes":')
"""
        companion = Mock(path=sys.executable)
        with tempfile.TemporaryDirectory() as temporary:
            pid = Path(temporary) / "writer.pid"
            with (
                patch("vm_runner.state.os.killpg", wraps=os.killpg) as kill,
                self.assertRaises(subprocess.TimeoutExpired) as error,
                _source_zip(companion, "-B", "-c", program, pid) as (_, _, receive),
            ):
                self.assertIsNone(receive(timeout=3))
                receive(timeout=1)
            self.assertEqual(error.exception.timeout, 1)
            kill.assert_called_once_with(int(pid.read_text()), signal.SIGKILL)


def prepare(config, repository, head, github, directory):
    with prepared(config, repository, head, github, directory) as (archive, receipt, _):
        return archive, receipt["manifest"]


def repository_file(content):
    return {
        "encoding": "base64",
        "size": len(content),
        "content": base64.b64encode(content).decode(),
    }


SOURCE_MANIFEST = "ci/inputs/sources.json"
SOURCE_URL = "https://github.com/test/source.git"


def source_config(allowed):
    return {
        "repositories": {"test/consumer": {"source_manifest": SOURCE_MANIFEST, "sources": allowed}}
    }


class SourcePackAdapterTests(unittest.TestCase):
    source = {"repository": "test/source", "revision": "a" * 40, "url": SOURCE_URL}

    def test_host_pack_passes_only_the_enrolled_origin_and_credential_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            gh = root / "operator's gh"
            gh.touch(mode=0o700)
            destination = root / "source.pack"
            companion = Mock(path=root / "vm-runner-receipt")
            cancel = threading.Event()
            credentials = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(root),
                "TMPDIR": str(root),
                "GH_TOKEN": "management-fixture",
                "GH_HOST": "github.com",
                "GH_CONFIG_DIR": str(root / "gh config"),
            }

            def export(command, event, **options):
                helper, operation, mode, origin, pending, revision, executable = command
                self.assertEqual(helper, companion.path)
                self.assertEqual(operation, "--export-source-git-pack-v1")
                self.assertEqual((mode, origin, revision), ("github", SOURCE_URL, "a" * 40))
                self.assertEqual(executable, str(gh))
                self.assertEqual(options["env"], credentials)
                self.assertIs(event, cancel)
                pending.write_bytes(b"verified fixture")
                return subprocess.CompletedProcess(command, 0, b"a" * 64 + b"\n", b"")

            with (
                patch.dict(
                    os.environ, credentials | {"GIT_CONFIG_COUNT": "3", "GH_DEBUG": "1"}, clear=True
                ),
                patch("vm_runner.local._archive_tool", return_value=companion),
                patch("vm_runner.local.run_cancellable", side_effect=export),
            ):
                self.assertEqual(
                    pack_source(self.source, destination, cancel=cancel, gh=str(gh)), "a" * 64
                )
            self.assertEqual(destination.read_bytes(), b"verified fixture")
            self.assertEqual(companion.verify.call_count, 2)

    def test_host_pack_rejects_unenrolled_origins_and_invalid_executables(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("vm_runner.local._archive_tool") as companion,
        ):
            root = Path(temporary)
            destination = root / "source.pack"
            with self.assertRaisesRegex(ValueError, "enrolled GitHub URL"):
                pack_source(
                    self.source | {"url": "https://git.example.org/test/source.git"}, destination
                )
            for invalid in ("", "--version", "./gh", "gh\n", str(root / "missing gh")):
                with (
                    self.subTest(executable=invalid),
                    self.assertRaisesRegex(ValueError, "executable GitHub CLI"),
                ):
                    pack_source(self.source, destination, gh=invalid)
            companion.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def test_cancelled_successful_export_does_not_publish_a_pack(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / "source.pack"
            cancel = threading.Event()

            def export(command, event, **options):
                Path(command[4]).write_bytes(b"completed fixture")
                event.set()
                return subprocess.CompletedProcess(command, 0, b"a" * 64 + b"\n", b"")

            with (
                patch("vm_runner.local._archive_tool"),
                patch("vm_runner.local.run_cancellable", side_effect=export),
                self.assertRaisesRegex(InterruptedError, "Source pack export cancelled"),
            ):
                pack_source(self.source, destination, cancel=cancel, gh="/usr/bin/false")
            self.assertEqual(list(root.iterdir()), [])

    def test_invalid_receipt_or_remote_diagnostic_does_not_publish_a_pack(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / "source.pack"
            for exit_code, receipt in ((1, b""), (0, b"a" * 64), (0, b"A" * 64 + b"\n")):

                def export(command, *args, **options):
                    Path(command[4]).write_bytes(b"unverified fixture")
                    return subprocess.CompletedProcess(command, exit_code, receipt, b"secret-token")

                expected = RuntimeError if exit_code else ValueError
                with (
                    self.subTest(exit_code=exit_code, receipt=receipt),
                    patch("vm_runner.local._archive_tool"),
                    patch("vm_runner.local.run_cancellable", side_effect=export),
                    self.assertRaises(expected) as failure,
                ):
                    pack_source(self.source, destination, gh="/usr/bin/false")
                self.assertNotIn("secret-token", str(failure.exception))
                self.assertEqual(list(root.iterdir()), [])


class SourcesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(
            patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())})
        )

    def test_manifest_requires_each_enrolled_repository_once_at_its_immutable_commit(self):
        revision = "a" * 40
        config = source_config({"test/source": {"id": 2}})
        invalid = "Source manifest must map HTTPS Git URLs to immutable revisions"
        enrolled = "Source manifest must match the enrolled GitHub repositories"
        documents = [
            (b"{}", invalid),
            (b"[]", invalid),
            (b"{\xff}", invalid),
            (b"{", invalid),
            (json.dumps({SOURCE_URL: "main"}).encode(), invalid),
            (json.dumps({SOURCE_URL: 7}).encode(), invalid),
            (json.dumps({SOURCE_URL: revision.upper()}).encode(), invalid),
            (json.dumps({"https://github.com/test/other.git": revision}).encode(), enrolled),
            (
                f'{{"{SOURCE_URL}":"{revision}","{SOURCE_URL}":"{revision}"}}'.encode(),
                "Duplicate URL in source manifest",
            ),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for content, diagnostic in documents:
                github = Mock()
                github.request.return_value = repository_file(content)
                with (
                    self.subTest(content=content),
                    patch("vm_runner.sources.pack_source") as export,
                    self.assertRaisesRegex(ValueError, f"^{diagnostic}$"),
                ):
                    prepare(config, "test/consumer", "c" * 40, github, root)
                github.verify_repository.assert_not_called()
                export.assert_not_called()
                self.assertEqual(list(root.iterdir()), [])

    def test_manifest_requires_plain_canonical_https_urls(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, destination = root / "source.zip", root / "offline.zip"
            archive.touch()
            for invalid in (
                "test/source",
                "http://git.example.org/project",
                "https://operator@git.example.org/project",
                "https://git.example.org/project?rev=main",
                "https://git.example.org/project#branch",
                "https://Git.Example.Org/project",
                "https://git.example.org/a/../project",
                "https://git.example.org/./project",
                "https://git.example.org/pro\tject",
            ):
                with (
                    self.subTest(url=invalid),
                    self.assertRaisesRegex(ValueError, "must map HTTPS Git URLs"),
                ):
                    validate_pinned_archive(
                        archive, destination, pin_bytes=json.dumps({invalid: "a" * 40}).encode()
                    )
            self.assertFalse(destination.exists())

    def test_actions_reject_unenrolled_urls_before_fetching_any_dependency(self):
        config = source_config({"test/source": {"id": 2}})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for invalid in (
                "http://github.com/test/source.git",
                "https://git.example.org/test/source.git",
                "https://github.com/test/source",
            ):
                github = Mock()
                github.request.return_value = repository_file(
                    json.dumps({SOURCE_URL: "a" * 40, invalid: "b" * 40}).encode()
                )
                with self.subTest(url=invalid), patch("vm_runner.sources.pack_source") as export:
                    with self.assertRaisesRegex(ValueError, "must match the enrolled"):
                        prepare(config, "test/consumer", "c" * 40, github, root)
                    github.verify_repository.assert_not_called()
                    export.assert_not_called()
                    self.assertEqual(list(root.iterdir()), [])

    def test_preparation_fetches_only_the_declared_manifest_at_the_job_commit(self):
        content = json.dumps({SOURCE_URL: "a" * 40}, indent=2).encode("utf-16")
        github = Mock()
        github.request.return_value = repository_file(content)
        config = source_config({"test/source": {"id": 2}})
        config["host"] = {"gh": "/operator's tools/gh"}
        config["repositories"]["test/consumer"]["source_manifest"] = "ci/build inputs/pins.json"
        with tempfile.TemporaryDirectory() as temporary:

            def export(source, path, *, cancel, gh, companion):
                self.assertEqual(source["revision"], "a" * 40)
                self.assertEqual(gh, config["host"]["gh"])
                data = b"fixture pack"
                path.write_bytes(data)
                return hashlib.sha256(data).hexdigest()

            with patch("vm_runner.sources.pack_source", side_effect=export):
                archive, sources = prepare(
                    config, "test/consumer", "c" * 40, github, Path(temporary)
                )
            github.request.assert_called_once_with(
                "repos/test/consumer/contents/ci/build%20inputs/pins.json?ref=" + "c" * 40
            )
            github.verify_repository.assert_called_once_with("test/source", {"id": 2})
            with zipfile.ZipFile(archive) as packed:
                self.assertEqual(set(packed.namelist()), {"manifest.json", "0.pack"})
                self.assertEqual(json.loads(packed.read("manifest.json")), sources)
                self.assertEqual(
                    hashlib.sha256(packed.read("0.pack")).hexdigest(), sources[0]["sha256"]
                )

    def test_source_writer_and_host_binding_reject_same_size_tampering(self):
        second = "test/second"
        content = json.dumps(
            {SOURCE_URL: "a" * 40, f"https://github.com/{second}.git": "b" * 40}
        ).encode()
        github = Mock()
        github.request.return_value = repository_file(content)
        config = source_config({"test/source": {"id": 2}, second: {"id": 3}})

        def export(source, path, **options):
            if target == "during write" and source["repository"] == second:
                change_archive(path.parent / "sources.zip")
            data = b"fixture pack" * 8192
            path.write_bytes(data)
            return hashlib.sha256(data).hexdigest()

        def write_archive(pending, *args, **options):
            receipt = _write_archive(pending, *args, **options)
            if target == "after write":
                change_archive(pending if windows else options["archive"])
            elif target == "replacement":
                archive = options["archive"]
                substitute = pending.parent / "substitute.zip"
                substitute.write_bytes(archive.read_bytes())
                substitute.chmod(0o600)
                substitute.replace(archive)
            return receipt

        def change_archive(changed):
            before = changed.stat()
            data = changed.read_bytes()
            modified = data.replace(b"fixture pack", b"changed pack", 1)
            self.assertNotEqual(data, modified)
            with changed.open("r+b") as stream:
                stream.write(modified)
            os.utime(changed, ns=(before.st_atime_ns, before.st_mtime_ns))

        for windows, target, error, message in (
            (True, "during write", ValueError, "Source archive changed after writing"),
            (True, "after write", RuntimeError, "Source archive changed after writing"),
            (False, "during write", ValueError, "Source archive changed after writing"),
            (False, "after write", ValueError, "verified snapshot changed"),
            (False, "replacement", ValueError, "verified snapshot changed"),
        ):
            with (
                self.subTest(windows=windows, target=target),
                tempfile.TemporaryDirectory() as temporary,
                patch("vm_runner.sources.SOURCE_PACK_WORKERS", 1),
                patch("vm_runner.sources.pack_source", side_effect=export),
                patch("vm_runner.sources._write_archive", side_effect=write_archive),
            ):
                directory = Path(temporary)
                previous = directory / "sources.zip"
                previous.write_bytes(b"previous complete archive")
                with (
                    self.assertRaisesRegex(error, message),
                    prepared(
                        config, "test/consumer", "c" * 40, github, directory, windows_upload=windows
                    ),
                ):
                    self.fail("Tampered archive was accepted")
                if windows:
                    self.assertEqual(previous.read_bytes(), b"previous complete archive")
                self.assertEqual(list(directory.iterdir()), [previous])

    def test_optional_capture_makes_no_remote_request(self):
        config = {"repositories": {"test/consumer": {}}}
        github = Mock()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.assertEqual(
                prepare(config, "test/consumer", "c" * 40, github, directory), (None, [])
            )
            self.assertEqual(list(directory.iterdir()), [])
        self.assertEqual(github.mock_calls, [])

    def test_source_capture_configuration_requires_safe_path_and_repository_identities(self):
        example = Path(__file__).resolve().parents[1] / "vm_runner/config.example.toml"
        base = load(example)
        name = "example/desktop-app"
        sources = {"example/build-tools": {"id": 2}}
        valid = {"source_manifest": SOURCE_MANIFEST, "sources": sources}
        invalid_settings = [{"source_manifest": SOURCE_MANIFEST}, {"sources": sources}]
        for path in ("", ".", "/etc/pins", "../pins", "ci/../pins", "ci\\pins", True):
            invalid_settings.append(valid | {"source_manifest": path})
        for identities in (
            [],
            {},
            {"../escape": {"id": 2}},
            {"test/build-tools": {"id": 0}},
            {"test/build-tools": {"id": True}},
            {"test/build-tools": "not an identity"},
        ):
            invalid_settings.append(valid | {"sources": identities})
        for invalid in invalid_settings:
            candidate = copy.deepcopy(base)
            candidate["repositories"][name].update(invalid)
            with (
                self.subTest(settings=invalid),
                patch("vm_runner.config.tomllib.loads", return_value=candidate),
                self.assertRaises(ValueError),
            ):
                load(example)
        base["repositories"][name].update(valid)
        with patch("vm_runner.config.tomllib.loads", return_value=base):
            self.assertEqual(load(example)["repositories"][name]["sources"], sources)

    def test_root_commit_pack_exports_source_without_authentication_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository = root / "source"
            repository.mkdir()

            fixture_git(repository, "init")
            (repository / "payload.txt").write_text("immutable source")
            fixture_git(repository, "add", ".")
            fixture_git(repository, "commit", "--no-gpg-sign", "-m", "Fixture source")
            revision = fixture_git(repository, "rev-parse", "HEAD")
            content = json.dumps({SOURCE_URL: revision}).encode()
            github = Mock()
            github.request.return_value = repository_file(content)
            config = source_config({"test/source": {"id": 2}})

            def export(source, destination, *, cancel, gh, companion):
                return _export_source_git_pack(
                    repository, destination, source["revision"], cancel=cancel, companion=companion
                )

            responses = Mock()

            @contextmanager
            def observe_responses(*args, **kwargs):
                with _source_zip(*args, **kwargs) as (commands, request, receive):
                    responses.side_effect = receive
                    yield commands, request, responses

            with (
                patch.dict("os.environ", {"GH_TOKEN": "host-management-sentinel"}),
                patch("vm_runner.sources.pack_source", side_effect=export),
                patch("subprocess.run", wraps=subprocess.run) as run,
                patch.object(source_inputs, "_source_zip", observe_responses),
                prepared(config, "test/consumer", "c" * 40, github, root, windows_upload=True) as (
                    archive,
                    receipt,
                    snapshot,
                ),
            ):
                sources = receipt["manifest"]
                upload_stat = os.fstat(snapshot.stream.fileno())
                self.assertNotEqual(upload_stat.st_ino, archive.stat().st_ino)
                self.assertEqual(upload_stat.st_nlink, 0)
                self.assertFalse(snapshot.stream.writable())
                self.assertEqual(snapshot.stream.read(), archive.read_bytes())
                self.assertEqual(snapshot.sha256, receipt["sha256"])
                self.assertEqual(snapshot.manifest_sha256, receipt["manifestSHA256"])
            self.assertEqual(
                [call.args[0][1] for call in run.call_args_list],
                ["--tart-extractor-protocol"],
            )
            self.assertEqual(
                [call.kwargs for call in responses.call_args_list], [{}, {"timeout": None}]
            )
            github.verify_repository.assert_called_once_with("test/source", {"id": 2})
            self.assertEqual(sources[0]["revision"], revision)
            manifest_path = root / SOURCE_MANIFEST
            manifest_path.parent.mkdir(parents=True)
            manifest_path.write_bytes(content)
            frozen = root / "validated.zip"
            with patch("subprocess.run", wraps=subprocess.run) as run:
                validated = validate_archive(archive, root, frozen, source_manifest=SOURCE_MANIFEST)
            self.assertEqual(
                [call.args[0][1] for call in run.call_args_list],
                ["--tart-extractor-protocol", "--capture-source-pins-v1"],
            )
            self.assertEqual(validated["manifest"], sources)
            self.assertEqual(validated["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
            with zipfile.ZipFile(archive) as packed:
                self.assertEqual(set(packed.namelist()), {"manifest.json", "0.pack"})
                data = packed.read("0.pack")
                encoded = packed.read("manifest.json")
                manifest = json.loads(encoded)
                digest = hashlib.sha256(encoded).hexdigest()
                self.assertEqual(receipt["manifestSHA256"], digest)
                self.assertEqual(validated["manifestSHA256"], digest)
                self.assertEqual(hashlib.sha256(data).hexdigest(), manifest[0]["sha256"])
                self.assertNotIn(b"host-management-sentinel", data)
                pack = root / "source.pack"
                pack.write_bytes(data)
            mirror = root / "consumer.git"
            with pack.open("rb") as stream:
                restore_pack(stream, mirror, revision)
            self.assertEqual(fixture_git(mirror, "show", "HEAD:payload.txt"), "immutable source")
            self.assertEqual(fixture_git(mirror, "rev-list", "--all"), revision)
            self.assertNotIn("credential", (mirror / "config").read_text())

            original = archive.read_bytes()
            with capture_pinned_archive(archive, root, pin_bytes=content) as capture:
                self.assertEqual(capture.path.name, "sources.zip")
                self.assertEqual(capture.path.parent.stat().st_mode & 0o777, 0o700)
                self.assertEqual(capture.path.stat().st_mode & 0o777, 0o400)
                self.assertFalse(capture.stream.writable())
                self.assertEqual(capture.receipt, validated)
                archive.write_bytes(b"caller ZIP replaced after capture")
                capture.verify()
                self.assertEqual(capture.stream.read(), original)

                replacement = capture.path.with_suffix(".replacement")
                replacement.write_bytes(original)
                replacement.chmod(0o400)
                replacement.replace(capture.path)
                with self.assertRaisesRegex(ValueError, "verified snapshot changed"):
                    capture.verify()
            self.assertTrue(capture.stream.closed)
            self.assertFalse(capture.path.parent.exists())

            archive.write_bytes(original)
            run = source_inputs.run_cancellable

            def rewrite_after_verification(command, *args, **kwargs):
                result = run(command, *args, **kwargs)
                staged = Path(command[3])
                info = staged.stat()
                staged.chmod(0o600)
                staged.write_bytes(b"X" + original[1:])
                os.utime(staged, ns=(info.st_atime_ns, info.st_mtime_ns))
                staged.chmod(0o400)
                return result

            with (
                patch.object(
                    source_inputs, "run_cancellable", side_effect=rewrite_after_verification
                ),
                self.assertRaisesRegex(ValueError, "verified snapshot changed"),
                capture_pinned_archive(archive, root, pin_bytes=content),
            ):
                self.fail("Modified ZIP was accepted")
            self.assertFalse(list(root.glob(".source-intake-*")))

    def test_offline_source_archive_refuses_nonregular_inputs_without_blocking(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pins.json").write_text(json.dumps({SOURCE_URL: "a" * 40}))
            pipe = root / "sources.zip"
            os.mkfifo(pipe)
            frozen = root / "frozen.zip"
            code = (
                "import sys\n"
                "from pathlib import Path\n"
                "from vm_runner.sources import validate_archive\n"
                "validate_archive(*map(Path, sys.argv[1:]), source_manifest='pins.json')"
            )
            for source in (pipe, root):
                with self.subTest(source=source):
                    result = subprocess.run(
                        [sys.executable, "-B", "-c", code, str(source), str(root), str(frozen)],
                        cwd=Path(__file__).resolve().parents[1],
                        env=os.environ | {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())},
                        text=True,
                        capture_output=True,
                        timeout=5,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(
                        "Offline source archive: requires a readable regular file", result.stderr
                    )
                    self.assertFalse(frozen.exists())

    def test_partial_offline_pin_count_times_out_with_an_inherited_pipe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, destination = root / "source.zip", root / "offline.zip"
            child_started = root / "child-started"
            archive.touch()
            companion = root / "companion"
            program = root / "companion.py"
            program.write_text(
                "import subprocess, sys\n"
                "from pathlib import Path\n"
                "sys.stdin.buffer.read()\n"
                "Path(sys.argv[3]).write_bytes(b'staged')\n"
                "sys.stdout.buffer.write(b'\\x00\\x00')\n"
                "sys.stdout.flush()\n"
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                f"Path({os.fspath(child_started)!r}).touch()\n"
            )
            companion.write_text(
                f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -B {shlex.quote(str(program))} "$@"\n'
            )
            companion.chmod(0o700)
            with (
                patch("vm_runner.sources.SOURCE_ZIP_TIMEOUT", 1.0),
                self.assertRaises(subprocess.TimeoutExpired) as error,
            ):
                validate_pinned_archive(
                    archive,
                    destination,
                    pin_bytes=json.dumps({SOURCE_URL: "a" * 40}).encode(),
                    companion=Mock(path=companion),
                )
            self.assertEqual(error.exception.timeout, 1.0)
            self.assertTrue(child_started.exists())
            self.assertFalse(destination.exists())
            self.assertFalse(list(root.glob(".source-intake-*")))

    def test_offline_pin_count_allows_verification_past_the_initial_timeout(self):
        pins = json.dumps({SOURCE_URL: "a" * 40}).encode()
        content = b"verified archive"
        receipt = {
            "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "manifest": [{"url": SOURCE_URL, "revision": "a" * 40}],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, destination = root / "source.zip", root / "offline.zip"
            archive.touch()

            def spawn(command, *, stdout, **_options):
                def communicate(*, input, timeout):
                    if input is not None:
                        self.assertEqual(input, pins)
                        os.write(stdout.fileno(), (1).to_bytes(4, "big"))
                        raise subprocess.TimeoutExpired(command, timeout)
                    staged = Path(command[3])
                    staged.write_bytes(content)
                    staged.chmod(0o400)
                    response = receipt | {"stagedIdentity": _identity(staged.stat())}
                    os.write(stdout.fileno(), json.dumps(response).encode())
                    return None, b""

                process = Mock(returncode=0)
                process.communicate.side_effect = communicate
                return process

            with (
                patch("vm_runner.state.subprocess.Popen", side_effect=spawn),
                patch("vm_runner.state.time.monotonic", side_effect=[10.0, 10.0, 311.0]),
            ):
                self.assertEqual(
                    validate_pinned_archive(
                        archive, destination, pin_bytes=pins, companion=Mock(path="companion")
                    ),
                    receipt,
                )
            self.assertEqual(destination.read_bytes(), content)

    def test_source_fetches_are_bounded_and_preserve_serial_checks_and_pin_order(self):
        pins = {f"test/source-{index}": "a" * 40 for index in (3, 1, 2, 0, 4)}
        allowed = {name: {"id": index + 2} for index, name in enumerate(sorted(pins))}
        config = source_config(allowed)
        content = json.dumps(
            {f"https://github.com/{name}.git": rev for name, rev in pins.items()}
        ).encode()
        github = Mock()
        github.request.return_value = repository_file(content)
        verified = []
        caller = threading.current_thread()
        first_batch = threading.Barrier(4, timeout=5)

        def verify(repository, identity):
            self.assertIs(threading.current_thread(), caller)
            self.assertEqual(identity, allowed[repository])
            verified.append(repository)

        def export(source, path, *, cancel, gh, companion):
            self.assertEqual(gh, "gh")
            self.assertIn(source["repository"], verified)
            if path.stem == "4":
                self.assertFalse(list(path.parent.glob("*.pack")))
            else:
                first_batch.wait()
            data = source["repository"].encode()
            path.write_bytes(data)
            return hashlib.sha256(data).hexdigest()

        github.verify_repository.side_effect = verify
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("vm_runner.sources.pack_source", side_effect=export),
        ):
            archive, sources = prepare(config, "test/consumer", "c" * 40, github, Path(temporary))
            self.assertEqual(verified, list(pins))
            self.assertEqual([source["repository"] for source in sources], list(pins))
            with zipfile.ZipFile(archive) as packed:
                self.assertEqual(
                    packed.namelist(), [f"{index}.pack" for index in range(5)] + ["manifest.json"]
                )
                for source in sources:
                    self.assertEqual(packed.read(source["pack"]).decode(), source["repository"])

    def test_changed_online_pack_does_not_replace_a_complete_archive(self):
        config = source_config({"test/source": {"id": 2}})
        github = Mock()
        github.request.return_value = repository_file(json.dumps({SOURCE_URL: "a" * 40}).encode())

        def export(source, path, *, cancel, gh, companion):
            path.write_bytes(b"replaced pack")
            return hashlib.sha256(b"verified pack").hexdigest()

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("vm_runner.sources.pack_source", side_effect=export),
        ):
            root = Path(temporary)
            existing = root / "sources.zip"
            existing.write_bytes(b"previous complete archive")
            with self.assertRaisesRegex(ValueError, "Source pack changed after Git verification"):
                prepare(config, "test/consumer", "c" * 40, github, root)
            self.assertEqual(existing.read_bytes(), b"previous complete archive")
            self.assertEqual(list(root.iterdir()), [existing])

    def test_actions_manifest_fits_the_windows_guest_record_limit(self):
        def export(source, path, **kwargs):
            content = source["repository"].encode()
            path.write_bytes(content)
            return hashlib.sha256(content).hexdigest()

        limit = MAXIMUM_RECORD_BYTES
        # Each extra character appears in both the repository name and its URL.
        for count, padding, size in ((71, (70, 70, 69), limit), (72, (49, 48), limit + 1)):
            names = [f"test/source-{index:02d}" for index in range(count)]
            for index, length in enumerate(padding):
                names[index] += "x" * length
            config = source_config({name: {"id": index} for index, name in enumerate(names, 1)})
            github = Mock()
            pins = {f"https://github.com/{name}.git": "a" * 40 for name in names}
            github.request.return_value = repository_file(json.dumps(pins).encode())

            with (
                self.subTest(size=size),
                tempfile.TemporaryDirectory() as temporary,
                patch("vm_runner.sources.pack_source", side_effect=export),
            ):
                root = Path(temporary)
                job = (config, "test/consumer", "c" * 40, github, root)
                archive, manifest = prepare(*job)
                tart_archive = archive.read_bytes()
                with zipfile.ZipFile(archive) as packed:
                    payload = packed.read("manifest.json")
                self.assertEqual(len(payload), size)
                self.assertEqual(manifest, json.loads(payload))
                self.assertEqual(names, [entry["repository"] for entry in manifest])

                if size == limit:
                    with prepared(*job, windows_upload=True) as (_, receipt, snapshot):
                        self.assertEqual(receipt["manifest"], manifest)
                        self.assertEqual(snapshot.stream.read(), tart_archive)
                        self.assertEqual(
                            snapshot.manifest_sha256, hashlib.sha256(payload).hexdigest()
                        )
                else:
                    with (
                        self.assertRaisesRegex(
                            ValueError, "Source archive requires a bounded manifest"
                        ),
                        prepared(*job, windows_upload=True),
                    ):
                        self.fail("An oversized manifest was accepted for Windows")
                    self.assertEqual(archive.read_bytes(), tart_archive)
                    self.assertEqual(list(root.iterdir()), [archive])

    def test_later_pack_failure_cancels_the_export_process_group_and_keeps_existing_archive(self):
        pins = {"test/first": "a" * 40, "test/second": "b" * 40}
        config = source_config({name: {"id": index + 2} for index, name in enumerate(pins)})
        github = Mock()
        content = json.dumps(
            {f"https://github.com/{name}.git": rev for name, rev in pins.items()}
        ).encode()
        github.request.return_value = repository_file(content)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            previous = root / "sources.zip"
            previous.write_bytes(b"previous complete archive")
            helper_ready = root / "helper-ready"
            config["host"] = {"gh": "/usr/bin/false"}
            program = """
import subprocess, sys, time
from pathlib import Path
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
Path(sys.argv[2]).write_bytes(b"partial export")
Path(sys.argv[1]).touch()
time.sleep(15)
"""
            actual_popen = subprocess.Popen
            process_groups = []

            def run(command, **options):
                if command[1] == "--tart-extractor-protocol":
                    return actual_popen(command, **options)
                self.assertTrue(options["start_new_session"])
                if command[1] != "--export-source-git-pack-v1":
                    process = actual_popen(command, **options)
                elif command[3] == "https://github.com/test/first.git":
                    process = actual_popen(
                        [sys.executable, "-c", program, helper_ready, command[4]], **options
                    )
                else:
                    deadline = time.monotonic() + 5
                    while not helper_ready.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(helper_ready.exists())
                    self.assertEqual(previous.read_bytes(), b"previous complete archive")
                    process = actual_popen([sys.executable, "-c", "raise SystemExit(9)"], **options)
                process_groups.append(process.pid)
                return process

            started = time.monotonic()
            with (
                patch("vm_runner.state.subprocess.Popen", side_effect=run),
                patch("vm_runner.state.os.killpg", wraps=os.killpg) as kill_group,
                self.assertRaisesRegex(
                    RuntimeError, r"^Host source Git operation failed \(exit 9\)$"
                ),
            ):
                prepare(config, "test/consumer", "c" * 40, github, root)
            # A child holding both output pipes would delay the return without group cleanup.
            self.assertLess(time.monotonic() - started, 10)
            self.assertCountEqual(
                [call.args[0] for call in kill_group.call_args_list], process_groups
            )
            self.assertEqual(set(root.iterdir()), {previous, helper_ready})
            self.assertEqual(previous.read_bytes(), b"previous complete archive")

    def test_identity_and_source_corruption_stop_before_pack_creation(self):
        config = source_config({"test/source": {"id": 2}})
        source = json.dumps({SOURCE_URL: "a" * 40}).encode()
        github = Mock()
        github.request.return_value = repository_file(source)
        github.verify_repository.side_effect = RuntimeError("identity changed")
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("vm_runner.sources.pack_source") as pack,
        ):
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                prepare(config, "test/consumer", "a" * 40, github, Path(temporary))
            pack.assert_not_called()
            github.request.return_value["size"] += 1
            with self.assertRaisesRegex(RuntimeError, "length differs"):
                prepare(config, "test/consumer", "a" * 40, github, Path(temporary))


if __name__ == "__main__":
    unittest.main()
