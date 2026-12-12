import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from tests._git_fixtures import git_line as fixture_git
from vm_runner.config import load
from vm_runner.sources import _git_output, bundle, pinned_sources, prepared, validate_archive


def prepare(config, repository, head, github, directory):
    with prepared(config, repository, head, github, directory) as (archive, manifest, _):
        return archive, manifest


def repository_file(content):
    return {
        "encoding": "base64",
        "size": len(content),
        "content": base64.b64encode(content).decode(),
    }


SOURCE_MANIFEST = "ci/inputs/sources.json"


def source_config(allowed):
    return {
        "repositories": {"test/consumer": {"source_manifest": SOURCE_MANIFEST, "sources": allowed}}
    }


class SourcesTests(unittest.TestCase):
    def test_manifest_requires_each_enrolled_repository_once_at_its_immutable_commit(self):
        allowed = {"test/source": {"id": 2}}
        revision = "a" * 40
        pins = {"test/source": revision}
        self.assertEqual(
            pinned_sources(json.dumps(pins), allowed),
            {
                "test/source": {
                    "repository": "test/source",
                    "revision": revision,
                    "url": "https://github.com/test/source.git",
                }
            },
        )
        for invalid in (
            {},
            [],
            {"test/source": "main"},
            {"test/source": 7},
            {"test/source": revision.upper()},
            {"test/other": revision},
            pins | {"test/extra": revision},
        ):
            with self.subTest(pins=invalid), self.assertRaises(ValueError):
                pinned_sources(json.dumps(invalid), allowed)
        with self.assertRaises(ValueError):
            pinned_sources('{"test/source":"%s","test/source":"%s"}' % (revision, revision))
        for name in ("../escape", "owner/repo/extra", "https://github.com/test/source.git"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                pinned_sources(json.dumps({name: revision}))

    def test_preparation_fetches_only_the_declared_manifest_at_the_job_commit(self):
        content = json.dumps({"test/source": "a" * 40}).encode()
        github = Mock()
        github.request.return_value = repository_file(content)
        config = source_config({"test/source": {"id": 2}})
        config["host"] = {"gh": "/operator's tools/gh"}
        config["repositories"]["test/consumer"]["source_manifest"] = "ci/build inputs/pins.json"
        with tempfile.TemporaryDirectory() as temporary:

            def export(source, path, *, cancel, gh):
                self.assertEqual(source["revision"], "a" * 40)
                self.assertEqual(gh, config["host"]["gh"])
                path.write_bytes(b"fixture bundle")

            with patch("vm_runner.sources.bundle", side_effect=export):
                archive, sources = prepare(
                    config, "test/consumer", "c" * 40, github, Path(temporary)
                )
            github.request.assert_called_once_with(
                "repos/test/consumer/contents/ci/build%20inputs/pins.json?ref=" + "c" * 40
            )
            github.verify_repository.assert_called_once_with("test/source", {"id": 2})
            with zipfile.ZipFile(archive) as packed:
                self.assertEqual(set(packed.namelist()), {"manifest.json", "0.bundle"})
                self.assertEqual(json.loads(packed.read("manifest.json")), sources)
                self.assertEqual(
                    hashlib.sha256(packed.read("0.bundle")).hexdigest(), sources[0]["sha256"]
                )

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

    def test_git_credential_helper_accepts_an_executable_with_spaces_and_an_apostrophe(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            gh = root / "operator's gh"
            gh.write_text(
                '#!/bin/sh\ntest "$1 $2 $3" = "auth git-credential get" || exit 91\n'
                "printf 'username=fixture\\npassword=fixture\\n'\n"
            )
            gh.chmod(0o700)
            with (
                patch(
                    "vm_runner.sources._git_output", side_effect=RuntimeError("Git fixture")
                ) as git,
                self.assertRaisesRegex(RuntimeError, "Git fixture"),
            ):
                bundle(
                    {"revision": "a" * 40, "url": "https://github.com/test/source.git"},
                    root / "fixture.bundle",
                    gh=str(gh),
                )
            helper = next(
                arg for arg in git.call_args.args[0] if arg.startswith("credential.helper=")
            )
            credentials = subprocess.check_output(
                ["/usr/bin/git", "-c", "credential.helper=", "-c", helper, "credential", "fill"],
                text=True,
                input="protocol=https\nhost=example.invalid\n\n",
                cwd=root,
                env={
                    "HOME": str(root),
                    "PATH": "/usr/bin:/bin",
                    "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_TERMINAL_PROMPT": "0",
                },
                timeout=5,
            )
            self.assertIn("username=fixture\n", credentials)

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

    def test_complete_bundle_exports_source_without_authentication_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository = root / "source"
            repository.mkdir()

            fixture_git(repository, "init")
            (repository / "payload.txt").write_text("immutable source")
            fixture_git(repository, "add", ".")
            fixture_git(repository, "commit", "--no-gpg-sign", "-m", "Fixture source")
            revision = fixture_git(repository, "rev-parse", "HEAD")
            content = json.dumps({"test/source": revision}).encode()
            github = Mock()
            github.request.return_value = repository_file(content)
            config = source_config({"test/source": {"id": 2}})
            actual_popen = subprocess.Popen

            def redirect(command, **kwargs):
                if "fetch" in command:
                    command = [
                        str(repository) if value == "https://github.com/test/source.git" else value
                        for value in command
                    ]
                return actual_popen(command, **kwargs)

            with (
                patch.dict("os.environ", {"GH_TOKEN": "host-management-sentinel"}),
                patch("vm_runner.sources.subprocess.Popen", side_effect=redirect),
            ):
                archive, sources = prepare(config, "test/consumer", "c" * 40, github, root)
            github.verify_repository.assert_called_once_with("test/source", {"id": 2})
            self.assertEqual(sources[0]["revision"], revision)
            manifest_path = root / SOURCE_MANIFEST
            manifest_path.parent.mkdir(parents=True)
            manifest_path.write_bytes(content)
            frozen = root / "validated.zip"
            validated = validate_archive(archive, root, frozen, source_manifest=SOURCE_MANIFEST)
            self.assertEqual(validated["manifest"], sources)
            self.assertEqual(validated["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
            with zipfile.ZipFile(archive) as packed:
                self.assertEqual(set(packed.namelist()), {"manifest.json", "0.bundle"})
                data = packed.read("0.bundle")
                manifest = json.loads(packed.read("manifest.json"))
                self.assertEqual(hashlib.sha256(data).hexdigest(), manifest[0]["sha256"])
                self.assertNotIn(b"host-management-sentinel", data)
                bundle = root / "source.bundle"
                bundle.write_bytes(data)
            checkout = root / "consumer"
            subprocess.run(
                ["git", "clone", str(bundle), str(checkout)], check=True, capture_output=True
            )
            self.assertEqual((checkout / "payload.txt").read_text(), "immutable source")
            self.assertNotIn("credential", (checkout / ".git/config").read_text())

    def test_offline_source_archive_refuses_nonregular_inputs_without_blocking(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pins.json").write_text(json.dumps({"test/source": "a" * 40}))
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
                        text=True,
                        capture_output=True,
                        timeout=5,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("Offline source archive must be a regular file", result.stderr)
                    self.assertFalse(frozen.exists())

    def test_source_fetches_are_bounded_and_preserve_serial_checks_and_pin_order(self):
        pins = {f"test/source-{index}": "a" * 40 for index in range(5)}
        allowed = {name: {"id": index + 2} for index, name in enumerate(pins)}
        config = source_config(allowed)
        content = json.dumps(pins).encode()
        github = Mock()
        github.request.return_value = repository_file(content)
        verified = []
        caller = threading.current_thread()
        first_batch = threading.Barrier(4, timeout=5)

        def verify(repository, identity):
            self.assertIs(threading.current_thread(), caller)
            self.assertEqual(identity, allowed[repository])
            verified.append(repository)

        def export(source, path, *, cancel, gh):
            self.assertEqual(gh, "gh")
            self.assertIn(source["repository"], verified)
            if path.stem == "4":
                self.assertFalse(list(path.parent.glob("*.bundle")))
            else:
                first_batch.wait()
            path.write_text(source["repository"], encoding="utf-8")

        github.verify_repository.side_effect = verify
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("vm_runner.sources.bundle", side_effect=export),
        ):
            archive, sources = prepare(config, "test/consumer", "c" * 40, github, Path(temporary))
            self.assertEqual(verified, list(pins))
            self.assertEqual([source["repository"] for source in sources], list(pins))
            with zipfile.ZipFile(archive) as packed:
                self.assertEqual(
                    packed.namelist(), [f"{index}.bundle" for index in range(5)] + ["manifest.json"]
                )
                for source in sources:
                    self.assertEqual(packed.read(source["bundle"]).decode(), source["repository"])

    def test_later_bundle_failure_cancels_git_and_keeps_existing_archive(self):
        pins = {"test/first": "a" * 40, "test/second": "b" * 40}
        config = source_config({name: {"id": index + 2} for index, name in enumerate(pins)})
        github = Mock()
        content = json.dumps(pins).encode()
        github.request.return_value = repository_file(content)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            previous = root / "sources.zip"
            previous.write_bytes(b"previous complete archive")
            helper_ready = root / "helper-ready"
            program = """
import subprocess, sys, time
from pathlib import Path
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
Path(sys.argv[1]).touch()
time.sleep(15)
"""

            def export(source, path, *, cancel, gh):
                if source["repository"] == "test/second":
                    deadline = time.monotonic() + 5
                    while not helper_ready.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(helper_ready.exists())
                    self.assertEqual(previous.read_bytes(), b"previous complete archive")
                    raise RuntimeError("second export failed")
                _git_output([sys.executable, "-c", program, str(helper_ready)], None, cancel)

            started = time.monotonic()
            with (
                patch("vm_runner.sources.bundle", side_effect=export),
                self.assertRaisesRegex(RuntimeError, "second export failed"),
            ):
                prepare(config, "test/consumer", "c" * 40, github, root)
            # A child holding both output pipes would delay the return without group cleanup.
            self.assertLess(time.monotonic() - started, 10)
            self.assertEqual(set(root.iterdir()), {previous, helper_ready})
            self.assertEqual(previous.read_bytes(), b"previous complete archive")

    def test_identity_and_source_corruption_stop_before_bundle_creation(self):
        config = source_config({"test/source": {"id": 2}})
        source = json.dumps({"test/source": "a" * 40}).encode()
        github = Mock()
        github.request.return_value = repository_file(source)
        github.verify_repository.side_effect = RuntimeError("identity changed")
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("vm_runner.sources.bundle") as bundle,
        ):
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                prepare(config, "test/consumer", "a" * 40, github, Path(temporary))
            bundle.assert_not_called()
            github.request.return_value["size"] += 1
            with self.assertRaisesRegex(RuntimeError, "length differs"):
                prepare(config, "test/consumer", "a" * 40, github, Path(temporary))


if __name__ == "__main__":
    unittest.main()
