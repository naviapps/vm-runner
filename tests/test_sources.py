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
from tests._receipt_fixture import receipt_binary
from vm_runner.config import load
from vm_runner.git_pack import restore_git_pack, valid_source_url
from vm_runner.sources import (
    _git_output,
    _offline_git,
    _write_archive,
    pack_source,
    pinned_sources,
    prepared,
    validate_archive,
)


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


class SourcesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(
            patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())})
        )

    def test_manifest_requires_each_enrolled_repository_once_at_its_immutable_commit(self):
        allowed = {"test/source": {"id": 2}}
        revision = "a" * 40
        pins = {SOURCE_URL: revision}
        self.assertEqual(
            pinned_sources(json.dumps(pins), allowed),
            {SOURCE_URL: {"repository": "test/source", "revision": revision, "url": SOURCE_URL}},
        )
        for invalid in (
            {},
            [],
            {SOURCE_URL: "main"},
            {SOURCE_URL: 7},
            {SOURCE_URL: revision.upper()},
            {"https://github.com/test/other.git": revision},
            pins | {"https://github.com/test/extra.git": revision},
        ):
            with self.subTest(pins=invalid), self.assertRaises(ValueError):
                pinned_sources(json.dumps(invalid), allowed)
        with self.assertRaises(ValueError):
            pinned_sources(f'{{"{SOURCE_URL}":"{revision}","{SOURCE_URL}":"{revision}"}}')

    def test_local_manifest_keeps_same_repository_path_on_different_hosts_distinct(self):
        pins = {
            "https://git.example.org/group/team/library": "a" * 40,
            "https://source.example.org:8443/group/team/library": "b" * 40,
        }
        self.assertEqual(
            pinned_sources(json.dumps(pins)),
            {
                url: {"repository": url, "revision": revision, "url": url}
                for url, revision in pins.items()
            },
        )

    def test_manifest_requires_plain_canonical_https_urls(self):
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
            with self.subTest(url=invalid), self.assertRaises(ValueError):
                pinned_sources(json.dumps({invalid: "a" * 40}))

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
                    with self.assertRaises(ValueError):
                        prepare(config, "test/consumer", "c" * 40, github, root)
                    github.verify_repository.assert_not_called()
                    export.assert_not_called()
                    self.assertEqual(list(root.iterdir()), [])

    def test_preparation_fetches_only_the_declared_manifest_at_the_job_commit(self):
        content = json.dumps({SOURCE_URL: "a" * 40}).encode()
        github = Mock()
        github.request.return_value = repository_file(content)
        config = source_config({"test/source": {"id": 2}})
        config["host"] = {"gh": "/operator's tools/gh"}
        config["repositories"]["test/consumer"]["source_manifest"] = "ci/build inputs/pins.json"
        with tempfile.TemporaryDirectory() as temporary:

            def export(source, path, *, cancel, gh):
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

    def test_windows_capture_rejects_tampering_before_publishing_sources(self):
        content = json.dumps({SOURCE_URL: "a" * 40}).encode()
        github = Mock()
        github.request.return_value = repository_file(content)
        config = source_config({"test/source": {"id": 2}})

        def export(source, path, **options):
            data = b"fixture pack"
            path.write_bytes(data)
            return hashlib.sha256(data).hexdigest()

        def change_archive(pending, *args, **options):
            receipt = _write_archive(pending, *args, **options)
            content = pending.read_bytes()
            pending.write_bytes(content.replace(b"fixture pack", b"changed pack", 1))
            return receipt

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("vm_runner.sources.pack_source", side_effect=export),
            patch("vm_runner.sources._write_archive", side_effect=change_archive),
        ):
            directory = Path(temporary)
            with (
                self.assertRaisesRegex(RuntimeError, "Source archive changed after writing"),
                prepared(config, "test/consumer", "c" * 40, github, directory, windows_upload=True),
            ):
                self.fail("Tampered archive was accepted")
            self.assertEqual(list(directory.iterdir()), [])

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

    def test_host_pack_credentials_are_scoped_to_https_github_and_accept_quoted_paths(self):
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
                pack_source(
                    {"repository": "test/source", "revision": "a" * 40, "url": SOURCE_URL},
                    root / "fixture.pack",
                    gh=str(gh),
                )
            helper = next(
                arg
                for arg in git.call_args.args[0]
                if arg.startswith("credential.https://github.com.helper=")
            )
            for protocol, host, accepted in (
                ("https", "github.com", True),
                ("http", "github.com", False),
                ("https", "git.example.org", False),
            ):
                with self.subTest(protocol=protocol, host=host):
                    response = subprocess.run(
                        [
                            "/usr/bin/git",
                            "-c",
                            "credential.helper=",
                            "-c",
                            helper,
                            "credential",
                            "fill",
                        ],
                        text=True,
                        input=f"protocol={protocol}\nhost={host}\n\n",
                        cwd=root,
                        env={
                            "HOME": str(root),
                            "PATH": "/usr/bin:/bin",
                            "GIT_CONFIG_GLOBAL": os.devnull,
                            "GIT_CONFIG_NOSYSTEM": "1",
                            "GIT_TERMINAL_PROMPT": "0",
                        },
                        capture_output=True,
                        timeout=5,
                    )
                    self.assertEqual(response.returncode == 0, accepted)
                    self.assertEqual("username=fixture\n" in response.stdout, accepted)
            with patch("vm_runner.sources._git_output") as git:
                with self.assertRaises(ValueError):
                    pack_source(
                        {
                            "repository": "test/source",
                            "revision": "a" * 40,
                            "url": "https://git.example.org/test/source.git",
                        },
                        root / "fixture.pack",
                    )
                git.assert_not_called()

    def test_source_url_rejects_alias_ports_unsafe_segments_and_git_configuration_syntax(self):
        for suffix in (
            ":0/r",
            ":0443/r",
            ":443/r",
            ":65536/r",
            "/r/",
            "//r",
            "/.GiT/r",
            "/r;comment",
            "/r%2fs",
            '/r"x',
            "/r\\x",
            "/r\nkey=value",
        ):
            with self.subTest(suffix=suffix):
                self.assertFalse(valid_source_url("https://example.org" + suffix))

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
            with patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}):
                validated = validate_archive(archive, root, frozen, source_manifest=SOURCE_MANIFEST)
            self.assertEqual(validated["manifest"], sources)
            self.assertEqual(validated["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
            with zipfile.ZipFile(archive) as packed:
                self.assertEqual(set(packed.namelist()), {"manifest.json", "0.pack"})
                data = packed.read("0.pack")
                manifest = json.loads(packed.read("manifest.json"))
                self.assertEqual(hashlib.sha256(data).hexdigest(), manifest[0]["sha256"])
                self.assertNotIn(b"host-management-sentinel", data)
                pack = root / "source.pack"
                pack.write_bytes(data)
            git = _offline_git(
                path="/usr/bin:/bin", timeout=30, error="Source fixture restore failed"
            )
            mirror = root / "consumer.git"
            with pack.open("rb") as stream:
                restore_git_pack(git, stream, mirror, revision)
            self.assertEqual(git("-C", mirror, "show", "HEAD:payload.txt"), "immutable source")
            self.assertEqual(git("-C", mirror, "rev-list", "--all"), revision)
            self.assertNotIn("credential", (mirror / "config").read_text())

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

    def test_source_fetches_are_bounded_and_preserve_serial_checks_and_pin_order(self):
        pins = {f"test/source-{index}": "a" * 40 for index in range(5)}
        allowed = {name: {"id": index + 2} for index, name in enumerate(pins)}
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

        def export(source, path, *, cancel, gh):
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

        def export(source, path, *, cancel, gh):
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

    def test_actions_archive_can_exceed_the_offline_manifest_limit(self):
        names = [f"test/source-{index:02d}" for index in range(80)]
        config = source_config({name: {"id": index} for index, name in enumerate(names, 1)})
        github = Mock()
        pins = {f"https://github.com/{name}.git": "a" * 40 for name in names}
        github.request.return_value = repository_file(json.dumps(pins).encode())

        def export(source, path, **kwargs):
            content = source["repository"].encode()
            path.write_bytes(content)
            return hashlib.sha256(content).hexdigest()

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("vm_runner.sources.pack_source", side_effect=export),
        ):
            archive, manifest = prepare(config, "test/consumer", "c" * 40, github, Path(temporary))
            with zipfile.ZipFile(archive) as packed:
                payload = packed.read("manifest.json")
            self.assertGreater(len(payload), 16 * 1024)
            self.assertEqual(manifest, json.loads(payload))
            self.assertEqual(names, [entry["repository"] for entry in manifest])

    def test_later_pack_failure_cancels_git_and_keeps_existing_archive(self):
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
                patch("vm_runner.sources.pack_source", side_effect=export),
                self.assertRaisesRegex(RuntimeError, "second export failed"),
            ):
                prepare(config, "test/consumer", "c" * 40, github, root)
            # A child holding both output pipes would delay the return without group cleanup.
            self.assertLess(time.monotonic() - started, 10)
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
