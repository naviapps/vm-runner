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
from vm_runner import windows_runner_guest
from vm_runner.config import load
from vm_runner.sources import (
    _git_output,
    bundle,
    locked_sources,
    prepare,
    swift_sources,
    tooling_sources,
    validate_archive,
)


def repository_file(content):
    return {
        "encoding": "base64",
        "size": len(content),
        "content": base64.b64encode(content).decode(),
    }


class SourcesTests(unittest.TestCase):
    def lock(self, source, *, second=None):
        value = '[[package]]\nname="first"\nsource="' + source + '"\n'
        if second is not None:
            value += '[[package]]\nname="second"\nsource="' + second + '"\n'
        return value

    def test_git_sources_are_exact_allowlisted_and_deduplicated(self):
        source = "git+https://github.com/test/source.git?rev=" + "a" * 40 + "#" + "a" * 40
        self.assertEqual(
            len(locked_sources(self.lock(source, second=source), {"test/source": {"id": 2}})), 1
        )
        for invalid in (
            source.replace("test/source", "test/private"),
            source.replace("?rev=", "?branch="),
            source.replace("#" + "a" * 40, "#" + "b" * 40),
            source.replace("https://", "https://credential@"),
        ):
            with self.assertRaisesRegex(RuntimeError, "allowlisted immutable"):
                locked_sources(self.lock(invalid), {"test/source": {"id": 2}})
        with self.assertRaisesRegex(RuntimeError, "one immutable revision"):
            locked_sources(
                self.lock(source, second=source.replace("a" * 40, "b" * 40)),
                {"test/source": {"id": 2}},
            )
        with self.assertRaisesRegex(RuntimeError, "allowlisted immutable"):
            locked_sources(self.lock(source.replace("test/source", "../source")))

    def test_swift_pins_export_only_enrolled_exact_repositories(self):
        allowed = {"test/private": {"id": 2}}
        sources = swift_sources(
            json.dumps({"test/private": "a" * 40, "test/public": "b" * 40}), allowed
        )
        self.assertEqual(
            sources,
            [
                {
                    "repository": "test/private",
                    "revision": "a" * 40,
                    "url": "https://github.com/test/private.git",
                }
            ],
        )
        for pins in (
            {"test/private": "main"},
            {"test/private": "a" * 40, "../escape": "b" * 40},
            [],
        ):
            with self.subTest(pins=pins), self.assertRaises(RuntimeError):
                swift_sources(json.dumps(pins), allowed)

    def test_swift_enrollment_can_include_dependencies_not_pinned_by_this_revision(self):
        allowed = {"test/current": {"id": 2}, "test/future": {"id": 3}}
        selected = swift_sources(json.dumps({"test/current": "a" * 40}), allowed)
        self.assertEqual([source["repository"] for source in selected], ["test/current"])
        self.assertEqual(swift_sources(json.dumps({"test/public": "b" * 40}), allowed), [])

    def test_swift_source_preparation_verifies_identity_and_does_not_run_repository_code(self):
        content = json.dumps({"test/source": "a" * 40}).encode()
        github = Mock()
        github.request.return_value = repository_file(content)
        executable = "/operator's tools/gh"
        config = {
            "host": {"gh": executable},
            "repositories": {"test/consumer": {"swift_sources": {"test/source": {"id": 2}}}},
        }
        with tempfile.TemporaryDirectory() as temporary:

            def export(source, path, *, cancel, gh):
                self.assertEqual(source["revision"], "a" * 40)
                self.assertEqual(gh, executable)
                path.write_bytes(b"fixture bundle")

            with patch("vm_runner.sources.bundle", side_effect=export):
                archive, sources = prepare(
                    config, "test/consumer", "c" * 40, github, Path(temporary)
                )
            github.request.assert_called_once_with(
                "repos/test/consumer/contents/tools/swift-packages.json?ref=" + "c" * 40
            )
            github.verify_repository.assert_called_once_with("test/source", {"id": 2})
            with zipfile.ZipFile(archive) as packed:
                self.assertEqual(
                    hashlib.sha256(packed.read("0.bundle")).hexdigest(), sources[0]["sha256"]
                )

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

    def test_tooling_pins_require_the_exact_enrolled_repositories_and_full_commits(self):
        allowed = {"test/tooling": {"id": 2}}
        pins = {"test/tooling": "a" * 40}
        self.assertEqual(
            tooling_sources(json.dumps(pins), allowed),
            [
                {
                    "repository": "test/tooling",
                    "revision": "a" * 40,
                    "url": "https://github.com/test/tooling.git",
                }
            ],
        )
        for invalid in (
            {},
            [],
            {"test/tooling": "main"},
            {"../tooling": "a" * 40},
            {"test/tooling": 7},
            {"test/other": "a" * 40},
            pins | {"test/extra": "b" * 40},
        ):
            with self.subTest(pins=invalid), self.assertRaises(RuntimeError):
                tooling_sources(json.dumps(invalid), allowed)

    def test_tooling_only_preparation_uses_job_commit_identity_checks_and_existing_wire_format(
        self,
    ):
        content = json.dumps({"test/tooling": "a" * 40}).encode()
        github = Mock()
        github.request.return_value = repository_file(content)
        config = {
            "repositories": {"test/consumer": {"tooling_sources": {"test/tooling": {"id": 2}}}}
        }
        with tempfile.TemporaryDirectory() as temporary:
            with patch(
                "vm_runner.sources.bundle",
                side_effect=lambda source, path, **kwargs: path.write_bytes(b"bundle"),
            ) as export:
                archive, sources = prepare(
                    config, "test/consumer", "c" * 40, github, Path(temporary)
                )
            github.request.assert_called_once_with(
                "repos/test/consumer/contents/tools/tooling-sources.json?ref=" + "c" * 40
            )
            github.verify_repository.assert_called_once_with("test/tooling", {"id": 2})
            export.assert_called_once()
            with zipfile.ZipFile(archive) as packed:
                self.assertEqual(set(packed.namelist()), {"manifest.json", "0.bundle"})
                self.assertEqual(json.loads(packed.read("manifest.json")), sources)
                self.assertEqual(sources[0]["sha256"], hashlib.sha256(b"bundle").hexdigest())
            github.verify_repository.side_effect = RuntimeError("private/main boundary changed")
            with (
                patch("vm_runner.sources.bundle") as export,
                self.assertRaisesRegex(RuntimeError, "boundary changed"),
            ):
                prepare(config, "test/consumer", "c" * 40, github, Path(temporary))
            export.assert_not_called()

    def test_tooling_and_runtime_sources_deduplicate_but_reject_revision_and_identity_conflicts(
        self,
    ):
        cargo = self.lock("git+https://github.com/test/source.git?rev=" + "a" * 40 + "#" + "a" * 40)
        config = {
            "repositories": {
                "test/consumer": {
                    "cargo_sources": {"test/source": {"id": 2}},
                    "tooling_sources": {"test/source": {"id": 2}},
                }
            }
        }
        github = Mock()
        revision = ["a" * 40]

        def document(endpoint):
            content = (
                cargo if "/Cargo.lock?" in endpoint else json.dumps({"test/source": revision[0]})
            ).encode()
            return repository_file(content)

        github.request.side_effect = document
        with tempfile.TemporaryDirectory() as temporary:
            with patch(
                "vm_runner.sources.bundle",
                side_effect=lambda source, path, **kwargs: path.write_bytes(b"bundle"),
            ) as export:
                _, sources = prepare(config, "test/consumer", "c" * 40, github, Path(temporary))
            self.assertEqual(len(sources), 1)
            export.assert_called_once()
            revision[0] = "b" * 40
            with (
                patch("vm_runner.sources.bundle") as export,
                self.assertRaisesRegex(RuntimeError, "one immutable revision"),
            ):
                prepare(config, "test/consumer", "c" * 40, github, Path(temporary))
            export.assert_not_called()
            github.request.reset_mock()
            config["repositories"]["test/consumer"]["tooling_sources"]["test/source"]["id"] = 3
            with self.assertRaisesRegex(RuntimeError, "identity conflicts"):
                prepare(config, "test/consumer", "c" * 40, github, Path(temporary))
            github.request.assert_not_called()

    def test_offline_source_pin_conflicts_fail_before_archive_intake(self):
        revision = "a" * 40
        cargo = self.lock(f"git+https://github.com/test/source.git?rev={revision}#{revision}")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Cargo.lock").write_text(cargo)
            (root / "tools").mkdir()
            (root / "tools/tooling-sources.json").write_text(json.dumps({"test/source": "b" * 40}))
            with self.assertRaisesRegex(ValueError, "Captured source pins conflict"):
                validate_archive(root / "absent.zip", root, root / "verified.zip")
            self.assertFalse((root / "verified.zip").exists())

    def test_tooling_enrollment_requires_valid_ids_and_consistent_cross_kind_identity(self):
        example = Path(__file__).resolve().parents[1] / "vm_runner/config.example.toml"
        base = load(example)
        name = "example/desktop-app"
        base["repositories"][name]["cargo_sources"] = {"example/geometry": {"id": 2}}
        base["repositories"][name]["tooling_sources"] = {"example/build-tools": {"id": 3}}
        for selection in (
            [],
            {"../escape": {"id": 2}},
            {"test/tooling": {"id": 0}},
            {"test/tooling": {"id": True}},
            {"test/tooling": "not an identity"},
            {"example/geometry": {"id": 4}},
        ):
            selected = copy.deepcopy(base)
            selected["repositories"][name]["tooling_sources"] = selection
            with (
                self.subTest(selection=selection),
                patch("vm_runner.config.tomllib.loads", return_value=selected),
                self.assertRaises(ValueError),
            ):
                load(example)
        self.assertGreater(
            base["repositories"][name]["tooling_sources"]["example/build-tools"]["id"], 0
        )

    def test_windows_x64_tooling_approval_requires_an_existing_tooling_enrollment(self):
        example = Path(__file__).resolve().parents[1] / "vm_runner/config.example.toml"
        base = load(example)
        identity = base["repositories"]["example/desktop-app"]
        identity["tooling_sources"] = {"example/build-tools": {"id": 2}}
        identity["cargo_sources"] = {"example/runtime": {"id": 3}}
        approved = {"repository": "example/build-tools", "revision": "a" * 40}
        for invalid in (
            approved | {"repository": "example/runtime"},
            approved | {"repository": "example/not-enrolled"},
            approved | {"revision": "main"},
            approved | {"checkout": "/arbitrary/path"},
        ):
            identity["windows_x64_sdk_tooling"] = invalid
            with (
                self.subTest(invalid=invalid),
                patch("vm_runner.config.tomllib.loads", return_value=copy.deepcopy(base)),
                self.assertRaisesRegex(ValueError, "enrolled tooling repository and a full SHA"),
            ):
                load(example)
        identity["windows_x64_sdk_tooling"] = approved
        with patch("vm_runner.config.tomllib.loads", return_value=base):
            self.assertEqual(
                load(example)["repositories"]["example/desktop-app"]["windows_x64_sdk_tooling"],
                approved,
            )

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
            source = "git+https://github.com/test/source.git?rev=" + revision + "#" + revision
            content = self.lock(source).encode()
            github = Mock()
            github.request.return_value = repository_file(content)
            config = {
                "repositories": {"test/consumer": {"cargo_sources": {"test/source": {"id": 2}}}}
            }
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
            (root / "Cargo.lock").write_bytes(content)
            frozen = root / "validated.zip"
            validated = validate_archive(archive, root, frozen)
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
            pipe = root / "sources.zip"
            os.mkfifo(pipe)
            frozen = root / "frozen.zip"
            code = (
                "import sys\n"
                "from pathlib import Path\n"
                "from vm_runner.sources import validate_archive\n"
                "validate_archive(*map(Path, sys.argv[1:]))"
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

    def test_windows_x64_candidate_shares_the_pinned_bundle_but_not_its_checkout(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            origin = root / "origin"
            origin.mkdir()

            fixture_git(origin, "init")
            (origin / ".gitattributes").write_text("* text=auto eol=lf\n")
            revisions = []
            for contents in ("ordinary source\n", "approved x64 tooling\n"):
                (origin / "policy.txt").write_text(contents)
                fixture_git(origin, "add", ".")
                fixture_git(origin, "commit", "--no-gpg-sign", "-m", contents.strip())
                revisions.append(fixture_git(origin, "rev-parse", "HEAD"))
            ordinary, candidate = revisions
            identity = {"id": 2}
            repository = "test/tooling"
            config = {
                "repositories": {"test/consumer": {"tooling_sources": {repository: identity}}}
            }
            content = json.dumps({repository: ordinary}).encode()
            github = Mock()
            github.request.return_value = repository_file(content)
            approved = {"repository": repository, "revision": candidate}
            url = "https://github.com/test/tooling.git"
            actual_popen = subprocess.Popen
            fetches = []

            def redirect(command, **options):
                if url in command:
                    fetches.append(command[command.index("fetch") + 1 :])
                return actual_popen(
                    [str(origin) if argument == url else argument for argument in command],
                    **options,
                )

            with patch("vm_runner.sources.subprocess.Popen", side_effect=redirect):
                archive, sources = prepare(
                    config,
                    "test/consumer",
                    "c" * 40,
                    github,
                    root,
                    windows_x64_sdk_tooling=approved,
                )
            github.verify_repository.assert_called_once_with(repository, identity)
            self.assertEqual(
                [args[args.index(url) + 1 :] for args in fetches],
                [
                    [
                        f"{ordinary}:refs/heads/ci-source",
                        f"{candidate}:{windows_runner_guest.X64_TOOLING_REF}",
                    ]
                ],
            )
            self.assertEqual(sources[0]["revision"], ordinary)
            self.assertEqual(set(sources[0]), {"repository", "revision", "url", "bundle", "sha256"})
            runner, work, workspace = (root / name for name in ("runner", "work", "workspace"))
            for directory in (runner, work, workspace):
                directory.mkdir()
            with zipfile.ZipFile(archive) as packed:
                self.assertEqual(set(packed.namelist()), {"manifest.json", "0.bundle"})
                packed.extractall(workspace)
            upload = {
                "lease": "source-fixture",
                "bytes": archive.stat().st_size,
                "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            }
            for directory in (work, workspace):
                (directory / "lease.json").write_text(json.dumps({"lease": upload["lease"]}))
            (workspace / ".source-upload.json").write_text(json.dumps(upload))
            spec = dict(
                upload,
                directory=str(runner),
                work=str(work),
                workspace=str(workspace),
                git="git",
                windowsX64SDKTooling=approved,
            )
            self.assertEqual(windows_runner_guest.prepare_sources(spec), {"complete": True})
            mirror = runner / "sources/0.git"
            self.assertEqual(fixture_git(mirror, "rev-parse", "HEAD"), ordinary)
            self.assertEqual(
                fixture_git(mirror, "rev-parse", windows_runner_guest.X64_TOOLING_REF), candidate
            )
            checkout = runner / "sources" / windows_runner_guest.X64_TOOLING_CHECKOUT
            self.assertEqual(fixture_git(checkout, "rev-parse", "HEAD"), candidate)
            self.assertEqual((checkout / "policy.txt").read_bytes(), b"approved x64 tooling\n")
            self.assertNotIn(checkout.as_uri(), (runner / "gitconfig").read_text())
            self.assertIn(mirror.as_uri(), (runner / "gitconfig").read_text())
            self.assertEqual(windows_runner_guest.prepare_sources(spec), {"complete": True})
            with self.assertRaisesRegex(ValueError, "ownership changed"):
                windows_runner_guest.prepare_sources(
                    spec | {"windowsX64SDKTooling": approved | {"revision": ordinary}}
                )
            # The requested commit is still present as a valid Git object. Only
            # the specifically advertised candidate ref is its authorization.
            fixture_git(mirror, "update-ref", windows_runner_guest.X64_TOOLING_REF, ordinary)
            with self.assertRaisesRegex(ValueError, "ref differs"):
                windows_runner_guest.prepare_sources(spec)
            fixture_git(mirror, "update-ref", windows_runner_guest.X64_TOOLING_REF, candidate)
            (checkout / "policy.txt").write_text("drift\n")
            with self.assertRaisesRegex(ValueError, "checkout changed"):
                windows_runner_guest.prepare_sources(spec)

    def test_source_fetches_are_bounded_and_preserve_serial_checks_and_pin_order(self):
        pins = {f"test/source-{index}": "a" * 40 for index in range(5)}
        allowed = {name: {"id": index + 2} for index, name in enumerate(pins)}
        config = {"repositories": {"test/consumer": {"swift_sources": allowed}}}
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
        config = {
            "repositories": {
                "test/consumer": {
                    "swift_sources": {name: {"id": index + 2} for index, name in enumerate(pins)}
                }
            }
        }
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
        config = {"repositories": {"test/consumer": {"cargo_sources": {"test/source": {"id": 2}}}}}
        source = self.lock(
            "git+https://github.com/test/source.git?rev=" + "a" * 40 + "#" + "a" * 40
        ).encode()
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
