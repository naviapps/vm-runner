import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

from tests._receipt_fixture import allow_non_macos_tart_helper, receipt_binary
from vm_runner.archive_tool import _archive_tool
from vm_runner.local import _capture_file_to
from vm_runner.sources import _open_verified_source_archive, capture_pinned_archive
from vm_runner.tart import (
    INSTALL_SOURCES,
    TRANSFER_SOURCE_HELPER,
    Tart,
    prepare_tart_source_install,
)
from vm_runner.workspace_source import _identity


@unittest.skipUnless(
    sys.platform in ("darwin", "linux")
    and all(os.access(path, os.X_OK) for path in ("/usr/bin/git", "/usr/bin/shasum")),
    "requires system Git and shasum",
)
class TartSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        env = cls.git_environment(root)
        repository = root / "repository"
        cls.git(env, "init", "-q", repository)
        source = repository / "fixture.txt"
        source.write_text("First revision")
        cls.git(env, "-C", repository, "add", source.name)
        cls.git(env, "-C", repository, "commit", "-qm", "first")
        cls.first = cls.git(env, "-C", repository, "rev-parse", "HEAD")
        source.write_text("Pinned revision")
        cls.git(env, "-C", repository, "commit", "-qam", "second")
        revision = cls.git(env, "-C", repository, "rev-parse", "HEAD")
        packs = []
        for depth, name in ((["--depth=1"], "shallow"), ([], "full")):
            mirror = root / (name + ".git")
            cls.git(
                env,
                "-c",
                "fetch.unpackLimit=1",
                "clone",
                "--quiet",
                "--bare",
                "--no-tags",
                *depth,
                "--",
                repository.resolve().as_uri(),
                mirror,
            )
            (pack,) = (mirror / "objects/pack").glob("*.pack")
            packs.append(pack.read_bytes())
        cls.shallow_pack, cls.full_pack = packs
        checksum = hashlib.sha256(cls.shallow_pack).hexdigest()
        cls.source_fixture = [
            {
                "repository": f"test/source-{index}",
                "revision": revision,
                "url": f"https://github.com/test/source-{index}.git",
                "pack": f"{index}.pack",
                "sha256": checksum,
            }
            for index in range(2)
        ]
        fixture = root / "archive.zip"
        with zipfile.ZipFile(fixture, "w") as archive:
            archive.writestr("manifest.json", json.dumps(cls.source_fixture, separators=(",", ":")))
            for source in cls.source_fixture:
                archive.writestr(source["pack"], cls.shallow_pack)
        cls.archive_bytes = fixture.read_bytes()

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.guest = root / "guest directory"
        self.guest.mkdir(mode=0o700)
        self.env = self.git_environment(root)
        self.sources = [source.copy() for source in self.source_fixture]
        self.archive = root / "archive.zip"
        self.archive.write_bytes(self.archive_bytes)
        self.archive.chmod(0o600)
        self.digest = hashlib.sha256(self.archive_bytes).hexdigest()
        self.log = self.enterContext((root / "guest.log").open("w+b"))
        self.vm = Tart(
            {"tart_home": str(root)},
            {},
            {"name": "vm-runner-fixture", "gitSources": self.sources},
            Mock(),
            self.log,
        )
        self.vm.execute = Mock(side_effect=self.run_guest)
        self.enterContext(patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}))
        self.enterContext(allow_non_macos_tart_helper())

    def run_guest(self, *argv, **kwargs):
        return subprocess.run(argv, env=self.env, check=True, **kwargs)

    @staticmethod
    def git_environment(home):
        return {
            "PATH": "/usr/bin:/bin",
            "HOME": str(home),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "file",
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.test",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.test",
        }

    @staticmethod
    def git(env, *args):
        return subprocess.check_output(
            ("/usr/bin/git", *args), env=env, text=True, timeout=10
        ).strip()

    @contextmanager
    def prepared(self):
        metadata = self.archive.stat()
        receipt = {"manifest": self.sources, "bytes": metadata.st_size, "sha256": self.digest}
        # These fixtures may contain invalid packs to exercise the guest verification gate.
        with (
            _open_verified_source_archive(self.archive, receipt, _identity(metadata)) as source,
            prepare_tart_source_install(
                self.archive, receipt, os_major=26, captured=source
            ) as prepared,
        ):
            yield prepared

    def install(self):
        with self.prepared() as prepared:
            self.vm.install_sources(
                str(self.guest), self.archive, self.digest, self.log, verified_archive=prepared
            )

    def rewrite(self, first_pack=None):
        self.archive = self.guest.parent / "changed.zip"
        with zipfile.ZipFile(self.archive, "w") as archive:
            archive.writestr("manifest.json", json.dumps(self.sources, separators=(",", ":")))
            archive.writestr(
                self.sources[0]["pack"], self.shallow_pack if first_pack is None else first_pack
            )
            archive.writestr(self.sources[1]["pack"], self.shallow_pack)
        self.archive.chmod(0o600)
        self.digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def assert_no_source_install(self):
        self.assertEqual(list(self.guest.iterdir()), [])

    def test_verified_guest_helper_installs_mirrors_and_offline_rewrites(self):
        self.install()
        calls = self.vm.execute.call_args_list
        self.assertEqual(
            [call.args[2] for call in calls], [TRANSFER_SOURCE_HELPER, INSTALL_SOURCES]
        )
        self.assertLessEqual(calls[1].kwargs["timeout"], calls[0].kwargs["timeout"])
        self.assertEqual(calls[1].args[-2:], (str(self.archive.stat().st_size), self.digest))
        self.assertEqual(
            sorted(path.name for path in self.guest.iterdir()), ["gitconfig", "sources"]
        )
        with zipfile.ZipFile(self.archive) as packed:
            self.assertEqual(
                (self.guest / "sources/manifest.json").read_bytes(), packed.read("manifest.json")
            )
        self.env["GIT_CONFIG_GLOBAL"] = str(self.guest / "gitconfig")
        for source in self.sources:
            self.assertEqual(
                self.git(self.env, "ls-remote", source["url"], "HEAD"),
                source["revision"] + "\tHEAD",
            )
        mirror = self.guest / "sources/0.git"
        self.assertEqual(self.git(self.env, "-C", mirror, "rev-list", "--count", "HEAD"), "1")
        self.assertEqual(
            self.git(self.env, "-C", mirror, "show", "HEAD:fixture.txt"), "Pinned revision"
        )
        self.assertEqual(
            self.git(self.env, "-C", mirror, "symbolic-ref", "HEAD"), "refs/heads/ci-source"
        )

    def test_direct_install_reuses_the_verified_source_descriptor(self):
        pin_bytes = json.dumps({item["url"]: item["revision"] for item in self.sources}).encode()
        with receipt_binary().open("rb") as executable:
            helper_digest = hashlib.file_digest(executable, "sha256").hexdigest()
        with (
            capture_pinned_archive(
                self.archive, self.guest.parent, pin_bytes=pin_bytes
            ) as captured,
            prepare_tart_source_install(
                captured.path, captured.receipt, os_major=26, captured=captured
            ) as prepared,
        ):
            self.assertIs(prepared.source, captured)
            prepared.helper.seek(0)
            self.assertEqual(
                hashlib.file_digest(prepared.helper, "sha256").hexdigest(), helper_digest
            )
            self.assertEqual(prepared.helper_sha256, helper_digest)
            self.vm.install_sources(
                str(self.guest), captured.path, self.digest, self.log, verified_archive=prepared
            )
        self.assertTrue(captured.stream.closed)
        self.assertTrue((self.guest / "sources/manifest.json").is_file())

    def test_archive_changed_after_preflight_precedes_guest_transfer(self):
        self.rewrite()
        with self.prepared() as prepared:
            before = self.archive.stat()
            with self.archive.open("r+b") as stream:
                stream.write(b"changed after preflight")
            os.utime(self.archive, ns=(before.st_atime_ns, before.st_mtime_ns))
            with self.assertRaisesRegex(ValueError, "verified snapshot changed"):
                self.vm.install_sources(
                    str(self.guest), self.archive, self.digest, self.log, verified_archive=prepared
                )
        self.vm.execute.assert_not_called()
        self.assert_no_source_install()

    def test_archive_checksum_is_verified_again_in_guest(self):
        def execute(*argv, **kwargs):
            if argv[2] == INSTALL_SOURCES:
                with tempfile.TemporaryFile(buffering=0) as changed:
                    changed.write(b"0" * self.archive.stat().st_size)
                    changed.seek(0)
                    return self.run_guest(*argv, **(kwargs | {"stdin": changed}))
            return self.run_guest(*argv, **kwargs)

        self.vm.execute.side_effect = execute
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assert_no_source_install()
        self.assertIn(b"Source archive checksum mismatch", Path(self.log.name).read_bytes())

    def test_changed_guest_helper_fails_before_installing_sources(self):
        def execute(*argv, **kwargs):
            result = self.run_guest(*argv, **kwargs)
            if argv[2] == TRANSFER_SOURCE_HELPER:
                (self.guest / ".source-helper/receipt").write_bytes(b"changed after transfer")
            return result

        self.vm.execute.side_effect = execute
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assert_no_source_install()
        self.assertIn(
            b"Guest source executable checksum mismatch", Path(self.log.name).read_bytes()
        )

    def test_pack_hash_failure_leaves_no_installed_mirrors(self):
        self.sources[1]["sha256"] = "0" * 64
        self.rewrite()
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assert_no_source_install()
        self.assertIn(b"Source pack checksum changed: 1.pack", Path(self.log.name).read_bytes())

    def test_pack_for_a_different_revision_is_not_configured(self):
        self.sources[0]["revision"] = self.first
        self.rewrite()
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assert_no_source_install()

    def test_pack_with_history_is_not_configured(self):
        self.sources[0]["sha256"] = hashlib.sha256(self.full_pack).hexdigest()
        self.rewrite(self.full_pack)
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assert_no_source_install()
        self.assertIn(
            b"Source pack contains objects outside its pinned revision",
            Path(self.log.name).read_bytes(),
        )

    def test_pack_with_trailing_bytes_is_not_configured(self):
        pack = self.shallow_pack + b"trailing data"
        self.sources[0]["sha256"] = hashlib.sha256(pack).hexdigest()
        self.rewrite(pack)
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assert_no_source_install()


class TartSourceExecutableTests(unittest.TestCase):
    def test_capture_validates_the_deployment_target_on_the_staged_bytes(self):
        fixture = Path(self.enterContext(tempfile.TemporaryDirectory())) / "helper"
        self.enterContext(patch.dict(os.environ, VM_RUNNER_RECEIPT_BIN=str(receipt_binary())))
        companion = _archive_tool()
        build = struct.pack("<6I", 0x32, 24, 1, 26 << 16, 0, 0)
        legacy = struct.pack("<4I", 0x24, 16, 26 << 16, 0)
        newer = struct.pack("<6I", 0x32, 24, 1, (26 << 16) | (1 << 8), 0, 0)
        ios = struct.pack("<6I", 0x32, 24, 2, 26 << 16, 0, 0)
        invalid = "expected an ARM64 macOS"
        for name, cpu, commands, diagnostic in (
            ("current", 0x0100000C, [build], None),
            ("legacy", 0x0100000C, [legacy], None),
            ("wrong architecture", 0x01000007, [build], invalid),
            ("wrong platform", 0x0100000C, [ios], invalid),
            ("duplicate version", 0x0100000C, [build, legacy], invalid),
            ("truncated command", 0x0100000C, [build[:-1]], invalid),
            ("newer version", 0x0100000C, [newer], "requires macOS 26.1.0, beyond profile 26"),
        ):
            with self.subTest(name=name), tempfile.TemporaryFile(buffering=0) as staged:
                body = b"".join(commands)
                header = struct.pack("<8I", 0xFEEDFACF, cpu, 0, 2, len(commands), len(body), 0, 0)
                contents = header + body
                fixture.write_bytes(contents)

                def capture():
                    return _capture_file_to(
                        fixture,
                        staged,
                        len(contents),
                        companion,
                        label="Tart source executable",
                        options=["--tart-helper", "26"],
                    )

                if diagnostic is not None:
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        capture()
                else:
                    self.assertEqual(
                        capture(),
                        {
                            "bytes": len(contents),
                            "sha256": hashlib.sha256(contents).hexdigest(),
                        },
                    )
                    staged.seek(0)
                    self.assertEqual(staged.read(), contents)
