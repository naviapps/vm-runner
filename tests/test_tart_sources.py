import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock

from vm_runner.tart import Tart


@unittest.skipUnless(sys.platform == "darwin", "requires macOS ditto and Git")
class TartSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        env = cls.git_environment(root)
        repository = root / "repository"
        cls.git(env, "init", "-q", repository)
        cls.git(env, "-C", repository, "commit", "-qm", "first", "--allow-empty")
        cls.first = cls.git(env, "-C", repository, "rev-parse", "HEAD")
        cls.git(env, "-C", repository, "commit", "-qm", "second", "--allow-empty")
        revision = cls.git(env, "-C", repository, "rev-parse", "HEAD")
        bundle = root / "fixture.bundle"
        cls.git(env, "-C", repository, "bundle", "create", bundle, "HEAD")
        checksum = hashlib.sha256(bundle.read_bytes()).hexdigest()
        cls.source_fixture = [
            {
                "bundle": f"{index}.bundle",
                "repository": f"test/source-{index}",
                "revision": revision,
                "sha256": checksum,
                "url": f"https://github.com/test/source-{index}.git",
            }
            for index in range(2)
        ]
        cls.archive = root / "archive.zip"
        with zipfile.ZipFile(cls.archive, "w") as archive:
            archive.writestr("manifest.json", json.dumps(cls.source_fixture))
            for source in cls.source_fixture:
                archive.write(bundle, source["bundle"])
        cls.archive_digest = hashlib.sha256(cls.archive.read_bytes()).hexdigest()

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.guest = root / "guest directory"
        self.guest.mkdir()
        self.env = self.git_environment(root)
        self.sources = [source.copy() for source in self.source_fixture]
        self.digest = self.archive_digest
        self.log = self.enterContext((root / "guest.log").open("w+b"))
        self.vm = Tart(
            {"tart_home": str(root)},
            {},
            {"name": "vm-runner-fixture", "gitSources": self.sources},
            Mock(),
            self.log,
        )
        self.vm.execute = Mock(
            side_effect=lambda *argv, **kwargs: subprocess.run(
                argv, env=self.env, check=True, **kwargs
            )
        )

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

    def install(self):
        self.vm.install_sources(str(self.guest), self.archive, self.digest, self.log)

    def test_one_guest_setup_installs_mirrors_and_offline_rewrites(self):
        self.install()
        self.assertEqual(self.vm.execute.call_count, 1)
        transferred = self.guest / "sources.zip"
        self.assertEqual(transferred.read_bytes(), self.archive.read_bytes())
        self.assertEqual(stat.S_IMODE(transferred.stat().st_mode), 0o600)
        self.assertEqual(
            json.loads((self.guest / "sources/manifest.json").read_text()), self.sources
        )
        self.env["GIT_CONFIG_GLOBAL"] = str(self.guest / "gitconfig")
        for source in self.sources:
            self.assertEqual(
                self.git(self.env, "ls-remote", source["url"], "HEAD"),
                source["revision"] + "\tHEAD",
            )

    def test_archive_hash_failure_precedes_extraction(self):
        self.digest = "0" * 64
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assertFalse((self.guest / "sources").exists())
        self.assertIn(b"Source archive checksum mismatch", Path(self.log.name).read_bytes())

    def test_bundle_hash_failure_precedes_clone(self):
        self.sources[0]["sha256"] = "0" * 64
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assertFalse((self.guest / "sources/0.git").exists())
        self.assertFalse((self.guest / "gitconfig").exists())
        self.assertIn(
            b"Source bundle checksum mismatch: 0.bundle", Path(self.log.name).read_bytes()
        )

    def test_reachable_but_unpinned_head_is_not_configured(self):
        self.sources[0]["revision"] = self.first
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assertFalse((self.guest / "gitconfig").exists())
        self.assertFalse((self.guest / "sources/1.git").exists())
        self.assertIn(b"Source mirror revision differs: 0.bundle", Path(self.log.name).read_bytes())
