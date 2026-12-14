import hashlib
import io
import os
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from vm_runner.tart import Tart


@unittest.skipUnless(
    all(os.access(command, os.X_OK) for command in ("/usr/bin/shasum", "/usr/bin/tar")),
    "Tart shell fixtures need shasum and tar",
)
class RunnerCacheTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / "runner.tar.gz"
        self.payload = b"#!/bin/sh\nexit 0\n"
        with tarfile.open(self.path, "w:gz") as archive:
            member = tarfile.TarInfo("run.sh")
            member.size = len(self.payload)
            member.mode = 0o755
            archive.addfile(member, io.BytesIO(self.payload))
        self.digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.receipt = {"name": "vm-runner-fixture"}
        self.guest = self.root / "guest"
        tools = self.root / "CI tools"
        self.cache = tools / "runner-cache" / (self.digest + ".tar.gz")
        self.cache.parent.mkdir(parents=True)
        self.log = (self.root / "vm.log").open("wb")
        self.addCleanup(self.log.close)
        self.vm = Tart(
            {"tart_home": temporary.name},
            {"tools_root": str(tools)},
            self.receipt,
            Mock(),
            self.log,
        )
        self.calls = []

        def execute(*argv, **options):
            self.calls.append(("stdin" in options, options.get("timeout")))
            # Run the actual installer against private directories instead of booting Tart.
            argv = [str(self.guest) if arg == "/tmp/" + self.vm.name else arg for arg in argv]
            return subprocess.run(argv, check=True, umask=0o022, **options)

        self.vm.execute = execute

    def install(self):
        with self.path.open("rb", buffering=0) as source:
            return self.vm.install_runner(source, self.digest, self.log)

    def check_guest_archive(self, *, cached):
        self.assertEqual(self.receipt["runnerArchiveCacheHit"], cached)
        self.assertEqual((self.guest / "runner.tar.gz").read_bytes(), self.path.read_bytes())
        script = self.guest / "run.sh"
        self.assertEqual(script.read_bytes(), self.payload)
        self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(self.guest.stat().st_mode), 0o700)

    def test_cached_install_uses_one_owned_command_without_upload(self):
        self.cache.write_bytes(self.path.read_bytes())
        with self.path.open("rb", buffering=0) as source:
            self.assertEqual(
                self.vm.install_runner(source, self.digest, self.log), "/tmp/" + self.vm.name
            )
            self.assertEqual(source.tell(), 0)
        self.check_guest_archive(cached=True)
        self.assertEqual([upload for upload, _ in self.calls], [False])

    def test_missing_cache_uploads_only_after_guest_reports_absence(self):
        self.install()
        self.check_guest_archive(cached=False)
        self.assertEqual([upload for upload, _ in self.calls], [False, True])
        self.assertLessEqual(self.calls[1][1], self.calls[0][1])

    def test_no_cache_configured_installs_with_one_upload(self):
        del self.vm.profile["tools_root"]
        self.install()
        self.check_guest_archive(cached=False)
        self.assertEqual([upload for upload, _ in self.calls], [True])

    def test_changed_guest_cache_never_extracts(self):
        self.cache.write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "Guest runner archive checksum mismatch"):
            self.install()
        self.assertEqual([upload for upload, _ in self.calls], [False])
        self.assertFalse((self.guest / "run.sh").exists())
        self.assertNotIn("runnerArchiveCacheHit", self.receipt)

    def test_changed_host_bytes_fail_the_guest_check_before_extraction(self):
        self.path.write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "Guest runner archive checksum mismatch"):
            self.install()
        self.assertEqual([upload for upload, _ in self.calls], [False, True])
        self.assertFalse((self.guest / "run.sh").exists())
        self.assertNotIn("runnerArchiveCacheHit", self.receipt)

    def test_linked_cache_is_rejected_without_falling_back_to_upload(self):
        self.cache.symlink_to(self.path)
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assertEqual([upload for upload, _ in self.calls], [False])
        self.assertFalse((self.guest / "runner.tar.gz").exists())
