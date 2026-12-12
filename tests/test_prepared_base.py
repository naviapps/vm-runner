import hashlib
import io
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path

from tools import prepared_base

REFERENCE_SHA256 = "6f1e09cc773dafd95282b559efa2b45aada6ab221649df7aed54819e7ab237da"


class PreparedBaseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copytree(prepared_base.ROOT / "provisioning", self.root / "provisioning")
        (self.root / "vm_runner").mkdir()
        shutil.copyfile(
            prepared_base.ROOT / "vm_runner/config.example.toml",
            self.root / "vm_runner/config.example.toml",
        )

    def test_accepted_manifest_matches_exact_guest_bytes(self):
        reference = self.root / "provisioning/macos-26/tool-manifest.json"
        installed = self.root / "manifest.json"
        installed.write_bytes(reference.read_bytes())
        self.assertEqual(prepared_base.verify(self.root, installed), REFERENCE_SHA256)

        installed.write_bytes(installed.read_bytes().rstrip(b"\n"))
        with self.assertRaisesRegex(ValueError, "Installed manifest differs"):
            prepared_base.verify(self.root, installed)

    def test_profile_and_runtime_drift_are_rejected(self):
        profile = self.root / "vm_runner/config.example.toml"
        original = profile.read_text()
        profile.write_text(original.replace("sha256:f831", "sha256:a831", 1))
        with self.assertRaisesRegex(ValueError, "example profile disagree"):
            prepared_base.verify(self.root)
        profile.write_text(original)

        lock = self.root / "provisioning/runtime-inputs.toml"
        lock.write_text(lock.read_text().replace('version = "24.22.1"', 'version = "24.22.0"'))
        with self.assertRaisesRegex(ValueError, "Runtime version drift"):
            prepared_base.verify(self.root)

    def test_windows_rust_components_cannot_mix_releases(self):
        lock = self.root / "provisioning/runtime-inputs.toml"
        version = prepared_base.read_contract(self.root)[1]["windows-11.rust-std-x64"]["version"]
        lock.write_text(
            lock.read_text().replace(
                f'[windows-11.rust-std-x64]\nruntime = "rust"\nversion = "{version}"',
                '[windows-11.rust-std-x64]\nruntime = "rust"\nversion = "0.0.0"',
            )
        )
        with self.assertRaisesRegex(ValueError, "Runtime version drift for windows-11"):
            prepared_base.verify(self.root)

    def test_sha256_and_sha512_assets_reject_changed_downloads(self):
        lock = self.root / "provisioning/runtime-inputs.toml"
        archive = self.root / "asset.tar.gz"
        content = b"local archive fixture"
        text = lock.read_text()
        for key in ("macos-26.node", "macos-26.dotnet", "windows-11.git", "windows-11.dotnet"):
            pin = prepared_base.read_contract(self.root)[1][key]
            algorithm = next(iter(prepared_base.HASH_LENGTHS.keys() & pin.keys()))
            text = text.replace(pin[algorithm], hashlib.new(algorithm, content).hexdigest())
        lock.write_text(text)

        for key in ("macos-26.node", "macos-26.dotnet", "windows-11.git", "windows-11.dotnet"):
            with self.subTest(key=key):
                archive.write_bytes(content)
                self.assertEqual(
                    prepared_base.verify(self.root, asset=(key, archive)), REFERENCE_SHA256
                )
                archive.write_bytes(content + b"changed")
                with self.assertRaisesRegex(ValueError, "Archive digest differs"):
                    prepared_base.verify(self.root, asset=(key, archive))

    def test_pinned_homebrew_bottle_checks_launcher(self):
        lock = self.root / "provisioning/runtime-inputs.toml"
        archive = self.root / "mise.tar.gz"
        content = b"prepared mise fixture"
        with tarfile.open(archive, "w:gz") as bottle:
            launcher = tarfile.TarInfo("mise/2026.10.24/bin/mise")
            launcher.size = len(content)
            bottle.addfile(launcher, io.BytesIO(content))
        name = "macos-26.mise"
        pin = prepared_base.read_contract(self.root)[1][name]
        text = lock.read_text().replace(
            pin["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest()
        )
        digest = hashlib.sha256(content).hexdigest()
        lock.write_text(text.replace(pin["executable_sha256"], digest))
        self.assertEqual(prepared_base.verify(self.root, asset=(name, archive)), REFERENCE_SHA256)
        staged = self.root / "staged.tar.gz"
        prepared_base.verify_archive(
            name, prepared_base.read_contract(self.root)[1][name], archive, copy_to=staged
        )
        self.assertEqual(staged.read_bytes(), archive.read_bytes())

        lock.write_text(text)
        with self.assertRaisesRegex(ValueError, "launcher digest differs"):
            prepared_base.verify_archive(
                name,
                prepared_base.read_contract(self.root)[1][name],
                archive,
                copy_to=self.root / "invalid.tar.gz",
            )

    def test_archive_verification_refuses_invalid_pins_before_copying(self):
        archive = self.root / "asset"
        archive.write_bytes(b"archive fixture")
        destination = self.root / "staged"
        pins = ({}, {"sha256": "0" * 64, "sha512": "0" * 128}, {"sha256": "A" * 64})
        for pin in pins:
            with self.subTest(pin=pin), self.assertRaisesRegex(ValueError, "archive digest"):
                prepared_base.verify_archive("fixture", pin, archive, copy_to=destination)
            self.assertFalse(destination.exists())
