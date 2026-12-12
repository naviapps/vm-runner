import hashlib
import io
import json
import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch
from urllib.parse import urlsplit

from tools import build_windows_inputs as staging


def sha256(content):
    return hashlib.sha256(content).hexdigest()


class BuildWindowsInputsTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.temp / "checkout"
        self.cache = self.temp / "cache"
        self.output = self.temp / "output"
        source = self.root / "provisioning/windows"
        source.mkdir(parents=True)
        for path in (
            "provisioning/runtime-inputs.toml",
            "provisioning/windows/toolchain.toml",
        ):
            shutil.copyfile(staging.ROOT / path, self.root / path)
        for name in staging.RECIPE_FILES:
            shutil.copyfile(staging.ROOT / "provisioning/windows" / name, source / name)

        windows, assets, runtime = staging.windows_contract(self.root)
        runtime_lock = self.root / "provisioning/runtime-inputs.toml"
        toolchain_lock = source / "toolchain.toml"
        runtime_text, toolchain_text = runtime_lock.read_text(), toolchain_lock.read_text()
        for name in ("python", "git", "dotnet", "dotnet-x64", "rustup", "build-tools"):
            record = assets[name]
            content = f"{name} fixture".encode()
            self.write_cached(record["path"], content)
            digest = hashlib.new(record["algorithm"], content).hexdigest()
            if name in runtime:
                runtime_text = runtime_text.replace(record["digest"], digest)
            else:
                toolchain_text = toolchain_text.replace(record["digest"], digest)

        date = PurePosixPath(urlsplit(runtime["rustc"]["url"]).path).parent.name
        arm64 = windows["rustHost"]
        rust_version = windows["rustVersion"]
        text = f'manifest-version = "2"\ndate = "{date}"\n[pkg.rust]\nversion = "{rust_version} (fixture)"\n'
        for name, package, target in (
            ("rustc", "rustc", arm64),
            ("cargo", "cargo", arm64),
            ("rust-std-arm64", "rust-std", arm64),
            ("rust-std-x64", "rust-std", "x86_64-pc-windows-msvc"),
            ("clippy", "clippy-preview", arm64),
            ("rustfmt", "rustfmt-preview", arm64),
        ):
            content = f"{name} fixture".encode()
            digest = sha256(content)
            basename = f"{package.removesuffix('-preview')}-{rust_version}-{target}.tar.xz"
            url = f"{staging.RUST_SERVER}/dist/{date}/{basename}"
            text += (
                f"[pkg.{package}.target.{target}]\navailable = true\n"
                f'xz_url = "{url}"\nxz_hash = "{digest}"\n'
            )
            self.write_cached(f"{staging.RUST_DIST}/{date}/{basename}", content)
            if name in runtime:
                runtime_text = runtime_text.replace(runtime[name]["sha256"], digest)
        runtime_lock.write_text(runtime_text)
        self.rust_manifest = assets["rust-manifest"]["path"]
        self.write_cached(self.rust_manifest, text.encode())
        self.rust_digest = sha256(text.encode())
        toolchain_lock.write_text(
            toolchain_text.replace(assets["rust-manifest"]["digest"], self.rust_digest)
        )

    def write_cached(self, path, content):
        file = self.cache / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content)

    def test_rebuild_reproduces_bundle_from_verified_cache_without_network(self):
        with patch.object(staging, "urlopen", side_effect=AssertionError("Unexpected network")):
            digest = staging.stage(self.root, self.output, self.cache)
            second = self.temp / "another"
            self.assertEqual(staging.stage(self.root, second, self.output), digest)

        manifest = (self.output / "bundle.json").read_bytes()
        self.assertEqual(sha256(manifest), digest)
        self.assertEqual((second / "bundle.json").read_bytes(), manifest)
        record = json.loads(manifest)
        self.assertEqual(record["windows"]["rustHost"], "aarch64-pc-windows-msvc")
        self.assertEqual(record["schema"], 1)
        self.assertEqual(len(record["assets"]), 13)
        self.assertTrue(
            record["assets"]["rust-std-x64"]["path"].endswith("-x86_64-pc-windows-msvc.tar.xz")
        )
        for asset in record["assets"].values():
            content = (self.output / asset["path"]).read_bytes()
            self.assertEqual(hashlib.new(asset["algorithm"], content).hexdigest(), asset["digest"])
        for name in staging.RECIPE_FILES:
            content = (staging.ROOT / "provisioning/windows" / name).read_bytes()
            self.assertEqual((self.output / name).read_bytes(), content)
            self.assertEqual(record["recipe"][name], sha256(content))
        components = json.loads((self.output / "build-tools.vsconfig").read_bytes())["components"]
        self.assertIn("Microsoft.VisualStudio.Component.VC.Tools.ARM64", components)
        self.assertIn("Microsoft.VisualStudio.Component.VC.Tools.x86.x64", components)
        self.assertEqual(
            (self.output / f"{self.rust_manifest}.sha256").read_text(),
            f"{self.rust_digest}  {PurePosixPath(self.rust_manifest).name}\n",
        )

    def test_x64_dotnet_bundle_keeps_both_architectures_and_reproduces_offline(self):
        second = self.temp / "second"
        with patch.object(staging, "urlopen", side_effect=AssertionError("Unexpected network")):
            digest = staging.stage(self.root, self.output, self.cache, include_dotnet_x64=True)
            self.assertEqual(
                staging.stage(self.root, second, self.output, include_dotnet_x64=True), digest
            )
        manifest = json.loads((self.output / "bundle.json").read_bytes())
        self.assertEqual(len(manifest["assets"]), 14)
        for name, architecture in (("dotnet", "arm64"), ("dotnet-x64", "x64")):
            record = manifest["assets"][name]
            archive = self.output / record["path"]
            version = manifest["windows"]["dotnetVersion"]
            self.assertEqual(archive.name, f"dotnet-sdk-{version}-win-{architecture}.zip")
            self.assertEqual(record["algorithm"], "sha512")
            self.assertEqual(hashlib.sha512(archive.read_bytes()).hexdigest(), record["digest"])
            self.assertEqual(archive.read_bytes(), (second / record["path"]).read_bytes())

    def test_verified_downloads_reproduce_the_offline_bundle(self):
        cached = self.temp / "cached"
        expected = staging.stage(self.root, cached, self.cache, include_dotnet_x64=True)
        files = {path.name: path for path in self.cache.rglob("*") if path.is_file()}

        def download(url, **_):
            data = files[PurePosixPath(urlsplit(url).path).name].read_bytes()
            response = io.BytesIO(data)
            response.url = url
            return response

        with (
            patch.object(staging, "urlopen", side_effect=download),
            patch.object(
                staging, "verify_archive", side_effect=AssertionError("Unexpected reread")
            ),
        ):
            self.assertEqual(
                staging.stage(self.root, self.output, include_dotnet_x64=True), expected
            )
        self.assertEqual(
            {
                p.relative_to(self.output): p.read_bytes()
                for p in self.output.rglob("*")
                if p.is_file()
            },
            {p.relative_to(cached): p.read_bytes() for p in cached.rglob("*") if p.is_file()},
        )

    def test_rejected_download_never_publishes_a_bundle(self):
        for url, limit, diagnostic in (
            ("http://example.org/archive", 1024, "Unexpected non-HTTPS redirect"),
            ("https://example.org/archive", 1, "Archive is too large"),
            ("https://example.org/archive", 1024, "Archive digest differs"),
        ):
            response = io.BytesIO(b"wrong bytes")
            response.url = url
            with (
                self.subTest(diagnostic=diagnostic),
                patch.object(staging, "urlopen", return_value=response),
                patch.object(staging, "MAX_ASSET_BYTES", limit),
                self.assertRaisesRegex(ValueError, diagnostic),
            ):
                staging.stage(self.root, self.output)
            self.assertFalse(self.output.exists())
            self.assertEqual(list(self.temp.glob(".windows-inputs-*")), [])

    def test_x64_dotnet_option_fails_when_the_offline_cache_omits_or_changes_it(self):
        _, assets, _ = staging.windows_contract(self.root)
        x64_archive = self.cache / assets["dotnet-x64"]["path"]
        x64_archive.unlink()
        with patch.object(staging, "urlopen", side_effect=AssertionError("Unexpected network")):
            with self.assertRaisesRegex(ValueError, "Missing regular cached input: dotnet-x64"):
                staging.stage(self.root, self.output, self.cache, include_dotnet_x64=True)
            self.assertFalse(self.output.exists())
            x64_archive.write_bytes(b"different SDK archive")
            with self.assertRaisesRegex(ValueError, "Archive digest differs for dotnet-x64"):
                staging.stage(self.root, self.output, self.cache, include_dotnet_x64=True)
            self.assertFalse(self.output.exists())
            staging.stage(self.root, self.output, self.cache)
        self.assertNotIn(
            "dotnet-x64", json.loads((self.output / "bundle.json").read_bytes())["assets"]
        )

    def test_x64_dotnet_archive_requires_exact_url_and_sha512(self):
        lock = self.root / "provisioning/runtime-inputs.toml"
        text = lock.read_text()
        _, _, runtime = staging.windows_contract(self.root)
        pin = runtime["dotnet-x64"]
        url, digest = pin["url"], pin["sha512"]
        cases = {
            "architecture": text.replace(url, url.replace("-win-x64.zip", "-win-arm64.zip")),
            "archive path": text.replace(url, url.replace("/dotnet/Sdk/", "/other/Sdk/")),
            "hash algorithm": text.replace(f'sha512 = "{digest}"', f'sha256 = "{digest[:64]}"'),
        }
        for case, changed in cases.items():
            with (
                self.subTest(case=case),
                self.assertRaisesRegex(ValueError, "Windows x64 .NET SDK archive"),
            ):
                lock.write_text(changed)
                staging.windows_contract(self.root)

    def test_x64_dotnet_archive_requires_the_same_sdk_version(self):
        lock = self.root / "provisioning/runtime-inputs.toml"
        text = lock.read_text()
        version = staging.windows_contract(self.root)[0]["dotnetVersion"]
        lock.write_text(
            text.replace(
                f'[windows-11.dotnet-x64]\nruntime = "dotnet"\nversion = "{version}"',
                '[windows-11.dotnet-x64]\nruntime = "dotnet"\nversion = "0.0.0"',
            )
        )
        with self.assertRaisesRegex(ValueError, "Runtime version drift for windows-11.dotnet-x64"):
            staging.windows_contract(self.root)

    def test_corrupted_cached_bytes_are_rejected_without_output(self):
        _, assets, _ = staging.windows_contract(self.root)
        for name in ("dotnet", "rust-manifest"):
            with self.subTest(name=name):
                path = self.cache / assets[name]["path"]
                original = path.read_bytes()
                path.write_bytes(original + b"corrupt")
                with self.assertRaisesRegex(ValueError, f"digest differs for {name}"):
                    staging.stage(self.root, self.output, self.cache)
                self.assertFalse(self.output.exists())
                self.assertEqual(list(self.temp.glob(".windows-inputs-*")), [])
                path.write_bytes(original)

    def test_rust_component_release_disagreement_is_rejected_before_use(self):
        _, _, runtime = staging.windows_contract(self.root)
        path = self.root / "provisioning/runtime-inputs.toml"
        path.write_text(path.read_text().replace(runtime["cargo"]["sha256"], "a" * 64))
        with self.assertRaisesRegex(ValueError, "disagrees with runtime-inputs.toml: cargo"):
            staging.stage(self.root, self.output, self.cache)
        self.assertFalse(self.output.exists())

    def test_existing_output_is_never_replaced(self):
        self.output.mkdir()
        (self.output / "existing").write_text("preserve")
        with self.assertRaisesRegex(FileExistsError, "absent bundle output"):
            staging.stage(self.root, self.output, self.cache)
        self.assertEqual((self.output / "existing").read_text(), "preserve")

    def test_archive_pin_rejects_non_official_host(self):
        _, assets, _ = staging.windows_contract(self.root)
        original = assets["rustup"]
        url = urlsplit(original["url"])._replace(netloc="other.example").geturl()
        with self.assertRaisesRegex(ValueError, "Invalid Windows archive pin"):
            staging.asset(
                {"url": url, "sha256": original["digest"]}, "static.rust-lang.org", "assets"
            )


class BuildTargetProbeTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.verify = runpy.run_path(
            str(staging.ROOT / "provisioning/windows/verify_build_target.py")
        )["verify_build_target"]
        self.compiler = self.directory / "rustc.exe"
        self.linker = self.directory / "Host ARM64" / "link.exe"

    def run_probe(self, target, machine, runtime_output, *, executions=2):
        def process(arguments, *, cwd, check, timeout, stdout=None):
            self.assertTrue(check)
            self.assertEqual(cwd.parent, self.directory)
            output = cwd / "probe.exe"
            if arguments[0] == str(self.compiler):
                self.assertEqual(arguments[1:3], ["--target", target])
                self.assertIn(f"linker={self.linker}", arguments)
                self.assertIn("target-feature=+crt-static", arguments)
                self.assertEqual(arguments[-3:], ["-o", str(output), str(cwd / "probe.rs")])
                self.assertIn("std::env::consts::ARCH", (cwd / "probe.rs").read_text())
                self.assertEqual(timeout, 180)
                executable = bytearray(64)
                executable[:2] = b"MZ"
                executable[60] = len(executable)
                executable += b"PE\0\0" + machine.to_bytes(2, "little")
                output.write_bytes(executable)
            else:
                self.assertEqual(arguments, [str(output)])
                self.assertEqual(timeout, 30)
                self.assertEqual(stdout, subprocess.PIPE)
            return subprocess.CompletedProcess(arguments, 0, runtime_output)

        with patch("subprocess.run", side_effect=process) as run:
            try:
                self.verify(self.compiler, self.linker, target, self.directory)
            finally:
                self.assertEqual(list(self.directory.iterdir()), [])
                self.assertEqual(run.call_count, executions)

    def test_compiles_and_runs_each_pe_target_separately(self):
        self.run_probe("aarch64-pc-windows-msvc", 0xAA64, b"rust-build-probe:aarch64\r\n")
        self.run_probe("x86_64-pc-windows-msvc", 0x8664, b"rust-build-probe:x86_64\r\n")

    def test_rejects_wrong_machine_before_attempting_to_run(self):
        with self.assertRaisesRegex(ValueError, "wrong PE machine"):
            self.run_probe(
                "x86_64-pc-windows-msvc", 0xAA64, b"rust-build-probe:x86_64\n", executions=1
            )

    def test_rejects_incorrect_output_from_the_linked_program(self):
        with self.assertRaisesRegex(ValueError, "different runtime output"):
            self.run_probe("x86_64-pc-windows-msvc", 0x8664, b"rust-build-probe:aarch64\n")

    def test_compile_failure_cleans_scratch_without_running_a_probe(self):
        with (
            patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "rustc")) as run,
            self.assertRaises(subprocess.CalledProcessError),
        ):
            self.verify(self.compiler, self.linker, "x86_64-pc-windows-msvc", self.directory)
        run.assert_called_once()
        self.assertEqual(list(self.directory.iterdir()), [])
