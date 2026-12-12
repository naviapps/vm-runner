import hashlib
import io
import json
import stat
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from vm_runner import windows_job_dotnet as stage

LEASE = "12345678-1234-1234-1234-cba987654321"
LOCK = Path(__file__).resolve().parents[1] / "provisioning" / "runtime-inputs.toml"
PIN = stage.read_x64_dotnet_pin(LOCK)


def sdk_zip(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return buffer.getvalue()


def x64_pe(machine=0x8664, optional_header=0x020B):
    data = bytearray(128)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 64)
    struct.pack_into("<4sH", data, 64, b"PE\0\0", machine)
    struct.pack_into("<H", data, 88, optional_header)
    return bytes(data)


def download_response(data, length=None, status=200):
    class Response(io.BytesIO):
        def __init__(self):
            super().__init__(data)
            self.status = status
            self.headers = {"Content-Length": str(len(data) if length is None else length)}

    return SimpleNamespace(open=lambda *_args, **_kwargs: Response())


class WindowsJobDotnetArchiveTests(unittest.TestCase):
    def test_reads_the_native_and_x64_release_from_the_provisioning_lock(self):
        self.assertRegex(PIN["url"], r"/dotnet-sdk-[0-9.]+-win-x64\.zip$")
        self.assertRegex(PIN["sha512"], r"^[0-9a-f]{128}$")
        with tempfile.TemporaryDirectory() as directory:
            wrong_lock = Path(directory) / "runtime-inputs.toml"
            wrong_lock.write_text(
                LOCK.read_text().replace(
                    '[windows-11.dotnet-x64]\nruntime = "dotnet"',
                    '[windows-11.dotnet-x64]\nruntime = "other"',
                )
            )
            with self.assertRaisesRegex(ValueError, "pinned Windows SDK release"):
                stage.read_x64_dotnet_pin(wrong_lock)
        for changed in (
            dict(PIN, url=PIN["url"].replace("win-x64", "win-arm64")),
            dict(PIN, url=PIN["url"].replace("https:", "http:")),
            dict(PIN, url=PIN["url"] + "?different"),
            dict(PIN, url=PIN["url"].replace("builds.dotnet.microsoft.com", "example.com")),
            dict(PIN, sha512="0" * 127),
        ):
            with (
                self.subTest(changed=changed),
                self.assertRaisesRegex(ValueError, "exact Microsoft"),
            ):
                stage._dotnet_pin(changed)
        with self.assertRaisesRegex(ValueError, "redirected"):
            stage._NoDotnetRedirect().redirect_request(
                None, None, 302, "", {}, "https://example.com"
            )

    def test_requires_verified_download_before_creating_an_extraction_root(self):
        data = sdk_zip([("dotnet.exe", x64_pe()), (f"sdk/{PIN['version']}/dotnet.dll", b"sdk")])
        for response, error in (
            (download_response(data, length=len(data) + 1), "incomplete"),
            (download_response(data, length=stage._ARCHIVE_LIMIT + 1), "archive limit"),
            (download_response(data, status=206), "HTTP 200"),
            (download_response(data), "pinned SHA-512"),
        ):
            with (
                self.subTest(error=error),
                tempfile.TemporaryDirectory() as directory,
                patch.object(stage.urllib.request, "build_opener", return_value=response),
            ):
                work = Path(directory)
                with self.assertRaisesRegex(ValueError, error):
                    stage._stage_dotnet(PIN, work)
                self.assertFalse((work / "dotnet-x64").exists())

    def test_rejects_unsafe_windows_archive_entries_and_collisions(self):
        link = zipfile.ZipInfo("sdk/link")
        link.create_system = 3
        link.external_attr = stat.S_IFLNK << 16
        reparse = zipfile.ZipInfo("sdk/reparse")
        reparse.create_system = 0
        reparse.external_attr = 0x400
        for entries in (
            [("../evil", b"data")],
            [("/rooted", b"data")],
            [(r"sdk\link", b"data")],
            [("C:/drive", b"data")],
            [("sdk/dotnet.dll:stream", b"data")],
            [("sdk/CON .txt", b"data")],
            [("sdk/COM¹.txt", b"data")],
            [("sdk/trailing.", b"data")],
            [("sdk/trailing ", b"data")],
            [("sdk/drive?", b"data")],
            [("sdk/../up", b"data")],
            [("sdk/" + "a" * 256, b"long filename")],
            [("sdk/" + "📁" * 128, b"long UTF-16 filename")],
            [("sub/" * 32 + "file", b"deep path")],
            [(("a" * 128 + "/") * 8 + "file", b"long path")],
            [(link, b"target")],
            [(reparse, b"target")],
            [("sdk/dir/", b"directory with data")],
            [("sdk/dir/abc", b""), ("SDK/dir/def", b"")],
            [("sdk/dotnet.dll", b""), ("sdk/DOTNET.DLL", b"")],
            [("sdk/café.dll", b""), ("sdk/cafe\u0301.dll", b"")],
            [("sdk/child", b""), ("sdk", b"file")],
        ):
            with (
                self.subTest(entries=entries),
                zipfile.ZipFile(io.BytesIO(sdk_zip(entries))) as archive,
                self.assertRaisesRegex(ValueError, "SDK archive"),
            ):
                stage._dotnet_zip_members(archive)

    def test_bounds_archive_entries_and_expansion(self):
        contents = io.BytesIO(sdk_zip([("sdk/a", b"123"), ("sdk/b", b"456")]))
        with zipfile.ZipFile(contents) as archive:
            for setting, value in (("_EXTRACT_LIMIT", 5), ("_FILE_LIMIT", 2), ("_MEMBER_LIMIT", 1)):
                with (
                    self.subTest(setting=setting),
                    patch.object(stage, setting, value),
                    self.assertRaisesRegex(ValueError, "SDK archive"),
                ):
                    stage._dotnet_zip_members(archive)


class WindowsJobDotnetResolutionTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(directory).resolve()
        self.work = self.root / ("job-" + LEASE)
        self.artifacts = self.work / "artifacts"
        self.artifacts.mkdir(parents=True)
        self.marker = self.work / "lease.json"
        self.marker.write_text(json.dumps({"lease": LEASE}))
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.enterContext(patch.object(stage, "_require_windows_arm64"))
        self.probe = self.enterContext(
            patch.object(
                stage.subprocess,
                "check_output",
                side_effect=["Architecture: x64\n", PIN["version"]],
            )
        )

    def candidate(self, root=None, contents=None):
        root = root if root is not None else self.tools / "dotnet-x64"
        root.mkdir(exist_ok=True, parents=True)
        dotnet = root / "dotnet.exe"
        dotnet.write_bytes(contents if contents is not None else x64_pe())
        return dotnet

    def resolve(self, **kwargs):
        return stage.resolve_x64_dotnet(
            self.tools, self.artifacts, LEASE, PIN, **({"env": {}} | kwargs)
        )

    def test_installed_runner_and_system_receipts_never_attest_a_download(self):
        system = self.root / "Program Files"
        system_dotnet = self.candidate(system / "dotnet" / "x64")
        runner_dotnet = self.candidate()
        with patch.object(stage, "_download_dotnet") as download:
            dotnet, receipt = self.resolve(allow_download=True, env={"programfiles": str(system)})
            self.assertEqual(dotnet, runner_dotnet)
            self.assertEqual(
                receipt,
                {
                    "host": "arm64",
                    "dotnetVersion": PIN["version"],
                    "dotnetLocation": "runner",
                    "dotnetSha256": hashlib.sha256(x64_pe()).hexdigest(),
                },
            )
            runner_dotnet.unlink()
            self.probe.side_effect = ["Architecture: x64\n", PIN["version"]]
            dotnet, receipt = self.resolve(env={"programfiles": str(system)})
            self.assertEqual(dotnet, system_dotnet)
            self.assertEqual(receipt["dotnetLocation"], "system")
            self.assertNotIn("downloadedSdkSha512", receipt)
            download.assert_not_called()
        commands = [call.args[0] for call in self.probe.call_args_list]
        self.assertEqual(
            commands,
            [
                [str(runner_dotnet), "--info"],
                [str(runner_dotnet), "--version"],
                [str(system_dotnet), "--info"],
                [str(system_dotnet), "--version"],
            ],
        )
        self.assertEqual(
            self.probe.call_args.kwargs["env"]["DOTNET_ROOT_X64"], str(system_dotnet.parent)
        )

    def test_opt_in_staging_retains_only_the_runtime_in_an_owned_private_directory(self):
        data = sdk_zip(
            [
                ("sdk/", b""),
                ("dotnet.exe", x64_pe()),
                (f"sdk/{PIN['version']}/dotnet.dll", b"sdk"),
            ]
        )
        pin = dict(PIN, sha512=hashlib.sha512(data).hexdigest())
        with patch.object(
            stage.urllib.request, "build_opener", return_value=download_response(data)
        ):
            dotnet, receipt = stage.resolve_x64_dotnet(
                self.tools, self.artifacts, LEASE, pin, allow_download=True, env={}
            )
        self.assertEqual(dotnet.parents[2], self.work)
        self.assertTrue(dotnet.parents[1].name.startswith("dotnet-x64-"))
        self.assertTrue(dotnet.is_file())
        self.assertEqual(list(dotnet.parents[1].iterdir()), [dotnet.parent])
        self.assertEqual(receipt["dotnetLocation"], "job-private")
        self.assertEqual(receipt["downloadedSdkSha512"], pin["sha512"])
        self.assertEqual(list(self.tools.iterdir()), [])
        self.assertEqual(list(self.artifacts.iterdir()), [])

    def test_missing_sdk_does_not_download_by_default(self):
        with patch.object(stage, "_download_dotnet") as download:
            with self.assertRaisesRegex(ValueError, "Explicitly allow"):
                self.resolve()
            with self.assertRaisesRegex(ValueError, "explicit boolean"):
                self.resolve(allow_download="yes")
            download.assert_not_called()
        self.assertEqual(set(self.work.iterdir()), {self.artifacts, self.marker})

    def test_lease_mismatch_and_reparse_ancestor_fail_before_download(self):
        self.marker.write_text(json.dumps({"lease": "somebody else"}))
        with patch.object(stage, "_download_dotnet") as download:
            with self.assertRaisesRegex(ValueError, "ownership marker"):
                self.resolve(allow_download=True)
            self.marker.write_text(json.dumps({"lease": LEASE}))
            alternate = self.root / "other"
            alternate.mkdir()
            alias = alternate / self.work.name
            alias.symlink_to(self.work, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "reparse points"):
                stage.resolve_x64_dotnet(
                    self.tools, alias / "artifacts", LEASE, PIN, allow_download=True, env={}
                )
            download.assert_not_called()

    def test_rejects_a_windows_reparse_attribute_with_a_directory_mode(self):
        original = Path.lstat

        def lstat(path):
            if path == self.work:
                return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
            return original(path)

        with (
            patch.object(Path, "lstat", lstat),
            self.assertRaisesRegex(ValueError, "reparse points"),
        ):
            self.resolve()

    def test_rejects_a_tool_directory_alias_before_falling_back(self):
        outside = self.root / "outside"
        outside.mkdir()
        (self.tools / "dotnet-x64").symlink_to(outside, target_is_directory=True)
        with patch.object(stage, "_download_dotnet") as download:
            with self.assertRaisesRegex(ValueError, "reparse points"):
                self.resolve(allow_download=True)
            download.assert_not_called()

    def test_existing_invalid_pe_fails_without_replacing_it_or_downloading(self):
        for contents in (b"MZ", x64_pe(0xAA64), x64_pe(0x014C), x64_pe(optional_header=0x010B)):
            with (
                self.subTest(contents=contents[64:70]),
                patch.object(stage, "_download_dotnet") as download,
            ):
                self.candidate(contents=contents)
                with self.assertRaisesRegex(ValueError, "AMD64 .NET PE32"):
                    self.resolve(allow_download=True)
                download.assert_not_called()
        self.probe.assert_not_called()

    def test_x64_info_timeout_retries_once_before_checking_version_and_hash(self):
        candidate = self.candidate()
        info = [str(candidate), "--info"]
        self.probe.side_effect = [
            subprocess.TimeoutExpired(info, 60, output=b"unverified partial response"),
            "Architecture: x64\n",
            PIN["version"],
        ]
        dotnet, receipt = self.resolve()
        self.assertEqual(dotnet, candidate)
        self.assertEqual(receipt["dotnetSha256"], hashlib.sha256(x64_pe()).hexdigest())
        first, retry, version = self.probe.call_args_list
        self.assertEqual(first.args, (info,))
        self.assertEqual(first, retry)
        self.assertEqual(version.args, ([str(candidate), "--version"],))
        self.assertEqual(first.kwargs["timeout"], 60)
        self.assertEqual(version.kwargs["timeout"], 60)

    def test_x64_info_second_timeout_and_nonzero_exit_fail_without_fallback(self):
        candidate = self.candidate()
        info = [str(candidate), "--info"]
        timeout = subprocess.TimeoutExpired(info, 60)
        failure = subprocess.CalledProcessError(1, info)
        for effects, expected in (([timeout, timeout], timeout), ([failure], failure)):
            with self.subTest(error=type(expected).__name__):
                self.probe.reset_mock()
                self.probe.side_effect = effects
                with self.assertRaises(type(expected)) as caught:
                    self.resolve(allow_download=True)
                self.assertIs(caught.exception, expected)
                self.assertEqual(self.probe.call_count, len(effects))
                self.assertTrue(all(call.args == (info,) for call in self.probe.call_args_list))

    def test_x64_info_retry_only_validates_a_complete_response(self):
        candidate = self.candidate()
        self.probe.side_effect = [
            subprocess.TimeoutExpired(
                [str(candidate), "--info"], 60, output=b"Architecture: x64\n"
            ),
            "Architecture: arm64\n",
            PIN["version"],
        ]
        with self.assertRaisesRegex(ValueError, "report x64 and the pinned SDK"):
            self.resolve()
        self.assertEqual(self.probe.call_count, 3)

    def test_requires_x64_at_execution_and_the_pinned_sdk_version(self):
        self.candidate()
        for architecture, version in (("arm64", PIN["version"]), ("x64", "0.0.0")):
            self.probe.side_effect = [f"Architecture: {architecture}\n", version]
            with (
                self.subTest(architecture=architecture, version=version),
                self.assertRaisesRegex(ValueError, "report x64 and the pinned SDK"),
            ):
                self.resolve()
        self.probe.side_effect = subprocess.TimeoutExpired("dotnet.exe", 60)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.resolve()


class WindowsJobDotnetHostTests(unittest.TestCase):
    def test_requires_native_arm64_python(self):
        kernel = Mock()

        def report_architecture(_handle, process, native):
            process._obj.value, native._obj.value = architecture
            return True

        kernel.IsWow64Process2.side_effect = report_architecture
        with (
            patch.object(stage.sys, "platform", "win32"),
            patch.object(stage.ctypes, "WinDLL", return_value=kernel, create=True),
        ):
            architecture = (0, 0xAA64)
            stage._require_windows_arm64()
            for architecture in ((0, 0x8664), (0x8664, 0xAA64), (0x014C, 0xAA64)):
                with (
                    self.subTest(architecture=architecture),
                    self.assertRaisesRegex(ValueError, "native Windows ARM64 Python"),
                ):
                    stage._require_windows_arm64()


if __name__ == "__main__":
    unittest.main()
