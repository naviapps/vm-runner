import hashlib
import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import build_macos_base, macos_base_inputs
from vm_runner.state import Lease, LeaseBusy


class MacOSBaseInputsTests(unittest.TestCase):
    def setUp(self):
        self.cache = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.archive = b"pinned restoration image fixture"
        self.filename = "UniversalMac_26.6.2_25G83_Restore.ipsw"
        self.inputs = {
            "macos": {
                "ipsw_url": f"https://updates.cdn-apple.com/fake/{self.filename}",
                "ipsw_sha256": hashlib.sha256(self.archive).hexdigest(),
            },
        }

    def test_rejects_bad_download_without_populating_cache(self):
        def download(_name, _url, output, _token, _max_time):
            output.write_bytes(b"bad response")

        with (
            patch.object(macos_base_inputs, "_curl", side_effect=download),
            self.assertRaisesRegex(ValueError, "Archive digest differs"),
        ):
            macos_base_inputs.stage_ipsw(self.cache, self.inputs)
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_validates_existing_cache_without_redownloading_or_following_links(self):
        archive = self.cache / self.filename
        archive.write_bytes(self.archive)
        with patch.object(macos_base_inputs, "_curl") as fetch:
            self.assertEqual(macos_base_inputs.stage_ipsw(self.cache, self.inputs), archive)
            original = archive.rename(self.cache / "elsewhere")
            archive.symlink_to(original)
            with self.assertRaisesRegex(ValueError, "Expected a regular archive"):
                macos_base_inputs.stage_ipsw(self.cache, self.inputs)
            fetch.assert_not_called()

    def test_cold_and_warm_runtime_archives_are_verified_as_independent_payload_snapshots(self):
        pin = {
            "url": "https://example.invalid/runtime",
            "sha256": self.inputs["macos"]["ipsw_sha256"],
        }
        cached = self.cache / f"sha256-{pin['sha256']}"
        payload = self.cache / "payload"
        payload.mkdir()

        def download(_name, _url, output, _token, _max_time):
            output.write_bytes(self.archive)

        with (
            patch.object(macos_base_inputs, "_curl", side_effect=download) as fetch,
            patch.object(
                macos_base_inputs, "verify_archive", wraps=macos_base_inputs.verify_archive
            ) as verify,
        ):
            cold = payload / "cold"
            macos_base_inputs._stage_one(self.cache, "runtime", pin, cold)
            verify.assert_called_once()
            self.assertEqual(verify.call_args.args[2].name, "download")
            self.assertEqual(verify.call_args.kwargs["copy_to"].parent.parent, payload)
            self.assertEqual(cold.read_bytes(), self.archive)
            self.assertEqual(cached.stat().st_mode & 0o777, 0o400)
            self.assertEqual(cold.stat().st_mode & 0o777, 0o444)
            self.assertFalse(cold.samefile(cached))
            verify.reset_mock()
            staged = payload / "warm"
            macos_base_inputs._stage_one(self.cache, "runtime", pin, staged)
            fetch.assert_called_once()
            verify.assert_called_once()
            self.assertEqual(verify.call_args.args[2], cached)
            self.assertEqual(verify.call_args.kwargs["copy_to"].parent.parent, payload)
            self.assertEqual(staged.read_bytes(), self.archive)
            self.assertEqual(staged.stat().st_mode & 0o777, 0o444)
            self.assertFalse(staged.samefile(cached))

            with self.assertRaises(FileExistsError):
                macos_base_inputs._stage_one(self.cache, "runtime", pin, staged)
            self.assertEqual(staged.read_bytes(), self.archive)
            cached.chmod(0o600)
            cached.write_bytes(b"unverified runtime archive")
            with self.assertRaisesRegex(ValueError, "Archive digest differs"):
                macos_base_inputs._stage_one(self.cache, "runtime", pin, payload / "rejected")
            self.assertEqual({path.name for path in payload.iterdir()}, {"cold", "warm"})
            self.assertEqual(staged.read_bytes(), self.archive)

    def test_cold_runtime_archive_does_not_publish_a_payload_when_cache_winner_is_invalid(self):
        pin = {
            "url": "https://example.invalid/runtime",
            "sha256": self.inputs["macos"]["ipsw_sha256"],
        }
        cached = self.cache / f"sha256-{pin['sha256']}"
        payload = self.cache / "payload"
        payload.mkdir()
        link = os.link

        def download(_name, _url, output, _token, _max_time):
            output.write_bytes(self.archive)

        def install(source, destination):
            if destination == cached:
                cached.write_bytes(b"invalid competing cache entry")
            link(source, destination)

        with (
            patch.object(macos_base_inputs, "_curl", side_effect=download),
            patch.object(macos_base_inputs.os, "link", side_effect=install),
            self.assertRaisesRegex(ValueError, "Archive digest differs"),
        ):
            macos_base_inputs._stage_one(self.cache, "runtime", pin, payload / "runtime")
        self.assertEqual(list(payload.iterdir()), [])
        self.assertEqual(cached.read_bytes(), b"invalid competing cache entry")
        self.assertEqual(set(self.cache.iterdir()), {cached, payload})

    def test_only_the_same_existing_xcode_agreement_allows_implicit_guest_setup(self):
        app = self.cache / "Xcode.app"
        license_info = app / "Contents/Resources/LicenseInfo.plist"
        license_info.parent.mkdir(parents=True)
        license_info.write_bytes(plistlib.dumps({"licenseType": "GM", "licenseID": "test-release"}))
        host = self.cache / "host.plist"
        with patch.object(build_macos_base, "XCODE_LICENSE_PREFERENCES", host):
            host.write_bytes(plistlib.dumps({"IDELastGMLicenseAgreedTo": "different-release"}))
            with self.assertRaisesRegex(ValueError, "--accept-xcode-license"):
                build_macos_base.require_xcode_license(app, False)
            host.write_bytes(plistlib.dumps({"IDELastGMLicenseAgreedTo": "test-release"}))
            build_macos_base.require_xcode_license(app, False)
            with self.assertRaisesRegex(ValueError, "--accept-xcode-license"):
                build_macos_base.require_xcode_license(self.cache / "Xcode.xip", False)
            build_macos_base.require_xcode_license(self.cache / "Xcode.xip", True)

    def test_build_storage_holds_its_lease_and_rejects_occupied_inventory(self):
        work = self.cache / "build"
        tart = "/fixture/tart"
        inventory = []

        def list_vms(command, *, env, timeout):
            self.assertEqual(command, [tart, "list", "--source", "local", "--format", "json"])
            self.assertEqual(
                env,
                {
                    "PATH": f"/fixture:{os.environ['PATH']}",
                    "HOME": str(Path.home()),
                    "TART_HOME": str(work / "tart"),
                    "TART_NO_AUTO_PRUNE": "1",
                },
            )
            self.assertEqual(timeout, 30)
            with self.assertRaises(LeaseBusy), Lease(work / "build-state"):
                self.fail("Inventory was read before acquiring the build lease")
            return json.dumps(inventory)

        with patch.object(build_macos_base.subprocess, "check_output", side_effect=list_vms):
            with build_macos_base.private_build_storage(
                work, tart, "candidate", inventory_timeout=30
            ):
                with self.assertRaises(LeaseBusy), Lease(work / "build-state"):
                    self.fail("The build lease was released too early")
            for vm in (
                {"Name": "candidate", "Running": False},
                {"Name": "other", "Running": True},
            ):
                inventory[:] = [vm]
                with (
                    self.assertRaisesRegex(RuntimeError, "already exists or a VM is running"),
                    build_macos_base.private_build_storage(
                        work, tart, "candidate", inventory_timeout=30
                    ),
                ):
                    self.fail("An occupied VM reached the build")
                with Lease(work / "build-state"):
                    pass
