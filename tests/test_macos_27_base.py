import plistlib
import secrets
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import build_macos_27_base, build_macos_base
from tools.macos_base_inputs import load_inputs


class MacOS27BaseTests(unittest.TestCase):
    def test_apple_locks_pair_different_restore_images_with_the_same_tools(self):
        root = build_macos_27_base.ROOT
        old, old_lock = load_inputs(root)
        new, new_lock = load_inputs(root, 27)
        self.assertEqual(tomllib.loads(old_lock.decode()), old)
        self.assertEqual(tomllib.loads(new_lock.decode()), new)
        self.assertEqual(new["macos"]["version"], "27.2.1")
        self.assertEqual(new["macos"]["build"], "26B131")
        self.assertNotEqual(old["macos"]["ipsw_sha256"], new["macos"]["ipsw_sha256"])
        for section in ("xcode", "guest_agent"):
            self.assertEqual(old[section], new[section])

    def test_builds_reject_the_wrong_installed_xcode_before_opening_storage(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        app = work / "Xcode.app"
        version = app / "Contents/version.plist"
        version.parent.mkdir(parents=True)
        inputs, _ = load_inputs(build_macos_base.ROOT)
        pin = inputs["xcode"]
        installed = {
            "CFBundleShortVersionString": pin["version"],
            "ProductBuildVersion": pin["build"],
        }
        version.write_bytes(plistlib.dumps(installed))
        build_macos_base.require_pinned_xcode(app, pin)
        build_macos_base.require_pinned_xcode(work / "Xcode.xip", pin)
        installed["ProductBuildVersion"] = "0A0"
        version.write_bytes(plistlib.dumps(installed))

        with (
            patch.object(build_macos_base.platform, "system", return_value="Darwin"),
            patch.object(build_macos_base.platform, "machine", return_value="arm64"),
            patch.object(build_macos_base, "require_tart_version"),
            patch.object(build_macos_base, "require_tool"),
            patch.object(build_macos_27_base, "host_requirements"),
        ):
            for builder in (build_macos_base, build_macos_27_base):
                with (
                    self.subTest(builder=builder.__name__),
                    patch.object(builder, "validate_work_path"),
                    patch.object(builder, "private_build_storage") as storage,
                ):
                    with self.assertRaisesRegex(ValueError, "does not match the pin"):
                        builder.build(work, app, "candidate", "/tmp/tart")
                    storage.assert_not_called()

    def test_first_boot_uses_read_only_share_and_only_host_network(self):
        password = secrets.token_hex(16)
        payload = Path("/tmp/isolated build/payload")
        arguments = build_macos_27_base.first_boot("/tmp/tart", "candidate", payload, password)
        self.assertEqual([a for a in arguments if a.startswith("--net-")], ["--net-host"])
        self.assertIn("--no-audio", arguments)
        self.assertIn("--no-graphics", arguments)
        self.assertIn(f"--dir=payload:{payload}:ro", arguments)
        self.assertIn("'/Volumes/My Shared Files/payload/", build_macos_27_base.BOOTSTRAP)
        self.assertNotIn(password, build_macos_27_base.redacted_tail(arguments, password))

    def test_askpass_has_no_credential_in_its_environment(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="ssh test ")))
        password = secrets.token_hex(16)
        context = build_macos_27_base.ssh_context(path, password)
        askpass = context["env"]["SSH_ASKPASS"]
        self.assertNotIn(password, str(context))
        self.assertEqual((path / "password").stat().st_mode & 0o777, 0o600)
        self.assertEqual(subprocess.check_output([askpass], cwd=path, text=True).strip(), password)

    @unittest.skipUnless(sys.platform == "darwin", "uses macOS ditto")
    def test_payload_archives_the_app_with_symlinks_and_the_27_lock(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        app = work / "App With Spaces.app"
        command = app / "Contents/Developer/usr/bin/xcodebuild"
        command.parent.mkdir(parents=True)
        command.touch()
        (command.parent / "xcodebuild-link").symlink_to(command.name)
        payload = work / "payload"
        payload.mkdir()
        inputs, base_lock = load_inputs(build_macos_27_base.ROOT, 27)
        with patch.object(build_macos_base, "stage_assets"):
            build_macos_base.stage_payload(
                work, payload, inputs, build_macos_base.validate_xcode(app), base_lock=base_lock
            )
        self.assertFalse((payload / app.name).exists())
        expanded = work / "expanded"
        subprocess.run(["/usr/bin/ditto", "-x", "-k", payload / "Xcode.zip", expanded], check=True)
        restored = expanded / app.name / command.relative_to(app)
        self.assertTrue(restored.is_file())
        self.assertEqual((restored.parent / "xcodebuild-link").readlink(), Path(command.name))
        self.assertEqual((payload / "base-inputs.toml").read_bytes(), base_lock)
        self.assertTrue((payload / "provision.sh").is_file())
        agent = "tart-guest-agent.plist"
        self.assertEqual(
            (payload / agent).read_bytes(),
            (build_macos_base.ROOT / "provisioning" / agent).read_bytes(),
        )
