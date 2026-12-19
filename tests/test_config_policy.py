import json
import os
import pwd
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests._receipt_fixture import receipt_binary
from vm_runner.config import load, match_profile, repository_policy, run_label


class RepositoryPolicyTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}))

    def test_defaults_retain_the_private_main_trust_boundary(self):
        self.assertEqual(repository_policy({}), ("main", True, ("push", "workflow_dispatch")))

    def test_explicit_branches_visibility_and_trusted_events(self):
        for branch in ("trunk", "release/stable", "日本語/安定"):
            with self.subTest(branch=branch):
                self.assertEqual(
                    repository_policy(
                        {"default_branch": branch, "visibility": "public", "events": ["schedule"]}
                    ),
                    (branch, False, ("schedule",)),
                )

    def test_invalid_or_untrusted_policy_is_rejected(self):
        invalid = [
            {"default_branch": value}
            for value in (
                "",
                "/root",
                "-option",
                "a..b",
                "x//y",
                "x.lock",
                "x/@{y",
                "x?query",
                "x y",
                "@",
                True,
            )
        ]
        invalid += [{"visibility": value} for value in ("internal", "PRIVATE", True, None)]
        invalid += [
            {"events": value}
            for value in (
                [],
                "push",
                ["push", "push"],
                ["pull_request"],
                ["pull_request_target"],
                ["workflow_run"],
                ["unknown"],
                [True],
            )
        ]
        for policy in invalid:
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                repository_policy(policy)

    def test_matching_uses_explicit_namespace_and_current_run_identity(self):
        config = {
            "host": {"runner_label": "team-ci", "run_label_prefix": "team-run"},
            "repositories": {
                "example/app": {
                    "profiles": ["macos"],
                    "default_branch": "trunk",
                    "events": ["schedule"],
                }
            },
            "profiles": {"macos": {"provider": "tart", "enabled": True}},
        }
        run = {"id": 42, "run_attempt": 3, "event": "schedule", "head_branch": "trunk"}
        labels = ["self-hosted", "ARM64", "macOS", "team-ci", "macos", "team-run-42-3-macos"]
        self.assertEqual(match_profile(config, "example/app", run, {"labels": labels}), "macos")
        self.assertEqual(run_label(42, 3, "macos", "team-run"), labels[-1])
        for altered in (
            labels[:-1],
            labels + ["extra"],
            ["vm-runner" if x == "team-ci" else x for x in labels],
        ):
            self.assertIsNone(match_profile(config, "example/app", run, {"labels": altered}))
        for mutation in ({"run_attempt": 4}, {"event": "pull_request"}, {"head_branch": "main"}):
            self.assertIsNone(
                match_profile(config, "example/app", run | mutation, {"labels": labels})
            )


class LocalConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}))
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def config(self, host="", repositories="", runner=""):
        text = f"""[host]
state = {json.dumps(str(self.root / "state"))}
tart_home = {json.dumps(str(self.root / "tart"))}
tart = "/tools/tart"
{host}
[profiles.macos]
provider = "tart"
image = "ghcr.io/example/base@sha256:{"a" * 64}"
cpu = 2
memory = 2048
{repositories}
{runner}
"""
        path = self.root / "config.toml"
        path.write_text(text)
        return load(path)

    def test_local_verification_needs_no_repository_or_actions_runner(self):
        config = self.config()
        self.assertEqual(config["repositories"], {})
        self.assertEqual(config["runner"], {})

    def test_local_configuration_uses_utf8_in_a_c_locale(self):
        state = self.root / "日本語の状態"
        config = self.root / "local.toml"
        config.write_text(
            f"[host]\nstate = {json.dumps(str(state), ensure_ascii=False)}\n[profiles]\n",
            encoding="utf-8",
        )
        code = (
            "import sys\n"
            "from vm_runner.config import load\n"
            "sys.stdout.buffer.write(load(sys.argv[1])['host']['state'].encode('utf-8'))"
        )
        outcome = subprocess.run(
            [sys.executable, "-B", "-c", code, str(config)],
            cwd=Path(__file__).resolve().parents[1],
            env=os.environ | {"LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"},
            capture_output=True,
            timeout=5,
        )
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        self.assertEqual(outcome.stdout, str(state).encode("utf-8"))
        self.assertFalse(state.exists())

    def test_native_host_path_uses_posix_home_and_explicit_path_spelling(self):
        account = pwd.getpwuid(os.getuid()).pw_name
        config = self.root / "local.toml"
        for provided, expected in (
            ("./~/Library//./state", str(self.root / "Library/state")),
            (f"~{account}/state", str(Path(f"~{account}/state").expanduser())),
            ("//fixture///state/.", "//fixture/state"),
        ):
            config.write_text(f"[host]\nstate = {json.dumps(provided)}\n[profiles]\n")
            with self.subTest(path=provided), patch.dict(os.environ, {"HOME": str(self.root)}):
                self.assertEqual(load(config)["host"]["state"], expected)
        config.write_text('[host]\nstate = "/fixture/../state"\n[profiles]\n')
        with self.assertRaisesRegex(ValueError, "absolute path without"):
            load(config)

    def test_native_config_rejects_unrepresentable_scalar_types(self):
        for value in ("nan", "inf", "1979-05-27", str(2**128)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.config(f"poll_seconds = {value}")

    def test_repository_and_profile_enabled_require_toml_booleans(self):
        example = (
            Path(__file__).resolve().parents[1] / "vm_runner/config.example.toml"
        ).read_text()
        path = self.root / "config.toml"
        path.write_text(example)
        config = load(path)
        self.assertIs(config["repositories"]["example/desktop-app"]["enabled"], False)
        self.assertIs(config["profiles"]["macos-26"]["enabled"], False)
        for header, field in (
            ('[repositories."example/desktop-app"]', r"repositories\..+\.enabled"),
            ("[profiles.macos-26]", r"profiles\.macos-26\.enabled"),
        ):
            for value in ('"false"', "1"):
                with (
                    self.subTest(header=header, value=value),
                    self.assertRaisesRegex(ValueError, field),
                ):
                    path.write_text(
                        example.replace(
                            f"{header}\nenabled = false", f"{header}\nenabled = {value}"
                        )
                    )
                    load(path)

    def windows_config(self, extra_host=""):
        path = self.root / "windows.toml"
        path.write_text(f"""[host]
state = {json.dumps(str(self.root / "state"))}
prlctl = "/tools/prlctl"
{extra_host}
[profiles.windows]
provider = "parallels"
vm_id = "11111111-1111-1111-1111-111111111111"
vm_name = "vm-runner-windows"
home = {json.dumps(str(self.root / "Windows.pvm"))}
baseline = "{{22222222-2222-2222-2222-222222222222}}"
os_build = 26300
python = 'C:\\Python\\python.exe'
work_root = 'C:\\work'
workspace_root = 'C:\\w'
""")
        return load(path)

    def test_parallels_only_local_config_requires_no_tart_or_actions_resources(self):
        config = self.windows_config()
        self.assertEqual(config["repositories"], {})
        self.assertEqual(config["runner"], {})
        self.assertEqual(set(config["host"]), {"state", "prlctl"})
        path = self.root / "windows.toml"
        path.write_text(path.read_text().replace('prlctl = "/tools/prlctl"\n', ""))
        with self.assertRaisesRegex(ValueError, "host.prlctl is required"):
            load(path)

    def test_tart_requires_its_resources_and_validates_optional_paths(self):
        for name in ("tart", "tart_home"):
            with self.subTest(name=name):
                self.config()
                path = self.root / "config.toml"
                path.write_text(
                    "\n".join(
                        line
                        for line in path.read_text().splitlines()
                        if not line.startswith(name + " =")
                    )
                )
                with self.assertRaisesRegex(ValueError, "host." + name + " is required"):
                    load(path)
        with self.assertRaisesRegex(ValueError, "host.tart_home must be an absolute path"):
            self.windows_config('tart_home = "relative/tart"')
        with self.assertRaisesRegex(ValueError, "requires an explicit host.tart_home"):
            self.windows_config('tart_volume_uuid = "33333333-3333-3333-3333-333333333333"')

    def test_enabled_actions_enrollment_requires_its_platform_runner(self):
        repository = """[repositories."example/app"]
id = 42
enabled = true
workflows = [".github/workflows/check.yml"]
profiles = ["macos"]
default_branch = "trunk"
visibility = "public"
events = ["schedule"]
"""
        with self.assertRaisesRegex(ValueError, "pinned macos runner"):
            self.config(repositories=repository)
        runner = f'''[runner.macos]
url = "https://github.com/actions/runner/releases/download/v1/example.tar.gz"
sha256 = "{"b" * 64}"
'''
        config = self.config(repositories=repository, runner=runner)
        self.assertEqual(
            repository_policy(config["repositories"]["example/app"]),
            ("trunk", False, ("schedule",)),
        )

    def test_runner_labels_are_bounded_single_labels(self):
        for field in ("runner_label", "run_label_prefix"):
            for value in ("", "team runner", "x" * 65, "line\nfeed"):
                with (
                    self.subTest(field=field, value=value),
                    self.assertRaisesRegex(ValueError, field),
                ):
                    self.config(host=f"{field} = {json.dumps(value)}")
        config = self.config(host='runner_label = "team-ci"\nrun_label_prefix = "team-run"')
        self.assertEqual(config["host"]["runner_label"], "team-ci")


if __name__ == "__main__":
    unittest.main()
