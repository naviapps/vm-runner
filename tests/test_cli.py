import json
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from tests._receipt_fixture import receipt_binary
from vm_runner.__main__ import main
from vm_runner.state import Lease

ROOT = Path(__file__).resolve().parents[1]


def _isolated_home(root):
    return {"PATH": str(root / "missing-host-tools"), "HOME": str(root)}


def _run_cli(*arguments, isolated_home=None, text=True):
    return subprocess.run(
        [sys.executable, "-B", "-m", "vm_runner", *arguments],
        cwd=ROOT,
        env=os.environ | _isolated_home(isolated_home) if isolated_home is not None else None,
        capture_output=True,
        text=text,
        timeout=5,
    )


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}))

    def test_example_needs_no_config_or_host_tools_and_writes_no_host_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = _run_cli("config-example", isolated_home=root, text=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, b"")
            self.assertEqual(result.stdout, (ROOT / "vm_runner/config.example.toml").read_bytes())
            self.assertEqual(list(root.iterdir()), [])

    def test_operational_commands_still_require_explicit_configuration(self):
        for command in ("preflight", "launch-agent", "serve"):
            with self.subTest(command=command):
                result = _run_cli(command)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("--config is required for " + command, result.stderr)

    def test_launch_agent_uses_the_configured_label_without_changing_service_settings(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "local.toml"
            host = f"[host]\nstate = {json.dumps(str(root / 'state'))}\n"
            arguments = ("--config", str(config), "launch-agent")
            config.write_text(host + "[profiles]\n")
            original = _run_cli(*arguments, isolated_home=root, text=False)
            self.assertEqual(original.returncode, 0, original.stderr)
            original_settings = plistlib.loads(original.stdout)
            self.assertEqual(original_settings["Label"], "com.naviapps.vm-runner")

            label = "com.example.vm-runner"
            config.write_text(host + f'launch_agent_label = "{label}"\n[profiles]\n')
            custom = _run_cli(*arguments, isolated_home=root, text=False)
            self.assertEqual(custom.returncode, 0, custom.stderr)
            self.assertEqual(plistlib.loads(custom.stdout), original_settings | {"Label": label})

            config.write_text(host + 'launch_agent_label = "../other"\n[profiles]\n')
            rejected = _run_cli(*arguments, isolated_home=root)
            self.assertEqual(rejected.returncode, 2, rejected.stderr)
            self.assertIn("host.launch_agent_label must be a label", rejected.stderr)
            self.assertEqual(rejected.stdout, "")
            self.assertFalse((root / "state").exists())

    def test_invalid_cli_inputs_fail_before_creating_host_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "state"
            config = root / "local.toml"
            config.write_text(f"""[host]
state = {json.dumps(str(state))}
tart_home = {json.dumps(str(root / "vms"))}
tart = "/fixture/tart"

[profiles.macos]
provider = "tart"
image = "ghcr.io/example/base@sha256:{"a" * 64}"
cpu = 2
memory = 2048
""")
            malformed = root / "malformed.toml"
            malformed.write_text("[broken")
            missing_host = root / "missing-host.toml"
            missing_host.write_text("[profiles]\n")
            invalid_profiles = root / "invalid-profiles.toml"
            invalid_profiles.write_text("profiles = []\n[host]\n")
            workspace_options = [
                "--workspace",
                str(root / "missing-source"),
                "--results",
                str(root / "results"),
                "--",
                "/usr/bin/true",
            ]
            verify = ["verify-workspace", "macos", *workspace_options]
            unknown = "Unknown VM profile 'unknown-profile' (configured profiles: macos)"
            for settings, command, details in (
                (config, ["probe", "unknown-profile"], (unknown,)),
                (config, ["verify-workspace", "unknown-profile", *workspace_options], (unknown,)),
                (root / "missing.toml", verify, ("--config:", "missing.toml")),
                (malformed, verify, ("--config:", "Invalid TOML configuration")),
                (missing_host, ["preflight", "--config-only"], ("host must be a TOML table",)),
                (invalid_profiles, verify, ("profiles must be a TOML table",)),
                (config, verify, ("--workspace:", "missing-source")),
            ):
                with self.subTest(config=settings.name, command=command[:2]):
                    result = _run_cli("--config", str(settings), *command)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")
                    for detail in details:
                        self.assertIn(detail, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertFalse(state.exists())
                    self.assertFalse((root / "results").exists())

    def test_workspace_root_errors_preserve_git_failures(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}),
        ):
            root = Path(temporary)
            repository = root / "repository"
            subprocess.run(
                ["/usr/bin/git", "init", "--quiet", "--template=", repository], check=True
            )
            nested = repository / "nested"
            nested.mkdir()
            non_git = root / "ordinary-directory"
            non_git.mkdir()
            filename = root / "ordinary-file"
            filename.touch()
            broken = root / "broken-repository"
            broken.mkdir()
            (broken / ".git").write_text("gitdir: missing\n")

            for path, status, detail in (
                (nested, 2, "--workspace: Select the root of a Git worktree"),
                (non_git, 2, "--workspace: Select the root of a Git worktree"),
                (filename, 2, "Not a directory"),
                (broken, 1, "Local Git metadata query failed"),
            ):
                with self.subTest(path=path.name):
                    result = _run_cli(
                        "--config",
                        str(ROOT / "vm_runner/config.example.toml"),
                        "verify-workspace",
                        "macos-26",
                        "--workspace",
                        str(path),
                        "--results",
                        str(root / "results"),
                        "--",
                        "/usr/bin/true",
                        isolated_home=root,
                    )
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertIn(detail, result.stderr)
                    if status == 2:
                        self.assertNotIn("Traceback", result.stderr)
                    self.assertFalse((root / "Library").exists())
                    self.assertFalse((root / "results").exists())

    def test_held_lease_exits_concisely_without_starting_a_job(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "state"
            config = root / "local.toml"
            config.write_text(f"[host]\nstate = {json.dumps(str(state))}\n[profiles]\n")
            with Lease(state):
                result = _run_cli("--config", str(config), "preflight")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertEqual(
                result.stderr,
                "vm-runner: Another controller or local execution owns this host: controller.lock\n",
            )
            self.assertEqual({path.name for path in state.iterdir()}, {"controller.lock"})

    def test_preflight_reports_tart_launcher_before_acquiring_host_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            launcher = root / "tart"
            launcher.write_text("#!/bin/sh\nexit 91\n")
            launcher.chmod(0o700)
            state = root / "state"
            config = root / "local.toml"
            config.write_text(f"""[host]
state = {json.dumps(str(state))}
tart_home = {json.dumps(str(root / "vms"))}
tart = {json.dumps(str(launcher))}

[profiles.macos]
enabled = true
provider = "tart"
image = "ghcr.io/example/base@sha256:{"a" * 64}"
cpu = 2
memory = 2048
""")
            result = _run_cli("--config", str(config), "preflight")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("vm-runner: Use the native Tart executable", result.stderr)
            self.assertIn("tart.app/Contents/MacOS/tart", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertFalse(state.exists())

    def test_preflight_accepts_the_disabled_example_without_github_cli(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = _run_cli(
                "--config",
                str(ROOT / "vm_runner/config.example.toml"),
                "preflight",
                isolated_home=root,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["repositories"], ["example/desktop-app"])

    def test_preflight_verifies_only_enabled_repositories_using_the_configured_github_cli(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            gh = root / "operator's gh"
            reply = json.dumps(
                {
                    "id": 7,
                    "full_name": "example/enabled",
                    "private": True,
                    "default_branch": "main",
                }
            )
            gh.write_text(
                "#!/bin/sh\nfor endpoint do :; done\n"
                'test "$1" = api && test "$endpoint" = repos/example/enabled || exit 91\n'
                'printf "%s\\n" "$endpoint" >> "${0%/*}/requests"\n'
                f"printf '%s\\n' '{reply}'\n"
            )
            gh.chmod(0o700)
            config = root / "local.toml"
            example = (ROOT / "vm_runner/config.example.toml").read_text()
            config.write_text(
                example.replace("[host]\n", f"[host]\ngh = {json.dumps(str(gh))}\n", 1)
                + """
[repositories."example/enabled"]
enabled = true
id = 7
workflows = [".github/workflows/ci.yml"]
profiles = ["macos-26"]
"""
            )
            result = _run_cli("--config", str(config), "preflight", isolated_home=root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(result.stdout)["repositories"],
                ["example/desktop-app", "example/enabled"],
            )
            self.assertEqual(
                (root / "requests").read_text().splitlines(), ["repos/example/enabled"]
            )

    def test_probe_reports_a_missing_provider_tool_before_creating_host_state(self):
        first_profile = "[profiles.macos-26]"
        example = (ROOT / "vm_runner/config.example.toml").read_text(encoding="utf-8")
        profiles = example[example.index(first_profile) :]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "candidate.toml"
            config.write_text(
                f"""[host]
state = {json.dumps(str(root / "state"))}
tart_home = {json.dumps(str(root / "vms"))}
tart = {json.dumps(str(root / "missing-tart"))}
prlctl = {json.dumps(str(root / "missing-prlctl"))}

{profiles}""",
                encoding="utf-8",
            )
            for profile, setting in (("macos-26", "tart"), ("windows-11", "prlctl")):
                with self.subTest(profile=profile):
                    result = _run_cli("--config", str(config), "probe", profile, isolated_home=root)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertIn(f"host.{setting} must be an executable file", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertEqual(list(root.iterdir()), [config])

    def test_config_only_preflight_does_not_require_host_tools_or_write_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            settings = root / "candidate.toml"
            example = (ROOT / "vm_runner/config.example.toml").read_text()
            example = example.replace(
                'provider = "tart"',
                'provider = "tart"\nenvironment = {EXAMPLE_PORT = "9080"}\npath = ["/example/bin"]',
            ).replace(
                'provider = "parallels"',
                "provider = \"parallels\"\npath = ['C:\\Example\\bin']",
            )
            for table in ('[repositories."example/desktop-app"]', "[profiles.macos-26]"):
                example = example.replace(table + "\nenabled = false", table + "\nenabled = true")
            settings.write_text(example)
            result = _run_cli(
                "--config", str(settings), "preflight", "--config-only", isolated_home=root
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertEqual(
                json.loads(result.stdout),
                {
                    "repositories": ["example/desktop-app"],
                    "profiles": ["macos-26", "macos-27", "windows-11"],
                },
            )
            self.assertEqual(list(root.iterdir()), [settings])

    def test_config_only_preflight_reports_invalid_nested_settings(self):
        example = (ROOT / "vm_runner/config.example.toml").read_text(encoding="utf-8")
        cases = (
            ("[host]", "proflies = {}\n[host]", "configuration: unknown settings 'proflies'"),
            ("poll_seconds = 60", "poll_second = 60", "host: unknown settings 'poll_second'"),
            (
                "collect_artifacts = false",
                "collect_artfact = true",
                "repositories.example/desktop-app: unknown settings 'collect_artfact'",
            ),
            (
                "[runner.macos]",
                "[runner.mac]",
                "runner: unknown settings 'mac'",
            ),
            (
                "boot_timeout = 300",
                "boot_timout = 4",
                "profiles.macos-26: unknown settings 'boot_timout'",
            ),
            (
                "cpu = 6",
                'cpu = 6\nprepared_base = { manifest_hash = "invalid" }',
                "profiles.macos-26.prepared_base: unknown settings 'manifest_hash'",
            ),
            (
                "os_build = 26300",
                "os_build = 26300\nclone_timeout = 300",
                "profiles.windows-11: unknown settings 'clone_timeout'",
            ),
            (
                "cpu = 6",
                "cpu = 6\npath = [42]",
                "profiles.macos-26: Guest path must be a list of absolute directories",
            ),
            (
                "os_build = 26300",
                'os_build = 26300\npath = ["relative/tools"]',
                "profiles.windows-11: Windows paths must be absolute local-drive paths",
            ),
            ("id = 1\n", "", "repositories.example/desktop-app.id"),
            (
                'workflows = [".github/workflows/ci.yml"]',
                'workflows = { ".github/workflows/ci.yml" = true }',
                "repositories.example/desktop-app.workflows",
            ),
            (
                'profiles = ["macos-26", "macos-27", "windows-11"]',
                'profiles = [["macos-26"]]',
                "repositories.example/desktop-app.profiles",
            ),
            ("poll_seconds = 60", 'poll_seconds = "60"', "host.poll_seconds"),
            ("job_timeout = 3600", "job_timeout = true", "profiles.macos-26.job_timeout"),
            (
                "[profiles.macos-26]\nenabled = false",
                "[profiles.macos-26]\nenvironment = []\nenabled = false",
                "profiles.macos-26.environment",
            ),
            ("[runner.macos]\nurl = ", "[runner.macos]\nignored = ", "runner.macos"),
            ("cpu = 6", "cpu = 6.25", "profiles.macos-26"),
            ("memory = 16384\n", "", "profiles.macos-26"),
            ('baseline = "{00000000-0000-0000-0000-000000000000}"\n', "", "profiles.windows-11"),
            ("os_build = 26300\n", "", "profiles.windows-11: Windows os_build"),
            ("os_build = 26300", 'os_build = "26300"', "profiles.windows-11: Windows os_build"),
            (
                r"python = 'C:\Tools\Python\python.exe'",
                "python = []",
                "profiles.windows-11: python:",
            ),
            (
                r"python = 'C:\Tools\Python\python.exe'",
                r"python = '\\example\share\python.exe'",
                "profiles.windows-11: python: Windows paths must be absolute local-drive paths",
            ),
            (
                r"workspace_root = 'C:\w'",
                r"workspace_root = 'C:\vm-runner\work\source'",
                "profiles.windows-11: Windows work and workspace roots must not overlap",
            ),
            (
                'provider = "parallels"',
                'provider = "parallels"\nenvironment = { Example = "1", EXAMPLE = "2" }',
                "profiles.windows-11: Windows environment names must be unique",
            ),
            (
                r"workspace_root = 'C:\w'" + "\nboot_timeout = 300\njob_timeout = 3600",
                r"workspace_root = 'C:\w'" + "\nboot_timeout = 300\njob_timeout = 1.5",
                "profiles.windows-11: job_timeout: Windows execution deadlines",
            ),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            settings = root / "candidate.toml"
            arguments = ["vm-runner", "--config", str(settings), "preflight", "--config-only"]
            with patch.object(sys, "argv", arguments), patch.dict(os.environ, _isolated_home(root)):
                for original, invalid, field in cases:
                    with self.subTest(field=field, invalid=invalid):
                        self.assertIn(original, example)
                        settings.write_text(example.replace(original, invalid, 1), encoding="utf-8")
                        with (
                            redirect_stdout(StringIO()) as stdout,
                            redirect_stderr(StringIO()) as stderr,
                            self.assertRaises(SystemExit) as rejected,
                        ):
                            main()
                        self.assertEqual(rejected.exception.code, 2, stderr.getvalue())
                        self.assertEqual(stdout.getvalue(), "")
                        self.assertIn("--config: " + field, stderr.getvalue())
                        self.assertEqual(list(root.iterdir()), [settings])

    def test_workspace_exit_and_interrupt_propagate(self):
        arguments = [
            "vm-runner",
            "--config",
            "local.toml",
            "verify-workspace",
            "macos",
            "--workspace",
            "source",
            "--results",
            "results",
            "--",
            "/usr/bin/false",
        ]
        with (
            patch.object(sys, "argv", arguments),
            patch(
                "vm_runner.__main__._load",
                return_value={"config": {"profiles": {"macos": {}}}, "plan": {}},
            ),
            patch("vm_runner.__main__.run_from_args") as run,
            redirect_stdout(StringIO()),
        ):
            run.return_value = (Path("result"), {"exitCode": 23})
            with self.assertRaises(SystemExit) as failed:
                main()
            self.assertEqual(failed.exception.code, 23)
            for error in (
                KeyboardInterrupt(),
                RuntimeError("unexpected failure"),
                ValueError("unexpected value"),
                FileNotFoundError("another internal path"),
            ):
                run.side_effect = error
                with self.subTest(error=type(error).__name__), self.assertRaises(type(error)):
                    main()
