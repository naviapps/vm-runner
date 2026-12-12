import argparse
import json
import os
import plistlib
import sys
from importlib.resources import files
from pathlib import Path

from .config import DEFAULT_LAUNCH_AGENT_LABEL, enabled_repositories, load
from .controller import probe, recover, serve
from .github import GitHub
from .providers import WINDOWS_HOST_PATHS
from .state import ExecutionInterrupted, Lease, LeaseBusy, interruptible
from .vm import TartExecutableError, require_native_tart
from .workspace import WorkspacePathError, add_parser, run_from_args


def launch_agent(config_path, *, label=DEFAULT_LAUNCH_AGENT_LABEL, path_environment=None):
    # launchd opens stdout before the interpreter receives volume access.
    log = str(Path.home() / "Library/Logs/vm-runner/controller.log")
    return plistlib.dumps(
        {
            "Label": label,
            "ProgramArguments": [
                str(Path(sys.executable).absolute()),
                "-B",
                "-m",
                "vm_runner",
                "--config",
                str(Path(config_path).resolve()),
                "serve",
            ],
            "WorkingDirectory": str(Path(__file__).resolve().parent.parent),
            "EnvironmentVariables": {
                **(path_environment or {}),
                "PATH": (
                    "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
                    ":/run/current-system/sw/bin"
                ),
            },
            "RunAtLoad": True,
            "KeepAlive": True,
            "ThrottleInterval": 30,
            "ProcessType": "Standard",
            "LimitLoadToSessionType": "Aqua",
            "ExitTimeOut": 600,
            "StandardOutPath": log,
            "StandardErrorPath": log,
        }
    )


def _main():
    parser = argparse.ArgumentParser(
        description="Run local native verification and trusted Actions in disposable VMs"
    )
    parser.add_argument("--config", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("config-example", help="Print the bundled example configuration")
    preflight_parser = commands.add_parser("preflight")
    preflight_parser.add_argument(
        "--config-only",
        action="store_true",
        help="Validate configuration without checking host tools or GitHub repositories",
    )
    commands.add_parser("recover")
    commands.add_parser("launch-agent")
    add_parser(commands)
    probe_parser = commands.add_parser("probe")
    probe_parser.add_argument("profile")
    serve_parser = commands.add_parser("serve")
    serve_parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    if args.command == "config-example":
        sys.stdout.buffer.write(files("vm_runner").joinpath("config.example.toml").read_bytes())
        return
    if args.config is None:
        parser.error("--config is required for " + args.command)
    path_environment = {} if args.command == "launch-agent" else None
    try:
        config = load(args.config, path_environment=path_environment)
    except (OSError, ValueError) as error:
        parser.error(f"--config: {error}")
    profile = getattr(args, "profile", None)
    if profile is not None and profile not in config["profiles"]:
        configured = ", ".join(config["profiles"]) or "none"
        parser.error(f"Unknown VM profile {profile!r} (configured profiles: {configured})")
    if args.command == "verify-workspace":
        try:
            directory, receipt = run_from_args(config, args)
        except WorkspacePathError as error:
            parser.error(f"--workspace: {error}")
        print(directory)
        raise SystemExit(receipt["exitCode"])
    if args.command == "launch-agent":
        label = config["host"].get("launch_agent_label", DEFAULT_LAUNCH_AGENT_LABEL)
        sys.stdout.buffer.write(
            launch_agent(args.config, label=label, path_environment=path_environment)
        )
        return
    if args.command == "serve":
        try:
            directory = serve(config, args.once)
        except (ExecutionInterrupted, InterruptedError):
            if args.once:
                raise SystemExit(130) from None
            return
        if args.once and directory is not None:
            receipt = json.loads((directory / "receipt.json").read_text())
            if receipt["outcome"] != "success":
                raise SystemExit(1)
        return
    if args.command == "preflight":
        if not args.config_only:
            if any(
                profile["provider"] == "tart" and profile.get("enabled", False)
                for profile in config["profiles"].values()
            ):
                require_native_tart(config["host"]["tart"])
            with Lease(config["host"]["state"]), interruptible():
                github = GitHub(config["host"].get("gh", "gh"))
                for repository, identity in enabled_repositories(config):
                    github.verify_repository(repository, identity)
        print(
            json.dumps(
                {
                    "repositories": list(config["repositories"]),
                    "profiles": list(config["profiles"]),
                }
            )
        )
        return
    if args.command == "probe":
        host = config["host"]
        provider = config["profiles"][profile]["provider"]
        if provider == "tart":
            require_native_tart(host["tart"])
        else:
            key = WINDOWS_HOST_PATHS[provider]
            executable = Path(host[key])
            if not executable.is_file() or not os.access(executable, os.X_OK):
                raise SystemExit(f"vm-runner: host.{key} must be an executable file: {executable}")
    with Lease(config["host"]["state"]), interruptible():
        recover(config, GitHub(config["host"].get("gh", "gh")))
        if args.command == "probe":
            print(probe(config, profile))


def main():
    try:
        _main()
    except (LeaseBusy, TartExecutableError) as error:
        raise SystemExit(f"vm-runner: {error}") from None


if __name__ == "__main__":
    main()
