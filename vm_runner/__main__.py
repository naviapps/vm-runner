import argparse
import json
import os
import sys
from importlib.resources import files
from pathlib import Path

from .archive_tool import _archive_tool
from .config import DEFAULT_LAUNCH_AGENT_LABEL, _load
from .controller import probe, recover, serve
from .github import GitHub
from .state import ExecutionInterrupted, Lease, LeaseBusy, interruptible
from .vm import TartExecutableError, require_native_tart
from .workspace import WorkspacePathError, add_parser, run_from_args


def launch_agent(config_path, *, label=DEFAULT_LAUNCH_AGENT_LABEL, path_environment=None):
    request = {
        "label": label,
        "python": str(Path(sys.executable).absolute()),
        "configPath": str(Path(config_path).resolve()),
        "workingDirectory": str(Path(__file__).resolve().parent.parent),
        "pathEnvironment": path_environment or {},
    }
    return (
        _archive_tool()
        .run(
            ["--launch-agent-v1"],
            input=json.dumps(request).encode(),
            failure="Launch agent generation failed",
            timeout=30,
        )
        .stdout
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
    profile = getattr(args, "profile", None)
    try:
        loaded = _load(args.config, cli={"command": args.command, "profile": profile})
    except (OSError, ValueError) as error:
        parser.error(f"--config: {error}")
    config = loaded["config"]
    plan = loaded["plan"]
    if profile_error := plan.get("profileError"):
        parser.error(profile_error)
    if args.command == "verify-workspace":
        try:
            directory, receipt = run_from_args(config, args)
        except WorkspacePathError as error:
            parser.error(f"--workspace: {error}")
        print(directory)
        raise SystemExit(receipt["exitCode"])
    if args.command == "launch-agent":
        sys.stdout.buffer.write(
            launch_agent(
                args.config,
                label=plan["label"],
                path_environment=loaded["pathEnvironment"],
            )
        )
        return
    if args.command == "serve":
        try:
            directory = serve(config, args.once)
        except ExecutionInterrupted, InterruptedError:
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
            if plan["tart"]:
                require_native_tart(config["host"]["tart"])
            with Lease(config["host"]["state"]), interruptible():
                github = GitHub(config["host"].get("gh", "gh"))
                for repository in plan["enabledRepositories"]:
                    github.verify_repository(repository, config["repositories"][repository])
        print(json.dumps(plan["summary"]))
        return
    if args.command == "probe":
        host = config["host"]
        if plan["provider"] == "tart":
            require_native_tart(host["tart"])
        else:
            prlctl = Path(host["prlctl"])
            if not prlctl.is_file() or not os.access(prlctl, os.X_OK):
                raise SystemExit(f"vm-runner: host.prlctl must be an executable file: {prlctl}")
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
