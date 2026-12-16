"""Snapshot local Git source and run explicit argv only in an existing VM transport.

No checkout, Git filters, project commands, network source resolution or runner
registration occur on the host. Internal relative links are captured without
following them. Each invocation captures new bytes and executes a new job.
"""

import copy
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from contextlib import ExitStack, suppress
from pathlib import Path, PurePosixPath, PureWindowsPath

from . import local
from .archive_paths import MAXIMUM_BYTES
from .guest_environment import (
    guest_environment,
    posix_profile_environment,
    posix_profile_path,
    validate_guest_path,
    windows_path,
    windows_profile_environment,
)
from .local_windows import _ValidatedSource, _VerifiedGitSources
from .parallels import prepare_windows_source_helper
from .sources import capture_pinned_archive, manifest_path
from .tart import Tart, prepare_tart_source_install
from .vm import DEFAULT_JOB_TIMEOUT
from .workspace_source import _identity

MAXIMUM_COMMAND_TIMEOUT = 86400
SOURCE_BYTES_RANGE = f"1..{MAXIMUM_BYTES} bytes ({MAXIMUM_BYTES // (1024 * 1024)} MiB maximum)"
COMMAND_TIMEOUT_RANGE = f"1..{MAXIMUM_COMMAND_TIMEOUT} seconds"


class WorkspacePathError(OSError):
    """The requested source path is inaccessible or is not a Git worktree root."""


def _require_bound(value, option, maximum, supported_range):
    if type(value) is not int:
        raise ValueError(f"{option} must be an integer in the supported range: {supported_range}")
    if not 1 <= value <= maximum:
        raise ValueError(f"{option}={value} is outside the supported range: {supported_range}")


def _root_identity(info):
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("Workspace source must be an ordinary directory")
    return info.st_dev, info.st_ino


def _require_workspace_root(root):
    root_error = "Select the root of a Git worktree (the directory containing .git)"
    try:
        (root / ".git").lstat()
    except FileNotFoundError as error:
        raise WorkspacePathError(root_error) from error
    except OSError as error:
        raise WorkspacePathError(error.errno, error.strerror, error.filename) from error


def snapshot_workspace(workspace, *, maximum_bytes=MAXIMUM_BYTES):
    """Read the source identity that direct Tart verification would capture."""
    if type(maximum_bytes) is not int or not 1 <= maximum_bytes <= MAXIMUM_BYTES:
        raise ValueError("An explicit bounded source size is required")
    root = Path(workspace).resolve(strict=True)
    _require_workspace_root(root)
    result = local._archive_tool().run(
        ["--snapshot-workspace-v3", root, str(maximum_bytes)],
        input=json.dumps({"root": _root_identity(root.lstat())}).encode(),
        failure="Workspace source capture failed",
    )
    return json.loads(result.stdout)


def _payload(root, archive_file, maximum_bytes, request, archive_format, companion):
    result = companion.run(
        ["--prepare-workspace-v4", root, str(maximum_bytes), archive_format],
        input=json.dumps(request, ensure_ascii=False).encode(),
        stdout=archive_file,
        failure="Workspace source archive creation failed",
    )
    receipt, _, pin_bytes = result.stderr.partition(b"\n")
    provenance = json.loads(receipt)
    if source_manifest := request.get("sourceManifest"):
        member = provenance["files"][source_manifest]
        if (
            len(pin_bytes) != member["bytes"]
            or hashlib.sha256(pin_bytes).hexdigest() != member["sha256"]
        ):
            raise ValueError("Source manifest does not match the packaged workspace")
    size = provenance["archive"]["bytes"]
    if size != os.fstat(archive_file.fileno()).st_size:
        raise ValueError("Workspace source archive size differs from its receipt")
    if size > maximum_bytes:
        raise ValueError("Source archive exceeds size limit")
    archive_file.seek(0)
    return provenance, pin_bytes


def _unlink_windows_sources(source):
    source.verify()
    source.path.unlink()
    before = os.fstat(source.stream.fileno())
    identity = _identity(before)
    # Removing the private name changes ctime but must preserve the file and its contents.
    if before.st_nlink or identity[:-1] != source.identity[:-1]:
        raise ValueError("Verified Windows source archive changed during detachment")

    def verify():
        if _identity(os.fstat(source.stream.fileno())) != identity:
            raise ValueError("Verified Windows source archive changed before upload")

    return _VerifiedGitSources(
        source.stream,
        source.receipt["bytes"],
        source.receipt["sha256"],
        verify,
        manifest_sha256=source.receipt["manifestSHA256"],
    )


def verify_workspace(
    config,
    profile,
    workspace,
    command,
    results,
    *,
    timeout=None,
    maximum_bytes=MAXIMUM_BYTES,
    sources=None,
    source_manifest=None,
    expect_content_sha256=None,
    expect_snapshot_sha256=None,
    on_job_ready=None,
    guest_offline=False,
    guest_stdin=None,
):
    """Return execute_job's (directory, receipt); results is a parent for new job IDs.

    argv accepts {workspace}, {artifacts}, {lease} and {tools_root} placeholders.
    Windows requires an absolute native .exe/.com, as WindowsSession does.
    Read-only profile environment/path overrides are copied, never mutated.
    An offline sources ZIP requires a workspace-relative source_manifest of repository pins.
    Expected digests are checked before packaging or VM execution.
    For Tart, expect_snapshot_sha256 also binds the commit, dirty flag and source selection.
    on_job_ready(directory) receives the active job's state directory before VM creation.
    guest_offline disconnects the Tart guest's Ethernet while preserving its agent.
    guest_stdin freezes a Tart command's input file before acquiring a lease.
    """
    if expect_content_sha256 is not None and expect_snapshot_sha256 is not None:
        raise ValueError("Select one workspace source expectation")
    for flag, digest in (
        ("--expect-content-sha256", expect_content_sha256),
        ("--expect-snapshot-sha256", expect_snapshot_sha256),
    ):
        if digest is not None and (
            not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise ValueError(f"{flag} requires a lowercase SHA-256 digest")
    selected = copy.deepcopy(config["profiles"][profile])
    windows = selected.get("provider", "tart") == "parallels"
    if selected.get("provider", "tart") not in {"tart", "parallels"}:
        raise ValueError("Unsupported local VM provider")
    if type(guest_offline) is not bool or guest_offline and windows:
        raise ValueError("--guest-offline requires Tart")
    if (sources is None) != (source_manifest is None):
        raise ValueError("--sources and --source-manifest must be supplied together")
    if windows and sources is not None and not selected.get("git"):
        raise ValueError("Windows profile git is required with --sources")
    if guest_stdin is not None and windows:
        raise ValueError("--guest-stdin requires Tart")
    if expect_snapshot_sha256 is not None and windows:
        raise ValueError("--expect-snapshot-sha256 is for Tart")
    timeout = selected.get("job_timeout", DEFAULT_JOB_TIMEOUT) if timeout is None else timeout
    _require_bound(maximum_bytes, "--maximum-bytes", MAXIMUM_BYTES, SOURCE_BYTES_RANGE)
    _require_bound(timeout, "--timeout", MAXIMUM_COMMAND_TIMEOUT, COMMAND_TIMEOUT_RANGE)
    if (
        not isinstance(command, (list, tuple))
        or not command
        or not command[0]
        or any(not isinstance(part, str) or "\0" in part for part in command)
    ):
        raise ValueError("An explicit guest command argv is required")
    try:
        root = Path(workspace).resolve(strict=True)
    except OSError as error:
        raise WorkspacePathError(error.errno, error.strerror, error.filename) from error
    results = Path(results)
    if results.is_symlink() or (results.exists() and not results.is_dir()):
        raise FileExistsError("Result path collides with existing data")
    results = results.resolve()
    if results.is_relative_to(root) or root.is_relative_to(results):
        raise ValueError("Result and source directories must not overlap")
    _require_workspace_root(root)
    paths = selected.get("path", [])
    environment = selected.get("environment", {})
    if windows:
        paths = validate_guest_path(paths)
        environment = windows_profile_environment(environment)
    else:
        paths = posix_profile_path(paths)
        environment = posix_profile_environment(environment)
    tools = selected.get("tools_root")
    if tools:
        path_type = PureWindowsPath if windows else PurePosixPath
        if (
            not isinstance(tools, str)
            or "\0" in tools
            or not path_type(tools).is_absolute()
            or ".." in path_type(tools).parts
        ):
            raise ValueError("Guest tools_root must be absolute")
    selected["path"] = paths
    if not tools and any(
        "{tools_root}" in value
        for value in [*command, *environment.values()]
        if isinstance(value, str)
    ):
        raise ValueError("Command requires profile tools_root")
    if windows:
        selected["environment"] = dict(environment)
        executable = (
            command[0].replace("{tools_root}", tools or "").replace("{workspace}", r"C:\workspace")
        )
        executable = executable.replace("{artifacts}", r"C:\artifacts").replace("{lease}", "lease")
        if not windows_path(executable).lower().endswith((".exe", ".com")):
            raise ValueError("Windows commands require an absolute native .exe/.com")
    with (
        tempfile.TemporaryDirectory(prefix="workspace-source-") as temporary,
        ExitStack() as resources,
    ):
        staging = Path(temporary)
        companion = local._archive_tool()
        input_file = staging / "command.stdin"
        command_input = (
            local._capture_file(
                guest_stdin, input_file, maximum_bytes, companion, label="--guest-stdin"
            )
            if guest_stdin is not None
            else None
        )
        request = {
            "root": _root_identity(root.lstat()),
            "expectContentSha256": expect_content_sha256,
            "expectSnapshotSha256": expect_snapshot_sha256,
        }
        if sources is not None:
            request["sourceManifest"] = manifest_path(os.fspath(source_manifest)).as_posix()
        # Keep one private archive for generation, validation and transfer.
        # The companion writes to its unbuffered descriptor.
        archive = resources.enter_context(tempfile.TemporaryFile(dir=staging, buffering=0))
        archive_format = "zip" if windows else "tar"
        provenance, pin_bytes = _payload(
            root, archive, maximum_bytes, request, archive_format, companion
        )
        selection = provenance["sourceFiles"]
        payload_size = provenance["archive"]["bytes"]
        payload_hash = provenance["archive"]["sha256"]
        context = {
            "kind": "direct-workspace",
            "profile": profile,
            "command": list(command),
            "source": provenance,
        }
        if command_input is not None:
            context["commandInput"] = command_input
        source_options = {}
        if sources is not None:
            captured_sources = resources.enter_context(
                capture_pinned_archive(
                    sources,
                    staging,
                    pin_bytes=pin_bytes,
                    maximum_bytes=maximum_bytes,
                    companion=companion,
                )
            )
            source_archive = captured_sources.path
            verified = context["sources"] = captured_sources.receipt
            if windows:
                helper = prepare_windows_source_helper(config["host"])
                source_options["source_helper"] = helper
                context["sourceHelperSHA256"] = helper.sha256
                source_options["verified_archive"] = _unlink_windows_sources(captured_sources)
            else:
                snapshot = resources.enter_context(
                    prepare_tart_source_install(
                        source_archive,
                        verified,
                        os_major=selected["os_major"],
                        captured=captured_sources,
                        companion=companion,
                    )
                )
                source_options["verified_archive"] = snapshot
                context["sourceHelperSHA256"] = snapshot.helper_sha256

        def prepare(session):
            # Exclusive publication cannot replace diagnostics from an earlier run.
            with (session.directory / "workspace.json").open("x") as stream:
                json.dump(context, stream, indent=2)
                stream.write("\n")
            session.receipt["workspace"] = context
            if sources is not None:
                session.receipt["gitSources"] = context["sources"]["manifest"]
                session.receipt["sourceArchiveSHA256"] = context["sources"]["sha256"]
                session.receipt["sourceHelperSHA256"] = context["sourceHelperSHA256"]
            session.save()
            if on_job_ready is not None:
                state = Path(config["host"]["state"]).resolve()
                on_job_ready(state / "jobs" / session.receipt["name"])

        def operation(session):
            if windows:
                session._upload_snapshot(_ValidatedSource(archive, payload_size, payload_hash))
            else:
                session._prepare_workspace(archive)
            directory = session.work if windows else session.guest
            if sources is not None:
                session.vm.install_sources(
                    directory,
                    source_archive,
                    context["sources"]["sha256"],
                    session.log,
                    **source_options,
                )
            guest = session.guest if windows else session.guest + "/source"
            artifacts = session.artifacts if windows else session.guest + "/artifacts"
            replacements = {
                "workspace": guest,
                "artifacts": artifacts,
                "lease": session.lease,
                "tools_root": tools,
            }

            def expand(value):
                for key, replacement in replacements.items():
                    if "{" + key + "}" in value:
                        if replacement is None:
                            raise ValueError("Command requires profile tools_root")
                        value = value.replace("{" + key + "}", replacement)
                return value

            argv = [expand(part) for part in command]
            env = {
                key: expand(value) if value is not None else None
                for key, value in environment.items()
            }
            # A transported working tree intentionally has no Git metadata. Bind
            # producer receipts to the observed parent commit and actual file bytes.
            path_type = PureWindowsPath if windows else PurePosixPath
            env.update(
                guest_environment(
                    {
                        "VM_RUNNER_ARTIFACTS_DIR": artifacts,
                        "VM_RUNNER_SOURCE_COMMIT": provenance["commit"],
                        "VM_RUNNER_SOURCE_FINGERPRINT": provenance["contentSha256"],
                        "VM_RUNNER_SOURCE_FILES": str(path_type(guest) / selection["file"]),
                        "VM_RUNNER_SOURCE_FILES_SHA256": selection["sha256"],
                        "VM_RUNNER_SOURCE_MANIFEST": (
                            str(path_type(directory) / "sources/manifest.json")
                            if sources is not None
                            else None
                        ),
                    }
                )
            )
            if sources is not None:
                env.update(
                    GIT_CONFIG_GLOBAL=str(path_type(directory) / "gitconfig"),
                    GIT_CONFIG_NOSYSTEM="1",
                    GIT_TERMINAL_PROMPT="0",
                )
            if windows:
                session.execute(argv, cwd=guest, env=env, timeout=timeout)
            else:
                env["PATH"] = ":".join(
                    [*paths, env.get("PATH") or "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"]
                )
                arguments = [
                    "/usr/bin/env",
                    *[item for key, value in env.items() if value is None for item in ("-u", key)],
                    *[key + "=" + value for key, value in env.items() if value is not None],
                ]
                guest_command = [
                    *arguments,
                    "/bin/sh",
                    "-c",
                    '/bin/mkdir -m 700 "$2" && cd "$1" || exit; shift 2; exec "$@"',
                    "direct-workspace",
                    guest,
                    artifacts,
                    *argv,
                ]
                if command_input is None:
                    session.execute(guest_command, timeout=timeout)
                else:
                    with input_file.open("rb") as stream:
                        session.execute(guest_command, timeout=timeout, stdin=stream)

        def collect(session):
            if windows:
                session.collect_artifacts()
            else:
                local.collect_tart_directory(session, "artifacts", maximum_bytes=MAXIMUM_BYTES)

        options = {"provider_factory": Tart} if sources is not None and not windows else {}
        if guest_offline:
            options["guest_offline"] = True
        if command_input is not None:
            options["digest_owner_identity"] = True
        if not windows:
            options["_prepared_tart_extractor"] = companion
        elif sources is not None:
            options["windows_source_helper"] = source_options["source_helper"]
        return local.execute_job(
            config["host"],
            selected,
            results,
            operation,
            prepare=prepare,
            collect=collect,
            context={"kind": "direct-workspace", "profile": profile},
            prefix="workspace-",
            **options,
        )


def add_parser(subparsers):
    """Parent CLI wiring: register this parser, then call run_from_args(config, args)."""
    parser = subparsers.add_parser(
        "verify-workspace", help="Verify a local source snapshot in a provisioned VM"
    )
    parser.add_argument("profile")
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument(
        "--timeout", type=int, help=f"Guest command timeout ({COMMAND_TIMEOUT_RANGE})"
    )
    parser.add_argument(
        "--maximum-bytes",
        type=int,
        default=MAXIMUM_BYTES,
        help=f"Size limit for source, offline archive, and guest stdin ({SOURCE_BYTES_RANGE})",
    )
    expectation = parser.add_mutually_exclusive_group()
    expectation.add_argument(
        "--expect-content-sha256", help="Require this captured source content digest before boot"
    )
    expectation.add_argument(
        "--expect-snapshot-sha256",
        help="Require the snapshot digest from a preview or direct Tart receipt before boot",
    )
    parser.add_argument(
        "--sources", type=Path, help="Offline Git source ZIP to install before execution"
    )
    parser.add_argument(
        "--source-manifest",
        metavar="RELATIVE_PATH",
        help="Workspace-relative JSON file pinning the repositories in --sources",
    )
    parser.add_argument(
        "--announce-job-directory",
        action="store_true",
        help="Print the active job's state directory to stderr before creating the VM",
    )
    parser.add_argument(
        "--guest-offline",
        action="store_true",
        help="Disconnect Tart guest Ethernet while keeping its execution agent",
    )
    parser.add_argument(
        "--guest-stdin",
        type=Path,
        metavar="FILE",
        help="Send a local regular file to the Tart guest command's standard input",
    )
    parser.add_argument("argv", nargs="+", help="Explicit guest argv after --")
    return parser


def run_from_args(config, args):
    command = args.argv[1:] if args.argv[:1] == ["--"] else args.argv

    def announce(directory):
        # A closed progress stream does not change the verification outcome.
        with suppress(OSError):
            print(f"Job directory: {directory}", file=sys.stderr, flush=True)

    return verify_workspace(
        config,
        args.profile,
        args.workspace,
        command,
        args.results,
        timeout=args.timeout,
        maximum_bytes=args.maximum_bytes,
        sources=args.sources,
        source_manifest=args.source_manifest,
        expect_content_sha256=args.expect_content_sha256,
        expect_snapshot_sha256=args.expect_snapshot_sha256,
        on_job_ready=announce if args.announce_job_directory else None,
        guest_offline=args.guest_offline,
        guest_stdin=args.guest_stdin,
    )
