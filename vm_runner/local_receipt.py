"""Summarize one existing local VM lease receipt without consulting the runner."""

import argparse
import hashlib
import json
import os
import re
import stat
import uuid
from pathlib import Path, PureWindowsPath

from .artifacts import MAXIMUM_BYTES
from .job_identity import local_job_lease
from .local_artifacts import verify_artifact_archive
from .providers import WINDOWS_PROVIDERS
from .windows_provisioning import (
    BUILD_TARGETS,
    DOTNET_SDK_VERSION,
    GUEST_ROOT_FIELDS,
    dotnet_x64_sdk,
    executed_build_targets,
    is_sha256,
)
from .workspace_source import _load_unique_json

COMMIT = re.compile(r"[a-f0-9]{40}(?:[a-f0-9]{24})?")
SHA256 = re.compile(r"[a-f0-9]{64}")
BUILD_EVIDENCE_LEASE_LIMIT = 1024 * 1024
LOCAL_PHASES = (
    "create",
    "boot",
    "inspect-guest",
    "operation",
    "source-directory",
    "source-transfer",
    "source-marker",
    "artifacts",
    "cleanup-vm",
)


class WindowsBuildEvidenceError(ValueError):
    """A selected Windows worker cannot prove the requested build capability."""


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _source(record):
    workspace = record.get("workspace")
    if isinstance(workspace, dict) and workspace.get("kind") == "direct-workspace":
        source = workspace["source"]
        commit, digest, dirty = source["commit"], source["contentSha256"], source["dirty"]
        if not _matches(COMMIT, commit) or not _matches(SHA256, digest) or type(dirty) is not bool:
            raise ValueError("Invalid direct-workspace source")
        return {
            "kind": "direct-workspace",
            "commit": commit,
            "contentSha256": digest,
            "dirty": dirty,
        }
    context = record.get("context", {})
    sources = context.get("sources")
    commits = sources.get("commits") if isinstance(sources, dict) else None
    if isinstance(commits, dict) and "app" in commits:
        app = commits["app"]
        digest, suite = context["payloadSHA256"], context["suite"]
        if not _matches(COMMIT, app) or not _matches(SHA256, digest) or not isinstance(suite, str):
            raise ValueError("Invalid App payload source")
        source = {"kind": "app-payload", "commit": app, "payloadSHA256": digest, "suite": suite}
        if "uiTests" in context:
            selectors = context["uiTests"]
            if not isinstance(selectors, list) or not all(
                isinstance(selector, str) for selector in selectors
            ):
                raise ValueError("Invalid App UI test selection")
            source["uiTests"] = selectors
        if "unitFilter" in context:
            unit_filter = context["unitFilter"]
            if unit_filter is not None and not isinstance(unit_filter, str):
                raise ValueError("Invalid App unit test filter")
            source["unitFilter"] = unit_filter
        return source
    return None


def _windows_source_archive(record):
    if record.get("backend") not in WINDOWS_PROVIDERS or "sourceArchive" not in record:
        return None
    source = record["sourceArchive"]
    if (
        not isinstance(source, dict)
        or type(source.get("bytes")) is not int
        or not 0 < source["bytes"] <= MAXIMUM_BYTES
        or not _matches(SHA256, source.get("sha256"))
        or type(source.get("complete")) is not bool
    ):
        raise ValueError("Invalid Windows source archive metadata")
    return {key: source[key] for key in ("bytes", "sha256", "complete")}


def _windows_baseline(record):
    if "windowsProvisioning" not in record:
        return None
    provisioning = record["windowsProvisioning"]
    backend = record.get("backend")
    if backend == "utm":
        vm_id = record["baseIdentity"]["id"]
        baseline = record["cleanBaseline"]
        valid_baseline = (
            is_sha256(baseline)
            and record["vmProfile"]["baseline"] == baseline
            and record["vmProfile"]["vm_id"] == vm_id
            and record["discardedWindowsClone"] == record["vmIdentity"]["id"] != vm_id
        )
    else:
        vm_id = record["vmIdentity"]["id"]
        baseline = record["publishedBaseline"]
        valid_baseline = backend == "parallels" and "{" + str(uuid.UUID(baseline)) + "}" == baseline
    if (
        str(uuid.UUID(vm_id)) != vm_id
        or not valid_baseline
        or not isinstance(provisioning, dict)
        or not is_sha256(provisioning.get("receiptSHA256"))
        or not is_sha256(provisioning.get("bundleSHA256"))
        or provisioning.get("buildTargets") != list(BUILD_TARGETS)
    ):
        raise ValueError("Invalid published Windows build evidence")
    return {
        "vmID": vm_id,
        "snapshot": baseline,
        **{key: provisioning[key] for key in ("receiptSHA256", "bundleSHA256", "buildTargets")},
        **executed_build_targets(provisioning),
        **dotnet_x64_sdk(provisioning),
    }


def _diagnostics(directory, record):
    timings = record.get("timings", [])
    if not isinstance(timings, list):
        raise ValueError("Invalid local VM phase diagnostics")
    phases = []
    for timing in timings:
        if (
            not isinstance(timing, dict)
            or timing.get("name") not in LOCAL_PHASES
            or timing.get("status") not in ("running", "completed", "failed")
        ):
            raise ValueError("Invalid local VM phase diagnostics")
        phase = {"name": timing["name"], "status": timing["status"]}
        if "seconds" in timing:
            seconds = timing["seconds"]
            if type(seconds) not in (int, float) or not 0 <= seconds < float("inf"):
                raise ValueError("Invalid local VM phase duration")
            phase["seconds"] = seconds
        phases.append(phase)
    log = directory / "vm.log"
    return {
        "phases": phases,
        "failureFields": [
            name
            for name in ("error", "artifactError", "cleanupError")
            if isinstance(record.get(name), str) and record[name]
        ],
        "vmLog": str(log) if not log.is_symlink() and log.is_file() else None,
    }


def _receipt_path(location):
    path = Path(location)
    if path.name == "lease.json" and (path.is_symlink() or not path.is_dir()):
        if path.parent.is_symlink():
            raise ValueError("Expected an ordinary local job directory")
        return path.parent.resolve(strict=True) / path.name
    return path.resolve(strict=True) / "lease.json"


def _singleton_receipt(location):
    root = Path(location)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Expected an ordinary result root directory")
    root = root.resolve(strict=True)
    # Count unfinished and linked entries too; they must never select an older job.
    candidates = [
        (entry, lease) for entry in root.iterdir() if (lease := local_job_lease(entry.name))
    ]
    if len(candidates) != 1:
        raise ValueError(
            f"Expected one local job directly in the result root, found {len(candidates)}; "
            "select an exact job directory or lease.json"
        )
    directory, lease = candidates[0]
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Expected an ordinary local job directory in the result root")
    return directory / "lease.json", lease


def _open_receipt(path):
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_DIRECTORY"):
        return os.open(path, flags)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        return os.open(path.name, flags, dir_fd=directory)
    finally:
        os.close(directory)


def _summary_and_record(location, *, result_root=False, build_evidence=False):
    path, expected_lease = (
        _singleton_receipt(location) if result_root else (_receipt_path(location), None)
    )
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected an ordinary local lease receipt: {path}")
    # Atomic receipt replacement must not separate the parsed fields from their digest.
    descriptor = _open_receipt(path)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Expected an ordinary local lease receipt: {path}")
        if build_evidence and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise ValueError("Expected an owner-only build evidence lease")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            data = stream.read(BUILD_EVIDENCE_LEASE_LIMIT + 1 if build_evidence else -1)
        if build_evidence and len(data) > BUILD_EVIDENCE_LEASE_LIMIT:
            raise ValueError("Build evidence lease exceeds its size limit")
    finally:
        os.close(descriptor)
    try:
        record = _load_unique_json(
            data, duplicate_message="Local lease receipt contains duplicate JSON fields"
        )
        lease, state, exit_code = record["lease"], record["state"], record["exitCode"]
        if (
            type(record["schema"]) is not int
            or record["schema"] != 1
            or not isinstance(lease, str)
            or str(uuid.UUID(lease)) != lease
            or not isinstance(state, str)
            or not state
            or type(exit_code) is not int
        ):
            raise ValueError("Invalid lease metadata")
        if expected_lease is not None and (
            lease != expected_lease or record.get("name") != path.parent.name
        ):
            raise ValueError("Local job identity differs from its receipt")
        source = _source(record)
        source_archive = _windows_source_archive(record)
        windows_baseline = _windows_baseline(record)
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        raise ValueError(f"Invalid local lease receipt: {path} ({error})") from None
    summary = {
        "receipt": str(path),
        "receiptSHA256": hashlib.sha256(data).hexdigest(),
        "lease": lease,
        "state": state,
        "exitCode": exit_code,
    }
    if source is not None:
        summary["source"] = source
    if source_archive is not None:
        summary["sourceArchive"] = source_archive
    if windows_baseline is not None:
        summary["windowsBaseline"] = windows_baseline
    return summary, record


def summarize(directory):
    return _summary_and_record(directory)[0]


def _require_windows_build(summary, vm_id, baseline, target, *, executed=False):
    verified = summary.get("windowsBaseline", {})
    targets = "executedBuildTargets" if executed else "buildTargets"
    if (
        summary["state"] != "finished"
        or summary["exitCode"] != 0
        or verified.get("vmID") != vm_id
        or verified.get("snapshot") != baseline
        or target not in verified.get(targets, [])
    ):
        if executed:
            raise ValueError("No executed Windows build target for the selected VM and snapshot")
        raise ValueError("No verified Windows build target for the selected VM and snapshot")
    return verified


def validate_windows_build_evidence(profile):
    if "build_evidence" not in profile:
        return
    evidence = profile["build_evidence"]
    if (
        not isinstance(evidence, dict)
        or evidence.keys() != {"receipt", "sha256", "target"}
        or evidence["target"] not in BUILD_TARGETS
        or not is_sha256(evidence["sha256"])
    ):
        raise ValueError("Windows build evidence requires a lease path, SHA-256 and build target")
    receipt = evidence["receipt"]
    if (
        not isinstance(receipt, str)
        or "\0" in receipt
        or not Path(receipt).is_absolute()
        or ".." in Path(receipt).parts
        or Path(receipt).name != "lease.json"
    ):
        raise ValueError("Windows build evidence receipt must be an absolute lease.json path")


def require_windows_build_evidence(profile):
    if "build_evidence" not in profile:
        return None
    try:
        validate_windows_build_evidence(profile)
        evidence = profile["build_evidence"]
        summary, record = _summary_and_record(evidence["receipt"], build_evidence=True)
        if summary["receiptSHA256"] != evidence["sha256"]:
            raise ValueError("Build evidence lease differs from its configured SHA-256")
        target = evidence["target"]
        verified = _require_windows_build(summary, profile["vm_id"], profile["baseline"], target)
        prior_profile = record["vmProfile"]
        provider = profile.get("provider", "parallels")
        if record.get("backend") != provider:
            raise ValueError("Published build evidence belongs to a different VM provider")
        identity = record["baseIdentity" if provider == "utm" else "vmIdentity"]
        if (
            identity["name"] != profile["vm_name"]
            or type(prior_profile["os_build"]) is not int
            or prior_profile["os_build"] != profile["os_build"]
            or any(
                PureWindowsPath(prior_profile[key]) != PureWindowsPath(profile[key])
                for key in GUEST_ROOT_FIELDS
            )
        ):
            raise ValueError("Published build evidence has different worker settings")
        home = Path(profile["home"]).resolve(strict=True)
        info = home.stat()
        if (identity["path"], identity["device"], identity["inode"]) != (
            str(home),
            info.st_dev,
            info.st_ino,
        ):
            raise ValueError("Published build evidence belongs to a different VM")
    except (KeyError, OSError, TypeError, ValueError) as error:
        raise WindowsBuildEvidenceError(f"Windows build evidence: {error}") from None
    return dict(identity, baseline=verified["snapshot"]), {
        "leaseSHA256": evidence["sha256"],
        "target": target,
        "receiptSHA256": verified["receiptSHA256"],
        "bundleSHA256": verified["bundleSHA256"],
        **executed_build_targets(verified),
        **dotnet_x64_sdk(verified),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "job_or_receipt", type=Path, nargs="?", help="Exact local job directory or lease.json"
    )
    parser.add_argument(
        "--result-root", type=Path, help="Read the only job directly in a local --results directory"
    )
    parser.add_argument("--expect-commit", help="Require this recorded App or workspace Git SHA")
    parser.add_argument(
        "--expect-source-sha256",
        help="Require the App payload, workspace content or completed Windows upload digest",
    )
    parser.add_argument("--expect-suite", help="Require this recorded App suite")
    parser.add_argument(
        "--expect-ui-test",
        action="append",
        metavar="SELECTOR",
        help="Require the exact App UI test selectors, in the recorded order; repeat for each test",
    )
    parser.add_argument("--expect-unit-filter", help="Require the exact App unit test filter")
    build = parser.add_mutually_exclusive_group()
    build.add_argument(
        "--expect-windows-build",
        nargs=3,
        metavar=("VM_ID", "SNAPSHOT_ID", "TARGET"),
        help="Require a verified build target for the exact published Windows baseline",
    )
    build.add_argument(
        "--expect-executed-windows-build",
        nargs=3,
        metavar=("VM_ID", "SNAPSHOT_ID", "TARGET"),
        help="Require a linked and executed Rust probe for the exact published Windows baseline",
    )
    parser.add_argument(
        "--expect-dotnet-x64",
        metavar="VERSION",
        help="Require the exact x64 .NET SDK version for the selected Windows build baseline",
    )
    parser.add_argument(
        "--require-success", action="store_true", help="Require recorded finished state and exit 0"
    )
    parser.add_argument(
        "--verify-artifact-archive",
        action="store_true",
        help="Verify the retained archive against the receipt's filename, size, and SHA-256",
    )
    parser.add_argument(
        "--verify-artifact-member",
        action="append",
        metavar="PATH",
        help="Check an existing file against its retained Tart TAR or Windows ZIP member; repeatable",
    )
    parser.add_argument(
        "--diagnostics", action="store_true", help="Include recorded VM phases and the log path"
    )
    args = parser.parse_args(argv)
    if (args.job_or_receipt is None) == (args.result_root is None):
        parser.error("Provide one job directory or lease.json, or use --result-root")
    if args.expect_commit is not None and not _matches(COMMIT, args.expect_commit):
        parser.error("--expect-commit requires a full Git commit SHA")
    if args.expect_source_sha256 is not None and not _matches(SHA256, args.expect_source_sha256):
        parser.error("--expect-source-sha256 requires a full lowercase SHA-256 digest")
    if args.expect_suite == "":
        parser.error("--expect-suite requires a nonempty suite name")
    if args.expect_ui_test is not None and not all(args.expect_ui_test):
        parser.error("--expect-ui-test requires a nonempty selector")
    if args.expect_unit_filter == "":
        parser.error("--expect-unit-filter requires a nonempty filter")
    windows_build = args.expect_executed_windows_build or args.expect_windows_build
    dotnet_x64 = args.expect_dotnet_x64
    if dotnet_x64 is not None:
        if windows_build is None:
            parser.error(
                "--expect-dotnet-x64 requires --expect-windows-build or --expect-executed-windows-build"
            )
        if not _matches(DOTNET_SDK_VERSION, dotnet_x64):
            parser.error(
                "--expect-dotnet-x64 requires a stable SDK version in MAJOR.MINOR.PATCH form"
            )
    try:
        summary, record = _summary_and_record(
            args.result_root or args.job_or_receipt, result_root=args.result_root is not None
        )
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if windows_build is not None:
        try:
            verified = _require_windows_build(
                summary, *windows_build, executed=args.expect_executed_windows_build is not None
            )
        except ValueError as error:
            parser.error(str(error))
        if dotnet_x64 is not None and verified.get("dotnetX64") != dotnet_x64:
            found = verified.get("dotnetX64", "no recorded version")
            parser.error(f"Expected Windows x64 .NET SDK {dotnet_x64}, found {found}")
    source = summary.get("source", {})
    if args.expect_commit is not None:
        recorded = source.get("commit")
        if recorded != args.expect_commit:
            parser.error(
                f"Expected commit {args.expect_commit}, found {recorded or 'no source commit'}"
            )
    if args.expect_source_sha256 is not None:
        if record.get("backend") in WINDOWS_PROVIDERS:
            field = "sourceArchive.sha256"
            archive = summary.get("sourceArchive")
            if archive and not archive["complete"]:
                parser.error("Windows source archive upload is incomplete")
            recorded = archive["sha256"] if archive else None
        else:
            field = "contentSha256" if source.get("kind") == "direct-workspace" else "payloadSHA256"
            recorded = source.get(field)
        if recorded != args.expect_source_sha256:
            found = f"{field} {recorded}" if recorded else "no source SHA-256"
            parser.error(f"Expected source SHA-256 {args.expect_source_sha256}, found {found}")
    if args.expect_suite is not None and source.get("suite") != args.expect_suite:
        recorded = source.get("suite")
        found = repr(recorded) if recorded is not None else "no App suite"
        parser.error(f"Expected App suite {args.expect_suite!r}, found {found}")
    if args.expect_ui_test is not None and source.get("uiTests") != args.expect_ui_test:
        recorded = source.get("uiTests")
        found = repr(recorded) if recorded is not None else "no recorded App UI test selectors"
        parser.error(f"Expected App UI test selectors {args.expect_ui_test!r}, found {found}")
    if args.expect_unit_filter is not None and source.get("unitFilter") != args.expect_unit_filter:
        recorded = source.get("unitFilter")
        found = repr(recorded) if recorded is not None else "no recorded App unit test filter"
        parser.error(f"Expected App unit test filter {args.expect_unit_filter!r}, found {found}")
    if args.require_success and (summary["state"] != "finished" or summary["exitCode"] != 0):
        parser.error(f"Local job recorded state {summary['state']} and exit {summary['exitCode']}")
    try:
        directory = Path(summary["receipt"]).parent
        if args.diagnostics:
            summary["diagnostics"] = _diagnostics(directory, record)
        if args.verify_artifact_archive or args.verify_artifact_member:
            archive, members = verify_artifact_archive(
                directory, record, members=args.verify_artifact_member or ()
            )
            summary["artifactArchive"] = archive
            if args.verify_artifact_member:
                summary["artifactMembers"] = members
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
