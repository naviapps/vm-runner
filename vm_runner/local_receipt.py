"""Summarize one existing local VM lease receipt without consulting the runner."""

import argparse
import hashlib
import json
import os
import re
import stat
import uuid
from pathlib import Path

from .artifacts import MAXIMUM_BYTES
from .job_identity import local_job_lease
from .local_artifacts import verify_artifact_archive
from .workspace_source import _load_unique_json

COMMIT = re.compile(r"[a-f0-9]{40}(?:[a-f0-9]{24})?")
SHA256 = re.compile(r"[a-f0-9]{64}")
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


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _source(record):
    workspace = record.get("workspace")
    if not isinstance(workspace, dict) or workspace.get("kind") != "direct-workspace":
        return None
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


def _windows_source_archive(record):
    if record.get("backend") != "parallels" or "sourceArchive" not in record:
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
    if "publishedBaseline" not in record:
        return None
    vm_id = record["vmIdentity"]["id"]
    baseline = record["publishedBaseline"]
    if (
        record.get("backend") != "parallels"
        or str(uuid.UUID(vm_id)) != vm_id
        or "{" + str(uuid.UUID(baseline)) + "}" != baseline
    ):
        raise ValueError("Invalid published Windows baseline identity")
    return {"vmID": vm_id, "snapshot": baseline}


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


def _summary_and_record(location, *, result_root=False):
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
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            data = stream.read()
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "job_or_receipt", type=Path, nargs="?", help="Exact local job directory or lease.json"
    )
    parser.add_argument(
        "--result-root", type=Path, help="Read the only job directly in a local --results directory"
    )
    parser.add_argument("--expect-commit", help="Require this recorded workspace Git SHA")
    parser.add_argument(
        "--expect-source-sha256",
        help="Require the workspace content or completed Windows upload digest",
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
    try:
        summary, record = _summary_and_record(
            args.result_root or args.job_or_receipt, result_root=args.result_root is not None
        )
    except (OSError, ValueError) as error:
        parser.error(str(error))
    source = summary.get("source", {})
    if args.expect_commit is not None:
        recorded = source.get("commit")
        if recorded != args.expect_commit:
            parser.error(
                f"Expected commit {args.expect_commit}, found {recorded or 'no source commit'}"
            )
    if args.expect_source_sha256 is not None:
        if record.get("backend") == "parallels":
            field = "sourceArchive.sha256"
            archive = summary.get("sourceArchive")
            if archive and not archive["complete"]:
                parser.error("Windows source archive upload is incomplete")
            recorded = archive["sha256"] if archive else None
        else:
            field = "contentSha256"
            recorded = source.get(field)
        if recorded != args.expect_source_sha256:
            found = f"{field} {recorded}" if recorded else "no source SHA-256"
            parser.error(f"Expected source SHA-256 {args.expect_source_sha256}, found {found}")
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
