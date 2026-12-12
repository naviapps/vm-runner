"""Snapshot local Git source and run explicit argv only in an existing VM transport.

No checkout, Git filters, project commands, network source resolution or runner
registration occur on the host. Internal relative links are captured without
following them. Each invocation captures new bytes and executes a new job.
"""

import copy
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import tempfile
import zipfile
from contextlib import ExitStack, suppress
from pathlib import Path, PurePosixPath, PureWindowsPath

from . import local
from .artifacts import MAXIMUM_BYTES, copy_with_digest
from .guest_environment import guest_environment, reject_reserved_environment
from .sources import _offline_git, validate_archive
from .tart import Tart
from .vm import DEFAULT_JOB_TIMEOUT
from .windows_local_guest import source_members
from .workspace_source import (
    MAXIMUM_SOURCE_FILES_BYTES,
    SOURCE_FILES_NAME,
    _check_links,
    _digest,
    _identity,
    _load_unique_json,
    _read,
    _safe_name,
)
from .workspace_source import (
    TRANSFER_BYTES as TRANSFER_BYTES,
)
from .workspace_source import (
    _link_target as _link_target,
)
from .workspace_source import (
    _staging_path as _staging_path,
)

MAXIMUM_SNAPSHOT_BYTES = 4096
MAXIMUM_RECEIPT_BYTES = 128 * 1024 * 1024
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


def _git(root, *args):
    # These builtins do not invoke clean/smudge filters, hooks or fsmonitor.
    # In particular, do not replace the content comparison with status/diff.
    query = _offline_git(
        "--no-pager",
        "-c",
        "protocol.allow=never",
        "-C",
        root,
        path=os.environ.get("PATH"),
        timeout=30,
        error="Local Git metadata query failed",
        metadata_only=True,
    )
    return query(*args)


def _state(root):
    metadata = _git(
        root,
        "rev-parse",
        "--show-object-format",
        "--git-path",
        "index",
        "--verify",
        "HEAD^{commit}",
    )
    # Keep Git's unresolved path so O_NOFOLLOW can reject an index symlink.
    # The format and verified commit delimit the path even if it contains newlines.
    format_bytes, _, remainder = metadata.partition(b"\n")
    index_bytes, _, commit_bytes = remainder.removesuffix(b"\n").rpartition(b"\n")
    object_format = format_bytes.decode()
    if object_format not in {"sha1", "sha256"}:
        raise ValueError("Unsupported Git object format")
    index = Path(os.fsdecode(index_bytes))
    if not index.is_absolute():
        index = root / index
    tracked, others = {}, set()
    for record in _git(
        root, "ls-files", "--stage", "--others", "--exclude-standard", "-t", "-z"
    ).split(b"\0"):
        if not record:
            continue
        tag, entry = record.split(b" ", 1)
        if tag == b"?":
            others.add(entry.decode("utf-8"))
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, blob, stage = metadata.split()
        if mode == b"160000" or stage != b"0":
            raise ValueError("Submodules and unresolved index entries are not supported")
        tracked[name.decode("utf-8")] = {"mode": mode.decode(), "gitBlob": blob.decode()}
    with os.fdopen(os.open(index, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        index_hash = hashlib.file_digest(stream, "sha256").hexdigest()
    return {
        "commit": commit_bytes.decode(),
        "indexSha256": index_hash,
        "tracked": sorted(tracked),
        "indexEntries": tracked,
        "untracked": sorted(others),
    }, object_format


def _capture(root, destination, maximum_bytes, *, confirmation_state=None):
    if any(name.casefold() == SOURCE_FILES_NAME for name in os.listdir(root)):
        raise ValueError("Source collides with a workspace ownership record")
    initial_state = _state(root) if confirmation_state is None else confirmation_state
    before, object_format = initial_state
    if confirmation_state is not None:
        object_format = None
    untracked = set(before["untracked"])
    names = sorted(untracked.union(before["tracked"]))
    if len(names) > 100000:
        raise ValueError("Source has too many entries")
    files, missing, size = {}, [], 0
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in names:
            try:
                record = _read(descriptor, name, destination, maximum_bytes - size, object_format)
            except FileNotFoundError:
                record = None
            if record is None:
                if name in untracked:
                    raise ValueError("Untracked source changed while being captured")
                missing.append(name)
            else:
                files[name] = record
                size += record["bytes"]
    finally:
        os.close(descriptor)
    _check_links(files)
    observed = _state(root)
    if initial_state != observed:
        raise ValueError("Git selection changed while capturing source")
    return dict(before, files=files, missing=missing, bytes=size), observed


def _verified_capture(root, destination, maximum_bytes):
    provenance, boundary = _capture(root, destination, maximum_bytes)
    # Each scan rechecks Git metadata. They share the observation between them.
    confirmation, _ = _capture(root, None, maximum_bytes, confirmation_state=boundary)
    files = provenance["files"]
    # Independently confirm content SHA-256, mode and link target. The Git blob
    # ID is derived from the same bytes and size already covered by that check.
    for name, record in confirmation["files"].items():
        if name in files:
            record["gitBlob"] = files[name]["gitBlob"]
    if provenance != confirmation:
        raise ValueError("Source changed while snapshotting; retry with a stable workspace")
    # Both scans checked the same commit. Read its immutable tree once.
    committed = {}
    for entry in _git(root, "ls-tree", "-r", "-z", provenance["commit"]).split(b"\0"):
        if entry:
            metadata, name = entry.split(b"\t", 1)
            mode, _, blob = metadata.decode().split()
            committed[name.decode("utf-8")] = (mode, blob)
    index_dirty = committed != {
        name: (info["mode"], info["gitBlob"]) for name, info in provenance["indexEntries"].items()
    }
    provenance.update(
        indexDirty=index_dirty,
        dirty=index_dirty
        or committed != {name: (info["mode"], info["gitBlob"]) for name, info in files.items()},
        contentSha256=_digest(files),
    )
    return provenance


def _require_workspace_root(root):
    root_error = "Select the root of a Git worktree (the directory containing .git)"
    try:
        (root / ".git").lstat()
    except FileNotFoundError as error:
        raise WorkspacePathError(root_error) from error
    except OSError as error:
        raise WorkspacePathError(error.errno, error.strerror, error.filename) from error
    top_level = _git(root, "rev-parse", "--show-toplevel").removesuffix(b"\n")
    if Path(os.fsdecode(top_level)).resolve() != root:
        raise WorkspacePathError(root_error)


def _source_files_manifest(files, omitted):
    selection = {"version": 1, "files": sorted(files.keys() - set(omitted))}
    data = bytearray()
    for chunk in json.JSONEncoder(separators=(",", ":")).iterencode(selection):
        encoded = chunk.encode("utf-8")
        if len(data) + len(encoded) + 1 > MAXIMUM_SOURCE_FILES_BYTES:
            raise ValueError("Source file selection exceeds size limit")
        data.extend(encoded)
    data.append(10)
    return bytes(data)


def snapshot_workspace(workspace, *, maximum_bytes=MAXIMUM_BYTES):
    """Read the source identity that direct Tart verification would capture."""
    if type(maximum_bytes) is not int or not 1 <= maximum_bytes <= MAXIMUM_BYTES:
        raise ValueError("An explicit bounded source size is required")
    root = Path(workspace).resolve(strict=True)
    _require_workspace_root(root)
    return _snapshot_summary(_verified_capture(root, None, maximum_bytes))


def _selection_summary(selection):
    return {
        "file": SOURCE_FILES_NAME,
        "sha256": hashlib.sha256(selection).hexdigest(),
        "bytes": len(selection),
    }


def _snapshot_summary(provenance, *, selection_record=None):
    files = provenance["files"]
    if selection_record is None:
        selection_record = _selection_summary(_source_files_manifest(files, []))
    return {
        "commit": provenance["commit"],
        "dirty": provenance["dirty"],
        "contentSha256": provenance["contentSha256"],
        "fileCount": len(files),
        "sourceBytes": provenance["bytes"],
        "sourceFiles": selection_record,
    }


def _read_expected_json(path, *, option, label, limit):
    path = Path(path)
    if not path.is_file():
        raise ValueError(f"{option} requires a {label} file")
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size > limit:
            raise ValueError(f"{option} JSON exceeds its size limit")
        data = stream.read(size + 1)
    if len(data) != size:
        raise ValueError(f"{option} JSON changed while reading")

    try:
        snapshot = _load_unique_json(
            data, duplicate_message=f"{option} contains duplicate JSON fields"
        )
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError(f"{option} requires valid {label}") from None
    if not isinstance(snapshot, dict):
        raise ValueError(f"{option} requires a {label} object")
    return snapshot


def _snapshot_from_receipt(path):
    receipt = _read_expected_json(
        path,
        option="--expect-receipt",
        label="local lease receipt JSON",
        limit=MAXIMUM_RECEIPT_BYTES,
    )
    workspace = receipt.get("workspace")
    if (
        type(receipt.get("schema")) is not int
        or receipt["schema"] != 1
        or receipt.get("state") != "finished"
        or type(receipt.get("exitCode")) is not int
        or receipt.get("backend") != "tart"
        or not isinstance(workspace, dict)
        or workspace.get("kind") != "direct-workspace"
    ):
        raise ValueError("--expect-receipt requires a finished direct-workspace Tart receipt")
    source = workspace.get("source")
    if (
        not isinstance(source, dict)
        or not isinstance(source.get("files"), dict)
        or not isinstance(source.get("commit"), str)
        or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", source["commit"])
        or type(source.get("dirty")) is not bool
        or type(source.get("bytes")) is not int
        or source["bytes"] < 0
    ):
        raise ValueError("The workspace receipt does not contain complete captured source metadata")
    if source.get("contentSha256") != _digest(source["files"]):
        raise ValueError("The workspace receipt content digest differs from its file map")
    snapshot = _snapshot_summary(source)
    if _digest(source.get("sourceFiles")) != _digest(snapshot["sourceFiles"]):
        raise ValueError("The workspace receipt source selection differs from its file map")
    return snapshot


def _check_expected_snapshot(expected, actual):
    if expected.keys() != actual.keys():
        raise ValueError("--expect-snapshot requires the complete workspace_snapshot JSON")
    # Compare encoded values so booleans and numbers do not compare equal.
    different = [key for key in actual if _digest(actual[key]) != _digest(expected[key])]
    if different:
        raise ValueError("Workspace snapshot differs: " + ", ".join(different))


def _capture_command_input(path, destination, maximum_bytes):
    """Freeze explicitly supplied stdin separately from the source archive."""
    path = Path(path)
    invalid = "--guest-stdin requires a readable regular file, without a symlink"
    oversized = f"--guest-stdin exceeds --maximum-bytes={maximum_bytes}"
    changed = "--guest-stdin changed while being captured"
    try:
        initial = path.lstat()
        if not stat.S_ISREG(initial.st_mode):
            raise ValueError(invalid)
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise ValueError(invalid) from None
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if _identity(initial) != _identity(before):
            raise ValueError(changed)
        if before.st_size > maximum_bytes:
            raise ValueError(oversized)
        with destination.open("xb") as output:
            size, digest = copy_with_digest(
                stream, output, maximum_bytes=maximum_bytes, overflow_message=oversized
            )
        try:
            current = path.lstat()
        except OSError:
            raise ValueError(changed) from None
        if (
            size != before.st_size
            or _identity(before) != _identity(os.fstat(stream.fileno()))
            or _identity(before) != _identity(current)
        ):
            raise ValueError(changed)
    return {"bytes": size, "sha256": digest}


def _windows_omitted_links(files):
    omitted = []
    for name, info in sorted(files.items()):
        if "link" in info:
            if not any(part.endswith(".framework") for part in PurePosixPath(name).parts[:-1]):
                raise ValueError("Windows source links outside macOS frameworks are unsupported")
            omitted.append(name)
    return omitted


class _HashingWriter:
    """Hash sequential writes, including ZIP data descriptors and the directory."""

    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def write(self, data):
        written = self.stream.write(data)
        if written != len(data):
            raise OSError("Incomplete source archive write")
        self.digest.update(data)
        return written

    def flush(self):
        self.stream.flush()


def _payload(source, archive_file, windows, maximum_bytes, files, selection, omitted):
    writer = _HashingWriter(archive_file)
    if windows:
        with zipfile.ZipFile(writer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in sorted(files.keys() - set(omitted)):
                archive.write(source / name, name)
            metadata = zipfile.ZipInfo(SOURCE_FILES_NAME, date_time=(2000, 1, 1, 0, 0, 0))
            metadata.external_attr = (stat.S_IFREG | 0o600) << 16
            archive.writestr(metadata, selection, compress_type=zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(archive_file) as archive:
            source_members(archive, limit=maximum_bytes)
            if (
                archive.getinfo(SOURCE_FILES_NAME).file_size != len(selection)
                or archive.read(SOURCE_FILES_NAME) != selection
            ):
                raise ValueError("Source file selection metadata changed")
    else:
        with tarfile.open(fileobj=writer, mode="w|", bufsize=TRANSFER_BYTES) as archive:
            archive.add(source, arcname="source", recursive=True, filter=_tar_metadata)
            metadata = tarfile.TarInfo("source/" + SOURCE_FILES_NAME)
            metadata.size, metadata.mode = len(selection), 0o600
            archive.addfile(_tar_metadata(metadata), io.BytesIO(selection))
        archive_file.seek(0)
        expected_files = files | {SOURCE_FILES_NAME: {}}
        with tarfile.open(fileobj=archive_file, mode="r:") as archive:
            members, names, entries = archive.getmembers(), set(), {}
            for member in members:
                path = PurePosixPath(member.name)
                if (
                    path.is_absolute()
                    or ".." in path.parts
                    or not path.parts
                    or path.parts[0] != "source"
                    or member.name in names
                    or not (member.isfile() or member.isdir() or member.issym())
                ):
                    raise ValueError("Unsafe source archive member")
                names.add(member.name)
                if not member.isdir():
                    name = path.relative_to("source").as_posix()
                    if name == SOURCE_FILES_NAME:
                        if (
                            not member.isfile()
                            or member.size != len(selection)
                            or archive.extractfile(member).read() != selection
                        ):
                            raise ValueError("Source file selection metadata changed")
                    else:
                        name = _safe_name(name).as_posix()
                    entries[name] = {"link": member.linkname} if member.issym() else {}
                    if name not in expected_files or (
                        member.issym() != ("link" in expected_files[name])
                    ):
                        raise ValueError("Source archive differs from snapshot")
                    if member.issym() and member.linkname != files[name]["link"]:
                        raise ValueError("Source archive link changed")
            _check_links(entries)
            for member in members:
                if any(
                    parent.as_posix().startswith("source/")
                    and parent.relative_to("source").as_posix() in entries
                    for parent in PurePosixPath(member.name).parents
                ):
                    raise ValueError("Source archive member has a file or symlink parent")
            if (
                entries.keys() != expected_files.keys()
                or sum(member.size for member in members) > maximum_bytes
            ):
                raise ValueError("Expanded source archive exceeds size limit")
    size = os.fstat(archive_file.fileno()).st_size
    if size > maximum_bytes:
        raise ValueError("Source archive exceeds size limit")
    archive_file.seek(0)
    return size, writer.digest.hexdigest()


def _tar_metadata(member):
    member.uid = member.gid = 0
    # Use a deterministic ZIP-compatible date (2000-01-01 UTC) for repackaged source.
    member.mtime = 946684800
    member.uname = member.gname = ""
    return member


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
    expect_snapshot=None,
    expect_receipt=None,
    on_job_ready=None,
    guest_offline=False,
    guest_stdin=None,
):
    """Return execute_job's (directory, receipt); results is a parent for new job IDs.

    argv accepts {workspace}, {artifacts}, {lease} and {tools_root} placeholders.
    Windows requires an absolute native .exe/.com, as WindowsSession does.
    Read-only profile environment/path overrides are copied, never mutated.
    An offline sources ZIP requires a workspace-relative source_manifest of repository pins.
    An optional expected content digest is checked before packaging or VM execution.
    expect_snapshot accepts a Tart workspace_snapshot JSON file instead of a digest.
    expect_receipt accepts a finished direct Tart job's lease.json instead.
    on_job_ready(directory) receives the active job's state directory before VM creation.
    guest_offline disconnects the Tart guest's Ethernet while preserving its agent.
    guest_stdin freezes a Tart command's input file before acquiring a lease.
    """
    if expect_content_sha256 is not None and (
        not isinstance(expect_content_sha256, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expect_content_sha256)
    ):
        raise ValueError("--expect-content-sha256 requires a lowercase SHA-256 digest")
    selected = copy.deepcopy(config["profiles"][profile])
    windows = selected.get("provider", "tart") == "parallels"
    if selected.get("provider", "tart") not in {"tart", "parallels"}:
        raise ValueError("Unsupported local VM provider")
    if type(guest_offline) is not bool or guest_offline and windows:
        raise ValueError("--guest-offline requires Tart")
    if (sources is None) != (source_manifest is None):
        raise ValueError("--sources and --source-manifest must be supplied together")
    if guest_stdin is not None and windows:
        raise ValueError("--guest-stdin requires Tart")
    expected_snapshot = None
    if (
        sum(value is not None for value in (expect_content_sha256, expect_snapshot, expect_receipt))
        > 1
    ):
        raise ValueError("Select one workspace source expectation")
    if expect_snapshot is not None:
        if windows:
            raise ValueError("--expect-snapshot is for Tart")
        expected_snapshot = _read_expected_json(
            expect_snapshot,
            option="--expect-snapshot",
            label="workspace_snapshot JSON",
            limit=MAXIMUM_SNAPSHOT_BYTES,
        )
    if expect_receipt is not None:
        if windows:
            raise ValueError("--expect-receipt is for Tart")
        expected_snapshot = _snapshot_from_receipt(expect_receipt)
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
    if (
        not isinstance(paths, list)
        or any(not isinstance(path, str) or "\0" in path for path in paths)
        or not isinstance(environment, dict)
        or any(
            not isinstance(key, str)
            or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", key)
            or value is not None
            and (not isinstance(value, str) or "\0" in value)
            for key, value in environment.items()
        )
    ):
        raise ValueError("Invalid explicit guest environment/path")
    reject_reserved_environment(environment)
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
        suffixes = (
            ("python", "git/cmd", "cargo/bin", "dotnet")
            if windows
            else ("python/bin", "rust/bin", "node/bin", "dotnet", "git/bin", "cargo/bin", "bin")
        )
        paths = [*paths, *(str(path_type(tools) / suffix) for suffix in suffixes)]
        environment = dict(environment)
        cargo_configured = (
            any(key.upper() == "CARGO_HOME" for key in environment)
            if windows
            else "CARGO_HOME" in environment
        )
        if not cargo_configured:
            environment["CARGO_HOME"] = str(path_type(tools) / "cargo-home")
    selected["path"] = paths
    if not tools and any(
        "{tools_root}" in value
        for value in [*command, *environment.values()]
        if isinstance(value, str)
    ):
        raise ValueError("Command requires profile tools_root")
    if windows:
        from .local_windows import environment_values, windows_path

        environment = environment_values(environment)
        if tools:
            environment.setdefault("RUSTUP_HOME", str(PureWindowsPath(tools) / "rustup"))
            environment.setdefault("DOTNET_ROOT", str(PureWindowsPath(tools) / "dotnet"))
            environment.setdefault("DOTNET_BIN", str(PureWindowsPath(tools) / "dotnet/dotnet.exe"))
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
        input_file = staging / "command.stdin"
        command_input = (
            _capture_command_input(guest_stdin, input_file, maximum_bytes)
            if guest_stdin is not None
            else None
        )
        source = staging / "source"
        source.mkdir(mode=0o700)
        provenance = _verified_capture(root, source, maximum_bytes)
        if (
            expect_content_sha256 is not None
            and provenance["contentSha256"] != expect_content_sha256
        ):
            raise ValueError(
                f"Workspace content SHA-256 differs: expected {expect_content_sha256}, "
                f"captured {provenance['contentSha256']}. "
                "Use workspace.source.contentSha256 from the lease receipt."
            )
        files = provenance["files"]
        omitted = _windows_omitted_links(files) if windows else []
        selection = _source_files_manifest(files, omitted)
        selection_record = _selection_summary(selection)
        if expected_snapshot is not None:
            actual = _snapshot_summary(provenance, selection_record=selection_record)
            _check_expected_snapshot(expected_snapshot, actual)
        provenance["fingerprint"] = _digest(provenance)
        # Keep one private archive for generation, validation and transfer.
        # Tart passes its descriptor to a subprocess, so file offsets must be unbuffered.
        archive = resources.enter_context(tempfile.TemporaryFile(dir=staging, buffering=0))
        payload_size, payload_hash = _payload(
            source, archive, windows, maximum_bytes, files, selection, omitted
        )
        # This is fixed selection metadata, not source bytes or a later content attestation.
        provenance["sourceFiles"] = selection_record
        selection_hash = selection_record["sha256"]
        provenance["archive"] = {
            "sha256": payload_hash,
            "bytes": payload_size,
            "format": "zip" if windows else "tar",
            "omittedLinks": omitted,
        }
        context = {
            "kind": "direct-workspace",
            "profile": profile,
            "command": list(command),
            "source": provenance,
        }
        if command_input is not None:
            context["commandInput"] = command_input
        source_archive = staging / "sources.zip"
        source_options = {}
        if sources is not None:
            verified = context["sources"] = validate_archive(
                sources,
                source,
                source_archive,
                source_manifest=source_manifest,
                maximum_bytes=maximum_bytes,
            )
            if windows:
                # The verified copy is private. Keep the same read-only inode
                # until upload finishes without staging a second archive.
                stream = resources.enter_context(source_archive.open("rb"))
                source_archive.unlink()
                source_options["verified_archive"] = (stream, verified["bytes"], verified["sha256"])

        def prepare(session):
            # Exclusive publication cannot replace diagnostics from an earlier run.
            with (session.directory / "workspace.json").open("x") as stream:
                json.dump(context, stream, indent=2)
                stream.write("\n")
            session.receipt["workspace"] = context
            if sources is not None:
                session.receipt["gitSources"] = context["sources"]["manifest"]
                session.receipt["sourceArchiveSHA256"] = context["sources"]["sha256"]
            session.save()
            if on_job_ready is not None:
                state = Path(config["host"]["state"]).resolve()
                on_job_ready(state / "jobs" / session.receipt["name"])

        def operation(session):
            if windows:
                session._upload_snapshot(archive, payload_size, payload_hash)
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
                        "VM_RUNNER_SOURCE_FILES": str(path_type(guest) / SOURCE_FILES_NAME),
                        "VM_RUNNER_SOURCE_FILES_SHA256": selection_hash,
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
                    CARGO_NET_GIT_FETCH_WITH_CLI="true",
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
                script = (
                    '/bin/mkdir -m 700 "$3" || exit; '
                    'workspace=$1; tools=$2; shift 3; cd "$workspace" || exit; '
                    'if [ -d "$HOME/.cargo/bin" ]; then export PATH="$PATH:$HOME/.cargo/bin"; fi; '
                )
                if tools and "DOTNET_ROOT" not in env:
                    script += (
                        'if [ -d "$tools/dotnet" ]; then export DOTNET_ROOT="$tools/dotnet"; fi; '
                    )
                if tools and "DOTNET_BIN" not in env:
                    script += 'if [ -x "$tools/dotnet/dotnet" ]; then export DOTNET_BIN="$tools/dotnet/dotnet"; fi; '
                guest_command = [
                    *arguments,
                    "/bin/sh",
                    "-c",
                    script + 'exec "$@"',
                    "direct-workspace",
                    guest,
                    tools or "",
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
        "--expect-snapshot",
        type=Path,
        help="Require the workspace_snapshot JSON to match before starting Tart",
    )
    expectation.add_argument(
        "--expect-receipt",
        type=Path,
        help="Require the source recorded in a finished direct Tart lease.json",
    )
    parser.add_argument(
        "--sources", type=Path, help="Offline Git bundle archive to install before execution"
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
        expect_snapshot=args.expect_snapshot,
        expect_receipt=args.expect_receipt,
        on_job_ready=announce if args.announce_job_directory else None,
        guest_offline=args.guest_offline,
        guest_stdin=args.guest_stdin,
    )
