"""Local VM jobs: shared ownership, transport, diagnostics and cleanup.

Callers own payload validation, command selection and result acceptance. This module
never imports a product or treats a successful guest command as product acceptance.
"""

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager, nullcontext
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path

from .archive_tool import _archive_tool, _ArchiveTool
from .artifacts import staged_artifact_receipt, staged_output
from .parallels import Parallels, _require_windows_helper_pin, prepare_windows_source_helper
from .state import (
    ACTIVE_LOCAL_RECEIPT,
    ExecutionInterrupted,
    Lease,
    defer_termination,
    digest_process_identity,
    interruptible,
    local_host_settings,
    phase,
    process_identity,
    process_matches_identity,
    require_finished_actions,
    run_cancellable,
    sync_directory,
    sync_parent_directories,
    unfinished_local_receipts,
    write_json,
)
from .vm import (
    DEFAULT_COMMAND_TIMEOUT,
    TART_SOURCE_SHARE,
    TartSourceArchive,
    TartVM,
    validate_tart_resources,
    validate_tart_source,
    vm_name,
)
from .workspace_source import _identity

MAXIMUM_UPLOAD_TIMEOUT = 86400
TART_SOURCE_SETUP = """
/bin/mkdir -m 700 "$1" || exit 73
if [ "$3" = tar ]; then
    /usr/bin/tar -xf - -C "$1" || exit 66
elif [ "$3" = shared-tar ]; then
    input=$4
    [ -f "$input" ] && [ ! -L "$input" ] || exit 67
    bytes=$(/usr/bin/wc -c < "$input") || exit 67
    [ "$bytes" -eq "$5" ] || exit 68
    staged=$(/usr/bin/mktemp -d /tmp/vm-runner-source.XXXXXXXX) || exit 67
    trap '/bin/rm -f "$staged/archive"; /bin/rmdir "$staged"' EXIT
    (umask 077; /bin/cat "$input" > "$staged/archive") || exit 67
    bytes=$(/usr/bin/wc -c < "$staged/archive") || exit 67
    [ "$bytes" -eq "$5" ] || exit 68
    exec 3< "$staged/archive" 4< "$staged/archive" || exit 67
    /bin/rm "$staged/archive" || exit 67
    digest=$(/usr/bin/shasum -a 256 <&3) || exit 67
    [ "${digest%% *}" = "$6" ] || exit 68
    /usr/bin/tar -xf - -C "$1" <&4 || exit 66
fi
(umask 077; set -C; printf '%s' "$2" > "$1/lease.json") || exit 74
"""


def _check_upload_timeout(timeout):
    if type(timeout) is not int or not 1 <= timeout <= MAXIMUM_UPLOAD_TIMEOUT:
        raise ValueError(f"Tart archive upload timeout must be 1..{MAXIMUM_UPLOAD_TIMEOUT} seconds")


def _check_artifact_root(root):
    vm_name(root)
    if root.casefold() in {"lease.json", "vm.log", "guest-results.tar"}:
        raise ValueError("Artifact root collides with an execution record")


def _capture_file_to(path, output, maximum_bytes, companion, *, label, timeout=None, options=()):
    try:
        capture = companion.run(
            ["--capture-file-v1", os.fspath(path), str(maximum_bytes), *options],
            stdout=output,
            timeout=timeout,
            failure="Input capture failed",
        )
    except ValueError as error:
        diagnostic = str(error).removeprefix("Input capture ")
        raise ValueError(f"{label}: {diagnostic}") from error
    receipt = json.loads(capture.stderr)
    if (
        not isinstance(receipt, dict)
        or type(size := receipt.get("bytes")) is not int
        or not 0 <= size <= maximum_bytes
        or size != os.fstat(output.fileno()).st_size
        or not isinstance(digest := receipt.get("sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
    ):
        raise ValueError(f"{label}: invalid file capture receipt")
    return receipt


def _capture_file(path, destination, maximum_bytes, companion, *, label):
    with destination.open("xb") as output:
        receipt = _capture_file_to(path, output, maximum_bytes, companion, label=label)
        os.fchmod(output.fileno(), 0o400)
    return receipt


def capture_gzip(path, destination, before):
    """Capture a nonempty file and return its original and compressed digests.

    Keep the input descriptor used to obtain ``before`` open through capture.
    The destination must be a new absolute path in a private directory.
    """
    if not stat.S_ISREG(before.st_mode) or before.st_size <= 0:
        raise ValueError("Expected a nonempty ordinary gzip input file")
    identity = (
        before.st_dev,
        before.st_ino,
        before.st_size,
        *divmod(before.st_mtime_ns, 10**9),
        *divmod(before.st_ctime_ns, 10**9),
    )
    result = _archive_tool().run(
        [
            "capture-gzip",
            os.fspath(path),
            os.fspath(destination),
            str(before.st_size),
            json.dumps(identity),
        ],
        failure="Cannot capture gzip file with the matching host vm-runner-receipt",
    )
    receipt = json.loads(result.stdout)
    if (
        not isinstance(receipt, dict)
        or type(size := receipt.get("bytes")) is not int
        or size != before.st_size
        or not all(
            isinstance(digest := receipt.get(field), str) and re.fullmatch(r"[0-9a-f]{64}", digest)
            for field in ("sha256", "gzipSha256")
        )
    ):
        raise ValueError("Invalid gzip capture receipt")
    return receipt


@contextmanager
def stage_tart_source_archive(path, *, expect_sha256=None):
    """Freeze a caller's TAR before validation and remove the sealed copy on exit."""
    if expect_sha256 is not None and (
        not isinstance(expect_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expect_sha256)
    ):
        raise ValueError("Expected Tart source SHA-256 must use 64 lowercase hex digits")
    with tempfile.TemporaryDirectory(prefix="tart-source-") as temporary:
        staged = Path(temporary).resolve(strict=True) / "source.tar"
        arguments = ["--stage-tart-source-v1", os.fspath(path), staged]
        if expect_sha256 is not None:
            arguments.append(expect_sha256)
        companion = _archive_tool()
        result = companion.run(arguments, failure="Cannot stage Tart source archive")
        invalid = "Invalid staged Tart source archive receipt"
        try:
            receipt = json.loads(result.stdout)
        except ValueError as error:
            raise ValueError(invalid) from error
        if (
            not isinstance(receipt, dict)
            or type(size := receipt.get("bytes")) is not int
            or not isinstance(digest := receipt.get("sha256"), str)
            or (expect_sha256 is not None and digest != expect_sha256)
            or not isinstance(identity := receipt.get("stagedIdentity"), list)
            or any(type(value) is not int for value in identity)
        ):
            raise ValueError(invalid)
        archive = TartSourceArchive(staged, digest, _companion=companion)
        with archive.open_verified() as stream:
            if size != archive.size or identity != list(_identity(os.fstat(stream.fileno()))):
                raise ValueError("Tart source archive changed after staging")
        yield archive


def tart_archive_command(directory, root, *, exclude=()):
    command = ["/usr/bin/tar", "-cf", "-", "--no-mac-metadata"]
    command.extend("--exclude=" + item for item in exclude)
    return [*command, "-C", directory, root]


def collect_tart_archive(
    vm, command, tool, arguments, pending, limit, *, timeout, log, optional=False
):
    native_pending = pending.parent.resolve(strict=True) / pending.name
    reply = _receive_tart_archive(
        vm, command, tool, [*arguments, native_pending, str(limit)], timeout=timeout, log=log
    )
    return staged_artifact_receipt(pending, reply, limit, optional=optional)


def _receive_tart_archive(vm, command, tool, arguments, *, timeout, log):
    with vm.execute_stream(*command, timeout=timeout, stderr=log) as (process, remaining):
        result = tool.run(
            arguments,
            stdin=process.stdout,
            timeout=remaining(),
            failure="Guest artifact collection failed",
        )
    return result.stdout


def validate_tart_paths(members):
    """Validate an iterable of (member path, is directory) pairs with the host tool."""
    _archive_tool().run(
        ["--validate-tart-paths-v1"],
        input=json.dumps(list(members), ensure_ascii=False).encode(),
        timeout=30,
        failure="Invalid Tart archive member paths",
    )


def validate_committed_git_tree(
    repository,
    revision,
    *,
    label=None,
    reserved_roots=(),
    reserved_components=(),
    reserved_basenames=(),
    reserved_suffixes=(),
    attributes=None,
    path_prefix="",
    policy=None,
):
    """Admit a pinned Git tree and return exact paths with directory markers."""
    if policy is None:
        if label is None:
            raise TypeError("A Git tree policy or label is required")
        policy = {
            "label": label,
            "reservedRoots": list(reserved_roots),
            "reservedComponents": list(reserved_components),
            "reservedBasenames": list(reserved_basenames),
            "reservedSuffixes": list(reserved_suffixes),
            "attributes": {} if attributes is None else attributes,
            "pathPrefix": path_prefix,
        }
    result = _archive_tool().run(
        ["--validate-committed-git-tree-v1", os.fspath(repository), revision],
        input=json.dumps(policy, ensure_ascii=False).encode(),
        timeout=60,
        failure="Cannot validate committed Git tree",
    )
    return json.loads(result.stdout)


def _valid_tart_member(member, archive_size):
    if not isinstance(member, dict):
        return False
    match member.get("kind"):
        case "file":
            offset = member.get("offset")
            size = member.get("size")
            mode = member.get("mode")
            return (
                type(offset) is int
                and type(size) is int
                and 0 <= offset <= offset + size <= archive_size
                and type(mode) is int
                and 0 <= mode <= 0xFFFF_FFFF
            )
        case "symlink":
            return all(isinstance(member.get(key), str) for key in ("target", "destination"))
        case "directory":
            return True
    return False


@dataclass(frozen=True)
class _WrittenTartSourceArchive(TartSourceArchive):
    _writer_identity: tuple = field(kw_only=True, repr=False, compare=False)
    _writer_members: dict = field(kw_only=True, repr=False, compare=False)


def read_tart_source_members(source: TartSourceArchive) -> dict:
    """Index explicit members, file modes and ranges in a sealed, uncompressed source TAR."""
    if not isinstance(source, TartSourceArchive):
        raise ValueError("Tart source member validation requires a sealed TartSourceArchive")
    with source.open_verified() as stream:
        companion = source._companion or _archive_tool()
        if isinstance(source, _WrittenTartSourceArchive):
            companion.verify()
            if _identity(os.fstat(stream.fileno())) != source._writer_identity:
                raise ValueError("Tart source archive changed after writing")
            return deepcopy(source._writer_members)
        result = companion.run(
            ["--read-tart-source-members-v1"],
            stdin=stream,
            failure="Invalid Tart source archive",
        )
    members = json.loads(result.stdout)
    if not isinstance(members, dict) or not all(
        _valid_tart_member(member, source.size) for member in members.values()
    ):
        raise ValueError("Invalid Tart source archive member inventory")
    return members


def export_source_git_pack(repository, destination, revision) -> str:
    """Publish a locally pinned shallow Git pack and return its verified SHA-256."""
    return _export_source_git_pack(repository, destination, revision)


def export_source_git_packs(destination, entries, *, policies=None) -> dict[str, str]:
    """Publish a directory of packs and return the verified SHA-256 by filename.

    Each entry contains a filename, repository and exact revision. Supply any
    committed tree policies by filename. The destination must be a new directory
    inside a private staging directory. The caller owns cleanup of that staging
    directory, including after timeouts and interruption. Packs become visible
    at the destination together after the verified batch receipt is written.
    """
    policies = dict(policies or {})
    request = [
        {
            "name": name,
            "origin": list(os.fsencode(Path(repository).resolve(strict=True))),
            "revision": revision,
            "policy": json.dumps(policies.pop(name)) if name in policies else None,
        }
        for name, repository, revision in entries
    ]
    if policies:
        raise ValueError("Source tree policies must match requested pack names")
    response = _run_source_git(
        _archive_tool(),
        ["--export-source-git-packs-v1", os.fspath(destination)],
        input=json.dumps(request).encode(),
        timeout=300,
        failure="Cannot export the pinned local commits",
    )
    try:
        digests = json.loads(response)
    except ValueError as error:
        raise ValueError("Invalid source Git pack export receipt") from error
    if (
        not isinstance(digests, dict)
        or digests.keys() != {entry["name"] for entry in request}
        or any(
            not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            for digest in digests.values()
        )
    ):
        raise ValueError("Invalid source Git pack export receipt")
    return digests


def _export_source_git_pack(repository, destination, revision, *, cancel=None, companion=None):
    origin = Path(repository).resolve(strict=True)
    companion = _archive_tool() if companion is None else companion
    # A cancelled process group cannot remove its own scratch directory.
    with staged_output(Path(destination), prefix=".source-git-pack-") as pending:
        response = _run_source_git(
            companion,
            ["--export-source-git-pack-v1", "local", origin, pending, revision],
            cancel=cancel,
            timeout=300,
            failure="Cannot export the pinned local commit",
        )
        if re.fullmatch(rb"[0-9a-f]{64}\n", response) is None:
            raise ValueError("Invalid source Git pack export receipt")
        return response[:-1].decode("ascii")


def _run_source_git(companion, arguments, *, timeout, failure, cancel=None, input=b""):
    env = {key: os.environ[key] for key in ("HOME", "TMPDIR") if key in os.environ}
    env["PATH"] = "/usr/bin:/bin"
    cancel = threading.Event() if cancel is None else cancel
    cancelled = "Source pack export cancelled"
    companion.verify()
    result = run_cancellable(
        [companion.path, *arguments],
        cancel,
        env=env,
        input=input,
        timeout=timeout,
        cancel_message=cancelled,
        kill_group_on_failure=True,
    )
    companion.verify()
    if cancel.is_set():
        raise InterruptedError(cancelled)
    if result.returncode:
        diagnostic = (
            result.stderr.decode(errors="replace").strip().removeprefix("vm-runner-receipt: ")
        )
        raise ValueError(diagnostic or failure)
    return result.stdout


def restore_source_git_pack(pack, mirror, revision, sha256, size):
    """Restore an exact shallow commit from a staged Git pack at offset zero."""
    if pack.tell() != 0:
        raise ValueError("Source pack stream must start at the beginning")
    # Discard any read-ahead before handing the descriptor to the companion.
    pack.seek(0, os.SEEK_END)
    pack.seek(0)
    _archive_tool().run(
        ["--restore-source-git-pack-v1", os.fspath(mirror), revision, sha256, str(size)],
        stdin=pack,
        timeout=240,
        failure="Cannot restore offline source Git pack",
    )


def restore_tart_source_git_pack(archive, member, mirror, revision, sha256, *, policy):
    """Restore a verified TAR member and admit its commit under the supplied tree policy."""
    metadata = os.fstat(archive.fileno())
    if (
        not stat.S_ISREG(metadata.st_mode)
        or not _valid_tart_member(member, metadata.st_size)
        or member["kind"] != "file"
        or member["size"] == 0
    ):
        raise ValueError("Expected an ordinary Tart source archive with a bounded Git pack range")
    if not isinstance(revision, str) or not isinstance(sha256, str):
        raise ValueError("Source pack requires a full SHA-1 commit and lowercase SHA-256 digest")
    restored = _archive_tool().run(
        [
            "--restore-tart-source-git-pack-v1",
            os.fspath(mirror),
            revision,
            sha256,
            str(member["offset"]),
            str(member["size"]),
            json.dumps(policy, ensure_ascii=False),
        ],
        stdin=archive,
        timeout=240,
        failure="Cannot restore Tart source Git pack",
    )
    return json.loads(restored.stdout)


def write_tart_trees(output, trees, *, maximum_bytes=16 * 1024**3, files=(), include_members=False):
    """Write trees and named files, returning the exact archive and member identities."""
    output.flush()
    descriptor = output.fileno()
    target = os.fstat(descriptor)
    if not stat.S_ISREG(target.st_mode) or target.st_size or output.tell():
        raise ValueError("Tart archive output must be an empty ordinary file")
    request = {"trees": trees, "files": list(files), "include_members": bool(include_members)}
    result = _archive_tool().run(
        ["--write-tart-trees-v1", str(maximum_bytes)],
        input=json.dumps(request, ensure_ascii=False).encode(),
        stdout=output,
        failure="Tart source archive creation failed",
    )
    receipt = _tart_tree_receipt(result.stderr, request, maximum_bytes)
    if receipt["bytes"] != os.fstat(descriptor).st_size:
        raise ValueError("Invalid Tart source archive receipt")
    return receipt


@contextmanager
def write_tart_source_archive(trees, *, maximum_bytes=16 * 1024**3, files=()):
    """Capture trees into a private sealed TAR and yield its source handle and writer receipt."""
    request = {"trees": trees, "files": list(files), "include_members": True}
    with tempfile.TemporaryDirectory(prefix="tart-source-") as temporary:
        staged = Path(temporary).resolve(strict=True) / "source.tar"
        companion = _archive_tool()
        result = companion.run(
            ["--write-tart-source-v1", staged, str(maximum_bytes)],
            input=json.dumps(request, ensure_ascii=False).encode(),
            failure="Tart source archive creation failed",
        )
        receipt = _tart_tree_receipt(result.stdout, request, maximum_bytes)
        identity = receipt.pop("stagedIdentity", None)
        if not isinstance(identity, list) or any(type(value) is not int for value in identity):
            raise ValueError("Invalid Tart source archive receipt")
        archive = _WrittenTartSourceArchive(
            staged,
            receipt["sha256"],
            _companion=companion,
            _writer_identity=tuple(identity),
            _writer_members=receipt.pop("members"),
        )
        with archive.open_verified() as stream:
            if receipt["bytes"] != archive.size or archive._writer_identity != _identity(
                os.fstat(stream.fileno())
            ):
                raise ValueError("Tart source archive changed after writing")
        yield archive, receipt


def _tart_tree_receipt(reply, request, maximum_bytes):
    invalid = "Invalid Tart source archive receipt"
    try:
        receipt = json.loads(reply)
    except ValueError as error:
        raise ValueError(invalid) from error
    if (
        not isinstance(receipt, dict)
        or type(size := receipt.get("bytes")) is not int
        or not 0 < size <= maximum_bytes
        or not isinstance(digest := receipt.get("sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or not isinstance(states := receipt.get("trees"), list)
        or len(states) != len(request["trees"])
        or any(not isinstance(state, dict) for state in states)
        or receipt.get("files", {}) != {file["name"]: file["sha256"] for file in request["files"]}
        or request["include_members"]
        and (
            not isinstance(members := receipt.get("members"), dict)
            or not all(_valid_tart_member(member, size) for member in members.values())
        )
    ):
        raise ValueError(invalid)
    receipt.setdefault("files", {})
    return receipt


def _receipt_error(error, stage):
    # Subprocess exceptions render the full argv, which can include environment
    # assignments and inline guest programs. The receipt only needs the outcome.
    if isinstance(error, subprocess.CalledProcessError):
        if error.returncode < 0:
            return f"{stage}: subprocess terminated by signal {-error.returncode}"
        return f"{stage}: subprocess exited with status {error.returncode}"
    if isinstance(error, subprocess.TimeoutExpired):
        return f"{stage}: subprocess timed out after {error.timeout}s"
    return str(error) or type(error).__name__


@dataclass
class Session:
    directory: Path
    receipt: dict
    save: object
    vm: object
    log: object
    uploaded: bool = False
    tart_extractor: _ArchiveTool | None = None
    tart_source_archive: TartSourceArchive | None = None
    tart_source_share: Path | None = None

    @property
    def lease(self):
        return self.receipt["lease"]

    @property
    def guest(self):
        return "/tmp/" + self.receipt["name"]

    def execute(self, command, **options):
        options.setdefault("stdout", self.log)
        options.setdefault("stderr", self.log)
        return self.vm.execute(*command, **options)

    def upload_archive(self, payload, *, timeout=DEFAULT_COMMAND_TIMEOUT):
        _check_upload_timeout(timeout)
        if self.tart_source_archive is not None:
            archive = self.tart_source_archive
            if Path(payload).resolve(strict=True) != archive.path:
                raise ValueError("Requested Tart archive does not match the mounted source")
            self._prepare_workspace(timeout=timeout, shared=archive)
        else:
            with Path(payload).open("rb") as source:
                self._prepare_workspace(source, timeout=timeout)

    def _prepare_workspace(self, source=None, *, timeout=DEFAULT_COMMAND_TIMEOUT, shared=None):
        options = {} if source is None else {"stdin": source}
        arguments = ["empty" if source is None else "tar"]
        publish = nullcontext()
        if shared is not None:
            publish = shared.publish_in(self.tart_source_share)
            arguments = [
                "shared-tar",
                f"/Volumes/My Shared Files/{TART_SOURCE_SHARE}/{shared.path.name}",
                str(shared.size),
                shared.sha256,
            ]
        with phase(self.receipt, "source-transfer"), publish:
            try:
                self.execute(
                    [
                        "/bin/sh",
                        "-c",
                        TART_SOURCE_SETUP,
                        "vm-execution",
                        self.guest,
                        json.dumps({"lease": self.lease}),
                        *arguments,
                    ],
                    timeout=timeout,
                    **options,
                )
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                stage = {
                    67: "source-read",
                    68: "source-identity",
                    73: "source-directory",
                    74: "source-marker",
                }.get(getattr(error, "returncode", None), "source-transfer")
                raise RuntimeError(_receipt_error(error, stage)) from error
        if shared is not None:
            self.receipt["tartSourceArchive"] = {
                "bytes": shared.size,
                "sha256": shared.sha256,
                "transport": "read-only-directory",
            }
        self.uploaded = True

    def collect_tar(self, command, *, root="results", maximum_bytes=16 * 1024**3, timeout=300):
        _check_artifact_root(root)
        if type(maximum_bytes) is not int or not 1 <= maximum_bytes < 2**64:
            raise ValueError("Artifact size limit must be a positive uint64")
        destination = self.directory / root
        retained = self.directory / "guest-results.tar"
        if (
            destination.exists()
            or destination.is_symlink()
            or retained.exists()
            or retained.is_symlink()
        ):
            raise FileExistsError("Guest artifact destination already exists")
        extractor = self.tart_extractor or _archive_tool()
        with tempfile.TemporaryDirectory(dir=self.directory, prefix=".guest-extract-") as staging:
            staging = Path(staging).resolve(strict=True)
            pending = _receive_tart_archive(
                self.vm,
                command,
                extractor,
                ["--collect-tart-v3", staging, root, str(maximum_bytes)],
                timeout=timeout,
                log=self.log,
            )
            with defer_termination():
                result = extractor.run(
                    ["--publish-tart-collection-v1", staging, root],
                    input=pending,
                    failure="Cannot publish guest artifacts",
                    start_new_session=True,
                )
                self.receipt["artifactArchive"] = {
                    "file": retained.name,
                    **json.loads(result.stdout),
                }
                self.receipt["artifactExtractorSHA256"] = extractor.sha256
        return destination


def collect_tart_directory(session, root, *, exclude=(), **options):
    command = tart_archive_command(session.guest, root, exclude=exclude)
    return session.collect_tar(command, root=root, **options)


@contextmanager
def _finish_local_job(path, receipt, save):
    try:
        yield
        receipt["state"] = "finished"
        receipt.pop("cleanupError", None)
    except (Exception, ExecutionInterrupted, KeyboardInterrupt) as error:
        receipt.update(
            cleanupError=_receipt_error(error, "cleanup"), state="cleanup-required", exitCode=1
        )
    finally:
        receipt["finished"] = time.time()
        save()
        if receipt["state"] == "finished":
            final = path.with_name("lease.json")
            if os.path.lexists(final):
                raise FileExistsError("Local job already has a terminal receipt")
            path.rename(final)
            sync_directory(path.parent)


def recover_local(host):
    """Recover the canonical local job while the caller holds the execution Lease.

    No lease is acquired here, so controller recovery can use the same boundary.
    Recovery only cleans up; guest operations/results are never replayed or reused.
    """
    try:
        active = unfinished_local_receipts(host)
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as error:
        raise RuntimeError(f"Cannot read canonical local job state: {error}") from None
    if not active:
        return
    if len(active) != 1:
        raise RuntimeError("Multiple active local jobs require inspection")
    ((path, receipt),) = active
    owner = receipt["owner"]
    identity = process_identity(owner["pid"], require_observation=True)
    if process_matches_identity(identity, owner["identity"]):
        raise RuntimeError("Recorded local job owner is still alive")
    finished = receipt["state"] == "finished"
    receipt.update(recovered=time.time(), exitCode=1)
    receipt.setdefault("error", "Local job owner lost; recovered results cannot be accepted")
    save = lambda: write_json(path, receipt)
    with _finish_local_job(path, receipt, save):
        if not finished:
            log_path = path.parent / "vm.log"
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
            descriptor = os.open(log_path, flags, 0o600)
            with os.fdopen(descriptor, "ab") as log:
                info = os.fstat(log.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_nlink != 1
                ):
                    raise RuntimeError("Unsafe local VM log")
                factory = Parallels if receipt["backend"] == "parallels" else TartVM
                vm = factory(host, receipt["vmProfile"], receipt, save, log)
                with phase(receipt, "cleanup-vm"):
                    vm.cleanup()
    if receipt["state"] != "finished":
        raise RuntimeError("Local cleanup incomplete: " + receipt["cleanupError"])


def _publish_local_result(job, result, destination):
    """Publish only completed, private result files without replacing an existing export."""
    for name in ("vm.log", "lease.json"):
        with (job / name).open("rb") as source, (result / name).open("xb") as output:
            shutil.copyfileobj(source, output)
        (result / name).chmod(0o600)
    for entry in result.rglob("*"):
        info = entry.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
            raise ValueError("Unsafe local result entry: " + str(entry.relative_to(result)))
    _publish_directory(result, destination)
    sync_directory(destination.parent)


def _publish_directory(result, destination):
    """Move a staged directory into a new destination reserved by this process."""
    destination.mkdir(mode=0o700)
    reserved = destination.stat()
    try:
        result.rename(destination)
    except BaseException:
        try:
            current = destination.lstat()
            if (current.st_dev, current.st_ino) == (reserved.st_dev, reserved.st_ino):
                destination.rmdir()
        except OSError:
            pass
        raise


def execute_job(
    host,
    profile,
    results,
    operation,
    *,
    collect=None,
    prepare=None,
    context=None,
    prefix="vm-job-",
    provider_factory=None,
    guest_offline=False,
    digest_owner_identity=False,
    tart_source_archive=None,
    windows_source_helper=None,
    _prepared_tart_extractor=None,
):
    """Execute one caller-defined operation under the same lease used by Actions.

    prepare runs under the lease before any VM operation; returning False reuses a
    caller-validated retained result. collect runs after success, failure or signal
    once upload completed. Cleanup always runs, including checkpoint failures.
    guest_offline uses Tart's discard-only Ethernet attachment for a fresh boot.
    digest_owner_identity preserves exact owner matching without persisting its argv.
    tart_source_archive mounts one verified read-only source file on a fresh Tart guest.
    windows_source_helper installs the captured native helper before the Windows operation.
    Without it, collection installs the configured helper early and source upload admits it on demand.
    """
    provider = profile.get("provider", "tart")
    if provider not in ("tart", "parallels"):
        raise ValueError("Unsupported local VM provider")
    if type(guest_offline) is not bool or guest_offline and provider != "tart":
        raise ValueError("Guest offline mode requires an explicit boolean and Tart")
    if type(digest_owner_identity) is not bool or digest_owner_identity and provider != "tart":
        raise ValueError("Digesting the owner identity requires an explicit boolean and Tart")
    if tart_source_archive is not None and (
        provider != "tart" or not isinstance(tart_source_archive, TartSourceArchive)
    ):
        raise ValueError("A read-only source mount requires a sealed TartSourceArchive")
    if windows_source_helper is not None and provider != "parallels":
        raise ValueError("A Windows source helper requires a Parallels profile")
    settings = local_host_settings(host, provider)
    tart_extractor = None
    if provider == "parallels":
        from .local_windows import WindowsSession, validate

        validate(host, profile)
        if windows_source_helper is not None:
            _require_windows_helper_pin(host, windows_source_helper)
        elif collect is not None:
            windows_source_helper = prepare_windows_source_helper(host)
    else:
        validate_tart_source(profile)
        validate_tart_resources(profile)
        if collect is not None:
            tart_extractor = _prepared_tart_extractor or _archive_tool()
            if _prepared_tart_extractor is not None:
                tart_extractor.verify()
    with Lease(host["state"]), interruptible("VM execution"):
        recover_local(host)
        require_finished_actions(host["state"])
        pid = os.getpid()
        identity = process_identity(pid, require_observation=digest_owner_identity)
        if not identity:
            raise RuntimeError("Local job owner identity could not be recorded")
        # Older recovery code rejects an object identity before any VM operation.
        owner = {
            "pid": pid,
            "identity": digest_process_identity(identity) if digest_owner_identity else identity,
        }
        lease = str(uuid.uuid4())
        name = vm_name(prefix + lease)
        state = Path(host["state"]).resolve(strict=True)
        output = Path(results).resolve()
        if output.is_relative_to(state):
            raise ValueError("Local results must stay outside controller state")
        output.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = state / "jobs" / name
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        receipt = {
            "schema": 1,
            "lease": lease,
            "name": name,
            "vmName": profile["vm_name"] if provider == "parallels" else name,
            "backend": provider,
            "owner": owner,
            "host": settings,
            "vmProfile": profile,
            "started": time.time(),
            "state": "preparing",
            "exitCode": 1,
            "context": dict(context or {}),
        }
        journal = directory / ACTIVE_LOCAL_RECEIPT
        save = lambda: write_json(journal, receipt)
        # Open private diagnostics before publishing the only recovery receipt.
        with (
            tempfile.TemporaryDirectory(dir=output, prefix=".vm-runner-") as staging,
            ExitStack() as scratch,
        ):
            result = Path(staging) / name
            result.mkdir(mode=0o700)
            with (directory / "vm.log").open("xb") as log:
                save()
                sync_parent_directories(directory)
                vm = None
                session = None
                windows_helper_ready = False
                try:
                    factory = provider_factory or (Parallels if provider == "parallels" else TartVM)
                    vm = factory(host, profile, receipt, save, log)
                    if provider == "parallels":
                        session = WindowsSession(result, receipt, save, vm, log)
                    else:
                        session = Session(
                            result,
                            receipt,
                            save,
                            vm,
                            log,
                            tart_extractor=tart_extractor,
                            tart_source_archive=tart_source_archive,
                        )
                    if prepare is None or prepare(session) is not False:
                        receipt["state"] = "creating"
                        save()
                        with phase(receipt, "create"):
                            if guest_offline:
                                vm.require_guest_offline()
                            if tart_source_archive is not None:
                                tart_source_archive.verify()
                            vm.create()
                        receipt["state"] = "booting"
                        save()
                        with phase(receipt, "boot"):
                            start_options = {}
                            if guest_offline:
                                start_options["guest_offline"] = True
                            if tart_source_archive is not None:
                                session.tart_source_share = Path(
                                    scratch.enter_context(
                                        tempfile.TemporaryDirectory(
                                            dir=tart_source_archive.path.parent.parent,
                                            prefix=".vm-runner-input-",
                                        )
                                    )
                                )
                                start_options["source_share"] = session.tart_source_share
                            vm.start(**start_options)
                        if provider == "parallels":
                            with phase(receipt, "inspect-guest"):
                                receipt["guest"] = vm.info()
                            if windows_source_helper is not None:
                                with phase(receipt, "install-windows-helper"):
                                    session._initialize()
                                    vm.install_windows_helper(session.work, windows_source_helper)
                                    windows_helper_ready = True
                        receipt["state"] = "running"
                        save()
                        with phase(receipt, "operation"):
                            operation(session)
                    receipt["exitCode"] = 0
                except (Exception, ExecutionInterrupted, KeyboardInterrupt) as error:
                    receipt.update(error=_receipt_error(error, receipt["state"]), exitCode=1)
                finally:
                    try:
                        if (
                            session is not None
                            and session.uploaded
                            and collect is not None
                            and (provider != "parallels" or windows_helper_ready)
                        ):
                            receipt["state"] = "collecting"
                            save()
                            with phase(receipt, "artifacts"):
                                collect(session)
                    except (Exception, ExecutionInterrupted, KeyboardInterrupt) as error:
                        receipt.update(
                            artifactError=_receipt_error(error, "collecting"), exitCode=1
                        )
                    finally:
                        with _finish_local_job(journal, receipt, save):
                            if vm is not None:
                                with phase(receipt, "cleanup-vm"):
                                    vm.cleanup()
            if receipt["state"] != "finished":
                return directory, receipt
            destination = output / name
            _publish_local_result(directory, result, destination)
            return destination, receipt


if __name__ == "__main__":
    raise SystemExit("Use vm-runner verify-workspace for local verification.")
