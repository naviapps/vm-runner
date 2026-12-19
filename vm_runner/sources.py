"""Resolve allowlisted immutable dependencies; export source, never credentials."""

import base64
import json
import os
import re
import select
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from urllib.parse import quote

from .archive_paths import MAXIMUM_BYTES
from .archive_tool import _archive_tool
from .artifacts import staged_output
from .state import _private_file, kill_process_group, run_cancellable
from .workspace_source import _identity

MAXIMUM_PIN_BYTES = 1024 * 1024
# The receipt repeats each URL's repository name and includes its pack metadata.
MAXIMUM_SOURCE_ZIP_RESPONSE_BYTES = 4 * MAXIMUM_PIN_BYTES
MAXIMUM_OFFLINE_RECEIPT_BYTES = 32 * 1024
PIN_COUNT_BYTES = 4
SOURCE_ZIP_TIMEOUT = 300
_SOURCE_ARCHIVE_CHANGED = "Source archive: verified snapshot changed"


def _upload_remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("Source upload exceeded its deadline")
    return value


def manifest_name(name):
    if not isinstance(name, str) or name == ".":
        raise ValueError("Source manifest must be a workspace-relative file path")
    return name


def _host_git(gh):
    if (
        not isinstance(gh, str)
        or not gh
        or gh.startswith("-")
        or re.search(r"[\x00-\x1f\x7f]", gh)
        or ("/" in gh and not os.path.isabs(gh))
        or (executable := shutil.which(gh)) is None
    ):
        raise ValueError("Expected an executable GitHub CLI for source export")
    env = {
        key: os.environ[key]
        for key in ("PATH", "HOME", "TMPDIR", "GH_TOKEN", "GH_HOST", "GH_CONFIG_DIR")
        if key in os.environ
    }
    return os.path.abspath(executable), env


@contextmanager
def _source_zip(companion, *arguments, env=None, verify_after=True):
    """Keep one companion process open for the ZIP, with one request in flight."""
    companion.verify()
    with (
        tempfile.TemporaryFile() as errors,
        subprocess.Popen(
            [companion.path, *arguments],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errors,
            env=env,
            start_new_session=True,
        ) as process,
    ):
        pending = b""

        def receive(*, timeout=SOURCE_ZIP_TIMEOUT):
            nonlocal pending
            deadline = None if timeout is None else time.monotonic() + timeout
            line = bytearray()
            invalid = "Invalid dependency source ZIP response"
            while True:
                prefix, newline, pending = pending.partition(b"\n")
                line.extend(prefix)
                if len(line) >= MAXIMUM_SOURCE_ZIP_RESPONSE_BYTES:
                    raise ValueError(invalid)
                if newline:
                    return json.loads(line)
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise subprocess.TimeoutExpired(process.args, timeout)
                if not select.select([process.stdout], [], [], remaining)[0]:
                    raise subprocess.TimeoutExpired(process.args, timeout)
                # One read cannot wait for the rest of an incomplete frame.
                pending = process.stdout.read1(
                    min(64 * 1024, MAXIMUM_SOURCE_ZIP_RESPONSE_BYTES - len(line))
                )
                if not pending:
                    if line:
                        raise ValueError(invalid)
                    check()
                    raise ValueError("Missing dependency source ZIP response")

        def check():
            if process.wait(timeout=SOURCE_ZIP_TIMEOUT):
                errors.seek(0)
                diagnostic = (
                    errors.read()
                    .decode(errors="replace")
                    .strip()
                    .removeprefix("vm-runner-receipt: ")
                )
                if diagnostic == f"Unrecognized argument {arguments[0]}":
                    raise ValueError("Install the matching host vm-runner-receipt for source ZIPs")
                if diagnostic == "Host source Git operation failed":
                    raise RuntimeError(diagnostic)
                raise ValueError(diagnostic or "Source ZIP failed")

        def request(line):
            try:
                process.stdin.write(line)
                process.stdin.flush()
            except BrokenPipeError:
                check()
                raise
            return receive()

        try:
            yield process.stdin, request, receive
            check()
            if verify_after:
                companion.verify()
        except BaseException:
            kill_process_group(process)
            raise
        finally:
            with suppress(BrokenPipeError):
                process.stdin.close()


def _write_archive(pending, pin_bytes, github, allowed, *, gh, companion, archive, upload):
    """Approve GitHub repositories before the companion fetches each batch."""
    executable, env = _host_git(gh)
    limit = (1 << 64) - 1 if upload is None else MAXIMUM_BYTES
    extra = () if upload is None else (upload[0].name,)
    arguments = (
        "--write-hosted-source-zip-v2",
        pending,
        str(limit),
        str(len(pin_bytes)),
        archive,
        executable,
        *extra,
    )
    with _source_zip(companion, *arguments, env=env) as (commands, request, receive):
        enrolled = json.dumps(list(allowed), separators=(",", ":")).encode()
        repositories = request(enrolled + b"\n" + pin_bytes)
        while repositories is not None:
            for repository in repositories:
                github.verify_repository(repository, allowed[repository])
            request(json.dumps(repositories, separators=(",", ":")).encode() + b"\n")
            for _ in repositories:
                receive()
            repositories = receive()
        if upload is None:
            commands.close()
        # Keep ZIP finalization bounded while waiting separately for verified readback.
        receive()
        receipt = receive(timeout=None)
        if upload is not None:
            snapshot = _written_windows_upload(upload[1], receipt, companion)
            companion.verify()
            commands.write(b"\n")
            commands.close()
            receipt["retainedIdentity"] = receive()
        else:
            snapshot = None
        return receipt, snapshot


def _require_source_identity(stream, identity, changed, *, path=None):
    """Recheck a private source while it remains open for transfer."""
    try:
        info = os.fstat(stream.fileno())
        if path is None:
            private = info.st_nlink == 0
        else:
            private = _private_file(info) and _identity(path.lstat()) == identity
    except OSError as error:
        raise ValueError(changed) from error
    if not private or _identity(info) != identity:
        raise ValueError(changed)


def _written_windows_upload(stream, receipt, companion):
    from .local_windows import _VerifiedGitSources

    changed = "Source archive changed after writing"
    current = os.fstat(stream.fileno())
    identity = _identity(current)
    if (
        current.st_nlink != 0
        or current.st_mode != stat.S_IFREG | stat.S_IRUSR
        or current.st_size != receipt["bytes"]
        or list(identity) != receipt.pop("uploadIdentity", None)
    ):
        raise RuntimeError(changed)

    return _VerifiedGitSources.detached(
        stream,
        receipt["bytes"],
        receipt["sha256"],
        identity,
        receipt["manifestSHA256"],
        companion=companion,
    )


@contextmanager
def prepared(
    config, repository, head, github, directory, *, windows_upload=False, protocol_cache=None
):
    """Return the retained archive and keep the Rust-verified upload open."""
    identity = config["repositories"][repository]
    allowed = identity.get("sources", {})
    if not allowed:
        yield None, {"manifest": []}, None
        return
    if not re.fullmatch(r"[a-f0-9]{40}", head):
        raise RuntimeError("Source job must have an exact Git commit")
    companion = _archive_tool(protocol_cache=protocol_cache)
    path = manifest_name(identity["source_manifest"])
    companion.run(["--validate-source-manifest-v1", path], failure="Invalid source manifest path")
    document = github.request(f"repos/{repository}/contents/{quote(path)}?ref={head}")
    if (
        document.get("encoding") != "base64"
        or type(document.get("size")) is not int
        or not 0 <= document["size"] <= MAXIMUM_PIN_BYTES
    ):
        raise RuntimeError("Source manifest response must be a bounded file")
    content = base64.b64decode("".join(document["content"].split()), validate=True)
    if len(content) != document["size"]:
        raise RuntimeError("Source manifest length differs")
    archive = directory / "sources.zip"
    gh = config.get("host", {}).get("gh", "gh")
    with ExitStack() as resources:
        with tempfile.TemporaryDirectory(prefix="source-packs-", dir=directory) as temporary:
            staging = Path(temporary)
            pending = staging / archive.name
            upload = staging / "upload.zip" if windows_upload else None
            if upload is not None:
                flags = os.O_RDONLY | os.O_CREAT | os.O_EXCL
                stream = resources.enter_context(
                    os.fdopen(os.open(upload, flags, 0o600), "rb", buffering=0)
                )
                os.fchmod(stream.fileno(), 0o600)
            receipt, snapshot = _write_archive(
                pending,
                content,
                github,
                allowed,
                gh=gh,
                companion=companion,
                archive=archive,
                upload=(upload, stream) if upload is not None else None,
            )
            identity = receipt.pop("retainedIdentity")
            if snapshot is None:
                snapshot = resources.enter_context(
                    _open_verified_source_archive(archive, receipt, identity)
                )
            else:
                retained = archive.lstat()
                if not _private_file(retained) or list(_identity(retained)) != identity:
                    raise RuntimeError("Source archive changed after writing")
                snapshot.verify()
        yield archive, receipt, snapshot


def validate_archive(
    archive, captured, destination, *, source_manifest, maximum_bytes=MAXIMUM_BYTES
):
    """Freeze offline Git sources and verify the captured pins before any VM operation."""
    path = manifest_name(os.fspath(source_manifest))
    return _publish_pinned_archive(
        archive,
        destination,
        maximum_bytes,
        companion=None,
        workspace_manifest=(captured, path),
    )


def validate_pinned_archive(
    archive, destination, *, pin_bytes, maximum_bytes=MAXIMUM_BYTES, companion=None
):
    """Freeze and verify offline Git sources against previously captured pin bytes."""
    return _publish_pinned_archive(
        archive, destination, maximum_bytes, companion, pin_bytes=pin_bytes
    )


def _publish_pinned_archive(archive, destination, maximum_bytes, companion, **pins):
    with (
        staged_output(destination, prefix=".source-intake-") as staged,
        _verified_pinned_archive(archive, staged, maximum_bytes, companion, **pins) as verified,
    ):
        return verified.receipt


@dataclass(frozen=True)
class VerifiedSourceArchive:
    """An open private file whose contents were verified by the Rust companion."""

    path: Path
    stream: BinaryIO
    receipt: dict
    identity: tuple[int, ...]

    def verify(self, changed=_SOURCE_ARCHIVE_CHANGED):
        _require_source_identity(self.stream, self.identity, changed, path=self.path)


@contextmanager
def _open_verified_source_archive(path, receipt, identity, *, changed=_SOURCE_ARCHIVE_CHANGED):
    if not isinstance(identity, (list, tuple)):
        raise ValueError(changed)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(changed) from error
    with os.fdopen(descriptor, "rb", buffering=0) as stream:
        verified = VerifiedSourceArchive(path, stream, receipt, tuple(identity))
        verified.verify(changed)
        yield verified


@contextmanager
def capture_pinned_archive(
    archive, directory, *, pin_bytes, maximum_bytes=MAXIMUM_BYTES, companion=None
):
    """Keep the verified ZIP private from capture through upload."""
    with tempfile.TemporaryDirectory(dir=directory, prefix=".source-intake-") as private:
        staged = Path(private) / "sources.zip"
        with _verified_pinned_archive(
            archive, staged, maximum_bytes, companion, pin_bytes=pin_bytes
        ) as verified:
            yield verified


def _offline_response(
    companion,
    arguments,
    directory,
    *,
    input,
    pin_limit=MAXIMUM_PIN_BYTES,
    workspace=False,
    expect_sources=True,
):
    invalid = "Offline source archive: invalid capture receipt"
    started = time.monotonic() if workspace else None
    maximum_response = -1 if workspace else MAXIMUM_OFFLINE_RECEIPT_BYTES + 1
    with tempfile.TemporaryFile(dir=directory) as output:
        # A positional read cannot block on a partial frame or move the helper's write offset.
        def pin_count():
            encoded = os.pread(output.fileno(), PIN_COUNT_BYTES, 0)
            if len(encoded) != PIN_COUNT_BYTES:
                return None
            count = int.from_bytes(encoded, "big")
            # Each pin contains at least the 40 bytes of its Git revision.
            if not expect_sources and count == 0:
                return count
            if not expect_sources or not 0 < count <= pin_limit // 40:
                raise ValueError(invalid)
            return count

        def verification_timeout():
            if (count := pin_count()) is not None:
                # Allow one ZIP copy and budget for extraction and four Git commands per pack.
                budget = SOURCE_ZIP_TIMEOUT * (1 + 2 * count)
                # Direct workspace capture precedes pin admission in the same process.
                return budget + (time.monotonic() - started if workspace else 0)
            return None

        companion.verify()
        result = run_cancellable(
            [companion.path, *arguments],
            threading.Event(),
            input=input,
            stdout=output,
            timeout=float("inf") if workspace else SOURCE_ZIP_TIMEOUT,
            extend_timeout=verification_timeout,
            cancel_message="Offline source archive verification cancelled",
            kill_group_on_failure=True,
        )
        companion.verify()
        if result.returncode:
            diagnostic = (
                result.stderr.decode(errors="replace").strip().removeprefix("vm-runner-receipt: ")
            )
            raise ValueError(diagnostic or "Offline source archive verification failed")
        output.seek(PIN_COUNT_BYTES)
        encoded = output.read(maximum_response)
        count = pin_count()
        if count is None or (not workspace and len(encoded) > MAXIMUM_OFFLINE_RECEIPT_BYTES):
            raise ValueError(invalid)
        try:
            receipt = json.loads(encoded)
        except ValueError as error:
            raise ValueError(invalid) from error
    return receipt, count


def _offline_receipt(receipt, count, maximum_bytes):
    invalid = "Offline source archive: invalid capture receipt"
    if (
        not isinstance(receipt, dict)
        or type(size := receipt.get("bytes")) is not int
        or not 0 < size <= maximum_bytes
        or not isinstance(digest := receipt.get("sha256"), str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        or not isinstance(receipt.get("manifest"), list)
        or len(receipt["manifest"]) != count
        or not isinstance(identity := receipt.pop("stagedIdentity", None), list)
        or len(identity) != 6
        or any(type(value) is not int for value in identity)
        or identity[2:4] != [stat.S_IFREG | stat.S_IRUSR, size]
    ):
        raise ValueError(invalid)
    return receipt, identity


@contextmanager
def _verified_pinned_archive(
    archive, staged, maximum_bytes, companion, *, pin_bytes=None, workspace_manifest=()
):
    if companion is None:
        companion = _archive_tool()
    receipt, count = _offline_response(
        companion,
        [
            "--verify-offline-source-zip-v3",
            Path(archive).resolve(strict=True),
            staged,
            str(maximum_bytes),
            *workspace_manifest,
        ],
        staged.parent,
        input=pin_bytes,
        pin_limit=MAXIMUM_PIN_BYTES if pin_bytes is None else len(pin_bytes),
    )
    receipt, identity = _offline_receipt(receipt, count, maximum_bytes)
    with _open_verified_source_archive(staged, receipt, identity) as verified:
        yield verified
