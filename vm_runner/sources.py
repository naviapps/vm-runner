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
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, closing, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from urllib.parse import quote

from .archive_paths import MAXIMUM_BYTES
from .artifacts import staged_output
from .state import _private_file, kill_process_group, run_cancellable
from .workspace_source import _identity, _safe_name

SOURCE_PACK_WORKERS = 4
MAXIMUM_PIN_BYTES = 1024 * 1024
# The response repeats each URL's repository name and includes its pack metadata.
MAXIMUM_SOURCE_ZIP_RESPONSE_BYTES = 4 * MAXIMUM_PIN_BYTES
MAXIMUM_OFFLINE_RECEIPT_BYTES = 32 * 1024
PIN_COUNT_BYTES = 4
SOURCE_ZIP_TIMEOUT = 300


def _upload_remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("Source upload exceeded its deadline")
    return value


def valid_repository(name):
    return (
        isinstance(name, str)
        and re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9._-]+", name) is not None
        and ".." not in name
        and not name.endswith("/.")
    )


def manifest_path(name):
    if not isinstance(name, str) or name == ".":
        raise ValueError("Source manifest must be a workspace-relative file path")
    return _safe_name(name)


def read_pins(workspace, relative_path, *, companion=None):
    """Open the declared file beneath the captured workspace without following links."""
    from .local import _archive_tool

    path = manifest_path(os.fspath(relative_path))
    helper = _archive_tool() if companion is None else companion
    return helper.run(
        ["--capture-source-pins-v1", workspace, path.as_posix(), str(MAXIMUM_PIN_BYTES)],
        failure="Cannot capture source manifest",
    ).stdout


def pack_source(source, destination, *, cancel=None, gh="gh", companion=None):
    """Export an enrolled GitHub revision with the host's existing gh session."""
    from .local import _export_source_git_pack

    repository = source["repository"]
    if not valid_repository(repository) or source["url"] != f"https://github.com/{repository}.git":
        raise ValueError("Authenticated source export requires the enrolled GitHub URL")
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
    return _export_source_git_pack(
        source["url"],
        destination,
        source["revision"],
        gh=os.path.abspath(executable),
        cancel=cancel,
        env=env,
        companion=companion,
    )


@contextmanager
def _source_zip(companion, *arguments):
    """Keep one companion process open for the ZIP, with one request in flight."""
    companion.verify()
    with (
        tempfile.TemporaryFile() as errors,
        subprocess.Popen(
            [companion.path, *arguments],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errors,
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
            companion.verify()
        except BaseException:
            kill_process_group(process)
            raise
        finally:
            with suppress(BrokenPipeError):
                process.stdin.close()


def _write_archive(pending, pin_bytes, github, allowed, *, gh, companion, archive, upload):
    """Stream verified packs in pin order and return the Rust writer's receipt."""
    if upload is None:
        arguments = (
            "--write-tart-source-packs-v1",
            pending,
            str((1 << 64) - 1),
            str(len(pin_bytes)),
            archive,
        )
    else:
        arguments = (
            "--write-windows-source-packs-v2",
            pending,
            str(MAXIMUM_BYTES),
            str(len(pin_bytes)),
            upload.name,
        )
    with _source_zip(companion, *arguments) as (commands, request, receive):
        enrolled = json.dumps(list(allowed), separators=(",", ":")).encode()
        sources = request(enrolled + b"\n" + pin_bytes)
        with closing(
            _download_packs(pending.parent, sources, github, allowed, gh=gh, companion=companion)
        ) as packs:
            for path, digest in packs:
                request(digest.encode("ascii") + b"\n")
                path.unlink()
        commands.close()
        # Keep ZIP finalization bounded while waiting separately for verified readback.
        receive()
        return receive(timeout=None)


def _download_packs(staging, sources, github, allowed, *, gh, companion):
    cancel = threading.Event()
    pool = ThreadPoolExecutor(max_workers=SOURCE_PACK_WORKERS)
    try:
        for first in range(0, len(sources), SOURCE_PACK_WORKERS):
            batch = {}
            for index, source in enumerate(sources[first : first + SOURCE_PACK_WORKERS], first):
                repository = source["repository"]
                github.verify_repository(repository, allowed[repository])
                path = staging / f"{index}.pack"
                task = pool.submit(
                    pack_source, source, path, cancel=cancel, gh=gh, companion=companion
                )
                batch[task] = path
            # Observe all completed tasks before writing the members in pin order.
            for task in as_completed(batch):
                task.result()
            for task, path in batch.items():
                yield path, task.result()
    finally:
        cancel.set()
        pool.shutdown(wait=True, cancel_futures=True)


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


def _written_windows_upload(pending, stream, receipt):
    from .local_windows import _VerifiedGitSources

    changed = "Source archive changed after writing"
    retained = pending.lstat()
    if not _private_file(retained) or list(_identity(retained)) != receipt.pop(
        "retainedIdentity", None
    ):
        raise RuntimeError(changed)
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
    )


@contextmanager
def prepared(
    config, repository, head, github, directory, *, windows_upload=False, protocol_cache=None
):
    """Return the retained archive and keep the Rust-verified upload open."""
    from .local import _archive_tool

    identity = config["repositories"][repository]
    allowed = identity.get("sources", {})
    if not allowed:
        yield None, {"manifest": []}, None
        return
    if not re.fullmatch(r"[a-f0-9]{40}", head):
        raise RuntimeError("Source job must have an exact Git commit")
    path = manifest_path(identity["source_manifest"]).as_posix()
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
    companion = _archive_tool(protocol_cache=protocol_cache)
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
            receipt = _write_archive(
                pending,
                content,
                github,
                allowed,
                gh=gh,
                companion=companion,
                archive=archive,
                upload=upload,
            )
            if upload is not None:
                snapshot = _written_windows_upload(pending, stream, receipt)
                pending.replace(archive)
            else:
                snapshot = resources.enter_context(
                    _open_verified_source_archive(archive, receipt, receipt.pop("retainedIdentity"))
                )
        yield archive, receipt, snapshot


def validate_archive(
    archive, captured, destination, *, source_manifest, maximum_bytes=MAXIMUM_BYTES
):
    """Freeze offline Git sources and verify the captured pins before any VM operation."""
    from .local import _archive_tool

    companion = _archive_tool()
    return validate_pinned_archive(
        archive,
        destination,
        pin_bytes=read_pins(captured, source_manifest, companion=companion),
        maximum_bytes=maximum_bytes,
        companion=companion,
    )


def validate_pinned_archive(
    archive, destination, *, pin_bytes, maximum_bytes=MAXIMUM_BYTES, companion=None
):
    """Freeze and verify offline Git sources against previously captured pin bytes."""
    with (
        staged_output(destination, prefix=".source-intake-") as staged,
        _verified_pinned_archive(archive, staged, pin_bytes, maximum_bytes, companion) as verified,
    ):
        return verified.receipt


@dataclass(frozen=True)
class VerifiedSourceArchive:
    """An open private file whose contents were verified by the Rust companion."""

    path: Path
    stream: BinaryIO
    receipt: dict
    identity: tuple[int, ...]

    def verify(self):
        _require_source_identity(
            self.stream, self.identity, "Source archive: verified snapshot changed", path=self.path
        )


@contextmanager
def _open_verified_source_archive(path, receipt, identity):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError("Source archive: verified snapshot changed") from error
    with os.fdopen(descriptor, "rb", buffering=0) as stream:
        verified = VerifiedSourceArchive(path, stream, receipt, tuple(identity))
        verified.verify()
        yield verified


@contextmanager
def capture_pinned_archive(
    archive, directory, *, pin_bytes, maximum_bytes=MAXIMUM_BYTES, companion=None
):
    """Keep the verified ZIP private from capture through upload."""
    with tempfile.TemporaryDirectory(dir=directory, prefix=".source-intake-") as private:
        staged = Path(private) / "sources.zip"
        with _verified_pinned_archive(
            archive, staged, pin_bytes, maximum_bytes, companion
        ) as verified:
            yield verified


@contextmanager
def _verified_pinned_archive(archive, staged, pin_bytes, maximum_bytes, companion):
    from .local import _archive_tool

    if companion is None:
        companion = _archive_tool()
    invalid = "Offline source archive: invalid capture receipt"
    with tempfile.TemporaryFile(dir=staged.parent) as output:
        # A positional read cannot block on a partial frame or move the helper's write offset.
        def pin_count():
            encoded = os.pread(output.fileno(), PIN_COUNT_BYTES, 0)
            if len(encoded) != PIN_COUNT_BYTES:
                return None
            count = int.from_bytes(encoded, "big")
            # Each pin contains at least the 40 bytes of its Git revision.
            if not 0 < count <= len(pin_bytes) // 40:
                raise ValueError(invalid)
            return count

        def verification_timeout():
            if (count := pin_count()) is not None:
                # Allow one ZIP copy and budget for extraction and four Git commands per pack.
                return SOURCE_ZIP_TIMEOUT * (1 + 2 * count)
            return None

        companion.verify()
        result = run_cancellable(
            [
                companion.path,
                "--verify-offline-source-zip-v2",
                Path(archive).resolve(strict=True),
                staged,
                str(maximum_bytes),
            ],
            threading.Event(),
            input=pin_bytes,
            stdout=output,
            timeout=SOURCE_ZIP_TIMEOUT,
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
        encoded = os.pread(output.fileno(), MAXIMUM_OFFLINE_RECEIPT_BYTES + 1, PIN_COUNT_BYTES)
        count = pin_count()
        if count is None or len(encoded) > MAXIMUM_OFFLINE_RECEIPT_BYTES:
            raise ValueError(invalid)
        try:
            receipt = json.loads(encoded)
        except ValueError as error:
            raise ValueError(invalid) from error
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
    with _open_verified_source_archive(staged, receipt, identity) as verified:
        yield verified
