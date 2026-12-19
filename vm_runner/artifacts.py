"""Bounded opaque guest artifacts. Never extract or execute their contents on the host."""

import json
import os
import re
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .archive_paths import MAXIMUM_BYTES as MAXIMUM_BYTES
from .archive_tool import _archive_tool
from .state import _private_file, kill_process_group
from .workspace_source import TRANSFER_BYTES as TRANSFER_BYTES
from .workspace_source import _identity


@contextmanager
def staged_output(path, *, prefix, conflict=None, optional=False):
    """Publish a verified file from private same-filesystem staging without replacing data."""
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=prefix) as directory:
        staged = Path(directory) / "pending"
        yield staged
        if optional and not os.path.lexists(staged):
            return
        try:
            os.link(staged, path, follow_symlinks=False)
        except FileExistsError:
            if conflict is None:
                raise
            raise conflict from None


def staged_artifact_receipt(path, reply, limit, *, optional=False):
    """Bind the companion receipt to the file about to be linked into the job."""
    invalid = "Guest artifact archive differs from its collection receipt"
    try:
        receipt = json.loads(reply)
        if optional and receipt is None and not os.path.lexists(path):
            return None
        info = path.lstat()
    except (ValueError, FileNotFoundError) as error:
        raise ValueError(invalid) from error
    if (
        not isinstance(receipt, dict)
        or set(receipt) != {"bytes", "sha256", "stagedIdentity"}
        or type(size := receipt["bytes"]) is not int
        or not 0 < size <= limit
        or size != info.st_size
        or not _private_file(info)
        or not isinstance(identity := receipt["stagedIdentity"], list)
        or any(type(value) is not int for value in identity)
        or tuple(identity) != _identity(info)
        or not isinstance(digest := receipt["sha256"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
    ):
        raise ValueError(invalid)
    return {"bytes": size, "sha256": digest}


def store_windows_batches(path, batches, *, size, digest, deadline=None, protocol_cache=None):
    """Stream bounded Windows responses and approve publication of the verified ZIP."""
    timeout = "Windows artifact collection exceeded its deadline"

    def remaining():
        budget = 60 if deadline is None else deadline - time.monotonic()
        if budget <= 0:
            raise TimeoutError(timeout)
        return budget

    if type(size) is not int or not 0 < size <= MAXIMUM_BYTES:
        raise RuntimeError("Guest artifact exceeds size limit")
    path = Path(path)
    try:
        companion = _archive_tool(timeout=remaining(), protocol_cache=protocol_cache)
    except subprocess.TimeoutExpired as error:
        raise TimeoutError(timeout) from error
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".artifact-") as staging:
        command = [
            companion.path,
            "--publish-windows-artifacts-v2",
            Path(staging).resolve(strict=True),
            path.name,
            str(size),
            digest,
        ]
        reader, writer = socket.socketpair()
        try:
            with reader, writer:
                companion.verify()
                remaining()
                with subprocess.Popen(
                    command,
                    stdin=reader,
                    stdout=reader,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                ) as process:
                    try:
                        reader.close()
                        approved = False
                        try:
                            for batch in batches:
                                # Zero length marks the end of the transfer.
                                if not batch:
                                    raise RuntimeError(
                                        "Guest artifact transfer truncated or malformed"
                                    )
                                writer.settimeout(remaining())
                                writer.sendall(len(batch).to_bytes(8, "little"))
                                writer.settimeout(remaining())
                                writer.sendall(batch)
                                writer.settimeout(remaining())
                                if writer.recv(1) != b"+":
                                    break
                            else:
                                writer.settimeout(remaining())
                                writer.sendall(bytes(8))
                                writer.settimeout(remaining())
                                if writer.recv(1) == b"\n":
                                    companion.verify()
                                    writer.settimeout(remaining())
                                    writer.sendall(b"\n")
                                    approved = True
                        except BrokenPipeError, ConnectionResetError:
                            # Read the native diagnostic when it rejects the stream early.
                            pass
                        except TimeoutError as error:
                            raise TimeoutError(timeout) from error
                        writer.close()
                        # After approval, wait for the exclusive rename to finish.
                        _, stderr = process.communicate(timeout=5 if approved else remaining())
                    except BaseException:
                        kill_process_group(process)
                        process.wait()
                        raise
            if not approved or process.returncode:
                companion.require_success(
                    process.returncode, stderr, failure="Guest artifact verification failed"
                )
                raise RuntimeError("Guest artifact size or checksum differs")
        except subprocess.TimeoutExpired as error:
            raise TimeoutError(timeout) from error
        except ValueError as error:
            raise RuntimeError(str(error)) from error
    return {"path": str(path), "bytes": size, "sha256": digest}
