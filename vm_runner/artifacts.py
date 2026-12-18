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


def store_windows_chunks(path, chunks, *, size, digest, deadline=None, protocol_cache=None):
    """Keep encoded Windows responses private until the companion verifies the ZIP."""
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
    with staged_output(
        path,
        prefix=".artifact-",
        conflict=RuntimeError("Refusing to replace an existing artifact"),
    ) as staged:
        command = [
            companion.path,
            "--stage-artifact-transfer-v2",
            staged.parent.resolve(strict=True) / staged.name,
            str(size),
            digest,
            "--windows-base64-frames",
        ]
        reader, writer = socket.socketpair()
        try:
            with reader, writer:
                companion.verify()
                remaining()
                with subprocess.Popen(
                    command,
                    stdin=reader,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                ) as process:
                    try:
                        reader.close()
                        for chunk in chunks:
                            writer.settimeout(remaining())
                            try:
                                writer.sendall(len(chunk).to_bytes(8, "little") + chunk)
                            except BrokenPipeError, ConnectionResetError:
                                # Read the native diagnostic when it rejects the stream early.
                                complete = False
                                break
                            except TimeoutError as error:
                                raise TimeoutError(timeout) from error
                        else:
                            complete = True
                        writer.close()
                        reply, stderr = process.communicate(timeout=remaining())
                    except BaseException:
                        kill_process_group(process)
                        process.wait()
                        raise
            companion.require_success(
                process.returncode, stderr, failure="Guest artifact verification failed"
            )
            if not complete or staged_artifact_receipt(staged, reply, MAXIMUM_BYTES) != {
                "bytes": size,
                "sha256": digest,
            }:
                raise RuntimeError("Guest artifact size or checksum differs")
        except subprocess.TimeoutExpired as error:
            raise TimeoutError(timeout) from error
        except ValueError as error:
            raise RuntimeError(str(error)) from error
        remaining()
    return {"path": str(path), "bytes": size, "sha256": digest}
