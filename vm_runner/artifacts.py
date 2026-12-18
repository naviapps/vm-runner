"""Bounded opaque guest artifacts. Never extract or execute their contents on the host."""

import os
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .archive_paths import MAXIMUM_BYTES as MAXIMUM_BYTES
from .archive_tool import _archive_tool
from .state import kill_process_group
from .workspace_source import TRANSFER_BYTES as TRANSFER_BYTES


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


@contextmanager
def synced_artifact_output(path, *, permissions=0o666):
    """Create new archive bytes and sync them only after the transfer is accepted."""
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, permissions)) as output:
        yield output
        output.flush()
        os.fsync(output.fileno())


def store_chunks(path, chunks, *, size, digest, deadline=None, protocol_cache=None):
    """Keep a bounded, opaque transfer private until its full digest is verified."""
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
    with (
        staged_output(
            path,
            prefix=".artifact-",
            conflict=RuntimeError("Refusing to replace an existing artifact"),
        ) as staged,
        staged.open("xb") as output,
    ):
        reader, writer = socket.socketpair()
        try:
            with reader, writer:
                companion.verify()
                remaining()
                command = [companion.path, "--stage-artifact-transfer-v1", str(size), digest]
                with subprocess.Popen(
                    command,
                    stdin=reader,
                    stdout=output,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                ) as process:
                    try:
                        reader.close()
                        for chunk in chunks:
                            writer.settimeout(remaining())
                            try:
                                writer.sendall(chunk)
                            except BrokenPipeError, ConnectionResetError:
                                # Read the native diagnostic when it rejects the stream early.
                                complete = False
                                break
                            except TimeoutError as error:
                                raise TimeoutError(timeout) from error
                        else:
                            complete = True
                        writer.close()
                        _, stderr = process.communicate(timeout=remaining())
                    except BaseException:
                        kill_process_group(process)
                        process.wait()
                        raise
            companion.require_success(
                process.returncode, stderr, failure="Guest artifact verification failed"
            )
        except subprocess.TimeoutExpired as error:
            raise TimeoutError(timeout) from error
        except ValueError as error:
            raise RuntimeError(str(error)) from error
        staged_stat = staged.lstat()
        if (
            not complete
            or staged_stat.st_size != size
            or not os.path.samestat(staged_stat, os.fstat(output.fileno()))
        ):
            raise RuntimeError("Guest artifact size or checksum differs")
        remaining()
    return {"path": str(path), "bytes": size, "sha256": digest}
