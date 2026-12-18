"""Bounded opaque guest artifacts. Never extract or execute their contents on the host."""

import os
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .archive_paths import MAXIMUM_BYTES as MAXIMUM_BYTES
from .archive_tool import _archive_tool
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
def synced_artifact_output(path, *, permissions=0o666, readback=False):
    """Create new archive bytes and sync them only after the transfer is accepted."""
    mode = "x+b" if readback else "xb"
    with open(path, mode, opener=lambda name, flags: os.open(name, flags, permissions)) as output:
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
    mismatch = "Guest artifact size or checksum differs"
    try:
        companion = _archive_tool(timeout=remaining(), protocol_cache=protocol_cache)
    except subprocess.TimeoutExpired as error:
        raise TimeoutError(timeout) from error
    with staged_output(
        path,
        prefix=".artifact-",
        conflict=RuntimeError("Refusing to replace an existing artifact"),
    ) as staged:
        with synced_artifact_output(staged, readback=True) as output:
            for chunk in chunks:
                if output.tell() + len(chunk) > size:
                    raise RuntimeError(mismatch)
                if output.write(chunk) != len(chunk):
                    raise OSError("Incomplete write while staging transfer")
            output.seek(0)
            try:
                companion.run(
                    ["--verify-artifact-transfer-v1", str(size), digest],
                    stdin=output,
                    stdout=subprocess.DEVNULL,
                    timeout=remaining(),
                    failure="Guest artifact verification failed",
                )
            except subprocess.TimeoutExpired as error:
                raise TimeoutError(timeout) from error
            except ValueError as error:
                raise RuntimeError(str(error)) from error
        remaining()
    return {"path": str(path), "bytes": size, "sha256": digest}
