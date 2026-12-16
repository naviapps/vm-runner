"""Bounded opaque guest artifacts. Never extract or execute their contents on the host."""

import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .archive_paths import MAXIMUM_BYTES as MAXIMUM_BYTES
from .workspace_source import TRANSFER_BYTES as TRANSFER_BYTES
from .workspace_source import copy_with_digest as copy_with_digest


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


def store_chunks(path, chunks, *, size, digest, before_publish=None):
    """Keep a bounded, opaque transfer private until its full digest is verified."""
    if type(size) is not int or not 0 < size <= MAXIMUM_BYTES:
        raise RuntimeError("Guest artifact exceeds size limit")
    path = Path(path)
    mismatch = "Guest artifact size or checksum differs"
    with staged_output(
        path,
        prefix=".artifact-",
        conflict=RuntimeError("Refusing to replace an existing artifact"),
    ) as staged:
        with synced_artifact_output(staged) as output:
            received, actual_digest = copy_with_digest(
                chunks,
                output,
                maximum_bytes=size,
                overflow_message=mismatch,
                overflow_error=RuntimeError,
            )
            if received != size or actual_digest != digest:
                raise RuntimeError(mismatch)
        if before_publish is not None:
            before_publish()
    return {"path": str(path), "bytes": received, "sha256": digest}
