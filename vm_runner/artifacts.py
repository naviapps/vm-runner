"""Bounded opaque guest artifacts. Never extract or execute their contents on the host."""

import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .archive_paths import MAXIMUM_BYTES as MAXIMUM_BYTES
from .workspace_source import TRANSFER_BYTES as TRANSFER_BYTES
from .workspace_source import copy_with_digest as copy_with_digest

# Runs with the provisioned guest Python, without importing host modules or
# executing artifact contents. Extended paths avoid Windows PowerShell 5 limits.
WINDOWS_ARCHIVE = r"""
import hashlib, json, os, stat, sys, tempfile, zipfile
from pathlib import Path

root, output = (os.path.abspath(value) for value in sys.argv[1:3])
if os.name == "nt":
    root, output = ("\\\\?\\" + value for value in (root, output))
root, output = Path(root), Path(output)
limit = int(sys.argv[3])
chunk_size = 1024 * 1024
def checked(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise RuntimeError("Artifact links are not supported")
    return info

try:
    root_info = checked(root)
except FileNotFoundError:
    print("null")
    sys.exit()
if not stat.S_ISDIR(root_info.st_mode):
    raise RuntimeError("Artifact root is not a directory")
files = {}
total = 0
def fail(error):
    raise error
for directory, folders, names in os.walk(root, onerror=fail, followlinks=False):
    for name in sorted(folders):
        checked(Path(directory) / name)
    for name in sorted(names):
        path = Path(directory) / name
        info = checked(path)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("Artifact is not a regular file")
        total += info.st_size
        if total > limit:
            raise RuntimeError(
                f"Guest artifact inputs: {total} bytes exceed the {limit}-byte limit "
                f"while counting {path.relative_to(root).as_posix()!r}; "
                "retain deliverables and diagnostics only"
            )
        files[path.relative_to(root).as_posix()] = info
if not files:
    print("null")
    sys.exit()
files = dict(sorted(files.items()))

def identity(info):
    return (
        info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_size,
        info.st_mtime_ns, getattr(info, "st_birthtime_ns", None),
    )

def verify_source(name, observed, expected, *, same_interface=True):
    # Windows can report different permission bits and ctime for a path and its fd.
    if identity(observed) != identity(expected) or same_interface and (
        observed.st_mode != expected.st_mode or observed.st_ctime_ns != expected.st_ctime_ns
    ):
        raise RuntimeError(f"Guest artifact content changed during collection: {name!r}")

def copy_source(name, destination):
    path = root / name
    expected = files[name]
    verify_source(name, checked(path), expected)
    remaining = expected.st_size
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        verify_source(name, opened, expected, same_interface=False)
        while remaining and (chunk := stream.read(min(chunk_size, remaining))):
            remaining -= len(chunk)
            destination.write(chunk)
        if remaining or stream.read(1):
            raise RuntimeError(f"Guest artifact size changed during collection: {name!r}")
        verify_source(name, os.fstat(stream.fileno()), opened)
    verify_source(name, checked(path), expected)

class ArchiveWriter:
    # With no seek method, ZipFile emits final headers and data descriptors in order.
    def __init__(self, stream):
        self.stream = stream
        self.size = 0
        self.digest = hashlib.sha256()

    def tell(self):
        return self.size

    def write(self, data):
        if self.size + len(data) > limit:
            raise RuntimeError("Guest artifact exceeds size limit")
        count = self.stream.write(data)
        if count != len(data):
            raise OSError("Incomplete write while collecting guest artifacts")
        self.size += count
        self.digest.update(data)
        return count

    def flush(self):
        self.stream.flush()

def accept_cached_archive(result):
    info = checked(output)
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError("Artifact cache is not a regular file")
    mismatch = "Artifact cache bytes or ownership changed"
    if info.st_size != result["bytes"]:
        raise RuntimeError(mismatch)
    with output.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        verify_source(str(output), opened, info, same_interface=False)
        digest = hashlib.sha256()
        remaining = info.st_size
        while remaining and (chunk := stream.read(min(chunk_size, remaining))):
            remaining -= len(chunk)
            digest.update(chunk)
        if remaining or stream.read(1) or digest.hexdigest() != result["sha256"]:
            raise RuntimeError(mismatch)
        verify_source(str(output), os.fstat(stream.fileno()), opened)
    verify_source(str(output), checked(output), info)

def publish_archive():
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".artifact-") as directory:
        staged = Path(directory) / "pending"
        with staged.open("xb") as stream:
            writer = ArchiveWriter(stream)
            with zipfile.ZipFile(writer, "w", zipfile.ZIP_DEFLATED) as archive:
                for name in files:
                    entry = zipfile.ZipInfo.from_file(root / name, name, strict_timestamps=False)
                    entry.compress_type = archive.compression
                    with archive.open(entry, "w") as destination:
                        copy_source(name, destination)
                scope = hashlib.sha256((str(root) + "\0" + str(output)).encode()).hexdigest()
                archive.comment = b"vm-runner-artifacts-v1:" + scope.encode()
            for name, expected in files.items():
                verify_source(name, checked(root / name), expected)
            if os.fstat(stream.fileno()).st_size != writer.size:
                raise RuntimeError("Guest artifact archive size changed during collection")
        result = {"sha256": writer.digest.hexdigest(), "bytes": writer.size}
        # Both a lost response and overlapping retries use the same comparison
        # of the complete ZIP bytes. An existing destination is never replaced.
        try:
            os.link(staged, output, follow_symlinks=False)
        except FileExistsError:
            accept_cached_archive(result)
        return result

print(json.dumps(publish_archive()))
"""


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
