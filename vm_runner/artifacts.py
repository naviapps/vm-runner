"""Bounded opaque guest artifacts. Never extract or execute their contents on the host."""

import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .workspace_source import TRANSFER_BYTES as TRANSFER_BYTES
from .workspace_source import copy_with_digest as copy_with_digest

MAXIMUM_BYTES = 64 * 1024 * 1024


# Runs with the provisioned guest Python, without importing host modules or
# executing artifact contents. Extended paths avoid Windows PowerShell 5 limits.
WINDOWS_ARCHIVE = r"""
import hashlib, json, os, stat, sys, zipfile
from pathlib import Path

root, output = (os.path.abspath(value) for value in sys.argv[1:3])
if os.name == "nt":
    root, output = ("\\\\?\\" + value for value in (root, output))
root, output = Path(root), Path(output)
limit = int(sys.argv[3])
chunk_size = 1024 * 1024
if not root.exists():
    print("null")
    sys.exit()
def checked(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise RuntimeError("Artifact links are not supported")
    return info
checked(root)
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

def content_digest(name, destination=None):
    path = root / name
    expected = files[name]
    verify_source(name, checked(path), expected)
    digest = hashlib.sha256()
    remaining = expected.st_size
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        verify_source(name, opened, expected, same_interface=False)
        while remaining and (chunk := stream.read(min(chunk_size, remaining))):
            remaining -= len(chunk)
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
        if remaining or stream.read(1):
            raise RuntimeError(f"Guest artifact size changed during collection: {name!r}")
        verify_source(name, os.fstat(stream.fileno()), opened)
    verify_source(name, checked(path), expected)
    return digest.digest()

content_prefix = b"navi-ci-artifacts-v1:"
root_digest = hashlib.sha256(str(root).encode())
reservation = b"navi-ci-artifacts-owner-v2:" + root_digest.hexdigest().encode()

def content_marker(digests):
    fingerprint = root_digest.copy()
    for name, digest in digests.items():
        fingerprint.update(name.encode() + b"\0" + digest)
    return content_prefix + fingerprint.hexdigest().encode()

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

owner = output.with_suffix(output.suffix + ".owner")
if output.exists() and not owner.exists():
    raise RuntimeError("Refusing an unowned artifact destination")
legacy_marker = None
digests = None
try:
    with owner.open("xb") as stream:
        stream.write(reservation)
except FileExistsError:
    checked(owner)
    with owner.open("rb") as stream:
        previous = stream.read(len(reservation) + 1)
    if previous != reservation:
        if reservation.startswith(previous) or content_prefix.startswith(previous):
            print(json.dumps({"pending": True}))
            sys.exit()
        if not previous.startswith(content_prefix):
            raise RuntimeError("Artifact cache source or ownership changed")
        # Older workers stored the final content marker in the owner file.
        digests = {name: content_digest(name) for name in files}
        legacy_marker = content_marker(digests)
        if previous != legacy_marker:
            if legacy_marker.startswith(previous):
                print(json.dumps({"pending": True}))
                sys.exit()
            raise RuntimeError("Artifact cache source or ownership changed")

try:
    archive_stream = output.open("xb")
    fresh = True
except FileExistsError:
    checked(output)
    archive_stream = output.open("rb")
    fresh = False
with archive_stream as stream:
    if fresh:
        writer = ArchiveWriter(stream)
        written = {}
        with zipfile.ZipFile(writer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in files:
                info = zipfile.ZipInfo.from_file(root / name, name, strict_timestamps=False)
                info.compress_type = archive.compression
                with archive.open(info, "w") as destination:
                    written[name] = content_digest(name, destination)
            for name, expected in files.items():
                verify_source(name, checked(root / name), expected)
            marker = content_marker(written)
            if legacy_marker is not None and marker != legacy_marker:
                raise RuntimeError("Artifact cache source or ownership changed")
            archive.comment = marker
    info = os.fstat(stream.fileno())
    if not os.path.samestat(info, checked(output)):
        raise RuntimeError("Guest artifact archive was replaced during collection")
    size = info.st_size
    if size > limit:
        raise RuntimeError("Guest artifact exceeds size limit")
    if fresh:
        if size != writer.size:
            raise RuntimeError("Guest artifact archive size changed during collection")
        digest = writer.digest.hexdigest()
    else:
        stream.seek(0)
        prefix = stream.read(4)
        if prefix and not b"PK\x03\x04".startswith(prefix):
            raise RuntimeError("Artifact destination is not an owned ZIP")
        try:
            cached = zipfile.ZipFile(stream)
        except zipfile.BadZipFile:
            print(json.dumps({"pending": True}))
            sys.exit()
        with cached:
            if sorted(cached.namelist()) != list(files):
                raise RuntimeError("Artifact cache manifest changed")
            if digests is None:
                digests = {name: content_digest(name) for name in files}
                if cached.comment != content_marker(digests):
                    raise RuntimeError("Artifact cache source or ownership changed")
            elif cached.comment != legacy_marker:
                raise RuntimeError("Artifact cache manifest changed")
            for name, digest in digests.items():
                with cached.open(name) as member:
                    if hashlib.file_digest(member, "sha256").digest() != digest:
                        raise RuntimeError("Artifact cache content changed")
        stream.seek(0)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
print(json.dumps({"sha256": digest, "bytes": size}))
"""


@contextmanager
def staged_output(path, *, prefix, conflict=None):
    """Publish a verified file from private same-filesystem staging without replacing data."""
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=prefix) as directory:
        staged = Path(directory) / "pending"
        yield staged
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
