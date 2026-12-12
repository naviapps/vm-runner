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
sizes = {}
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
        sizes[path.relative_to(root).as_posix()] = info.st_size
if not sizes:
    print("null")
    sys.exit()
def content_digest(name, expected_size, destination=None):
    path = root / name
    info = checked(path)
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError("Artifact is not a regular file")
    digest = hashlib.sha256()
    remaining = expected_size
    with path.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise RuntimeError(f"Guest artifact was replaced during collection: {name!r}")
        while remaining and (chunk := stream.read(min(chunk_size, remaining))):
            remaining -= len(chunk)
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
        if remaining or stream.read(1):
            raise RuntimeError(f"Guest artifact size changed during collection: {name!r}")
    return digest.digest()
files = {name: content_digest(name, size) for name, size in sorted(sizes.items())}
fingerprint = hashlib.sha256(str(root).encode())
for name, digest in files.items():
    fingerprint.update(name.encode() + b"\0" + digest)
marker = b"navi-ci-artifacts-v1:" + fingerprint.hexdigest().encode()
owner = output.with_suffix(output.suffix + ".owner")
if output.exists() and not owner.exists():
    raise RuntimeError("Refusing an unowned artifact destination")
try:
    with owner.open("xb") as stream:
        stream.write(marker)
except FileExistsError:
    checked(owner)
    with owner.open("rb") as stream:
        previous = stream.read(len(marker) + 1)
    if previous != marker:
        if marker.startswith(previous):
            print(json.dumps({"pending": True}))
            sys.exit()
        raise RuntimeError("Artifact cache source or ownership changed")
try:
    archive_stream = output.open("x+b")
    fresh = True
except FileExistsError:
    checked(output)
    archive_stream = output.open("rb")
    fresh = False
with archive_stream as stream:
    if fresh:
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.comment = marker
            for name, digest in files.items():
                info = zipfile.ZipInfo.from_file(root / name, name, strict_timestamps=False)
                info.compress_type = archive.compression
                with archive.open(info, "w") as destination:
                    if content_digest(name, sizes[name], destination) != digest:
                        raise RuntimeError(f"Guest artifact content changed during collection: {name!r}")
                if stream.tell() > limit:
                    raise RuntimeError("Guest artifact exceeds size limit")
    info = os.fstat(stream.fileno())
    if not os.path.samestat(info, checked(output)):
        raise RuntimeError("Guest artifact archive was replaced during collection")
    size = info.st_size
    if size > limit:
        raise RuntimeError("Guest artifact exceeds size limit")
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
        if cached.comment != marker or sorted(cached.namelist()) != list(files):
            raise RuntimeError("Artifact cache manifest changed")
        # Fresh entries were verified while writing. Recovered entries still need a full read.
        if not fresh:
            for name, digest in files.items():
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
