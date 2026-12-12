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
    if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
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
files = {}
for name, expected_size in sizes.items():
    digest = hashlib.sha256()
    remaining = expected_size + 1
    with (root / name).open("rb") as stream:
        while remaining and (chunk := stream.read(min(chunk_size, remaining))):
            remaining -= len(chunk)
            digest.update(chunk)
    if remaining != 1:
        raise RuntimeError(f"Guest artifact size changed during collection: {name!r}")
    files[name] = digest.digest()
fingerprint = hashlib.sha256(str(root).encode())
for name, digest in sorted(files.items()):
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
    archive = zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED, strict_timestamps=False)
except FileExistsError:
    archive = None
if archive is not None:
    with archive:
        archive.comment = marker
        for name in sorted(files):
            archive.write(root / name, name)
            if archive.fp.tell() > limit:
                raise RuntimeError("Guest artifact exceeds size limit")
checked(output)
size = output.stat().st_size
if size > limit:
    raise RuntimeError("Guest artifact exceeds size limit")
with output.open("rb") as stream:
    prefix = stream.read(4)
if prefix and not b"PK\x03\x04".startswith(prefix):
    raise RuntimeError("Artifact destination is not an owned ZIP")
try:
    cached = zipfile.ZipFile(output)
except zipfile.BadZipFile:
    print(json.dumps({"pending": True}))
    sys.exit()
with cached:
    if cached.comment != marker or sorted(cached.namelist()) != sorted(files):
        raise RuntimeError("Artifact cache manifest changed")
    for name, digest in files.items():
        with cached.open(name) as stream:
            if hashlib.file_digest(stream, "sha256").digest() != digest:
                raise RuntimeError("Artifact cache content changed")
with output.open("rb") as stream:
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
