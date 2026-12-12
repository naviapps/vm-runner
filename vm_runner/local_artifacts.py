"""Validate local artifact paths and check retained bytes without rewriting them."""

import hashlib
import os
import re
import stat
import struct
import sys
import tarfile
import unicodedata
import zipfile
import zlib
from pathlib import PurePosixPath

from .artifacts import MAXIMUM_BYTES
from .providers import WINDOWS_PROVIDERS
from .windows_local_guest import source_members

CHUNK_BYTES = 1024 * 1024
FILE_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_BINARY", 0)
)


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class _DigestReader:
    def __init__(self, descriptor, size, label):
        self.descriptor = descriptor
        self.remaining = size
        self.label = label
        self.digest = hashlib.sha256()

    def read(self, size):
        if not self.remaining or not size:
            return b""
        chunk = os.read(self.descriptor, min(size, self.remaining))
        if not chunk:
            raise ValueError(f"{self.label} changed while reading")
        self.remaining -= len(chunk)
        self.digest.update(chunk)
        return chunk

    def finish(self):
        while self.read(CHUNK_BYTES):
            pass
        if os.read(self.descriptor, 1):
            raise ValueError(f"{self.label} changed while reading")
        return self.digest.hexdigest()


def _parts(name):
    path = PurePosixPath(name)
    if (
        path.is_absolute()
        or not path.parts
        or ".." in path.parts
        or "\\" in name
        or "\0" in name
        or path.as_posix() != name
    ):
        raise ValueError("Artifact members require exact relative POSIX paths")
    return path.parts


def _require_unambiguous_member_name(parts, aliases, *, label):
    """Record a member and its directory prefixes under the same spelling policy."""
    for part in parts:
        folded = unicodedata.normalize("NFD", unicodedata.normalize("NFD", part).casefold())
        spelling, aliases = aliases.setdefault(folded, (part, {}))
        if spelling != part:
            raise ValueError(f"{label} has ambiguous member names")


def tart_artifact_members(archive, *, root=None):
    """Validate Tart TAR structure during both collection and retained verification."""
    label = "Retained Tart archive" if root is None else "Guest artifact archive"
    paths, aliases = {}, {}
    for member in archive:
        parts = _parts(member.name)
        directory = member.isdir()
        if not (directory or member.isfile() and not member.issparse()):
            raise ValueError(
                "Tart artifact members require ordinary non-sparse files or directories"
            )
        if root is None:
            root = parts[0]
        # None marks an implied directory whose explicit entry may arrive later.
        if parts[0] != root or paths.get(parts) is not None:
            raise ValueError(f"{label} has an unsafe or duplicate member")
        if not directory and len(parts) == 1:
            raise ValueError(f"{label} root must be a directory")
        _require_unambiguous_member_name(parts, aliases, label=label)
        if not directory and parts in paths:
            raise ValueError(f"{label} has a file as a parent")
        for length in range(1, len(parts)):
            prefix = parts[:length]
            if paths.setdefault(prefix, None) is False:
                raise ValueError(f"{label} has a file as a parent")
        paths[parts] = directory
        yield member, parts


def _member_digests(reader, requested):
    found = {}
    options = {"stream": True} if sys.version_info >= (3, 13) else {}
    try:
        with tarfile.open(fileobj=reader, mode="r|", **options) as archive:
            for member, parts in tart_artifact_members(archive):
                if parts in requested:
                    if member.isdir():
                        raise ValueError("Expected a regular Tart artifact member")
                    with archive.extractfile(member) as stream:
                        digest = hashlib.file_digest(stream, "sha256").hexdigest()
                    found[parts] = (member.size, digest)
    except tarfile.TarError:
        raise ValueError("Invalid retained Tart artifact TAR") from None
    if found.keys() != requested:
        raise ValueError("Requested artifact member is missing from the retained TAR")
    return found


def _zip_member_digests(descriptor, requested):
    os.lseek(descriptor, 0, os.SEEK_SET)
    aliases, found = {}, {}
    try:
        with (
            os.fdopen(descriptor, "rb", closefd=False) as stream,
            zipfile.ZipFile(stream) as archive,
        ):
            for member in source_members(archive, limit=MAXIMUM_BYTES):
                if member.filename != member.orig_filename:
                    raise ValueError("Windows artifact members require exact relative POSIX paths")
                name = member.filename.removesuffix("/") if member.is_dir() else member.filename
                parts = _parts(name)
                _require_unambiguous_member_name(parts, aliases, label="Retained Windows archive")
                if parts in requested:
                    if member.is_dir():
                        raise ValueError("Expected a regular Windows artifact member")
                    if member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                        raise ValueError("Unsupported retained Windows artifact compression")
                    with archive.open(member) as content:
                        digest = hashlib.file_digest(content, "sha256").hexdigest()
                    found[parts] = (member.file_size, digest)
    except (zipfile.BadZipFile, UnicodeDecodeError, RuntimeError, struct.error, zlib.error):
        raise ValueError("Invalid retained Windows artifact ZIP") from None
    if found.keys() != requested:
        raise ValueError("Requested artifact member is missing from the retained ZIP")
    return found


def _check_extracted(directory, parts, size, digest, *, archive_type):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(directory, flags)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        descriptor = os.open(parts[-1], FILE_FLAGS, dir_fd=parent)
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode) or before.st_size != size:
                raise ValueError(
                    "Extracted artifact member is not an ordinary file of the recorded size"
                )
            actual = _DigestReader(descriptor, size, "Extracted artifact member").finish()
            if _identity(os.fstat(descriptor)) != _identity(before) or _identity(
                os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            ) != _identity(before):
                raise ValueError("Extracted artifact member changed while reading")
            if actual != digest:
                raise ValueError(
                    f"Extracted artifact member SHA-256 differs from the retained {archive_type}"
                )
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


def verify_artifact_archive(directory, record, *, members=()):
    artifact = record.get("artifactArchive")
    if not isinstance(artifact, dict):
        raise ValueError("No retained artifact archive is recorded")
    backend = record.get("backend")
    windows = isinstance(backend, str) and backend in WINDOWS_PROVIDERS
    filename = "artifacts.zip" if windows else "guest-results.tar" if backend == "tart" else None
    size, expected = artifact.get("bytes"), artifact.get("sha256")
    if (
        filename is None
        or artifact.get("file") != filename
        or type(size) is not int
        or size <= 0
        or windows
        and size > MAXIMUM_BYTES
        or not isinstance(expected, str)
        or not re.fullmatch(r"[a-f0-9]{64}", expected)
    ):
        raise ValueError("Invalid retained artifact archive metadata")
    members = tuple(members)
    requested = [_parts(name) for name in members]
    if requested:
        if os.open not in os.supports_dir_fd or not (
            hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
        ):
            raise ValueError("Artifact member verification requires no-follow directory reads")
        if (
            len(set(requested)) != len(requested)
            or backend == "tart"
            and any(len(parts) < 2 for parts in requested)
        ):
            raise ValueError("Select distinct artifact files beneath the archive root")
    path = directory / filename
    if path.is_symlink():
        raise ValueError("Expected an ordinary retained artifact archive")
    descriptor = os.open(path, FILE_FLAGS)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Expected an ordinary retained artifact archive")
        if before.st_size != size:
            raise ValueError("Retained artifact archive size differs from the receipt")
        reader = _DigestReader(descriptor, size, "Retained artifact archive")
        found = _member_digests(reader, set(requested)) if backend == "tart" and requested else {}
        # Tar iteration stops at the end marker; the raw archive digest also covers its padding.
        if reader.finish() != expected:
            raise ValueError("Retained artifact archive SHA-256 differs from the receipt")
        if windows and requested:
            found = _zip_member_digests(descriptor, set(requested))
        verified = []
        for name, parts in zip(members, requested):
            length, digest = found[parts]
            try:
                _check_extracted(
                    directory,
                    parts,
                    length,
                    digest,
                    archive_type="TAR" if backend == "tart" else "ZIP",
                )
            except OSError as error:
                raise ValueError(
                    f"Cannot read extracted artifact member {name}: {error.strerror}"
                ) from None
            verified.append({"file": name, "bytes": length, "sha256": digest})
        if _identity(os.fstat(descriptor)) != _identity(before) or _identity(
            path.lstat()
        ) != _identity(before):
            raise ValueError("Retained artifact archive changed while reading")
    finally:
        os.close(descriptor)
    return {"file": filename, "bytes": size, "sha256": expected}, verified
