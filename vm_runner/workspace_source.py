"""Shared POSIX source paths, selection metadata and transfer checks."""

import hashlib
import json
import os
import re
import stat
from pathlib import Path, PurePosixPath

SOURCE_FILES_NAME = ".vm-runner-source-files.json"
MAXIMUM_SOURCE_FILES_BYTES = 16 * 1024 * 1024
TRANSFER_BYTES = 1024 * 1024


def copy_with_digest(
    source,
    output,
    *,
    maximum_bytes=None,
    overflow_message="Source archive exceeds size limit",
    overflow_error=ValueError,
):
    """Hash a bounded stream or chunks, optionally writing them."""
    read = getattr(source, "read", None)
    if read is None:
        # An empty yielded chunk does not mean the transfer has finished.
        chunks = filter(None, source)
        read = lambda _: next(chunks, b"")
    checksum, size = hashlib.sha256(), 0
    while True:
        read_size = TRANSFER_BYTES
        if maximum_bytes is not None:
            read_size = min(read_size, maximum_bytes - size + 1)
        chunk = read(read_size)
        if not chunk:
            break
        size += len(chunk)
        if maximum_bytes is not None and size > maximum_bytes:
            raise overflow_error(overflow_message)
        if output is not None and output.write(chunk) != len(chunk):
            raise OSError("Incomplete write while staging transfer")
        checksum.update(chunk)
    return size, checksum.hexdigest()


def _safe_name(name):
    path = PurePosixPath(name)
    if (
        not name
        or path.is_absolute()
        or path.as_posix() != name
        or ".." in path.parts
        or "\\" in name
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        raise ValueError("Unsafe source path")
    for part in path.parts:
        lower = part.casefold()
        if (
            lower
            in {
                ".git",
                ".jj",
                ".hg",
                ".svn",
                ".ssh",
                ".aws",
                ".gnupg",
                ".azure",
                ".kube",
                ".netrc",
                ".npmrc",
                ".pypirc",
                ".git-credentials",
                ".gitconfig",
                "release.env",
                "sparkle_private_key",
            }
            or lower == ".env"
            or lower.startswith(".env.")
            or re.fullmatch(
                r"(?:credentials?|secrets?|tokens?)(?:\.(?:json|toml|ya?ml|ini|txt|env))?", lower
            )
            or re.fullmatch(r"id_(?:rsa|dsa|ecdsa|ed25519)(?:\..*)?", lower)
            or lower.endswith(
                (".pem", ".key", ".p8", ".p12", ".pfx", ".keystore", ".local.xcconfig")
            )
        ):
            raise ValueError("Secret or repository metadata filename is not exportable")
    if path.parts[0].casefold() in {"lease.json", ".source-upload.json", SOURCE_FILES_NAME}:
        raise ValueError("Source collides with a workspace ownership record")
    return path


def _identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _load_unique_json(data, *, duplicate_message):
    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError(duplicate_message)
        return fields

    return json.loads(data, object_pairs_hook=unique_fields)


def read_source_selection(root, root_fd, digest):
    """Read the exact selection named by the environment at the workspace root."""
    selection = Path(os.environ.get("VM_RUNNER_SOURCE_FILES", ""))
    if (
        not selection.is_absolute()
        or selection.name != SOURCE_FILES_NAME
        or selection.parent.resolve(strict=True) != root
    ):
        raise ValueError("Source selection must be at the guest workspace root")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(SOURCE_FILES_NAME, flags, dir_fd=root_fd), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("Source selection must be an ordinary file")
        data = stream.read(MAXIMUM_SOURCE_FILES_BYTES + 1)
        after = os.fstat(stream.fileno())
    current = os.stat(SOURCE_FILES_NAME, dir_fd=root_fd, follow_symlinks=False)
    if (
        len(data) > MAXIMUM_SOURCE_FILES_BYTES
        or len(data) != before.st_size
        or _identity(before) != _identity(after)
        or _identity(after) != _identity(current)
        or hashlib.sha256(data).hexdigest() != digest
    ):
        raise ValueError("Source selection SHA-256 or file identity differs")
    selection = _load_unique_json(
        data.decode("utf-8"), duplicate_message="Duplicate key in source selection"
    )
    if (
        not isinstance(selection, dict)
        or selection.keys() != {"version", "files"}
        or type(selection["version"]) is not int
        or selection["version"] != 1
        or not isinstance(selection["files"], list)
        or len(selection["files"]) > 100000
        or not all(isinstance(name, str) for name in selection["files"])
    ):
        raise ValueError("Invalid source selection manifest")
    names = selection["files"]
    if names != sorted(set(names)):
        raise ValueError("Source selection names must be sorted and unique")
    return names
