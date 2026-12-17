"""Shared POSIX source paths and transfer checks."""

import hashlib
import re
from pathlib import PurePosixPath

SOURCE_FILES_NAME = ".vm-runner-source-files.json"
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
