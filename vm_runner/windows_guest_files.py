"""Validate private Windows guest paths and bounded records."""

import json
import stat
from pathlib import Path

LEASE_RECORD = "lease.json"
MAXIMUM_RECORD_BYTES = 16384


def ordinary(metadata, *, directory=False):
    if getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    if directory:
        return stat.S_ISDIR(metadata.st_mode)
    return stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1


def plain_metadata(path, *, directory=False):
    for parent in reversed(path.parents):
        if not ordinary(parent.lstat(), directory=True):
            raise ValueError("Unsafe Windows guest parent")
    metadata = path.lstat()
    if not ordinary(metadata, directory=directory):
        raise ValueError("Unsafe Windows guest path")
    return metadata


def read_json(path):
    if plain_metadata(path).st_size > MAXIMUM_RECORD_BYTES:
        raise ValueError("Windows guest record exceeds limit")
    with path.open("rb") as stream:
        data = stream.read(MAXIMUM_RECORD_BYTES + 1)
    if len(data) > MAXIMUM_RECORD_BYTES:
        raise ValueError("Windows guest record exceeds limit")
    return json.loads(data.decode("utf-8"))


def require_leases(lease, *directories, message):
    expected = {"lease": lease}
    for directory in directories:
        if read_json(directory / LEASE_RECORD) != expected:
            raise ValueError(message)


def source_owned(spec):
    """Inspect both initialized upload directories without changing their state."""
    require_leases(
        spec["lease"],
        Path(spec["work"]),
        Path(spec["workspace"]),
        message="Source directory ownership changed",
    )
