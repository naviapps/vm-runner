"""Shared POSIX source paths and transfer checks."""

SOURCE_FILES_NAME = ".vm-runner-source-files.json"
TRANSFER_BYTES = 1024 * 1024


def copy_stream(source, output):
    """Copy a download into the descriptor held for native verification."""
    while chunk := source.read(TRANSFER_BYTES):
        if output.write(chunk) != len(chunk):
            raise OSError("Incomplete write while staging transfer")


def _identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )
