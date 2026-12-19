"""Locate and verify the matching Rust host companion."""

import hashlib
import os
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

_ARCHIVE_PROTOCOL = b"52"
_ARCHIVE_TOOL_HINT = "Install the matching host vm-runner-receipt or set VM_RUNNER_RECEIPT_BIN"


def _archive_tool_digest(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected an ordinary VM Runner archive executable")
        return hashlib.file_digest(stream, "sha256").hexdigest()


@dataclass(frozen=True)
class _ArchiveTool:
    path: Path
    sha256: str

    def verify(self):
        if _archive_tool_digest(self.path) != self.sha256:
            raise ValueError("VM Runner archive executable changed after preflight")

    def require_success(self, returncode, stderr, *, failure):
        self.verify()
        if returncode:
            diagnostic = stderr.decode(errors="replace").strip().removeprefix("vm-runner-receipt: ")
            raise ValueError(diagnostic or failure)

    def run(self, arguments, *, failure, stdout=subprocess.PIPE, **options):
        self.verify()
        result = subprocess.run(
            [self.path, *arguments], stdout=stdout, stderr=subprocess.PIPE, check=False, **options
        )
        self.require_success(result.returncode, result.stderr, failure=failure)
        return result


def _archive_tool_candidate():
    path = Path(
        os.environ.get("VM_RUNNER_RECEIPT_BIN", Path(sys.executable).with_name("vm-runner-receipt"))
    )
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(_ARCHIVE_TOOL_HINT)
    path = path.resolve(strict=True)
    return _ArchiveTool(path, _archive_tool_digest(path))


def _archive_tool(*, timeout=5, protocol_cache=None):
    helper = _archive_tool_candidate()
    if protocol_cache is not None and helper in protocol_cache and os.access(helper.path, os.X_OK):
        return helper
    result = subprocess.run(
        [helper.path, "--tart-extractor-protocol"],
        capture_output=True,
        timeout=min(timeout, 5),
        check=False,
    )
    if result.returncode or result.stdout.strip() != _ARCHIVE_PROTOCOL:
        raise ValueError(f"{_ARCHIVE_TOOL_HINT}: incompatible archive protocol")
    helper.verify()
    if protocol_cache is not None:
        protocol_cache.add(helper)
    return helper
