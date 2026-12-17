"""Guest-only local transport operations; no product manifests or acceptance logic."""

import base64
import json
import subprocess
import sys
from pathlib import Path

if __package__:
    from .windows_guest_files import (
        LEASE_RECORD,
        command_environment,
        ordinary,
        plain_metadata,
        require_leases,
        source_owned,
    )


def initialize(spec):
    work, source = Path(spec["work"]), Path(spec["workspace"])
    # Baseline inspection permits absent configured roots. Create only those
    # parents inside the lease, without following links or creating ancestors.
    for root in (work.parent, source.parent):
        for ancestor in (*reversed(root.parents), root):
            try:
                metadata = ancestor.lstat()
            except FileNotFoundError:
                if ancestor != root:
                    raise
                continue
            if not ordinary(metadata, directory=True):
                raise ValueError("Local job root must not traverse links or reparse points")
    for root in (work.parent, source.parent):
        root.mkdir(mode=0o700, exist_ok=True)
    work.mkdir(mode=0o700)
    source.mkdir(mode=0o700)
    marker = json.dumps({"lease": spec["lease"]}).encode()
    for root in (work, source):
        with (root / LEASE_RECORD).open("xb") as stream:
            stream.write(marker)
    (work / "artifacts").mkdir(mode=0o700)
    (work / "chunks").mkdir(mode=0o700)
    with (work / "payload.zip").open("xb"):
        pass


def confirm_initialized(spec):
    """Read-only acknowledgment recovery; never complete or repair partial work."""
    work, source = Path(spec["work"]), Path(spec["workspace"])
    absent = 0
    for root in (work, source):
        try:
            root.lstat()
        except FileNotFoundError:
            absent += 1
    if absent == 2:
        # No per-job creation occurred. A fresh atomic initialize is safe;
        # partial trees and foreign leases still fail the checks below.
        return 75

    require_leases(spec["lease"], work, source, message="Initialization lease changed")
    if {p.name for p in source.iterdir()} != {LEASE_RECORD} or {p.name for p in work.iterdir()} != {
        LEASE_RECORD,
        "artifacts",
        "chunks",
        "payload.zip",
    }:
        raise ValueError("Initialization is incomplete or contains unexpected data")
    for name in ("artifacts", "chunks"):
        plain_metadata(work / name, directory=True)
        if any((work / name).iterdir()):
            raise ValueError("Initialization is no longer empty")
    if plain_metadata(work / "payload.zip").st_size != 0:
        raise ValueError("Initialization archive is no longer empty")


def source_upload(spec):
    action = spec["action"]
    arguments = [
        spec["helper"],
        "--windows-source-upload-v1",
        action,
        spec["work"],
        spec["lease"],
        spec["sha256"],
    ]
    if action == "chunk":
        arguments.append(str(spec["offset"]))
        data = base64.b64decode(spec["data"], validate=True)
    else:
        arguments.extend((str(spec["bytes"]), spec["workspace"]))
        data = None
    return subprocess.run(arguments, input=data, check=False).returncode


def execute(spec):
    environment = command_environment(spec["environment"], spec["path"])
    options = {"cwd": spec["cwd"], "env": environment, "timeout": spec["timeout"], "check": False}
    if spec.get("input") is not None:
        options["input"] = base64.b64decode(spec["input"], validate=True)
    return subprocess.run(spec["argv"], **options).returncode


def main():
    spec = json.load(sys.stdin)
    action = spec["action"]
    if action == "source-owned":
        try:
            source_owned(spec)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            print("Source directory ownership changed", file=sys.stderr)
            return 1
        return 0
    operation = {
        "initialize": initialize,
        "initialized": confirm_initialized,
        "chunk": source_upload,
        "extract": source_upload,
        "extracted": source_upload,
        "execute": execute,
    }[action]
    return operation(spec) or 0


if __name__ == "__main__":
    sys.exit(main())
