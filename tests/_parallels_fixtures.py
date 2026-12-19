"""Example responses from the Parallels host and Windows guest."""

import hashlib
import json
import struct
import subprocess
import sys
import zipfile
from pathlib import Path


def prlctl_fixture(directory, details):
    """Local executable that records only fixture inputs for native host RPC tests."""
    directory = Path(directory)
    configuration = directory / "prlctl-config.json"
    invocation = directory / "prlctl-invocations.jsonl"
    payload = directory / "prlctl-input.bin"
    program = directory / "prlctl"
    configuration.write_text(json.dumps({"details": details}))
    program.write_text(
        f"#!{sys.executable}\n"
        "import json, sys, time\n"
        "from pathlib import Path\n"
        f"configuration = json.loads(Path({str(configuration)!r}).read_text())\n"
        f"with Path({str(invocation)!r}).open('a') as journal:\n"
        "    journal.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "if sys.argv[1] == 'list':\n"
        "    time.sleep(configuration.get('list_delay', 0))\n"
        "    print(json.dumps([configuration['details']]))\n"
        "elif sys.argv[1] == 'exec':\n"
        f"    Path({str(payload)!r}).write_bytes(sys.stdin.buffer.read())\n"
        "    print(configuration.get('stdout', ''), end='', flush=True)\n"
        "    print(configuration.get('stderr', ''), end='', file=sys.stderr, flush=True)\n"
        "    time.sleep(configuration.get('exec_delay', 0))\n"
        "    sys.exit(configuration.get('exit', 0))\n"
        "else:\n"
        "    sys.exit(1)\n"
    )
    program.chmod(0o700)
    return program, configuration, invocation, payload


def windows_source_helper_fixture(path, *, machine=0xAA64, flags=0x0002):
    """Write a synthetic console executable header for host preflight tests."""
    pe_offset, optional_size = 64, 112
    program = bytearray(pe_offset + 24 + optional_size + 40)
    program[:2] = b"MZ"
    struct.pack_into("<I", program, 60, pe_offset)
    struct.pack_into("<4sHH12xHH", program, pe_offset, b"PE\0\0", machine, 1, optional_size, flags)
    struct.pack_into("<H", program, pe_offset + 24, 0x20B)
    struct.pack_into("<H", program, pe_offset + 24 + 68, 3)
    path.write_bytes(program)
    return {
        "windows_source_helper": str(path),
        "windows_source_helper_sha256": hashlib.sha256(program).hexdigest(),
    }


def complete_source_upload_fixture(spec):
    """Stand in for native materialization of the ZIPs made by these tests."""
    archive = Path(spec["work"]) / "payload.zip"
    workspace = Path(spec["workspace"])
    data = archive.read_bytes()
    if len(data) != spec["bytes"] or hashlib.sha256(data).hexdigest() != spec["sha256"]:
        raise subprocess.CalledProcessError(1, ["native source upload"])
    with zipfile.ZipFile(archive) as source:
        source.extractall(workspace)
    identity = {key: spec[key] for key in ("lease", "bytes", "sha256")}
    (workspace / ".source-upload.json").write_text(json.dumps(identity))


def sealed_policy():
    return {
        "Host Shared Folders": {"enabled": False},
        "Guest Shared Folders": {"enabled": False},
        "Shared Profile": {"enabled": False},
        "SmartMount": {"enabled": False},
        "Miscellaneous Sharing": {"Shared clipboard mode": "off", "Shared cloud": "off"},
        "Shared Applications": {
            "Host-to-guest apps sharing": "off",
            "Guest-to-host apps sharing": "off",
        },
        "USB and Bluetooth": {
            "Automatic sharing " + key: "off"
            for key in ("cameras", "bluetooth", "smart cards", "gamepads")
        },
        "Advanced": {
            "Share host location": "off",
            "Public SSH keys synchronization": "off",
        },
        "Hardware": {"sound0": {"enabled": False}},
        "Security": {"TPM enabled": "yes"},
        "EFI Secure boot": "on",
    }


def guest_inspection():
    return {
        "architecture": "Arm64",
        "session": 1,
        "activated": True,
        "build": "26300",
        "workEntries": 0,
        "workspaceEntries": 0,
        "toolsPythonPresent": True,
    }
