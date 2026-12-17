"""Example responses from the Parallels host and Windows guest."""

import hashlib
import struct
import subprocess
import zipfile
from pathlib import Path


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


def extract_source_fixture(command, *, check):
    """Stand in for native materialization of the ZIPs made by these tests."""
    helper, action, archive, workspace, digest, size, *reserved = command
    assert Path(helper).is_absolute() and check
    assert action == "--extract-source-zip-windows-v1"
    assert reserved == [".source-upload.json", ".source-upload.json.pending", "lease.json"]
    data = Path(archive).read_bytes()
    if len(data) != int(size) or hashlib.sha256(data).hexdigest() != digest:
        raise subprocess.CalledProcessError(1, command)
    with zipfile.ZipFile(archive) as source:
        source.extractall(workspace)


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
