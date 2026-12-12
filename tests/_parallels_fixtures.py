"""Example responses from the Parallels host and Windows guest."""

import json


def parallels_config(root, *, extra_host=""):
    return f"""[host]
state = {json.dumps(str(root / "state"))}
prlctl = "/tools/prlctl"
{extra_host}
[profiles.windows-11]
provider = "parallels"
vm_id = "11111111-1111-1111-1111-111111111111"
vm_name = "vm-runner-windows"
home = {json.dumps(str(root / "Windows.pvm"))}
baseline = "{{22222222-2222-2222-2222-222222222222}}"
os_build = 26300
tools_root = 'C:\\tools'
work_root = 'C:\\work'
workspace_root = 'C:\\w'
"""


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
