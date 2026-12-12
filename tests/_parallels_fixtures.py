"""Example responses from the Parallels host and Windows guest."""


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
