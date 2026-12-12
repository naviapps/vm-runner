"""Target capabilities observed in an explicitly verified Windows provisioning record."""

import hashlib
import json
import re
from pathlib import PureWindowsPath

RECEIPT_NAME = "windows-provisioning.json"
RECEIPT_LIMIT = 8192
BUILD_TARGETS = ("aarch64-pc-windows-msvc", "x86_64-pc-windows-msvc")
DOTNET_SDK_VERSION = re.compile(r"[1-9][0-9]*(?:\.(?:0|[1-9][0-9]*)){2}")
GUEST_ROOT_FIELDS = {
    "tools_root": "toolsRoot",
    "work_root": "workRoot",
    "workspace_root": "workspaceRoot",
}


def is_sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def executed_build_targets(record):
    if "executedBuildTargets" not in record:
        return {}
    if record["executedBuildTargets"] != list(BUILD_TARGETS):
        raise ValueError("Invalid executed Windows build targets")
    return {"executedBuildTargets": record["executedBuildTargets"]}


def dotnet_x64_sdk(record):
    if "dotnetX64" not in record:
        return {}
    version = record["dotnetX64"]
    if not isinstance(version, str) or not DOTNET_SDK_VERSION.fullmatch(version):
        raise ValueError("Invalid verified Windows x64 .NET SDK version")
    return {"dotnetX64": version}


def verify_provisioning(data, expected_sha256, profile):
    if len(data) > RECEIPT_LIMIT or hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError("Windows provisioning receipt differs from the supplied SHA-256")
    record = json.loads(data)
    if (
        not isinstance(record, dict)
        or type(record.get("schema")) is not int
        or record["schema"] != 2
        or record.get("architecture") != "arm64"
        or record.get("build") != str(profile["os_build"])
        or record.get("buildTargets") != list(BUILD_TARGETS)
        or not is_sha256(record.get("bundleSha256"))
        or any(record.get(flag) is not True for flag in ("activated", "secureBoot", "tpmReady"))
    ):
        raise ValueError(
            "Windows provisioning receipt lacks verified build targets for this profile"
        )
    for profile_key, guest_key in GUEST_ROOT_FIELDS.items():
        path = record.get(guest_key)
        if not isinstance(path, str) or PureWindowsPath(path) != PureWindowsPath(
            profile[profile_key]
        ):
            raise ValueError("Windows provisioning receipt has different guest paths")
    dotnet_x64 = dotnet_x64_sdk(record)
    if dotnet_x64:
        tools = record.get("tools")
        if not isinstance(tools, dict) or tools.get("dotnet") != dotnet_x64["dotnetX64"]:
            raise ValueError("Windows x64 .NET SDK version differs from the native SDK version")
    return {
        "receiptSHA256": expected_sha256,
        "bundleSHA256": record["bundleSha256"],
        "buildTargets": record["buildTargets"],
        **executed_build_targets(record),
        **dotnet_x64,
    }
