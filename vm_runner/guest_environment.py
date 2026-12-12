"""Reserve and populate VM Runner's guest metadata."""

import re
from pathlib import PurePosixPath, PureWindowsPath

OWNED_VM_OPT_IN = "VM_RUNNER_OWNED_VM"
RESERVED = (
    "VM_RUNNER_ARTIFACTS_DIR",
    "VM_RUNNER_SOURCE_MANIFEST",
    "VM_RUNNER_SOURCE_FILES",
    "VM_RUNNER_SOURCE_FILES_SHA256",
    "VM_RUNNER_SOURCE_COMMIT",
    "VM_RUNNER_SOURCE_FINGERPRINT",
    "VM_RUNNER_TOOLS_ROOT",
    "VM_RUNNER_PREPARED_MANIFEST_SHA256",
)


def guest_environment(values):
    """Populate job metadata and explicitly clear unavailable values."""
    if values.keys() - RESERVED - {OWNED_VM_OPT_IN}:
        raise ValueError("Use canonical VM Runner names to generate the guest environment")
    return dict.fromkeys(RESERVED) | values


def reject_reserved_environment(environment):
    """Keep caller-supplied overrides separate from generated guest properties."""
    for name in environment:
        if isinstance(name, str) and name.upper() in RESERVED:
            raise ValueError(f"{name} is reserved for VM Runner")


def posix_profile_environment(environment):
    if not isinstance(environment, dict) or any(
        not isinstance(name, str)
        or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name)
        or value is not None
        and (not isinstance(value, str) or "\0" in value)
        for name, value in environment.items()
    ):
        raise ValueError("Invalid explicit guest environment")
    reject_reserved_environment(environment)
    _reject_control_environment(environment)
    return environment


def _reject_control_environment(environment):
    for name in environment:
        if name.startswith("GIT_CONFIG_") or name in {
            "ACTIONS_RUNNER_INPUT_JITCONFIG",
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "GIT_CONFIG",
            "GIT_TERMINAL_PROMPT",
        }:
            raise ValueError(f"{name} is reserved for VM Runner")


def posix_profile_path(paths):
    if not isinstance(paths, list) or any(
        not isinstance(path, str)
        or ":" in path
        or "\0" in path
        or not PurePosixPath(path).is_absolute()
        for path in paths
    ):
        raise ValueError("Guest path must be a list of absolute directories")
    return paths


def windows_path(value):
    if not isinstance(value, str) or "\0" in value:
        raise ValueError("Windows paths must be strings without NUL")
    path = PureWindowsPath(value)
    if (
        not path.is_absolute()
        or not re.fullmatch(r"[A-Za-z]:", path.drive)
        or ".." in path.parts
        or len(path.parts) < 2
    ):
        raise ValueError("Windows paths must be absolute local-drive paths below the drive root")
    return str(path)


def validate_guest_path(paths):
    if not isinstance(paths, list):
        raise ValueError("Guest path must be an explicit list")
    return [windows_path(path) for path in paths]


def windows_tool_path(profile):
    tools = (PureWindowsPath(profile[key]).parent for key in ("python", "git") if key in profile)
    paths = (*tools, *map(PureWindowsPath, validate_guest_path(profile.get("path", []))))
    return [str(path) for path in dict.fromkeys(paths)]


def environment_values(value):
    if not isinstance(value, dict) or any(
        not isinstance(key, str)
        or not key
        or "=" in key
        or "\0" in key
        or item is not None
        and (not isinstance(item, str) or "\0" in item)
        for key, item in value.items()
    ):
        raise ValueError("Guest environment must map names to string values or null")
    if len({key.upper() for key in value}) != len(value):
        raise ValueError("Windows environment names must be unique without regard to case")
    return {key.upper(): item for key, item in value.items()}


def windows_profile_environment(value):
    environment = environment_values(value)
    reject_reserved_environment(value)
    _reject_control_environment(environment)
    return environment
