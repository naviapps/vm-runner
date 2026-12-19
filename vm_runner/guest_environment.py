"""Native guest metadata and environment policy used by Python transport callers."""

from .config import _policy


def guest_environment(values):
    return _policy("guest-metadata", values)


def reject_reserved_environment(environment):
    _policy("reserved-environment", environment)


def posix_profile_environment(environment):
    return _policy("posix-environment", environment)


def posix_profile_path(paths):
    return _policy("posix-paths", paths)


def windows_path(value, *, protocol_cache=None):
    return _policy("windows-path", value, protocol_cache=protocol_cache)


def validate_guest_path(paths):
    return _policy("windows-paths", paths)


def windows_tool_path(profile):
    return _policy("windows-tool-path", profile)


def environment_values(value):
    return _policy("windows-overrides", value)


def windows_profile_environment(value):
    return _policy("windows-environment", value)
