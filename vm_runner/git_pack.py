"""Validate the Windows guest's Git source manifest."""

import re


def valid_source_url(value):
    """Accept canonical HTTPS origins safe to write as literal Git config values."""
    if not isinstance(value, str):
        return False
    match = re.fullmatch(r"https://([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?/([A-Za-z0-9._~/-]+)", value)
    if match is None:
        return False
    host, port, path = match.groups()
    return (
        len(host) <= 253
        and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        )
        and (port is None or (port != "443" and int(port) <= 65535))
        and all(part.lower() not in ("", ".", "..", ".git") for part in path.split("/"))
    )


def source_artifact(item, index):
    """Return the canonical archive member for a pinned pack."""
    filename = f"{index}.pack"
    if (
        not isinstance(item, dict)
        or set(item) != {"repository", "revision", "url", "sha256", "pack"}
        or item["pack"] != filename
        or not isinstance(item["repository"], str)
        or not item["repository"]
        or not isinstance(item["revision"], str)
        or not re.fullmatch(r"[a-f0-9]{40}", item["revision"])
        or not isinstance(item["sha256"], str)
        or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])
        or not valid_source_url(item["url"])
    ):
        raise ValueError("Source manifest identity changed")
    return filename
