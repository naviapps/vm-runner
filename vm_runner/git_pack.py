"""Validate Git source manifests and restore pinned shallow commits in a guest."""

import hashlib
import os
import re

SOURCE_BRANCH = "ci-source"
SOURCE_REF = f"refs/heads/{SOURCE_BRANCH}"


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


def _require_revision(revision):
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Source pack requires a full SHA-1 commit")


def verify_git_source_digest(stream, expected, *, message, output=None):
    """Check a Git source stream, rewinding it unless writing to a separate file.

    The Tart bootstrap uses system Python, including versions before file_digest.
    """
    digest = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        if output is not None and output.write(chunk) != len(chunk):
            raise OSError("Incomplete Git source archive write")
        digest.update(chunk)
    if digest.hexdigest() != expected:
        raise ValueError(message)
    if output is None:
        stream.seek(0)


def restore_git_pack(git, stream, mirror, revision):
    """Restore a pinned tree from an open binary file positioned at its start."""
    _require_revision(revision)
    if stream.tell() != 0:
        raise ValueError("Source pack stream must start at the beginning")
    # Reset buffered reads before Git inherits the underlying file descriptor.
    size = stream.seek(0, os.SEEK_END)
    stream.seek(0)
    mirror.mkdir(mode=0o700)
    git(
        "-C",
        mirror,
        "init",
        "--bare",
        "--template=",
        "--object-format=sha1",
        "--initial-branch=" + SOURCE_BRANCH,
    )
    with (mirror / "shallow").open("xb") as boundary:
        boundary.write((revision + "\n").encode("ascii"))
    result = git("-C", mirror, "index-pack", "--stdin", "--strict", stdin=stream)
    installed = re.fullmatch(r"pack\t([a-f0-9]{40})", result.partition("\n")[0])
    if installed is None:
        raise ValueError("Source pack was not installed")
    stored = mirror / "objects" / "pack" / f"pack-{installed[1]}.pack"
    if stored.stat().st_size != size:
        raise ValueError("Source pack contains trailing data")
    if git("-C", mirror, "cat-file", "-t", revision) != "commit":
        raise ValueError("Source pack revision is not a commit")
    git("-C", mirror, "update-ref", SOURCE_REF, revision)
    if git("-C", mirror, "fsck", "--full", "--strict", "--unreachable", "--no-reflogs"):
        raise ValueError("Source pack contains objects outside its pinned revision")
