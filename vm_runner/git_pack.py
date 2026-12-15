"""Validate Git source manifests and transfer pinned shallow commits."""

import hashlib
import os
import re
import tempfile
from pathlib import Path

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


def _pack_identity(metadata):
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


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


def export_git_pack(git, origin, destination, revision, *, capture_sha256=False):
    """Publish one shallow pack and optionally return its verified SHA-256."""
    _require_revision(revision)
    with tempfile.TemporaryDirectory(prefix=".git-pack-", dir=destination.parent) as temporary:
        repository = Path(temporary) / "repository.git"
        git(
            "init",
            "--bare",
            "--template=",
            "--object-format=sha1",
            "--initial-branch=" + SOURCE_BRANCH,
            repository,
        )
        git(
            "-C",
            repository,
            "-c",
            "fetch.unpackLimit=1",
            "fetch",
            "--atomic",
            "--depth=1",
            "--no-tags",
            "--no-recurse-submodules",
            "--",
            origin,
            f"{revision}:{SOURCE_REF}",
        )
        if git("-C", repository, "rev-list", "--max-count=2", "HEAD") != revision:
            raise RuntimeError("Source Git revision changed")
        packs = list((repository / "objects/pack").glob("pack-*.pack"))
        if len(packs) != 1 or packs[0].is_symlink() or not packs[0].is_file():
            raise ValueError("Source Git fetch did not produce a single ordinary pack")
        pack = packs[0]
        digest = None
        if capture_sha256:
            with pack.open("rb") as stream:
                identity = _pack_identity(os.fstat(stream.fileno()))
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if _pack_identity(pack.lstat()) != identity:
                raise ValueError("Source pack changed while hashing")
        if git("-C", repository, "fsck", "--full", "--strict", "--unreachable", "--no-reflogs"):
            raise ValueError("Source pack contains objects outside its pinned revision")
        if capture_sha256 and _pack_identity(pack.lstat()) != identity:
            raise ValueError("Source pack changed during Git verification")
        os.link(pack, destination)
        return digest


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
