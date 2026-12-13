"""Install an archive of pinned Git sources in a Tart guest."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

if __package__:
    from .git_pack import restore_git_pack, source_artifact


def git(*arguments, stdin=subprocess.DEVNULL):
    return subprocess.check_output(
        ("/usr/bin/git", "-c", "core.hooksPath=/dev/null", *arguments),
        env={
            "PATH": "/usr/bin:/bin",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "file",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
        },
        stdin=stdin,
        text=True,
    ).strip()


def sha256(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def main():
    os.umask(0o077)
    location, expected, manifest = sys.argv[1:]
    directory = Path(location)
    archive = directory / "sources.zip"
    sources = directory / "sources"
    entries = json.loads(manifest)
    names = [source_artifact(source, index) for index, source in enumerate(entries)]
    with archive.open("x+b") as stream:
        shutil.copyfileobj(sys.stdin.buffer, stream)
        stream.seek(0)
        if sha256(stream) != expected:
            raise ValueError("Source archive checksum mismatch")
        sources.mkdir()
        with zipfile.ZipFile(stream) as packed:
            packed.extractall(sources, ["manifest.json", *names])

    pending_config = sources / "gitconfig"
    for source, name in zip(entries, names):
        payload = sources / name
        mirror = payload.with_suffix(".git")
        revision = source["revision"]
        with payload.open("rb") as stream:
            if sha256(stream) != source["sha256"]:
                raise ValueError(f"Source {payload.suffix[1:]} checksum mismatch: {payload.name}")
            if payload.suffix == ".pack":
                stream.seek(0)
                restore_git_pack(git, stream, mirror, revision)
        if payload.suffix == ".bundle":
            git("clone", "--bare", "--", payload, mirror)
        if git("-C", mirror, "rev-parse", "--verify", "HEAD^{commit}") != revision:
            raise ValueError(f"Source mirror revision differs: {payload.name}")
        git("config", "--file", pending_config, f"url.{mirror.as_uri()}.insteadOf", source["url"])
    pending_config.replace(directory / "gitconfig")


if __name__ == "__main__":
    main()
