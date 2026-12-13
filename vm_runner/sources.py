"""Resolve allowlisted immutable dependencies; export source, never credentials."""

import base64
import json
import os
import re
import shlex
import stat
import subprocess
import tempfile
import threading
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from urllib.parse import quote

from .artifacts import MAXIMUM_BYTES, copy_with_digest, staged_output
from .state import run_cancellable
from .windows_local_guest import source_members
from .windows_runner_guest import restore_git_pack, source_artifact, valid_source_url
from .workspace_source import _safe_name

SOURCE_BRANCH = "ci-source"
SOURCE_REF = f"refs/heads/{SOURCE_BRANCH}"
SOURCE_PACK_WORKERS = 4
MAXIMUM_PIN_BYTES = 1024 * 1024


def valid_repository(name):
    return (
        isinstance(name, str)
        and re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9._-]+", name) is not None
        and ".." not in name
        and not name.endswith("/.")
    )


def manifest_path(name):
    if not isinstance(name, str) or name == ".":
        raise ValueError("Source manifest must be a workspace-relative file path")
    return _safe_name(name)


def read_pins(workspace, relative_path):
    """Open the declared file beneath the captured workspace without following links."""
    path = manifest_path(os.fspath(relative_path))
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as opened:
        directory = os.open(workspace, directory_flags)
        opened.callback(os.close, directory)
        for component in path.parts[:-1]:
            directory = os.open(component, directory_flags, dir_fd=directory)
            opened.callback(os.close, directory)
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        opened.callback(os.close, fd)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAXIMUM_PIN_BYTES:
            raise ValueError("Source manifest must be a bounded regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(MAXIMUM_PIN_BYTES + 1)
        if len(data) > MAXIMUM_PIN_BYTES:
            raise ValueError("Source manifest exceeds size limit")
        return data


def pinned_sources(data, allowed=None):
    def unique_urls(entries):
        pins = dict(entries)
        if len(pins) != len(entries):
            raise ValueError("Duplicate URL in source manifest")
        return pins

    pins = json.loads(data, object_pairs_hook=unique_urls)
    if not isinstance(pins, dict) or not pins:
        raise ValueError("Source manifest must map HTTPS Git URLs to immutable revisions")
    if allowed is not None and pins.keys() != {
        f"https://github.com/{name}.git" for name in allowed
    }:
        raise ValueError("Source manifest must match the enrolled GitHub repositories")
    result = {}
    for url, revision in pins.items():
        if (
            not valid_source_url(url)
            or not isinstance(revision, str)
            or not re.fullmatch(r"[a-f0-9]{40}", revision)
        ):
            raise ValueError("Source manifest must map HTTPS Git URLs to immutable revisions")
        # GitHub consumers identify the repository by its API name in retained receipts.
        name = url.removeprefix("https://github.com/").removesuffix(".git")
        repository = (
            name if valid_repository(name) and url == f"https://github.com/{name}.git" else url
        )
        result[url] = {"repository": repository, "revision": revision, "url": url}
    return result


def _git_output(command, env, cancel):
    result = run_cancellable(
        command, cancel, timeout=300, cancel_message="Source pack export cancelled", env=env
    )
    if result.returncode:
        # Credential-helper output and remote errors do not belong in receipts.
        raise RuntimeError(f"Host source Git operation failed (exit {result.returncode})")
    return os.fsdecode(result.stdout).strip()


def _export_pack(git, bare, origin, destination, revision):
    git(
        "init",
        "--bare",
        "--template=",
        "--object-format=sha1",
        "--initial-branch=" + SOURCE_BRANCH,
        bare,
    )
    git(
        "-C",
        bare,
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
    if git("-C", bare, "rev-list", "--max-count=2", "HEAD") != revision:
        raise RuntimeError("Source Git revision changed")
    packs = list((bare / "objects/pack").glob("*.pack"))
    if len(packs) != 1:
        raise ValueError("Source Git fetch did not produce a single pack")
    if git("-C", bare, "fsck", "--full", "--strict", "--unreachable", "--no-reflogs"):
        raise ValueError("Source pack contains objects outside its pinned revision")
    os.link(packs[0], destination)


def pack_source(source, destination, *, cancel=None, gh="gh"):
    # No checkout or repository code runs on the host. The helper asks the existing
    # host gh session for authentication; it stores neither the response nor a token.
    repository = source["repository"]
    if not valid_repository(repository) or source["url"] != f"https://github.com/{repository}.git":
        raise ValueError("Authenticated source export requires the enrolled GitHub URL")
    cancel = cancel if cancel is not None else threading.Event()
    env = {
        key: os.environ[key]
        for key in ("PATH", "HOME", "TMPDIR", "GH_TOKEN", "GH_HOST", "GH_CONFIG_DIR")
        if key in os.environ
    }
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_TERMINAL_PROMPT="0",
    )
    command = [
        "git",
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        f"credential.https://github.com.helper=!{shlex.quote(gh)} auth git-credential",
    ]
    with tempfile.TemporaryDirectory(prefix="source-", dir=destination.parent) as temporary:
        bare = Path(temporary) / "repository.git"

        def git(*args):
            return _git_output([*command, *map(str, args)], env, cancel)

        _export_pack(git, bare, source["url"], destination, source["revision"])


def _write_archive(pending, packs, *, remaining=None):
    """Store compressed Git packs in pin order and describe the exact bytes written."""
    manifest = []
    with closing(packs), zipfile.ZipFile(pending, "x") as archive:
        for source, path, member in packs:
            with path.open("rb") as stream, archive.open(member, "w") as output:
                size, digest = copy_with_digest(
                    stream,
                    output,
                    maximum_bytes=remaining,
                    overflow_message="Expanded source archive exceeds size limit",
                )
            if remaining is not None:
                remaining -= size
            manifest.append(source | {"pack": member.filename, "sha256": digest})
            path.unlink()
        archive.writestr("manifest.json", json.dumps(manifest))
    return manifest


def _download_packs(staging, sources, github, allowed, *, gh):
    cancel = threading.Event()
    pool = ThreadPoolExecutor(max_workers=SOURCE_PACK_WORKERS)
    try:
        for first in range(0, len(sources), SOURCE_PACK_WORKERS):
            batch = {}
            for index, source in enumerate(sources[first : first + SOURCE_PACK_WORKERS], first):
                repository = source["repository"]
                github.verify_repository(repository, allowed[repository])
                path = staging / f"{index}.pack"
                batch[pool.submit(pack_source, source, path, cancel=cancel, gh=gh)] = (source, path)
            # Observe all completed tasks before writing the members in pin order.
            for task in as_completed(batch):
                task.result()
            for source, path in batch.values():
                yield source, path, zipfile.ZipInfo.from_file(path, path.name)
    finally:
        cancel.set()
        pool.shutdown(wait=True, cancel_futures=True)


@contextmanager
def prepared(config, repository, head, github, directory, *, windows_upload=False):
    """Keep a frozen Windows upload independent of its retained archive path."""
    identity = config["repositories"][repository]
    allowed = identity.get("sources", {})
    if not allowed:
        yield None, [], None
        return
    if not re.fullmatch(r"[a-f0-9]{40}", head):
        raise RuntimeError("Source job must have an exact Git commit")
    path = manifest_path(identity["source_manifest"]).as_posix()
    document = github.request(f"repos/{repository}/contents/{quote(path)}?ref={head}")
    if (
        document.get("encoding") != "base64"
        or type(document.get("size")) is not int
        or not 0 <= document["size"] <= MAXIMUM_PIN_BYTES
    ):
        raise RuntimeError("Source manifest response must be a bounded file")
    content = base64.b64decode("".join(document["content"].split()), validate=True)
    if len(content) != document["size"]:
        raise RuntimeError("Source manifest length differs")
    sources = pinned_sources(content, allowed)
    archive = directory / "sources.zip"
    gh = config.get("host", {}).get("gh", "gh")
    with ExitStack() as resources:
        snapshot = None
        with tempfile.TemporaryDirectory(prefix="source-packs-", dir=directory) as temporary:
            staging = Path(temporary)
            pending = staging / archive.name
            packs = _download_packs(staging, list(sources.values()), github, allowed, gh=gh)
            manifest = _write_archive(pending, packs)
            if windows_upload:
                from .local_windows import _source_snapshot

                snapshot = resources.enter_context(_source_snapshot(pending))
            pending.replace(archive)
        yield archive, manifest, snapshot


def _offline_git(*options, path, timeout, error, metadata_only=False):
    """Prepare a bounded local Git command without inherited Git settings."""
    env = {key: os.environ[key] for key in ("HOME", "TMPDIR") if key in os.environ}
    if path is not None:
        env["PATH"] = path
    env.update(
        GIT_ALLOW_PROTOCOL="" if metadata_only else "file",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_OPTIONAL_LOCKS="0",
        GIT_TERMINAL_PROMPT="0",
    )
    if metadata_only:
        env["LC_ALL"] = "C"
    command = [
        "/usr/bin/git",
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "core.fsmonitor=false",
        *map(str, options),
    ]

    def git(*arguments, stdin=None):
        result = subprocess.run(
            [*command, *map(str, arguments)],
            env=env,
            stdin=stdin,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
        if result.returncode:
            raise ValueError(error)
        return result.stdout if metadata_only else result.stdout.decode().strip()

    return git


def validate_archive(
    archive, captured, destination, *, source_manifest, maximum_bytes=MAXIMUM_BYTES
):
    """Freeze offline Git sources and verify the captured pins before any VM operation."""
    expected = pinned_sources(read_pins(captured, source_manifest))
    with staged_output(destination, prefix=".source-intake-") as staged:
        descriptor = os.open(archive, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise ValueError("Offline source archive must be a regular file")
            with os.fdopen(descriptor, "rb", closefd=False) as stream, staged.open("xb") as output:
                size, digest = copy_with_digest(stream, output, maximum_bytes=maximum_bytes)
        finally:
            os.close(descriptor)
        manifest = _verify_archive(staged, expected, maximum_bytes=maximum_bytes)
    return {"sha256": digest, "bytes": size, "manifest": manifest}


def _verify_archive(archive, expected, *, maximum_bytes=MAXIMUM_BYTES):
    """Verify every Git source in a ZIP already held in private staging."""
    with zipfile.ZipFile(archive) as packed:
        members = source_members(packed, limit=maximum_bytes)
        if (
            "manifest.json" not in packed.namelist()
            or packed.getinfo("manifest.json").file_size > 16384
        ):
            raise ValueError("Source archive requires a bounded manifest")
        manifest = json.loads(packed.read("manifest.json"))
        if not isinstance(manifest, list) or not manifest:
            raise ValueError("Source manifest must be a nonempty list")
        seen = set()
        payloads = []
        for index, item in enumerate(manifest):
            payloads.append(source_artifact(item, index))
            url = item["url"]
            identity = {key: item[key] for key in ("repository", "revision", "url")}
            if url in seen or expected.get(url) != identity:
                raise ValueError("Source manifest differs from captured pins")
            seen.add(url)
        if seen != expected.keys():
            raise ValueError("Source archive omits captured pins")
        if {member.filename for member in members} != {"manifest.json", *payloads}:
            raise ValueError("Source archive members differ from its manifest")
        for item, name in zip(manifest, payloads):
            kind = Path(name).suffix[1:]
            git = _offline_git(
                "-c",
                "protocol.allow=never",
                "-c",
                "protocol.file.allow=always",
                path=os.environ.get("PATH"),
                timeout=30,
                error=f"Offline source {kind} verification failed",
            )
            # Release each source's scratch before importing the next one.
            with tempfile.TemporaryDirectory(
                prefix="source-check-", dir=archive.parent
            ) as temporary:
                staging = Path(temporary)
                payload = staging / name
                member = packed.getinfo(name)
                with packed.open(member) as stream, payload.open("xb") as output:
                    size, digest = copy_with_digest(
                        stream,
                        output,
                        maximum_bytes=member.file_size,
                        overflow_message=f"Source {kind} exceeds its declared size",
                    )
                if size != member.file_size or digest != item["sha256"]:
                    raise ValueError(f"Source {kind} checksum changed")
                bare = staging / "verify.git"
                if kind == "pack":
                    restore_git_pack(git, payload, bare, item["revision"])
                else:
                    # Git checks legacy bundle prerequisites against the empty repository.
                    git("init", "--bare", "--template=", "--object-format=sha1", bare)
                    git("-C", bare, "fetch", "--no-tags", "--", payload, "HEAD")
                    if git("-C", bare, "rev-parse", "FETCH_HEAD^{commit}") != item["revision"]:
                        raise ValueError("Source bundle revision differs from captured pin")
    return manifest
