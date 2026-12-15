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
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from urllib.parse import quote

from .archive_paths import MAXIMUM_BYTES
from .artifacts import copy_with_digest, staged_output
from .git_pack import export_git_pack, restore_git_pack, source_artifact, valid_source_url
from .state import run_cancellable
from .workspace_source import _safe_name

SOURCE_PACK_WORKERS = 4
MAXIMUM_PIN_BYTES = 1024 * 1024


def _upload_remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("Source upload exceeded its deadline")
    return value


def _validate_source_zip(stream, *, deadline=None, maximum_bytes=MAXIMUM_BYTES, reserved_roots=()):
    from .local import _archive_tool

    stream.seek(0)
    try:
        tool = _archive_tool(timeout=_upload_remaining(deadline) if deadline is not None else 5)
        tool.run(
            ["--validate-source-zip-v1", str(maximum_bytes), *sorted(reserved_roots)],
            stdin=stream,
            timeout=_upload_remaining(deadline) if deadline is not None else 30,
            failure="Invalid source ZIP",
        )
        if deadline is not None:
            _upload_remaining(deadline)
    except subprocess.TimeoutExpired:
        raise TimeoutError("Source archive preflight exceeded its deadline") from None
    finally:
        stream.seek(0)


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

    def git(*args):
        return _git_output([*command, *map(str, args)], env, cancel)

    return export_git_pack(git, source["url"], destination, source["revision"], capture_sha256=True)


def _write_archive(pending, packs, *, remaining=None):
    """Store compressed Git packs in pin order and describe the exact bytes written."""
    manifest = []
    with closing(packs), zipfile.ZipFile(pending, "x") as archive:
        for source, path, member, verified in packs:
            with path.open("rb") as stream, archive.open(member, "w") as output:
                size, digest = copy_with_digest(
                    stream,
                    output,
                    maximum_bytes=remaining,
                    overflow_message="Expanded source archive exceeds size limit",
                )
            if digest != verified:
                raise ValueError("Source pack changed after Git verification")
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
            for task, (source, path) in batch.items():
                yield source, path, zipfile.ZipInfo.from_file(path, path.name), task.result()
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


def _offline_git(*options, path, timeout, error):
    """Prepare a bounded local Git command without inherited Git settings."""
    env = {key: os.environ[key] for key in ("HOME", "TMPDIR") if key in os.environ}
    if path is not None:
        env["PATH"] = path
    env.update(
        GIT_ALLOW_PROTOCOL="file",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_OPTIONAL_LOCKS="0",
        GIT_TERMINAL_PROMPT="0",
    )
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
        return result.stdout.decode().strip()

    return git


def validate_archive(
    archive, captured, destination, *, source_manifest, maximum_bytes=MAXIMUM_BYTES
):
    """Freeze offline Git sources and verify the captured pins before any VM operation."""
    return validate_pinned_archive(
        archive,
        destination,
        pin_bytes=read_pins(captured, source_manifest),
        maximum_bytes=maximum_bytes,
    )


def validate_pinned_archive(archive, destination, *, pin_bytes, maximum_bytes=MAXIMUM_BYTES):
    """Freeze and verify offline Git sources against previously captured pin bytes."""
    expected = pinned_sources(pin_bytes)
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


def _archive_manifest(packed, expected):
    if (
        "manifest.json" not in packed.namelist()
        or packed.getinfo("manifest.json").file_size > 16384
    ):
        raise ValueError("Source archive requires a bounded manifest")
    manifest = json.loads(packed.read("manifest.json"))
    if not isinstance(manifest, list) or not manifest:
        raise ValueError("Source manifest must be a nonempty list")
    seen = set()
    payloads = set()
    for index, item in enumerate(manifest):
        payloads.add(source_artifact(item, index))
        url = item["url"]
        identity = {key: item[key] for key in ("repository", "revision", "url")}
        if url in seen or expected.get(url) != identity:
            raise ValueError("Source manifest differs from captured pins")
        seen.add(url)
    if seen != expected.keys():
        raise ValueError("Source archive omits captured pins")
    if set(packed.namelist()) != {"manifest.json", *payloads}:
        raise ValueError("Source archive members differ from its manifest")
    return manifest


@contextmanager
def _verified_source_zip(stream, expected, maximum_bytes):
    # Both prepared and imported packs use the host's ZIP admission rules.
    _validate_source_zip(stream, maximum_bytes=maximum_bytes)
    try:
        with zipfile.ZipFile(stream) as packed:
            yield packed, _archive_manifest(packed, expected)
    finally:
        stream.seek(0)


def _verify_pack_bytes(packed, item, output=None):
    member = packed.getinfo(item["pack"])
    with packed.open(member) as stream:
        size, digest = copy_with_digest(
            stream,
            output,
            maximum_bytes=member.file_size,
            overflow_message="Source pack exceeds its declared size",
        )
    if size != member.file_size or digest != item["sha256"]:
        raise ValueError("Source pack checksum changed")


def _verify_archive(archive, expected, *, maximum_bytes=MAXIMUM_BYTES):
    """Verify every Git source in a ZIP already held in private staging."""
    with (
        archive.open("rb", buffering=0) as stream,
        _verified_source_zip(stream, expected, maximum_bytes) as (packed, manifest),
    ):
        git = _offline_git(
            "-c",
            "protocol.allow=never",
            path=os.environ.get("PATH"),
            timeout=30,
            error="Offline source pack verification failed",
        )
        for item in manifest:
            # Release each source's scratch before importing the next one.
            with tempfile.TemporaryDirectory(
                prefix="source-check-", dir=archive.parent
            ) as temporary:
                staging = Path(temporary)
                payload = staging / item["pack"]
                with payload.open("xb") as output:
                    _verify_pack_bytes(packed, item, output)
                with payload.open("rb") as stream:
                    restore_git_pack(git, stream, staging / "verify.git", item["revision"])
    return manifest
