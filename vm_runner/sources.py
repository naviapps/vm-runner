"""Resolve allowlisted immutable dependencies; export source, never credentials."""

import base64
import json
import os
import re
import select
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, closing, contextmanager, suppress
from pathlib import Path
from urllib.parse import quote

from .archive_paths import MAXIMUM_BYTES
from .artifacts import staged_output
from .git_pack import export_git_pack, restore_git_pack, valid_source_url
from .state import run_cancellable
from .workspace_source import _safe_name

SOURCE_PACK_WORKERS = 4
MAXIMUM_PIN_BYTES = 1024 * 1024
SOURCE_ZIP_TIMEOUT = 300


def _upload_remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("Source upload exceeded its deadline")
    return value


def _validate_source_zip(
    stream, *, deadline=None, maximum_bytes=MAXIMUM_BYTES, reserved_roots=(), companion=None
):
    from .local import _archive_tool

    stream.seek(0)
    try:
        tool = (
            _archive_tool(timeout=_upload_remaining(deadline) if deadline is not None else 5)
            if companion is None
            else companion
        )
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


def read_pins(workspace, relative_path, *, companion=None):
    """Open the declared file beneath the captured workspace without following links."""
    from .local import _archive_tool

    path = manifest_path(os.fspath(relative_path))
    helper = _archive_tool() if companion is None else companion
    return helper.run(
        ["--capture-source-pins-v1", workspace, path.as_posix(), str(MAXIMUM_PIN_BYTES)],
        failure="Cannot capture source manifest",
    ).stdout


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


@contextmanager
def _source_zip(companion, *arguments):
    """Keep one companion process open for the ZIP, with one request in flight."""
    companion.verify()
    with (
        tempfile.TemporaryFile() as errors,
        subprocess.Popen(
            [companion.path, *arguments],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errors,
        ) as process,
    ):

        def receive():
            ready, _, _ = select.select([process.stdout], [], [], SOURCE_ZIP_TIMEOUT)
            if not ready:
                raise subprocess.TimeoutExpired(process.args, SOURCE_ZIP_TIMEOUT)
            line = process.stdout.readline()
            if not line:
                check()
                raise ValueError("Missing dependency source ZIP response")
            return json.loads(line)

        def check():
            if process.wait(timeout=SOURCE_ZIP_TIMEOUT):
                errors.seek(0)
                diagnostic = (
                    errors.read()
                    .decode(errors="replace")
                    .strip()
                    .removeprefix("vm-runner-receipt: ")
                )
                if diagnostic == f"Unrecognized argument {arguments[0]}":
                    raise ValueError("Install the matching host vm-runner-receipt for source ZIPs")
                raise ValueError(diagnostic or "Source ZIP failed")

        def request(line):
            try:
                process.stdin.write(line)
                process.stdin.flush()
            except BrokenPipeError:
                check()
                raise
            return receive()

        try:
            yield process.stdin, request, receive
            check()
            companion.verify()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            with suppress(BrokenPipeError):
                process.stdin.close()


def _write_archive(pending, packs, *, maximum_bytes=None, offline=False):
    """Stream verified packs in pin order and return the Rust writer's receipt."""
    from .local import _archive_tool

    limit = (1 << 64) - 1 if maximum_bytes is None else maximum_bytes
    mode = "offline" if offline else "actions"
    with (
        closing(packs),
        _source_zip(_archive_tool(), "--write-source-packs-v1", pending, str(limit), mode) as (
            commands,
            request,
            receive,
        ),
    ):
        receive()
        for source, path, verified in packs:
            item = source | {"pack": path.name, "sha256": verified}
            request(json.dumps(item, separators=(",", ":")).encode() + b"\n")
            path.unlink()
        commands.close()
        return receive()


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
                yield source, path, task.result()
    finally:
        cancel.set()
        pool.shutdown(wait=True, cancel_futures=True)


@contextmanager
def prepared(config, repository, head, github, directory, *, windows_upload=False):
    """Keep a frozen Windows upload independent of its retained archive path."""
    identity = config["repositories"][repository]
    allowed = identity.get("sources", {})
    if not allowed:
        yield None, {"manifest": []}, None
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
            receipt = _write_archive(
                pending, packs, maximum_bytes=MAXIMUM_BYTES if windows_upload else None
            )
            if windows_upload:
                from .local_windows import _source_snapshot

                # This ZIP contains only the Rust writer's canonical members.
                snapshot = resources.enter_context(
                    _source_snapshot(pending, writer_identity=(receipt["bytes"], receipt["sha256"]))
                )
            pending.replace(archive)
        yield archive, receipt, snapshot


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
    from .local import _archive_tool, _capture_file

    expected = pinned_sources(pin_bytes)
    companion = _archive_tool()
    with staged_output(destination, prefix=".source-intake-") as staged:
        capture = _capture_file(
            Path(archive).resolve(strict=True),
            staged,
            maximum_bytes,
            companion,
            label="Offline source archive",
        )
        manifest = _verify_archive(staged, expected, maximum_bytes, companion)
    return capture | {"manifest": manifest}


def _verify_archive(archive, expected, maximum_bytes, companion):
    """Verify every Git source in a ZIP already held in private staging."""
    git = _offline_git(
        "-c",
        "protocol.allow=never",
        path=os.environ.get("PATH"),
        timeout=30,
        error="Offline source pack verification failed",
    )
    with (
        tempfile.TemporaryDirectory(prefix="source-check-", dir=archive.parent) as temporary,
        _source_zip(
            companion, "--read-source-packs-v1", archive, str(maximum_bytes), temporary
        ) as (_, request, receive),
    ):
        manifest = receive()
        seen = set()
        for item in manifest:
            url = item["url"]
            identity = {key: item[key] for key in ("repository", "revision", "url")}
            if url in seen or expected.get(url) != identity:
                raise ValueError("Source manifest differs from captured pins")
            seen.add(url)
        if seen != expected.keys():
            raise ValueError("Source archive omits captured pins")
        staging = Path(temporary)
        mirror = staging / "verify.git"
        for item in manifest:
            request(b"\n")
            payload = staging / item["pack"]
            with payload.open("rb") as stream:
                restore_git_pack(git, stream, mirror, item["revision"])
            payload.unlink()
            shutil.rmtree(mirror)
    return manifest
