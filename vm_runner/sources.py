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
import tomllib
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

from .artifacts import MAXIMUM_BYTES, copy_with_digest, staged_output
from .state import run_cancellable
from .windows_local_guest import source_members
from .windows_runner_guest import X64_TOOLING_REF

SOURCE = re.compile(
    r"git\+https://github\.com/([\w.-]+/[\w.-]+)\.git\?rev=([a-f0-9]{40})#([a-f0-9]{40})"
)
SOURCE_BRANCH = "ci-source"
SOURCE_REF = f"refs/heads/{SOURCE_BRANCH}"
SOURCE_BUNDLE_WORKERS = 4
MAXIMUM_PIN_BYTES = 1024 * 1024


def locked_sources(data, allowed=None):
    result = {}
    for package in tomllib.loads(data).get("package", []):
        source = package.get("source", "")
        if not source.startswith("git+"):
            continue
        match = SOURCE.fullmatch(source)
        if (
            not match
            or ".." in match[1]
            or allowed is not None
            and match[1] not in allowed
            or match[2] != match[3]
        ):
            raise RuntimeError("Cargo Git dependency is not an allowlisted immutable source")
        repository, revision = match[1], match[3]
        if repository in result and result[repository]["revision"] != revision:
            raise RuntimeError(
                "Cargo sources currently require one immutable revision per repository"
            )
        result[repository] = {
            "repository": repository,
            "revision": revision,
            "url": "https://github.com/" + repository + ".git",
        }
    return list(result.values())


def _pinned_sources(data, allowed, label, *, exact=False):
    pins = json.loads(data)
    if (
        not isinstance(pins, dict)
        or not pins
        or any(
            not re.fullmatch(r"[\w.-]+/[\w.-]+", name)
            or ".." in name
            or not isinstance(revision, str)
            or not re.fullmatch(r"[a-f0-9]{40}", revision)
            for name, revision in pins.items()
        )
    ):
        raise RuntimeError(label + " pins require repository names and immutable revisions")
    if allowed is not None and exact and pins.keys() != allowed.keys():
        raise RuntimeError(label + " pins differ from the enrolled private dependencies")
    return [
        {"repository": name, "revision": revision, "url": "https://github.com/" + name + ".git"}
        for name, revision in pins.items()
        if allowed is None or name in allowed
    ]


def swift_sources(data, allowed=None):
    return _pinned_sources(data, allowed, "Swift package")


def tooling_sources(data, allowed=None):
    return _pinned_sources(data, allowed, "Tooling", exact=True)


SOURCE_PINS = {
    "Cargo.lock": ("cargo_sources", locked_sources),
    "tools/swift-packages.json": ("swift_sources", swift_sources),
    "tools/tooling-sources.json": ("tooling_sources", tooling_sources),
}


def _git_output(command, env, cancel):
    result = run_cancellable(
        command, cancel, timeout=300, cancel_message="Source bundle export cancelled", env=env
    )
    if result.returncode:
        # Credential-helper output and remote errors do not belong in receipts.
        raise RuntimeError(f"Host source Git operation failed (exit {result.returncode})")
    return os.fsdecode(result.stdout).strip()


def _export_bundle(git, bare, origin, destination, refs):
    git("init", "--bare", "--template=", "--initial-branch=" + SOURCE_BRANCH, bare)
    git(
        "-C",
        bare,
        "fetch",
        "--atomic",
        "--no-tags",
        "--no-recurse-submodules",
        "--",
        origin,
        *(f"{revision}:{ref}" for ref, revision in refs.items()),
    )
    for ref, revision in refs.items():
        if git("-C", bare, "rev-parse", f"{ref}^{{commit}}") != revision:
            raise RuntimeError("Source Git revision changed")
    git("-C", bare, "bundle", "create", destination, "HEAD", *refs)


def bundle(source, destination, *, cancel=None, windows_x64_revision=None, gh="gh"):
    # No checkout or repository code runs on the host. The helper asks the existing
    # host gh session for authentication; it stores neither the response nor a token.
    cancel = cancel if cancel is not None else threading.Event()
    env = {
        key: os.environ[key]
        for key in ("PATH", "HOME", "TMPDIR", "GH_TOKEN", "GH_HOST", "GH_CONFIG_DIR")
        if key in os.environ
    }
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    command = [
        "git",
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        f"credential.helper=!{shlex.quote(gh)} auth git-credential",
    ]
    with tempfile.TemporaryDirectory(prefix="source-", dir=destination.parent) as temporary:
        bare = Path(temporary) / "repository.git"

        def git(*args):
            return _git_output([*command, *map(str, args)], env, cancel)

        refs = {SOURCE_REF: source["revision"]}
        if windows_x64_revision is not None:
            refs[X64_TOOLING_REF] = windows_x64_revision
        destination = destination.resolve()
        _export_bundle(git, bare, source["url"], destination, refs)
        git("-C", bare, "bundle", "verify", destination)


def _write_archive(pending, bundles, *, remaining=None):
    """Pack source bundles in order and describe the exact bytes written."""
    manifest = []
    with closing(bundles), zipfile.ZipFile(pending, "x", zipfile.ZIP_DEFLATED) as archive:
        for source, path, member in bundles:
            member.compress_type = archive.compression
            with path.open("rb") as stream, archive.open(member, "w") as output:
                size, digest = copy_with_digest(
                    stream,
                    output,
                    maximum_bytes=remaining,
                    overflow_message="Expanded source archive exceeds size limit",
                )
            if remaining is not None:
                remaining -= size
            manifest.append(source | {"bundle": member.filename, "sha256": digest})
            path.unlink()
        archive.writestr("manifest.json", json.dumps(manifest))
    return manifest


def _download_bundles(staging, sources, github, allowed, windows_x64_sdk_tooling, *, gh):
    cancel = threading.Event()
    pool = ThreadPoolExecutor(max_workers=SOURCE_BUNDLE_WORKERS)
    try:
        for first in range(0, len(sources), SOURCE_BUNDLE_WORKERS):
            batch = {}
            for index, source in enumerate(sources[first : first + SOURCE_BUNDLE_WORKERS], first):
                repository = source["repository"]
                github.verify_repository(repository, allowed[repository])
                path = staging / f"{index}.bundle"
                options = {"cancel": cancel, "gh": gh}
                if windows_x64_sdk_tooling and repository == windows_x64_sdk_tooling["repository"]:
                    options["windows_x64_revision"] = windows_x64_sdk_tooling["revision"]
                batch[pool.submit(bundle, source, path, **options)] = (source, path)
            # Observe all completed tasks before writing the members in pin order.
            for task in as_completed(batch):
                task.result()
            for source, path in batch.values():
                yield source, path, zipfile.ZipInfo.from_file(path, path.name)
    finally:
        cancel.set()
        pool.shutdown(wait=True, cancel_futures=True)


@contextmanager
def prepared(
    config,
    repository,
    head,
    github,
    directory,
    *,
    windows_upload=False,
    windows_x64_sdk_tooling=None,
):
    """Keep a frozen Windows upload independent of its retained archive path."""
    identity = config["repositories"][repository]
    selections = [
        (path, selection, resolver)
        for path, (key, resolver) in SOURCE_PINS.items()
        if (selection := identity.get(key, {}))
    ]
    if not selections:
        yield None, [], None
        return
    if not re.fullmatch(r"[a-f0-9]{40}", head):
        raise RuntimeError("Source job must have an exact Git commit")
    sources = {}
    allowed = {}
    for _, selection, _ in selections:
        for name, expected in selection.items():
            if name in allowed and allowed[name] != expected:
                raise RuntimeError("Dependency repository identity conflicts")
            allowed[name] = expected
    for path, selection, resolver in selections:
        document = github.request(f"repos/{repository}/contents/{path}?ref={head}")
        if (
            document.get("encoding") != "base64"
            or not 0 <= document.get("size", -1) <= MAXIMUM_PIN_BYTES
        ):
            raise RuntimeError(path + " response is not a bounded source file")
        content = base64.b64decode("".join(document["content"].split()), validate=True)
        if len(content) != document["size"]:
            raise RuntimeError(path + " source length differs")
        for source in resolver(content.decode("utf-8"), selection):
            previous = sources.get(source["repository"])
            if previous and previous != source:
                raise RuntimeError(
                    "Dependency manifests require one immutable revision per repository"
                )
            sources[source["repository"]] = source
    if windows_x64_sdk_tooling and windows_x64_sdk_tooling["repository"] not in sources:
        raise RuntimeError("Windows x64 SDK tooling requires a captured tooling source")
    archive = directory / "sources.zip"
    gh = config.get("host", {}).get("gh", "gh")
    with ExitStack() as resources:
        snapshot = None
        with tempfile.TemporaryDirectory(prefix="bundles-", dir=directory) as temporary:
            staging = Path(temporary)
            pending = staging / archive.name
            bundles = _download_bundles(
                staging, list(sources.values()), github, allowed, windows_x64_sdk_tooling, gh=gh
            )
            manifest = _write_archive(pending, bundles)
            if windows_upload:
                from .local_windows import _source_snapshot

                snapshot = resources.enter_context(_source_snapshot(pending))
            pending.replace(archive)
        yield archive, manifest, snapshot


def prepare(config, repository, head, github, directory, *, windows_x64_sdk_tooling=None):
    with prepared(
        config, repository, head, github, directory, windows_x64_sdk_tooling=windows_x64_sdk_tooling
    ) as (archive, manifest, _):
        return archive, manifest


def _archive_pins(pins):
    expected, required = {}, set()
    for name, content in pins:
        key, resolver = SOURCE_PINS[name]
        for source in resolver(content):
            repository = source["repository"]
            if repository in expected and expected[repository] != source:
                raise ValueError("Captured source pins conflict")
            expected[repository] = source
            if key == "tooling_sources":
                required.add(repository)
    return expected, required


def _captured_pins(captured):
    for name in SOURCE_PINS:
        path = captured / name
        if path.is_file():
            if path.stat().st_size > MAXIMUM_PIN_BYTES:
                raise ValueError("Captured source pins exceed size limit")
            yield name, path.read_text(encoding="utf-8")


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

    def git(*arguments):
        result = subprocess.run(
            [*command, *map(str, arguments)],
            env=env,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
        if result.returncode:
            raise ValueError(error)
        return result.stdout if metadata_only else result.stdout.decode().strip()

    return git


def validate_archive(archive, captured, destination, *, maximum_bytes=MAXIMUM_BYTES):
    """Freeze offline bundles and verify the captured pins before any VM operation."""
    expected, required = _archive_pins(_captured_pins(captured))
    with staged_output(destination, prefix=".source-intake-") as staged:
        descriptor = os.open(archive, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise ValueError("Offline source archive must be a regular file")
            with os.fdopen(descriptor, "rb", closefd=False) as stream, staged.open("xb") as output:
                size, digest = copy_with_digest(stream, output, maximum_bytes=maximum_bytes)
        finally:
            os.close(descriptor)
        manifest = _verify_archive(staged, expected, required, maximum_bytes=maximum_bytes)
    return {"sha256": digest, "bytes": size, "manifest": manifest}


def _verify_archive(archive, expected, required, *, maximum_bytes=MAXIMUM_BYTES):
    """Verify every bundle in a ZIP already held in private staging."""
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
        for index, item in enumerate(manifest):
            if (
                not isinstance(item, dict)
                or set(item) != {"repository", "revision", "url", "bundle", "sha256"}
                or not isinstance(item["repository"], str)
                or item["repository"] in seen
                or item["bundle"] != str(index) + ".bundle"
                or not isinstance(item["sha256"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])
            ):
                raise ValueError("Invalid source manifest identity")
            repository = item["repository"]
            identity = {key: item[key] for key in ("repository", "revision", "url")}
            if expected.get(repository) != identity:
                raise ValueError("Source manifest differs from captured pins")
            seen.add(repository)
        if not required <= seen:
            raise ValueError("Source archive omits captured tooling pins")
        if {member.filename for member in members} != {
            "manifest.json",
            *(item["bundle"] for item in manifest),
        }:
            raise ValueError("Source archive members differ from its manifest")
        git = _offline_git(
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.file.allow=always",
            path=os.environ.get("PATH"),
            timeout=30,
            error="Offline source bundle verification failed",
        )
        for item in manifest:
            # Each bundle must import independently. Release its scratch before the next one.
            with tempfile.TemporaryDirectory(
                prefix="source-check-", dir=archive.parent
            ) as temporary:
                staging = Path(temporary)
                bundle = staging / item["bundle"]
                member = packed.getinfo(item["bundle"])
                with packed.open(member) as stream, bundle.open("xb") as output:
                    size, digest = copy_with_digest(
                        stream,
                        output,
                        maximum_bytes=member.file_size,
                        overflow_message="Source bundle exceeds its declared size",
                    )
                if size != member.file_size or digest != item["sha256"]:
                    raise ValueError("Source bundle checksum changed")
                bare = staging / "verify.git"
                # Git checks bundle prerequisites against the empty repository before importing.
                git("init", "--bare", "--template=", bare)
                git("-C", bare, "fetch", "--no-tags", "--", bundle, "HEAD")
                if git("-C", bare, "rev-parse", "FETCH_HEAD^{commit}") != item["revision"]:
                    raise ValueError("Source bundle revision differs from captured pin")
    return manifest
