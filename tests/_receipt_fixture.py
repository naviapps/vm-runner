"""Build or select the Rust host companion for VM-free integration fixtures."""

import hashlib
import io
import json
import os
import platform
import subprocess
import sys
import zipfile
from collections import deque
from contextlib import contextmanager
from functools import cache
from pathlib import Path
from unittest.mock import patch

from vm_runner.workspace_source import _identity


@cache
def receipt_binary():
    installed = os.environ.get("VM_RUNNER_RECEIPT_BIN")
    if installed:
        return Path(installed).resolve(strict=True)
    messages = subprocess.check_output(
        ["cargo", "build", "--locked", "--bin", "vm-runner-receipt", "--message-format=json"],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
    )
    [binary] = [
        message["executable"]
        for line in messages.splitlines()
        if (message := json.loads(line)).get("reason") == "compiler-artifact"
        and message.get("executable")
        and message["target"]["name"] == "vm-runner-receipt"
    ]
    return Path(binary)


@contextmanager
def allow_non_macos_tart_helper():
    """Use the local executable in guest fixtures that run without a Tart VM."""
    if sys.platform == "darwin" and platform.machine() == "arm64":
        yield
        return

    from vm_runner.archive_tool import _ArchiveTool

    run = _ArchiveTool.run

    def capture(companion, arguments, **options):
        if arguments[0] == "--capture-file-v1" and arguments[3:4] == ["--tart-helper"]:
            arguments = arguments[:3]
        return run(companion, arguments, **options)

    with patch.object(_ArchiveTool, "run", capture):
        yield


@contextmanager
def hosted_source_zip(
    _companion, command, pending, _limit, pin_size, destination, _gh, *upload_names, env, pack=None
):
    """Stand in for the credentialed writer without fetching GitHub repositories."""
    assert command == "--write-hosted-source-zip-v2"
    assert len(upload_names) <= 1
    assert env.keys() <= {"PATH", "HOME", "TMPDIR", "GH_TOKEN", "GH_HOST", "GH_CONFIG_DIR"}
    replies = deque()
    commands = io.BytesIO()
    pins = None
    names = []
    manifest = []
    contents = []
    awaiting_publication = False

    def request(frame):
        nonlocal pins, names
        if pins is None:
            enrolled, _, content = frame.partition(b"\n")
            assert len(content) == int(pin_size)
            pins = {
                url.removeprefix("https://github.com/").removesuffix(".git"): (url, revision)
                for url, revision in json.loads(content).items()
            }
            names = list(pins)
            assert set(names) == set(json.loads(enrolled))
            return names[:4]

        approved = names[:4]
        assert frame == json.dumps(approved, separators=(",", ":")).encode() + b"\n"
        del names[:4]
        for repository in approved:
            url, revision = pins[repository]
            contents.append(pack(repository, revision) if pack else repository.encode())
            manifest.append(
                {
                    "repository": repository,
                    "revision": revision,
                    "url": url,
                    "pack": f"{len(manifest)}.pack",
                    "sha256": hashlib.sha256(contents[-1]).hexdigest(),
                }
            )
        replies.extend([None] * len(approved))
        replies.append(names[:4] or None)
        return None

    def receive(**_options):
        nonlocal awaiting_publication
        if replies:
            return replies.popleft()
        if awaiting_publication:
            assert commands.closed
            return list(_identity(pending.replace(destination).stat()))
        assert not names and commands.closed == (not upload_names)
        encoded = json.dumps(manifest, separators=(",", ":")).encode()
        pending.touch(0o600, exist_ok=False)
        with zipfile.ZipFile(pending, "w") as archive:
            for item, content in zip(manifest, contents, strict=True):
                archive.writestr(item["pack"], content)
            archive.writestr("manifest.json", encoded)
        content = pending.read_bytes()
        receipt = {
            "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "manifest": manifest,
            "manifestSHA256": hashlib.sha256(encoded).hexdigest(),
        }
        if upload_names:
            upload = pending.parent / upload_names[0]
            with upload.open("wb") as stream:
                upload.chmod(0o400)
                upload.unlink()
                stream.write(content)
                stream.flush()
                receipt["uploadIdentity"] = list(_identity(os.fstat(stream.fileno())))
            awaiting_publication = True
        else:
            retained = pending.replace(destination)
            receipt["retainedIdentity"] = list(_identity(retained.stat()))
        replies.append(receipt)
        return None

    yield commands, request, receive
