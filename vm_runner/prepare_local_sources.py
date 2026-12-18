"""Prepare an offline verification ZIP from pinned commits in local Git repositories."""

import json
import os
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .archive_tool import _archive_tool
from .artifacts import MAXIMUM_BYTES
from .sources import SOURCE_ZIP_TIMEOUT, _open_verified_source_archive, _source_zip
from .state import state_directory
from .workspace_source import _identity


def prepare(workspace, repositories, output, *, source_manifest, maximum_bytes=MAXIMUM_BYTES):
    """Publish a verified offline ZIP and return its digest, size, and manifest."""
    output = output.parent.resolve(strict=True) / output.name
    with _prepare(workspace, repositories, output, source_manifest, maximum_bytes) as (verified, _):
        return verified.receipt


@contextmanager
def prepare_windows(
    workspace, repositories, output, *, source_manifest, maximum_bytes=MAXIMUM_BYTES
):
    """Publish an offline ZIP and retain its verified descriptor for the Windows upload.

    Keep the context open through `install_sources(verified_archive=...)`. The
    output directory must be private and the ZIP remains there for inspection.
    """
    from .local_windows import _source_guard, _VerifiedGitSources

    output = output.parent.resolve(strict=True) / output.name
    with (
        state_directory(None, output.parent, owned=True, private=True),
        _prepare(
            workspace,
            repositories,
            output,
            source_manifest,
            min(maximum_bytes, MAXIMUM_BYTES),
        ) as (verified, companion),
    ):
        info, stream = verified.receipt, verified.stream
        after, check = _source_guard(output, stream)
        # Renaming the sealed staging file updates ctime.
        if verified.identity[:-1] != _identity(after)[:-1]:
            raise ValueError("Windows source archive changed during publication")
        snapshot = _VerifiedGitSources(
            stream,
            info["bytes"],
            info["sha256"],
            check,
            _companion=companion,
            manifest_sha256=info["manifestSHA256"],
        )
        yield info, snapshot


@contextmanager
def _prepare(workspace, repositories, output, source_manifest, maximum_bytes):
    companion = _archive_tool()
    limit = (1 << 64) - 1 if maximum_bytes is None else maximum_bytes
    origins = {url: list(os.fsencode(path)) for url, path in repositories.items()}
    env = {key: os.environ[key] for key in ("HOME", "TMPDIR") if key in os.environ}
    env["PATH"] = "/usr/bin:/bin"
    with ExitStack() as opened:
        with tempfile.TemporaryDirectory(dir=output.parent, prefix=".local-sources-") as temporary:
            scratch = Path(temporary)
            (scratch / "origins.json").write_text(json.dumps(origins), encoding="utf-8")
            with _source_zip(
                companion,
                "--prepare-local-source-zip-v1",
                workspace,
                source_manifest,
                output,
                scratch,
                str(limit),
                env=env,
                verify_after=False,
            ) as (commands, _, receive):
                receipt = receive(timeout=SOURCE_ZIP_TIMEOUT * (2 * len(origins) + 2))
                if not isinstance(receipt, dict):
                    raise ValueError("Invalid local source ZIP receipt")
                verified = opened.enter_context(
                    _open_verified_source_archive(
                        scratch / "pending",
                        receipt,
                        receipt.pop("stagedIdentity", None),
                        changed="Source archive changed after writing",
                    )
                )
                # Require the matched helper before approving the native rename.
                companion.verify()
                commands.write(b"\n")
                commands.close()
        yield verified, companion


def main():
    """Keep the installed Python module command as an alias for the native CLI."""
    try:
        companion = _archive_tool()
        os.execv(companion.path, [companion.path, "prepare-local-sources", *sys.argv[1:]])
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"vm-runner-receipt: {error}", file=sys.stderr)
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
