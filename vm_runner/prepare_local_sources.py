"""Prepare an offline verification ZIP from pinned commits in local Git repositories."""

import argparse
import json
import os
import stat
import subprocess
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .artifacts import MAXIMUM_BYTES, copy_with_digest, staged_output
from .local import _archive_tool, _run_source_git
from .sources import MAXIMUM_PIN_BYTES, SOURCE_ZIP_TIMEOUT, manifest_path, read_pins
from .workspace_source import _identity


def _pack(workspace, local_repositories, pending, *, source_manifest, maximum_bytes, companion):
    limit = (1 << 64) - 1 if maximum_bytes is None else maximum_bytes
    origins = {url: list(os.fsencode(path)) for url, path in local_repositories.items()}
    # Keep the combined export, append and finalization budgets of the separate calls.
    output = _run_source_git(
        companion,
        [
            "--write-local-source-zip-v2",
            pending,
            str(limit),
            workspace,
            source_manifest,
            str(MAXIMUM_PIN_BYTES),
        ],
        timeout=SOURCE_ZIP_TIMEOUT * (2 * len(origins) + 1),
        input=json.dumps(origins).encode(),
        failure="Cannot prepare the local source archive",
    )
    receipt, _, pins = output.partition(b"\n")
    if not 0 < len(pins) <= MAXIMUM_PIN_BYTES:
        raise ValueError("Invalid local source archive receipt")
    return json.loads(receipt), pins


def prepare(workspace, repositories, output, *, source_manifest, maximum_bytes=MAXIMUM_BYTES):
    """Publish a verified offline ZIP and return its digest, size, and manifest."""
    output = output.parent.resolve(strict=True) / output.name
    with _prepare(workspace, repositories, output, source_manifest, maximum_bytes) as (info, _, _):
        return info


@contextmanager
def prepare_windows(
    workspace, repositories, output, *, source_manifest, maximum_bytes=MAXIMUM_BYTES
):
    """Publish an offline ZIP and retain its verified descriptor for the Windows upload.

    Keep the context open through `install_sources(verified_archive=...)`. The
    output directory must be private and the ZIP remains there for inspection.
    """
    from .local_windows import _source_guard, _VerifiedGitSources
    from .state import state_directory

    output = output.parent.resolve(strict=True) / output.name
    with (
        state_directory(None, output.parent, owned=True, private=True),
        _prepare(
            workspace,
            repositories,
            output,
            source_manifest,
            min(maximum_bytes, MAXIMUM_BYTES),
        ) as (info, stream, before),
    ):
        after, check = _source_guard(output, stream)
        # Link publication and removal of the staging name update ctime.
        if (
            not os.path.samestat(before, after)
            or before.st_mode != after.st_mode
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
        ):
            raise ValueError("Windows source archive changed during publication")
        snapshot = _VerifiedGitSources(
            stream, info["bytes"], info["sha256"], check, manifest_sha256=info["manifestSHA256"]
        )
        yield info, snapshot


@contextmanager
def _prepare(workspace, repositories, output, source_manifest, maximum_bytes):
    workspace = workspace.resolve(strict=True)
    if output.exists() or output.is_symlink():
        raise ValueError("Source archive output already exists")
    local = {name: path.resolve(strict=True) for name, path in repositories.items()}
    if any(
        parent.samefile(path)
        for parent in (output.parent, *output.parent.parents)
        for path in (workspace, *local.values())
    ):
        raise ValueError("Source archive output must be outside the workspace and dependencies")
    companion = _archive_tool()
    source_manifest = manifest_path(os.fspath(source_manifest)).as_posix()
    with ExitStack() as opened:
        with staged_output(output, prefix=".local-sources-") as pending:
            receipt, pins = _pack(
                workspace,
                local,
                pending,
                source_manifest=source_manifest,
                maximum_bytes=maximum_bytes,
                companion=companion,
            )
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            stream = opened.enter_context(os.fdopen(os.open(pending, flags), "rb", buffering=0))
            initial = os.fstat(stream.fileno())
            if not stat.S_ISREG(initial.st_mode):
                raise ValueError("Expected an ordinary source ZIP")
            # Bind the retained descriptor to the exact ZIP bytes written from Git's verified packs.
            size, digest = copy_with_digest(stream, None, maximum_bytes=maximum_bytes)
            if (size, digest) != (receipt["bytes"], receipt["sha256"]):
                raise ValueError("Source archive changed after writing")
            stream.seek(0)
            if read_pins(workspace, source_manifest, companion=companion) != pins:
                raise ValueError("Workspace pins changed while preparing offline sources")
            if size != initial.st_size or _identity(pending.lstat()) != _identity(initial):
                raise ValueError("Source archive changed while preparing offline sources")
        yield receipt, stream, initial


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path, help="Project workspace")
    parser.add_argument("--repository", required=True, action="append", metavar="URL=LOCAL_PATH")
    parser.add_argument(
        "--source-manifest",
        required=True,
        metavar="RELATIVE_PATH",
        help="Workspace-relative JSON file mapping HTTPS repository URLs to full commit SHAs",
    )
    parser.add_argument("--output", type=Path, required=True, help="New ZIP path outside sources")
    args = parser.parse_args(argv)
    repositories = {}
    for mapping in args.repository:
        url, separator, path = mapping.partition("=")
        if not separator or not url or not path or url in repositories:
            parser.error("Supply each local source once as URL=LOCAL_PATH")
        repositories[url] = Path(path)
    try:
        output = args.output.parent.resolve(strict=True) / args.output.name
        prepare(args.workspace, repositories, output, source_manifest=args.source_manifest)
        print(output)
    except subprocess.TimeoutExpired:
        parser.error("Source preparation timed out")
    except (OSError, RuntimeError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
