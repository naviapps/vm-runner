"""Prepare an offline verification ZIP from pinned commits in local Git repositories."""

import argparse
import json
import os
import subprocess
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .archive_tool import _archive_tool
from .artifacts import MAXIMUM_BYTES, staged_output
from .local import _run_source_git
from .sources import MAXIMUM_PIN_BYTES, SOURCE_ZIP_TIMEOUT, manifest_path
from .state import state_directory
from .workspace_source import _identity


def _pack(workspace, local_repositories, pending, *, source_manifest, maximum_bytes, companion):
    limit = (1 << 64) - 1 if maximum_bytes is None else maximum_bytes
    origins = {url: list(os.fsencode(path)) for url, path in local_repositories.items()}
    # Keep the export, append and finalization budgets and allow a staged ZIP readback.
    output = _run_source_git(
        companion,
        [
            "--write-local-source-zip-v3",
            pending,
            str(limit),
            workspace,
            source_manifest,
            str(MAXIMUM_PIN_BYTES),
        ],
        timeout=SOURCE_ZIP_TIMEOUT * (2 * len(origins) + 2),
        input=json.dumps(origins).encode(),
        failure="Cannot prepare the local source archive",
    )
    return json.loads(output)


def _require_pin_identity(workspace, manifest, expected):
    """Recheck the pin path without reading its contents again or following links."""
    changed = "Workspace pins changed while preparing offline sources"
    try:
        with ExitStack() as directories:
            parent, _ = directories.enter_context(state_directory(None, workspace))
            for part in manifest.parts[:-1]:
                parent, _ = directories.enter_context(state_directory(parent, part))
            info = os.stat(manifest.name, dir_fd=parent, follow_symlinks=False)
    except (OSError, ValueError) as error:
        raise ValueError(changed) from error
    if list(_identity(info)) != expected:
        raise ValueError(changed)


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
        if _identity(before)[:-1] != _identity(after)[:-1]:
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
    source_manifest = manifest_path(os.fspath(source_manifest))
    with ExitStack() as opened:
        with staged_output(output, prefix=".local-sources-") as pending:
            receipt = _pack(
                workspace,
                local,
                pending,
                source_manifest=source_manifest,
                maximum_bytes=maximum_bytes,
                companion=companion,
            )
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            try:
                descriptor = os.open(pending, flags)
            except OSError as error:
                raise ValueError("Source archive changed after writing") from error
            stream = opened.enter_context(os.fdopen(descriptor, "rb", buffering=0))
            initial = os.fstat(stream.fileno())
            identity = _identity(initial)
            if receipt.pop("stagedIdentity", None) != list(identity):
                raise ValueError("Source archive changed after writing")
            companion.verify()
            _require_pin_identity(workspace, source_manifest, receipt.pop("pinIdentity", None))
            if _identity(pending.lstat()) != identity:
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
