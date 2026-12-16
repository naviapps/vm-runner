"""Prepare an offline verification ZIP from pinned commits in local Git repositories."""

import argparse
import os
import stat
import subprocess
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .artifacts import MAXIMUM_BYTES, copy_with_digest, staged_output
from .local import _archive_tool, _export_source_git_pack
from .sources import _write_archive, pinned_sources, read_pins
from .workspace_source import _identity


def _pack_repository(local, source, destination, *, companion):
    try:
        return _export_source_git_pack(local, destination, source["revision"], companion=companion)
    except ValueError as error:
        raise ValueError(
            f"Cannot export the pinned local commit for {source['url']}: {error}"
        ) from error


def _pack(expected, local_repositories, pending, *, maximum_bytes, companion):
    def packs():
        for index, (url, source) in enumerate(sorted(expected.items())):
            path = pending.parent / f"{index}.pack"
            verified = _pack_repository(local_repositories[url], source, path, companion=companion)
            yield source, path, verified

    return _write_archive(
        pending, packs(), companion=companion, maximum_bytes=maximum_bytes, offline=True
    )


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
    from .local_windows import _source_guard, _ValidatedSource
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
        yield info, _ValidatedSource(stream, info["bytes"], info["sha256"], check)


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
    pins = read_pins(workspace, source_manifest, companion=companion)
    expected = pinned_sources(pins)
    if local.keys() != expected.keys():
        raise ValueError("Local repositories must match the source manifest exactly")
    with ExitStack() as opened:
        with staged_output(output, prefix=".local-sources-") as pending:
            receipt = _pack(
                expected, local, pending, maximum_bytes=maximum_bytes, companion=companion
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
