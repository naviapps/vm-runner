"""Prepare an offline verification ZIP from pinned commits in local Git repositories."""

import argparse
import os
import subprocess
import zipfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .artifacts import MAXIMUM_BYTES, copy_with_digest, staged_output
from .git_pack import export_git_pack
from .sources import (
    _archive_manifest,
    _offline_git,
    _verify_pack_bytes,
    _write_archive,
    pinned_sources,
    read_pins,
)
from .workspace_source import _identity


def _pack_repository(local, source, destination):
    git = _offline_git(
        path="/usr/bin:/bin",
        timeout=300,
        error="Cannot export the pinned local commit for " + source["url"],
    )
    return export_git_pack(
        git, local.as_uri(), destination, source["revision"], capture_sha256=True
    )


def _pack(expected, local_repositories, pending, *, maximum_bytes):
    def packs():
        for index, (url, source) in enumerate(sorted(expected.items())):
            path = pending.parent / f"{index}.pack"
            verified = _pack_repository(local_repositories[url], source, path)
            yield source, path, zipfile.ZipInfo(path.name), verified

    return _write_archive(pending, packs(), remaining=maximum_bytes)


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
    from .local_windows import _source_guard, _validate_source_zip, _ValidatedSource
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
            validate=_validate_source_zip,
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
def _prepare(workspace, repositories, output, source_manifest, maximum_bytes, *, validate=None):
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
    pins = read_pins(workspace, source_manifest)
    expected = pinned_sources(pins)
    if local.keys() != expected.keys():
        raise ValueError("Local repositories must match the source manifest exactly")
    with ExitStack() as opened:
        with staged_output(output, prefix=".local-sources-") as pending:
            verified = _pack(expected, local, pending, maximum_bytes=maximum_bytes)
            pending.chmod(0o600)
            # The validator can seek and read this descriptor in a subprocess.
            stream = opened.enter_context(pending.open("rb", buffering=0))
            initial = os.fstat(stream.fileno())
            size, digest = copy_with_digest(stream, None, maximum_bytes=maximum_bytes)
            # Re-read the private archive and bind its bytes to the packs already
            # verified by Git. Imported archives still require their own restores.
            with zipfile.ZipFile(stream) as packed:
                manifest = _archive_manifest(packed, expected, maximum_bytes)
                if manifest != verified:
                    raise ValueError("Source archive manifest differs from the verified packs")
                for item in manifest:
                    _verify_pack_bytes(packed, item)
            if validate is not None:
                validate(stream)
            if read_pins(workspace, source_manifest) != pins:
                raise ValueError("Workspace pins changed while preparing offline sources")
            if size != initial.st_size or _identity(pending.lstat()) != _identity(initial):
                raise ValueError("Source archive changed while preparing offline sources")
        yield {"sha256": digest, "bytes": size, "manifest": manifest}, stream, initial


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
        parser.error("Git source preparation timed out")
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
