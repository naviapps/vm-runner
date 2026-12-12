"""Prepare an offline verification ZIP from local Git repositories or pinned GitHub sources."""

import argparse
import subprocess
import tempfile
import zipfile
from pathlib import Path

from .artifacts import MAXIMUM_BYTES, staged_output
from .sources import (
    _export_bundle,
    _offline_git,
    _verify_archive,
    _write_archive,
    bundle,
    pinned_sources,
    read_pins,
)


def _bundle(local, source, destination):
    # Fetch the pin from the absolute local path into a private branch.
    with tempfile.TemporaryDirectory(prefix="local-git-", dir=destination.parent) as temporary:
        bare = Path(temporary)
        git = _offline_git(
            path="/usr/bin:/bin",
            timeout=300,
            error="Cannot export the pinned local commit for " + source["repository"],
        )
        _export_bundle(git, bare, local, destination, source["revision"])


def _pack(expected, local_repositories, pending):
    def bundles():
        for index, (repository, source) in enumerate(sorted(expected.items())):
            local = local_repositories.get(repository)
            path = pending.parent / f"{index}.bundle"
            if local is None:
                try:
                    bundle(source, path)
                except RuntimeError:
                    raise ValueError("Cannot fetch the pinned commit for " + repository) from None
            else:
                _bundle(local, source, path)
            yield source, path, zipfile.ZipInfo(path.name)

    _write_archive(pending, bundles(), remaining=MAXIMUM_BYTES)


def _prepare(workspace, repositories, output, *, source_manifest, fetch=False):
    workspace = workspace.resolve(strict=True)
    output = output.parent.resolve(strict=True) / output.name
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
    if not fetch and local.keys() != expected.keys():
        raise ValueError("Local repositories must match the source manifest exactly")
    with staged_output(output, prefix=".local-sources-") as pending:
        _pack(expected, local, pending)
        if pending.stat().st_size > MAXIMUM_BYTES:
            raise ValueError("Source archive exceeds size limit")
        _verify_archive(pending, expected, maximum_bytes=MAXIMUM_BYTES)
        if read_pins(workspace, source_manifest) != pins:
            raise ValueError("Workspace pins changed while preparing offline sources")
        pending.chmod(0o600)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path, help="Project workspace")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--repository", action="append", metavar="OWNER/REPO=LOCAL_PATH")
    mode.add_argument(
        "--fetch",
        action="store_true",
        help="Fetch exact captured pins from GitHub using the host gh session",
    )
    parser.add_argument(
        "--source-manifest",
        required=True,
        metavar="RELATIVE_PATH",
        help="Workspace-relative JSON file mapping GitHub repositories to full commit SHAs",
    )
    parser.add_argument("--output", type=Path, required=True, help="New ZIP path outside sources")
    args = parser.parse_args(argv)
    repositories = {}
    for mapping in args.repository or ():
        name, separator, path = mapping.partition("=")
        if not separator or not name or not path or name in repositories:
            parser.error("Supply each local source once as OWNER/REPO=LOCAL_PATH")
        repositories[name] = Path(path)
    try:
        print(
            _prepare(
                args.workspace,
                repositories,
                args.output,
                fetch=args.fetch,
                source_manifest=args.source_manifest,
            )
        )
    except subprocess.TimeoutExpired:
        parser.error("Git source preparation timed out")
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
