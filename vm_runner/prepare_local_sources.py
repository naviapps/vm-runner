"""Prepare an offline verification ZIP from local Git repositories or pinned GitHub sources."""

import argparse
import os
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path

from .artifacts import MAXIMUM_BYTES, staged_output
from .sources import (
    MAXIMUM_PIN_BYTES,
    SOURCE_PINS,
    SOURCE_REF,
    _export_bundle,
    _offline_git,
    _resolve_pins,
    _verify_archive,
    _write_archive,
    bundle,
)


def _read_pins(workspace, *, cargo_only=False):
    """Capture bounded pin bytes without following links in the workspace."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    result = {}

    def read(directory, relative):
        try:
            descriptor = os.open(relative.rsplit("/", 1)[-1], file_flags, dir_fd=directory)
        except FileNotFoundError:
            return
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAXIMUM_PIN_BYTES:
                raise ValueError("Source pins require bounded regular files")
            data = stream.read(MAXIMUM_PIN_BYTES + 1)
        if len(data) > MAXIMUM_PIN_BYTES:
            raise ValueError("Source pins exceed size limit")
        result[relative] = data

    directory = os.open(workspace, directory_flags)
    try:
        for path, (key, _) in SOURCE_PINS.items():
            if "/" not in path and (not cargo_only or key == "cargo_sources"):
                read(directory, path)
        if cargo_only:
            return result
        try:
            tools = os.open("tools", directory_flags, dir_fd=directory)
        except FileNotFoundError:
            return result
        except NotADirectoryError:
            info = os.stat("tools", dir_fd=directory, follow_symlinks=False)
            if stat.S_ISREG(info.st_mode):
                return result
            raise
        try:
            for path in SOURCE_PINS:
                if path.startswith("tools/"):
                    read(tools, path)
        finally:
            os.close(tools)
    finally:
        os.close(directory)
    return result


def _bundle(local, source, destination):
    # Fetch the pin from the absolute local path into a private branch.
    with tempfile.TemporaryDirectory(prefix="local-git-", dir=destination.parent) as temporary:
        bare = Path(temporary)
        git = _offline_git(
            path="/usr/bin:/bin",
            timeout=300,
            error="Cannot export the pinned local commit for " + source["repository"],
        )
        _export_bundle(git, bare, local, destination, {SOURCE_REF: source["revision"]})


def _pack(expected, repositories, pending):
    def bundles():
        for index, (repository, local) in enumerate(sorted(repositories.items())):
            source = expected[repository]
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


def _prepare(workspace, repositories, output, *, fetch=False, cargo_only=False):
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
    pins = _read_pins(workspace, cargo_only=cargo_only)
    # Match text-mode reads while comparing raw bytes for the final drift check.
    expected, required = _resolve_pins(
        (name, data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n"))
        for name, data in pins.items()
    )
    if cargo_only and not expected:
        raise ValueError("Cargo.lock must identify immutable GitHub source commits")
    if fetch and not expected:
        raise ValueError("Workspace has no pinned GitHub sources to fetch")
    if local.keys() - expected.keys():
        raise ValueError("Every local repository must match a captured pin")
    if cargo_only and not fetch and expected.keys() - local.keys():
        raise ValueError("Local repositories must include every captured Cargo Git pin")
    if not fetch and required - local.keys():
        raise ValueError("Local repositories must include every captured tooling pin")
    with staged_output(output, prefix=".local-sources-") as pending:
        _pack(expected, dict.fromkeys(expected) if fetch else local, pending)
        if pending.stat().st_size > MAXIMUM_BYTES:
            raise ValueError("Source archive exceeds size limit")
        _verify_archive(pending, expected, required, maximum_bytes=MAXIMUM_BYTES)
        if _read_pins(workspace, cargo_only=cargo_only) != pins:
            raise ValueError("Workspace pins changed while preparing offline sources")
        pending.chmod(0o600)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path, help="Workspace with pinned source manifests")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--repository", action="append", metavar="OWNER/REPO=LOCAL_PATH")
    mode.add_argument(
        "--fetch",
        action="store_true",
        help="Fetch exact captured pins from GitHub using the host gh session",
    )
    parser.add_argument(
        "--cargo-only",
        action="store_true",
        help="Export exactly the GitHub sources pinned by Cargo.lock",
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
                cargo_only=args.cargo_only,
            )
        )
    except subprocess.TimeoutExpired:
        parser.error("Git source preparation timed out")
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
