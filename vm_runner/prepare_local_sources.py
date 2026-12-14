"""Prepare an offline verification ZIP from pinned commits in local Git repositories."""

import argparse
import subprocess
import zipfile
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
    verified = {}

    def packs():
        for index, (url, source) in enumerate(sorted(expected.items())):
            path = pending.parent / f"{index}.pack"
            verified[url] = _pack_repository(local_repositories[url], source, path)
            yield source, path, zipfile.ZipInfo(path.name)

    manifest = _write_archive(pending, packs(), remaining=maximum_bytes)
    if any(item["sha256"] != verified[item["url"]] for item in manifest):
        raise ValueError("Source pack changed after Git verification")
    return manifest


def prepare(workspace, repositories, output, *, source_manifest, maximum_bytes=MAXIMUM_BYTES):
    """Publish a verified offline ZIP and return its digest, size, and manifest."""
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
    if local.keys() != expected.keys():
        raise ValueError("Local repositories must match the source manifest exactly")
    with staged_output(output, prefix=".local-sources-") as pending:
        verified = _pack(expected, local, pending, maximum_bytes=maximum_bytes)
        with pending.open("rb") as stream:
            size, digest = copy_with_digest(stream, None, maximum_bytes=maximum_bytes)
        # Re-read the private archive and bind its bytes to the packs already
        # verified by Git. Imported archives still require their own restores.
        with zipfile.ZipFile(pending) as packed:
            manifest = _archive_manifest(packed, expected, maximum_bytes)
            if manifest != verified:
                raise ValueError("Source archive manifest differs from the verified packs")
            for item in manifest:
                _verify_pack_bytes(packed, item)
        if read_pins(workspace, source_manifest) != pins:
            raise ValueError("Workspace pins changed while preparing offline sources")
        pending.chmod(0o600)
    return {"sha256": digest, "bytes": size, "manifest": manifest}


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
