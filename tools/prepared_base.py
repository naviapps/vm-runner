"""Check the versioned prepared-base record and local provisioning inputs."""

import argparse
import hashlib
import json
import re
import tarfile
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
HASH_LENGTHS = {"sha256": 64, "sha512": 128}
PUBLIC_HOSTS = {
    "builds.dotnet.microsoft.com",
    "github.com",
    "nodejs.org",
    "static.rust-lang.org",
    "www.python.org",
}
RUNTIME_ROLES = {
    "macos-26": {
        "python": "python",
        "node": "node",
        "dotnet": "dotnet",
        "mise": "mise",
        "rustc": "rust",
        "cargo": "rust",
        "rust-std": "rust",
        "clippy": "rust",
        "rustfmt": "rust",
    },
    "windows-11": {
        "python": "python",
        "git": "git",
        "dotnet": "dotnet",
        "dotnet-x64": "dotnet",
        "rustc": "rust",
        "cargo": "rust",
        "rust-std-arm64": "rust",
        "rust-std-x64": "rust",
    },
}


def read_runtime_lock(root):
    lock = tomllib.loads((root / "provisioning/runtime-inputs.toml").read_text())
    if set(lock) != set(RUNTIME_ROLES):
        raise ValueError("Unexpected runtime input profiles")
    return lock


def archive_digest(name, pin):
    algorithms = HASH_LENGTHS.keys() & pin.keys()
    if len(algorithms) != 1:
        raise ValueError(f"Expected one archive digest for {name}")
    algorithm = algorithms.pop()
    digest = pin[algorithm]
    if not isinstance(digest, str) or not re.fullmatch(
        rf"[a-f0-9]{{{HASH_LENGTHS[algorithm]}}}", digest
    ):
        raise ValueError(f"Invalid archive digest for {name}")
    return algorithm, digest


def runtime_inputs(profile, entries, versions):
    expected = RUNTIME_ROLES[profile]
    if set(entries) != set(expected):
        raise ValueError(f"Incomplete runtime inputs for {profile}")

    profile_versions = versions.copy()
    for name, asset in entries.items():
        key = f"{profile}.{name}"
        runtime = expected[name]
        if (
            asset["runtime"] != runtime
            or profile_versions.setdefault(runtime, asset["version"]) != asset["version"]
        ):
            raise ValueError(f"Runtime version drift for {key}")
        algorithm, digest = archive_digest(key, asset)
        url = urlsplit(asset["url"])
        if key == "macos-26.mise":
            pinned = (
                url.netloc == "ghcr.io"
                and url.path == f"/v2/homebrew/core/mise/blobs/sha256:{digest}"
                and algorithm == "sha256"
                and asset["bottle_tag"] == "arm64_tahoe"
                and re.fullmatch(r"[a-f0-9]{64}", asset["executable_sha256"])
            )
        else:
            pinned = url.netloc in PUBLIC_HOSTS and asset["version"] in url.path
        if url.scheme != "https" or url.query or url.fragment or not pinned:
            raise ValueError(f"Invalid pinned archive for {key}")
    return entries


def read_contract(root):
    config = tomllib.loads((root / "vm_runner/config.example.toml").read_text())
    manifest = (root / "provisioning/macos-26/tool-manifest.json").read_bytes()
    observed = json.loads(manifest)
    macos = config["profiles"]["macos-26"]
    if (
        observed["schema"] != 1
        or observed["vendorImage"] != macos["image"]
        or observed["runnerArchiveSha256"] != config["runner"]["macos"]["sha256"]
    ):
        raise ValueError("Prepared manifest and example profile disagree")

    versions = observed["runtimeVersions"]
    if not isinstance(versions, dict):
        raise ValueError("Invalid prepared runtime versions")
    assets = {
        f"{profile}.{name}": asset
        for profile, entries in read_runtime_lock(root).items()
        for name, asset in runtime_inputs(
            profile, entries, versions if profile == "macos-26" else {}
        ).items()
    }
    return manifest, assets


def verify_archive(name, pin, path, *, copy_to=None):
    """Check pinned bytes, optionally copying them into a private staging directory."""
    algorithm, expected = archive_digest(name, pin)
    path = Path(path)
    if not path.is_file():
        raise ValueError(f"Expected a local archive for {name}")
    with path.open("rb") as stream:
        if copy_to is None:
            digest = hashlib.file_digest(stream, algorithm).hexdigest()
        else:
            # Keep the direct verification script self-contained.
            from vm_runner.artifacts import copy_with_digest

            with copy_to.open("xb") as output:
                _, digest = copy_with_digest(stream, output, algorithm=algorithm)
    if digest != expected:
        raise ValueError(f"Archive digest differs for {name}")
    if name == "macos-26.mise":
        with tarfile.open(copy_to if copy_to is not None else path, "r:gz") as bottle:
            member = bottle.getmember(f"mise/{pin['version']}/bin/mise")
            if not member.isfile():
                raise ValueError("Prepared mise launcher is not a regular file")
            with bottle.extractfile(member) as launcher:
                if hashlib.file_digest(launcher, "sha256").hexdigest() != pin["executable_sha256"]:
                    raise ValueError("Prepared mise launcher digest differs")


def verify(root, installed_manifest=None, asset=None):
    manifest, assets = read_contract(root)
    if installed_manifest is not None and installed_manifest.read_bytes() != manifest:
        raise ValueError("Installed manifest differs from the recorded macOS base")
    if asset is not None:
        name, path = asset
        if name not in assets:
            raise ValueError(f"Unknown runtime input: {name}")
        verify_archive(name, assets[name], path)
    return hashlib.sha256(manifest).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed-manifest", type=Path)
    parser.add_argument("--asset", nargs=2, metavar=("NAME", "FILE"))
    args = parser.parse_args()
    try:
        digest = verify(ROOT, args.installed_manifest, args.asset)
    except (KeyError, TypeError, ValueError, OSError, tarfile.TarError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Verified {args.asset[0]}" if args.asset else digest)


if __name__ == "__main__":
    main()
