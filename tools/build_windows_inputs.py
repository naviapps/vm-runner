"""Stage verified installation inputs for an already activated Windows ARM64 guest."""

import argparse
import hashlib
import json
import re
import shutil
import tempfile
import tomllib
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit
from urllib.request import urlopen

from tools.prepared_base import (
    ROOT,
    archive_digest,
    read_runtime_lock,
    runtime_inputs,
    verify_archive,
)
from vm_runner.artifacts import copy_with_digest

RUST_SERVER = "https://static.rust-lang.org"
RUST_DIST = "rust-dist/dist"
RECIPE_FILES = ("bootstrap.ps1", "build-tools.vsconfig", "verify_build_target.py")
MAX_ASSET_BYTES = 1024**3


def asset(pin, host, destination):
    """Normalize an official artifact pin into a guest-verifiable record."""
    url = urlsplit(pin["url"])
    name = PurePosixPath(url.path).name
    if (
        url.scheme != "https"
        or url.netloc != host
        or url.query
        or url.fragment
        or not re.fullmatch(r"[a-zA-Z0-9][-a-zA-Z0-9._]*", name)
    ):
        raise ValueError("Invalid Windows archive pin")
    algorithm, digest = archive_digest(name, pin)
    return {
        "path": f"{destination}/{name}",
        "url": pin["url"],
        "algorithm": algorithm,
        "digest": digest,
    }


def dotnet_asset(pin, architecture):
    host = "builds.dotnet.microsoft.com"
    version = pin["version"]
    url = f"https://{host}/dotnet/Sdk/{version}/dotnet-sdk-{version}-win-{architecture}.zip"
    if (
        not re.fullmatch(r"[1-9][0-9]*(?:\.(?:0|[1-9][0-9]*)){2}", version)
        or pin["url"] != url
        or "sha512" not in pin
    ):
        raise ValueError(f"Windows {architecture} .NET SDK archive does not match its pin")
    return asset(pin, host, "assets")


def windows_contract(root):
    runtime = runtime_inputs("windows-11", read_runtime_lock(root)["windows-11"], {})
    lock = tomllib.loads((root / "provisioning/windows/toolchain.toml").read_text())
    windows = lock["windows"] | {
        "pythonVersion": runtime["python"]["version"],
        "gitVersion": runtime["git"]["version"].removeprefix("v"),
        "dotnetVersion": runtime["dotnet"]["version"],
        "rustVersion": runtime["rustc"]["version"],
    }
    if (
        windows["rustHost"] != "aarch64-pc-windows-msvc"
        or not re.fullmatch(r"[0-9]+", windows["build"])
        or any(
            not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}(?:\.windows\.[0-9]+)?", windows[key])
            for key in (
                "visualStudio",
                "msvc",
                "sdk",
                "rustupVersion",
                "pythonVersion",
                "gitVersion",
                "dotnetVersion",
                "rustVersion",
            )
        )
    ):
        raise ValueError("Invalid Windows toolchain selection")
    tools = lock["assets"]
    if (
        tools["rust-manifest"]["url"]
        != f"{RUST_SERVER}/dist/channel-rust-{windows['rustVersion']}.toml"
        or tools["rustup"]["url"]
        != f"{RUST_SERVER}/rustup/archive/{windows['rustupVersion']}/{windows['rustHost']}/rustup-init.exe"
    ):
        raise ValueError("Rust installer and manifest do not match the selected release")
    assets = {
        "python": asset(runtime["python"], "www.python.org", "assets"),
        "git": asset(runtime["git"], "github.com", "assets"),
        "dotnet": dotnet_asset(runtime["dotnet"], "arm64"),
        "dotnet-x64": dotnet_asset(runtime["dotnet-x64"], "x64"),
        "rustup": asset(tools["rustup"], "static.rust-lang.org", "assets"),
        "build-tools": asset(tools["build-tools"], "download.visualstudio.microsoft.com", "assets"),
        "rust-manifest": asset(tools["rust-manifest"], "static.rust-lang.org", RUST_DIST),
    }
    return windows, assets, runtime


def rust_components(manifest, windows, runtime):
    date = manifest["date"]
    version = windows["rustVersion"]
    if (
        manifest["manifest-version"] != "2"
        or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date)
        or manifest["pkg"]["rust"]["version"].split()[0] != version
    ):
        raise ValueError("Rust release manifest does not match the selected release")
    arm64 = windows["rustHost"]
    packages = {
        "rustc": ("rustc", arm64),
        "cargo": ("cargo", arm64),
        "rust-std-arm64": ("rust-std", arm64),
        "rust-std-x64": ("rust-std", "x86_64-pc-windows-msvc"),
        "clippy": ("clippy-preview", arm64),
        "rustfmt": ("rustfmt-preview", arm64),
    }
    assets = {}
    for name, (package, target) in packages.items():
        selected = manifest["pkg"][package]["target"][target]
        url = f"{RUST_SERVER}/dist/{date}/{package.removesuffix('-preview')}-{version}-{target}.tar.xz"
        pin = {"url": selected["xz_url"], "sha256": selected["xz_hash"]}
        if not selected["available"] or pin["url"] != url:
            raise ValueError(f"Missing expected Rust archive: {name}")
        if name in runtime and any(runtime[name][key] != expected for key, expected in pin.items()):
            raise ValueError(f"Rust archive disagrees with runtime-inputs.toml: {name}")
        assets[name] = asset(pin, "static.rust-lang.org", f"{RUST_DIST}/{date}")
    return assets


def write_asset(name, record, bundle, cache):
    dest = bundle / record["path"]
    dest.parent.mkdir(parents=True, exist_ok=True)
    pin = {record["algorithm"]: record["digest"]}
    if cache is not None:
        source = cache / record["path"]
        if (
            source.is_symlink()
            or not source.is_file()
            or not source.resolve().is_relative_to(cache)
        ):
            raise ValueError(f"Missing regular cached input: {name}")
        verify_archive(name, pin, source, copy_to=dest)
        return dest
    algorithm, expected = archive_digest(name, pin)
    with urlopen(record["url"], timeout=60) as response, dest.open("xb") as stream:
        if urlsplit(response.url).scheme != "https":
            raise ValueError(f"Unexpected non-HTTPS redirect for {name}")
        _, digest = copy_with_digest(
            response,
            stream,
            algorithm=algorithm,
            maximum_bytes=MAX_ASSET_BYTES,
            overflow_message=f"Archive is too large for {name}",
        )
    if digest != expected:
        raise ValueError(f"Archive digest differs for {name}")
    return dest


def stage(root, output, cache=None, *, include_dotnet_x64=False):
    """Publish a verified bundle to an absent path; cache mode never goes online."""
    output = output.expanduser().absolute()
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"Choose an absent bundle output: {output}")
    if cache is not None:
        cache = cache.expanduser().resolve(strict=True)
        if not cache.is_dir():
            raise ValueError("Cache must be a previously staged bundle directory")
    windows, assets, runtime = windows_contract(root)
    if not include_dotnet_x64:
        del assets["dotnet-x64"]
    with tempfile.TemporaryDirectory(prefix=".windows-inputs-", dir=output.parent) as temp:
        bundle = Path(temp)
        recipes = {}
        for name in RECIPE_FILES:
            content = (root / "provisioning/windows" / name).read_bytes()
            (bundle / name).write_bytes(content)
            recipes[name] = hashlib.sha256(content).hexdigest()

        manifest = write_asset("rust-manifest", assets["rust-manifest"], bundle, cache)
        assets |= rust_components(tomllib.loads(manifest.read_text()), windows, runtime)
        for name, record in assets.items():
            if name != "rust-manifest":
                write_asset(name, record, bundle, cache)

        # Rustup requests this companion file before reading the release manifest.
        checksum_path = assets["rust-manifest"]["path"] + ".sha256"
        checksum = f"{assets['rust-manifest']['digest']}  {manifest.name}\n".encode()
        (bundle / checksum_path).write_bytes(checksum)
        assets["rust-manifest-checksum"] = {
            "path": checksum_path,
            "url": assets["rust-manifest"]["url"] + ".sha256",
            "algorithm": "sha256",
            "digest": hashlib.sha256(checksum).hexdigest(),
        }
        record = (
            json.dumps(
                {"schema": 1, "windows": windows, "assets": assets, "recipe": recipes},
                indent=2,
                sort_keys=True,
            ).encode()
            + b"\n"
        )
        (bundle / "bundle.json").write_bytes(record)

        # Reserve the final path without ever replacing an existing directory.
        # The manifest is published last so a partial bundle cannot be accepted.
        output.mkdir(mode=0o700)
        try:
            for item in bundle.iterdir():
                if item.name != "bundle.json":
                    item.rename(output / item.name)
            (bundle / "bundle.json").rename(output / "bundle.json")
        except BaseException:
            shutil.rmtree(output)
            raise
    return hashlib.sha256(record).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New bundle directory in an existing parent")
    parser.add_argument(
        "--cache", type=Path, help="Verify and reuse an existing bundle without downloads"
    )
    parser.add_argument(
        "--include-dotnet-x64", action="store_true", help="Stage the pinned x64 .NET SDK as well"
    )
    args = parser.parse_args()
    try:
        digest = stage(ROOT, args.output, args.cache, include_dotnet_x64=args.include_dotnet_x64)
    except (KeyError, TypeError, ValueError, OSError) as error:
        parser.exit(1, f"{error}\n")
    print(f"bundle.json SHA-256: {digest}")


if __name__ == "__main__":
    main()
