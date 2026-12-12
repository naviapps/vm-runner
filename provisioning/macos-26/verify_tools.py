"""Check the locked inputs and record the observed tools of a clean macOS guest."""

import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ASSETS = ("python", "node", "dotnet", "mise", "rustc", "cargo", "rust-std", "clippy", "rustfmt")
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
XCODE_IDENTIFIER = "com.apple.dt.Xcode"
XCODE_TEAM = "59GAB85EFG"


def digest(path, algorithm="sha256"):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular file: {path}")
    with path.open("rb") as source:
        return hashlib.file_digest(source, algorithm).hexdigest()


def lock(path):
    with path.open("rb") as source:
        return tomllib.load(source)


def checked_version(value):
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", value):
        raise ValueError("Invalid release version in input lock")
    return value


def run(*args, env=None, timeout=90):
    return subprocess.run(
        args,
        check=True,
        capture_output=True,
        text=True,
        env=env if env is not None else {"PATH": SYSTEM_PATH, "LC_ALL": "C"},
        timeout=timeout,
    )


def current_os(expected):
    result = {
        "version": run("/usr/bin/sw_vers", "-productVersion").stdout.strip(),
        "build": run("/usr/bin/sw_vers", "-buildVersion").stdout.strip(),
        "architecture": platform.machine(),
    }
    if result != {
        "version": expected["version"],
        "build": expected["build"],
        "architecture": "arm64",
    }:
        raise ValueError(f"Unexpected macOS version/build/architecture: {result}")
    return result


def preflight(assets, base_lock, runtime_lock):
    base = lock(base_lock)
    current_os(base["macos"])
    runtime = lock(runtime_lock)["macos-26"]
    for name in ASSETS:
        pin = runtime[name]
        algorithms = {"sha256", "sha512"} & pin.keys()
        if len(algorithms) != 1:
            raise ValueError(f"Expected exactly one checksum for {name}")
        algorithm = algorithms.pop()
        if digest(assets / name, algorithm) != pin[algorithm]:
            raise ValueError(f"Archive checksum differs for {name}")
    print(checked_version(base["xcode"]["version"]), checked_version(runtime["mise"]["version"]))


def check_xcode(app, expected):
    if app.is_symlink() or not app.is_dir():
        raise ValueError(f"Expected an Xcode application bundle: {app}")
    run(
        "/usr/bin/codesign",
        "--verify",
        "--deep",
        "--strict",
        f'-R=anchor apple generic and identifier "{XCODE_IDENTIFIER}"',
        app,
        timeout=300,
    )
    details = run("/usr/bin/codesign", "--display", "--verbose=4", app).stderr.splitlines()
    if f"TeamIdentifier={XCODE_TEAM}" not in details:
        raise ValueError("Xcode was not signed by the pinned Apple signing team")
    with (app / "Contents/version.plist").open("rb") as source:
        version = plistlib.load(source)
    if (
        version["CFBundleShortVersionString"] != expected["version"]
        or version["ProductBuildVersion"] != expected["build"]
    ):
        raise ValueError("Xcode application version/build does not match the input lock")


def native_smoke(root, developer, versions, scratch):
    home = scratch / "home"
    home.mkdir()
    env = {
        "PATH": f"{root}/rust/bin:{root}/python/bin:{root}/node/bin:{root}/dotnet:{SYSTEM_PATH}",
        "HOME": str(home),
        "TMPDIR": str(scratch),
        "LC_ALL": "C",
        "DEVELOPER_DIR": str(developer),
        "CARGO_HOME": str(scratch / "cargo-home"),
        "DOTNET_ROOT": str(root / "dotnet"),
        "DOTNET_CLI_HOME": str(home),
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_GENERATE_ASPNET_CERTIFICATE": "false",
        "DOTNET_NOLOGO": "1",
        "NUGET_PACKAGES": str(scratch / "nuget-packages"),
    }
    swift = scratch / "smoke.swift"
    swift.write_text('print("ok")\n', encoding="utf-8")
    binary = scratch / "swift-smoke"
    run(
        "/usr/bin/xcrun",
        "--sdk",
        "macosx",
        "swiftc",
        "-module-cache-path",
        scratch / "modules",
        swift,
        "-o",
        binary,
        env=env,
        timeout=180,
    )
    if run(binary, env=env).stdout.strip() != "ok":
        raise ValueError("Swift smoke program failed")

    rust = scratch / "rust"
    (rust / "src").mkdir(parents=True)
    cargo_manifest = rust / "Cargo.toml"
    cargo_manifest.write_text(
        '[package]\nname = "smoke"\nversion = "0.0.0"\nedition = "2024"\n', encoding="utf-8"
    )
    (rust / "src/main.rs").write_text('fn main() { println!("ok"); }\n', encoding="utf-8")
    cargo = root / "rust/bin/cargo"
    run(cargo, "build", "--offline", "--manifest-path", cargo_manifest, env=env)
    if run(rust / "target/debug/smoke", env=env).stdout.strip() != "ok":
        raise ValueError("Rust smoke program failed")

    framework = f"net{versions['dotnet'].split('.')[0]}.0"
    net = scratch / "dotnet"
    net.mkdir()
    project = net / "smoke.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
        f"<TargetFramework>{framework}</TargetFramework></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    (net / "Program.cs").write_text('System.Console.WriteLine("ok");\n', encoding="utf-8")
    config = net / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear/></packageSources></configuration>\n",
        encoding="utf-8",
    )
    dotnet = root / "dotnet/dotnet"
    run(dotnet, "restore", project, "--configfile", config, env=env)
    if run(dotnet, "run", "--project", project, "--no-restore", env=env).stdout.strip() != "ok":
        raise ValueError(".NET smoke program failed")


def observe(root):
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("Expected a real, absolute guest tools directory")
    base_path = root / "base-inputs.toml"
    runtime_path = root / "runtime-inputs.toml"
    base = lock(base_path)
    runtime = lock(runtime_path)["macos-26"]
    os_version = current_os(base["macos"])
    xcode_version = checked_version(base["xcode"]["version"])
    app = Path(f"/Applications/Xcode_{xcode_version}.app")
    check_xcode(app, base["xcode"])
    developer = app / "Contents/Developer"
    if run("/usr/bin/xcode-select", "-p").stdout.strip() != str(developer):
        raise ValueError("The prepared Xcode is not selected")
    xcode = run("/usr/bin/xcodebuild", "-version").stdout.strip()
    if xcode != f"Xcode {xcode_version}\nBuild version {base['xcode']['build']}":
        raise ValueError("The selected Xcode reports an unexpected version/build")
    runtimes = json.loads(run("/usr/bin/xcrun", "simctl", "list", "runtimes", "--json").stdout)[
        "runtimes"
    ]
    if any(
        not item["identifier"].startswith("com.apple.CoreSimulator.SimRuntime.macOS-")
        for item in runtimes
    ):
        raise ValueError("Unexpected additional simulator runtime in the macOS base")
    automation = run("/usr/bin/automationmodetool").stdout
    if "DOES NOT REQUIRE user authentication" not in automation:
        raise ValueError("The guest still requires interactive UI automation authorization")

    rustc = root / "rust/bin/rustc"
    rust_version = run(rustc, "--version", "--verbose").stdout.splitlines()
    if "host: aarch64-apple-darwin" not in rust_version:
        raise ValueError("Expected native Apple Silicon Rust")
    actual = {
        "python": platform.python_version(),
        "node": run(
            root / "node/bin/node", "-p", "process.arch === 'arm64' && process.versions.node"
        ).stdout.strip(),
        "dotnet": run(root / "dotnet/dotnet", "--version").stdout.strip(),
        "rust": next(
            line.removeprefix("release: ") for line in rust_version if line.startswith("release: ")
        ),
    }
    expected = {name: runtime[name if name != "rust" else "rustc"]["version"] for name in actual}
    if actual != expected:
        raise ValueError(f"Unexpected native tool versions: {actual}")
    cargo = run(root / "rust/bin/cargo", "--version").stdout.strip()
    if cargo.split()[1] != runtime["cargo"]["version"]:
        raise ValueError("Unexpected native Cargo version")
    clippy = run(root / "rust/bin/clippy-driver", "--version").stdout.strip()
    rustfmt = run(root / "rust/bin/rustfmt", "--version").stdout.strip()

    mise_version = checked_version(runtime["mise"]["version"])
    mise = Path(f"/opt/homebrew/Cellar/mise/{mise_version}/bin/mise")
    mise_digest = digest(mise)
    if mise_digest != runtime["mise"]["executable_sha256"] or not os.access(mise, os.X_OK):
        raise ValueError("Installed mise launcher does not match the pinned executable")
    with tempfile.TemporaryDirectory(prefix="vm-runner-tool-smoke-") as temporary:
        scratch = Path(temporary)
        mise_actual = run(
            mise, "--version", env={"PATH": SYSTEM_PATH, "HOME": temporary}
        ).stdout.strip()
        if not mise_actual.startswith(f"{mise_version} macos-arm64 "):
            raise ValueError("Unexpected native mise version")
        native_smoke(root, developer, actual, scratch)

    return {
        "schema": 2,
        "macOS": os_version,
        "stockXcode": {
            "version": xcode,
            "developerDirectory": str(developer),
            "teamIdentifier": XCODE_TEAM,
        },
        "runtimeVersions": actual,
        "rustTools": {"cargo": cargo, "clippy": clippy, "rustfmt": rustfmt},
        "uiAutomation": {"requiresAuthentication": False},
        "mise": {"version": mise_actual, "launcherSha256": mise_digest},
        "inputLocks": {"baseSha256": digest(base_path), "runtimeSha256": digest(runtime_path)},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("preflight", "xcode", "record", "verify"))
    parser.add_argument("paths", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        if args.action == "preflight":
            preflight(*args.paths)
        elif args.action == "xcode":
            app, base_lock = args.paths
            check_xcode(app, lock(base_lock)["xcode"])
        else:
            (root,) = args.paths
            manifest = root / "manifest.json"
            data = (json.dumps(observe(root), indent=2, sort_keys=True) + "\n").encode()
            if args.action == "record":
                with manifest.open("xb") as destination:
                    destination.write(data)
            elif manifest.is_symlink() or manifest.read_bytes() != data:
                raise ValueError("Observed tools differ from the sealed guest manifest")
            print(hashlib.sha256(data).hexdigest())
    except (
        KeyError,
        OSError,
        StopIteration,
        TypeError,
        ValueError,
        subprocess.SubprocessError,
    ) as error:
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            print(error.stderr.rstrip(), file=sys.stderr)
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
