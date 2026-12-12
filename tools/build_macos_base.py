"""Build and verify a local macOS Tart base from the pinned Apple restore image."""

import argparse
import json
import os
import platform
import plistlib
import re
import secrets
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from xml.parsers.expat import ExpatError

from vm_runner.local import execute_job
from vm_runner.state import Lease, write_json
from vm_runner.vm import fingerprint, vm_name

from .macos_base_inputs import load_inputs, stage_assets, stage_ipsw

ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / "provisioning/macos-26"
WORK = Path.home() / "Library/Application Support/vm-runner/base-build"
TOOLS_ROOT = "/Users/admin/navi-ci-tools"
TART_VERSION = "2.41.1"
XCODE_LICENSE_PREFERENCES = Path("/Library/Preferences/com.apple.dt.Xcode.plist")


def require_tool(name):
    tool = shutil.which(name)
    if tool is None:
        raise RuntimeError(f"Install {name} before building a macOS base")
    return str(Path(tool).resolve(strict=True))


def find_tart():
    launcher = Path(require_tool("tart"))
    # Homebrew's bin/tart is a shell wrapper. Prefer the app binary for VM PID checks.
    binary = "libexec/tart.app/Contents/MacOS/tart"
    for candidate in (
        launcher.parent.parent / "opt/tart" / binary,
        launcher.parent.parent / binary,
    ):
        if candidate.is_file():
            return str(candidate.resolve(strict=True))
    return str(launcher)


def require_tart_version(tart):
    if subprocess.check_output([tart, "--version"], text=True, timeout=15).strip() != TART_VERSION:
        raise RuntimeError(f"Use Tart {TART_VERSION} for this base build")


def validate_xcode(path):
    path = path.expanduser().resolve(strict=True)
    if path.suffix == ".xip" and path.is_file():
        return path
    if path.suffix == ".app" and (path / "Contents/Developer/usr/bin/xcodebuild").is_file():
        return path
    raise ValueError("Supply the pinned Xcode .xip or an installed Apple-signed Xcode .app")


def require_pinned_xcode(xcode, pin):
    if xcode.suffix == ".xip":
        return
    expected = f"Xcode {pin['version']} ({pin['build']})"
    try:
        with (xcode / "Contents/version.plist").open("rb") as source:
            info = plistlib.load(source)
    except (OSError, plistlib.InvalidFileException, ExpatError) as error:
        raise ValueError(f"Cannot read the installed Xcode version. Supply {expected}.") from error
    if not isinstance(info, dict) or (
        info.get("CFBundleShortVersionString"),
        info.get("ProductBuildVersion"),
    ) != (pin["version"], pin["build"]):
        raise ValueError(f"The installed Xcode does not match the pin. Supply {expected}.")


def base_parser(description, name, work):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--xcode", required=True, type=Path)
    parser.add_argument(
        "--accept-xcode-license",
        action="store_true",
        help="Accept the pinned Xcode and SDK agreement in the guest after reviewing it",
    )
    parser.add_argument("--name", default=name)
    parser.add_argument("--work-dir", type=Path, default=work)
    parser.add_argument("--tart", type=Path, help="Absolute path to the native Tart binary")
    return parser


def require_xcode_license(xcode, accepted):
    if accepted:
        return
    if xcode.suffix == ".app":
        try:
            with (xcode / "Contents/Resources/LicenseInfo.plist").open("rb") as source:
                license_info = plistlib.load(source)
            with XCODE_LICENSE_PREFERENCES.open("rb") as source:
                host_agreements = plistlib.load(source)
            if (
                isinstance(license_info, dict)
                and isinstance(host_agreements, dict)
                and license_info.get("licenseType") == "GM"
                and isinstance(license_info.get("licenseID"), str)
                and license_info["licenseID"] == host_agreements.get("IDELastGMLicenseAgreedTo")
            ):
                return
        except (OSError, plistlib.InvalidFileException):
            pass
    raise ValueError("Review the Xcode and SDK agreement, then pass --accept-xcode-license")


def stage_payload(work, payload, inputs, xcode, *, base_lock):
    # Share a purpose-built directory, never the checkout or the user's Xcode directory.
    payload.chmod(0o755)
    stage_assets(ROOT, work / "downloads", payload, inputs)
    for source in (
        ROOT / "provisioning/runtime-inputs.toml",
        ROOT / "provisioning/tart-guest-agent.plist",
        *(RECIPE / name for name in ("provision.sh", "verify_tools.py")),
    ):
        shutil.copyfile(source, payload / source.name)
    (payload / "base-inputs.toml").write_bytes(base_lock)
    if xcode.suffix == ".xip":
        subprocess.run(["/bin/cp", "-cp", xcode, payload / "Xcode.xip"], check=True)
    else:
        # Transport one file: VirtioFS cannot copy some nested Xcode symlinks.
        subprocess.run(
            [
                "/usr/bin/ditto",
                "-c",
                "-k",
                "--sequesterRsrc",
                "--keepParent",
                "--zlibCompressionLevel",
                "1",
                xcode,
                payload / "Xcode.zip",
            ],
            check=True,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )


def packer_command(argv, env, password=None):
    with subprocess.Popen(
        argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"
    ) as process:
        for line in process.stdout:
            # The builder's temporary VNC credential must never reach the log.
            if re.search(r"password|vnc://", line, re.IGNORECASE):
                continue
            print(line.replace(password, "[redacted]") if password else line, end="", flush=True)
        if process.wait():
            raise RuntimeError(f"Packer {argv[1]} exited with status {process.returncode}")


def verify_clone(work, tart, name):
    identity = fingerprint(work / "tart/vms" / name)
    host = {"state": str(work / "verify-state"), "tart_home": str(work / "tart"), "tart": tart}
    profile = {"cpu": 4, "memory": 8192, "boot_timeout": 420}
    result = {}

    def operation(session):
        disabled = session.execute(
            ["/bin/launchctl", "print-disabled", "system"],
            stdout=subprocess.PIPE,
            timeout=30,
        ).stdout.decode()
        if not re.search(r'"com\.openssh\.sshd"\s*=>\s*(?:disabled|true)\b', disabled):
            raise ValueError("Remote Login is not disabled in the verification clone")
        observed = (
            session.execute(
                ["/bin/bash", f"{TOOLS_ROOT}/provision.sh", "verify", TOOLS_ROOT],
                stdout=subprocess.PIPE,
                timeout=1200,
            )
            .stdout.decode()
            .strip()
        )
        if not re.fullmatch(r"[a-f0-9]{64}", observed):
            raise ValueError("The guest verifier did not report a valid manifest SHA-256")
        result["manifest_sha256"] = observed

    directory, receipt = execute_job(
        host,
        profile,
        work / "verification",
        operation,
        clone_source={"name": name, "identity": identity},
        guest_offline=True,
    )
    if receipt["exitCode"] or receipt["state"] != "finished":
        raise RuntimeError(f"Fresh offline clone failed; inspect {directory}")
    return {"name": name, "identity": identity, **result, "receipt": str(directory / "lease.json")}


def validate_work_path(work):
    if any(character in str(work) for character in ":,\n\r"):
        raise ValueError("The work directory cannot contain a colon, comma or newline")


@contextmanager
def private_build_storage(work, tart, name, *, inventory_timeout=None, tool_environment=None):
    """Hold the build lease from the Tart inventory check through offline verification."""
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    tart_home = work / "tart"
    if work.stat().st_uid != os.getuid() or work.stat().st_mode & 0o077 or tart_home.is_symlink():
        raise ValueError("Use a private work directory owned by your account")
    with Lease(work / "build-state"):
        env = {
            **(tool_environment or {}),
            "PATH": f"{Path(tart).parent}:{os.environ['PATH']}",
            "HOME": str(Path.home()),
            "TART_HOME": str(tart_home),
            "TART_NO_AUTO_PRUNE": "1",
        }
        inventory = json.loads(
            subprocess.check_output(
                [tart, "list", "--source", "local", "--format", "json"],
                env=env,
                timeout=inventory_timeout,
            )
        )
        if any(vm["Name"] == name or vm["Running"] for vm in inventory):
            raise RuntimeError("The target name already exists or a VM is running in build storage")
        yield env


def record_verified_base(work, tart, name):
    result = verify_clone(work, tart, name)
    output = work / f"{name}.json"
    write_json(output, result)
    print(f"Verified stopped VM {name}; manifest and clone receipt: {output}")


def build(work, xcode, name, tart):
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise RuntimeError("Building a macOS Tart base requires an Apple Silicon Mac")
    if Path(tart).name != "tart":
        raise ValueError("Packer requires the selected Tart executable to be named tart")
    require_tart_version(tart)
    validate_work_path(work)
    packer = require_tool("packer")
    inputs, base_lock = load_inputs(ROOT)
    require_pinned_xcode(xcode, inputs["xcode"])
    with private_build_storage(
        work,
        tart,
        name,
        tool_environment={
            "PACKER_PLUGIN_PATH": str(work / "packer-plugins"),
            "CHECKPOINT_DISABLE": "1",
        },
    ) as env:
        packer_command([packer, "init", str(RECIPE)], env)
        (work / "downloads").mkdir(mode=0o700, exist_ok=True)
        print(
            "Checking the pinned Apple restore image (about 20 GB on the first build).", flush=True
        )
        ipsw = stage_ipsw(work / "downloads", inputs)
        with tempfile.TemporaryDirectory(prefix="payload-", dir=work) as temporary:
            payload = Path(temporary)
            print("Checking and staging Xcode and the pinned guest tools.", flush=True)
            stage_payload(work, payload, inputs, xcode, base_lock=base_lock)
            variables = [
                "-var",
                f"ipsw_path={ipsw}",
                "-var",
                f"payload_path={payload}",
                "-var",
                f"vm_name={name}",
            ]
            password = secrets.token_hex(16)
            env["PKR_VAR_setup_password"] = password
            packer_command([packer, "validate", *variables, str(RECIPE)], env, password)
            packer_command(
                [packer, "build", "-color=false", "-on-error=cleanup", *variables, str(RECIPE)],
                env,
                password,
            )
        print("Checking a fresh offline clone of the new base.", flush=True)
        record_verified_base(work, tart, name)


def run_base_build(parser, args, build):
    try:
        tart = str(args.tart.expanduser().resolve(strict=True)) if args.tart else find_tart()
        xcode = validate_xcode(args.xcode)
        require_xcode_license(xcode, args.accept_xcode_license)
        build(
            args.work_dir.expanduser().resolve(),
            xcode,
            vm_name(args.name),
            tart,
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


def main():
    parser = base_parser(__doc__, "vm-runner-macos-26-apple", WORK)
    run_base_build(parser, parser.parse_args(), build)


if __name__ == "__main__":
    main()
