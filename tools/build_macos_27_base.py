"""Build a local macOS 27 Tart base using Apple's first boot provisioning API."""

import ipaddress
import os
import platform
import plistlib
import secrets
import shutil
import signal
import subprocess
import tempfile
import time
from collections import deque
from pathlib import Path
from threading import Thread

from .build_macos_base import (
    ROOT,
    base_parser,
    private_build_storage,
    record_verified_base,
    require_pinned_xcode,
    require_tart_version,
    run_base_build,
    stage_payload,
    validate_work_path,
)
from .macos_base_inputs import load_inputs, stage_ipsw

RECIPE = ROOT / "provisioning/macos-27"
WORK = Path.home() / "Library/Application Support/vm-runner/base-build-27"
PROVISIONED = "VM_RUNNER_MACOS_27_PROVISIONED"
BOOTSTRAP_PATH = "'/Volumes/My Shared Files/payload/native-bootstrap.sh'"
BOOTSTRAP = f"/bin/bash {BOOTSTRAP_PATH}"
SSH = (
    "/usr/bin/ssh",
    "-F/dev/null",
    "-4",
    "-T",
    "-oClearAllForwardings=yes",
    "-oConnectTimeout=5",
    "-oGlobalKnownHostsFile=/dev/null",
    "-oKbdInteractiveAuthentication=no",
    "-oLogLevel=ERROR",
    "-oNumberOfPasswordPrompts=1",
    "-oPreferredAuthentications=password",
    "-oPubkeyAuthentication=no",
    "-oStrictHostKeyChecking=accept-new",
    "-oUserKnownHostsFile=known_hosts",
)


def host_requirements(tart):
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise RuntimeError("Building a macOS 27 Tart base requires an Apple Silicon Mac")
    host = subprocess.check_output(["/usr/bin/sw_vers", "-productVersion"], text=True).strip()
    if int(host.split(".")[0]) < 27:
        raise RuntimeError("The first boot provisioning API requires macOS 27 or newer on the host")
    require_tart_version(tart)
    signed = subprocess.run(
        ["/usr/bin/codesign", "-d", "--entitlements", ":-", tart],
        capture_output=True,
        timeout=15,
    )
    try:
        entitlements = plistlib.loads(signed.stdout) if signed.returncode == 0 else {}
    except plistlib.InvalidFileException:
        entitlements = {}
    if entitlements.get("com.apple.vm.networking") is not True:
        raise RuntimeError("Select the signed native Tart binary with host-only networking")


def first_boot(tart, name, payload, password):
    return [
        tart,
        "run",
        "--no-graphics",
        "--no-audio",
        "--no-clipboard",
        "--no-usb-accessories",
        "--net-host",
        f"--dir=payload:{payload}:ro",
        f"--provisioning-opts=fullName=VM Runner,username=admin,password={password},"
        "logsInAutomatically=true,enablesRemoteLogin=true",
        name,
    ]


def guest_address(value):
    try:
        address = ipaddress.IPv4Address(value.strip())
    except ipaddress.AddressValueError:
        return None
    if address.is_private and not (
        address.is_loopback or address.is_multicast or address.is_reserved or address.is_unspecified
    ):
        return str(address)
    return None


def ssh_context(directory, password):
    # Askpass needs a script, but the password must stay out of its argv and environment.
    askpass = directory / "askpass"
    askpass.write_text("#!/bin/sh\nexec /bin/cat password\n")
    askpass.chmod(0o700)
    with os.fdopen(
        os.open(directory / "password", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
    ) as stream:
        stream.write(f"{password}\n")
    return {
        "cwd": directory,
        "env": {
            "PATH": "/usr/bin:/bin",
            "SSH_ASKPASS": str(askpass),
            "SSH_ASKPASS_REQUIRE": "force",
        },
        "capture_output": True,
        "text": True,
        "errors": "replace",
    }


def await_ssh(process, tart, env, name, ssh):
    deadline = time.monotonic() + 420
    while time.monotonic() < deadline and process.poll() is None:
        for resolver in ("dhcp", "arp"):
            try:
                observed = subprocess.run(
                    [tart, "ip", "--resolver", resolver, name],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                address = guest_address(observed.stdout) if observed.returncode == 0 else None
                if not address:
                    continue
                ready = subprocess.run(
                    [
                        *SSH,
                        f"admin@{address}",
                        f"/bin/test -r {BOOTSTRAP_PATH} && /usr/bin/stat -f %Su /dev/console",
                    ],
                    stdin=subprocess.DEVNULL,
                    timeout=12,
                    **ssh,
                )
            except subprocess.TimeoutExpired:
                continue
            if ready.returncode == 0 and ready.stdout.strip() == "admin":
                return address
        time.sleep(2)
    raise RuntimeError(
        "The new guest did not accept SSH, log in to the console or mount the payload"
    )


def redacted_tail(lines, password):
    return "\n".join(
        line.replace(password, "[redacted]").rstrip()
        for line in lines
        if "--provisioning-opts" not in line
    )


def configure(work, tart, env, name, payload):
    password = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="ssh-", dir=work) as temporary:
        ssh = ssh_context(Path(temporary), password)
        process = subprocess.Popen(
            first_boot(tart, name, payload, password),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            start_new_session=True,
        )
        with process.stdout:
            lines = deque(maxlen=15)

            def drain():
                for line in process.stdout:
                    lines.append(redacted_tail([line], password))

            reader = Thread(target=drain, daemon=True)
            reader.start()
            try:
                address = await_ssh(process, tart, env, name, ssh)
                print("Installing tools inside the guest through host-only SSH.", flush=True)
                result = subprocess.run(
                    [*SSH, f"admin@{address}", BOOTSTRAP],
                    input=f"{password}\n",
                    timeout=3600,
                    **ssh,
                )
                if (
                    result.returncode not in (0, 255)
                    or PROVISIONED not in result.stdout.splitlines()
                ):
                    details = redacted_tail(
                        (result.stdout + result.stderr).splitlines()[-20:], password
                    )
                    raise RuntimeError(
                        f"Guest provisioning failed (SSH exit {result.returncode})\n{details}"
                    )
                # SSH can drop when the guest shuts itself down. Require a clean Tart exit too.
                if process.wait(timeout=180) != 0:
                    raise RuntimeError("The provisioned guest did not shut down cleanly")
            except subprocess.TimeoutExpired:
                raise RuntimeError(
                    "Timed out while configuring or stopping the new guest"
                ) from None
            finally:
                if process.poll() is None:
                    process.send_signal(signal.SIGINT)
                    try:
                        process.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        try:
                            process.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            raise RuntimeError(
                                "The new guest's Tart process did not exit"
                            ) from None
                reader.join(timeout=2)
                if process.returncode and lines:
                    print("\n".join(lines), flush=True)


def build(work, xcode, name, tart):
    host_requirements(tart)
    validate_work_path(work)
    inputs, base_lock = load_inputs(ROOT, 27)
    require_pinned_xcode(xcode, inputs["xcode"])
    with private_build_storage(work, tart, name, inventory_timeout=30) as env:
        print("Checking the pinned Apple restore image and guest tools.", flush=True)
        ipsw = stage_ipsw(work / "downloads", inputs)
        with tempfile.TemporaryDirectory(prefix="payload-", dir=work) as temporary:
            payload = Path(temporary)
            stage_payload(work, payload, inputs, xcode, base_lock=base_lock)
            shutil.copyfile(RECIPE / "native-bootstrap.sh", payload / "native-bootstrap.sh")
            print(f"Restoring a new macOS {inputs['macos']['version']} VM from Apple.", flush=True)
            subprocess.run(
                [tart, "create", "--from-ipsw", str(ipsw), "--disk-size", "100", name],
                env=env,
                check=True,
                timeout=3600,
            )
            subprocess.run(
                [tart, "set", name, "--cpu", "4", "--memory", "8192"],
                env=env,
                check=True,
                timeout=30,
            )
            configure(work, tart, env, name, payload)
        record_verified_base(work, tart, name)


def main():
    parser = base_parser(__doc__, "vm-runner-macos-27-apple", WORK)
    parser.add_argument(
        "--allow-ephemeral-password-argv",
        action="store_true",
        help="Allow a random one-build guest password in Tart's local process arguments",
    )
    args = parser.parse_args()
    if not args.allow_ephemeral_password_argv:
        parser.error("Tart first boot requires --allow-ephemeral-password-argv")

    def interrupt(_signal, _frame):
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        run_base_build(parser, args, build)
    except KeyboardInterrupt:
        parser.exit(130, "macOS 27 base build interrupted\n")
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    main()
