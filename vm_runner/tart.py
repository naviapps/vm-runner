"""GitHub Actions runner installation on the shared owned Tart lifecycle."""

import os
import re
import shlex
import stat
import struct
import subprocess
import tempfile
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .artifacts import MAXIMUM_BYTES, staged_output
from .guest_environment import guest_environment, posix_profile_environment, posix_profile_path
from .vm import DEFAULT_COMMAND_TIMEOUT, TartVM
from .workspace_source import _identity, copy_with_digest

INSTALL_RUNNER = """
set -eu
directory=$1
expected=$2
cache=$3
archive=$directory/runner.tar.gz
if [ "$4" = create ]; then
    (umask 077; /bin/mkdir "$directory")
fi
if [ -n "$cache" ]; then
    if [ -L "$cache" ]; then
        exit 2
    elif [ -f "$cache" ]; then
        /bin/cp "$cache" "$archive"
    elif [ -e "$cache" ]; then
        exit 2
    else
        printf 'missing\\n'
        exit 0
    fi
else
    (umask 077; /bin/cat > "$archive")
fi
actual=$(/usr/bin/shasum -a 256 < "$archive")
if [ "${actual%% *}" != "$expected" ]; then
    printf 'checksum-mismatch\\n'
    exit 0
fi
/usr/bin/tar -xzf "$archive" -C "$directory" >&2
printf 'installed\\n'
"""

STREAM_ARTIFACTS = """
source=$1
shift
if [ -L "$source" ] || { [ -e "$source" ] && [ ! -d "$source" ]; }; then
    printf 'Expected an ordinary artifact directory: %s\\n' "$source" >&2
    exit 1
fi
if [ -d "$source" ]; then
    exec "$@"
fi
"""

TRANSFER_SOURCE_HELPER = """
set -eu
umask 077
[ -d "$1" ] && [ ! -L "$1" ] && [ -O "$1" ] || exit 2
stage=$1/.source-helper
/bin/mkdir "$stage"
trap '/bin/rm -f "$stage/receipt"; /bin/rmdir "$stage"' EXIT
/bin/cat > "$stage/receipt"
trap - EXIT
"""

INSTALL_SOURCES = """
set -eu
umask 077
[ -d "$1" ] && [ ! -L "$1" ] && [ -O "$1" ] || exit 2
stage=$1/.source-helper
[ -d "$stage" ] && [ ! -L "$stage" ] && [ -O "$stage" ] || exit 2
helper=$stage/receipt
trap '/bin/rm -f "$helper"; /bin/rmdir "$stage"' EXIT
[ -f "$helper" ] && [ ! -L "$helper" ] && [ -O "$helper" ] || exit 2
actual=$(/usr/bin/shasum -a 256 < "$helper")
if [ "${actual%% *}" != "$2" ]; then
    printf 'Guest source executable checksum mismatch\\n' >&2
    exit 2
fi
/bin/chmod 500 "$helper"
/usr/bin/env -i PATH=/usr/bin:/bin "$helper" --install-tart-sources-v1 "$1" "$3" "$4"
"""


def _open_source_file(path):
    return os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb", buffering=0)


def _require_mac_arm64_source_helper(stream, size, os_major):
    invalid = "Expected an ARM64 macOS vm-runner-receipt executable for Tart sources"
    mach_header = struct.Struct("<8I")
    header = stream.read(mach_header.size)
    if len(header) != mach_header.size:
        raise ValueError(invalid)
    magic, cpu, _, kind, command_count, command_bytes, _, _ = mach_header.unpack(header)
    if (magic, cpu, kind) != (0xFEEDFACF, 0x0100000C, 2):  # MH_MAGIC_64, ARM64, MH_EXECUTE
        raise ValueError(invalid)
    end = mach_header.size + command_bytes
    if end > size or command_count > command_bytes // 8:
        raise ValueError(invalid)
    minimum = None
    for _ in range(command_count):
        start = stream.tell()
        if end - start < 8:
            raise ValueError(invalid)
        command, length = struct.unpack("<2I", stream.read(8))
        if length < 8 or length % 8 or start + length > end:
            raise ValueError(invalid)
        if command == 0x32:  # LC_BUILD_VERSION
            if length < 24 or minimum is not None:
                raise ValueError(invalid)
            platform, minimum = struct.unpack("<2I", stream.read(8))
            if platform != 1:  # PLATFORM_MACOS
                raise ValueError(invalid)
        elif command == 0x24:  # LC_VERSION_MIN_MACOSX
            if length != 16 or minimum is not None:
                raise ValueError(invalid)
            minimum = struct.unpack("<I", stream.read(4))[0]
        stream.seek(start + length)
    if stream.tell() != end or not minimum:
        raise ValueError(invalid)
    if minimum > os_major << 16:
        version = f"{minimum >> 16}.{(minimum >> 8) & 0xFF}.{minimum & 0xFF}"
        raise ValueError(
            f"Tart source executable requires macOS {version}, beyond profile {os_major}"
        )


@dataclass(frozen=True)
class _TartSourceInstall:
    path: Path
    stream: BinaryIO
    identity: tuple
    size: int
    sha256: str
    helper: BinaryIO
    helper_sha256: str

    def verify(self):
        if _identity(os.fstat(self.stream.fileno())) != self.identity:
            raise ValueError("Hosted Tart source archive changed after preflight")


@contextmanager
def prepare_tart_source_install(
    archive, receipt, *, os_major, captured=None, companion=None, protocol_cache=None
):
    """Bind the ZIP and freeze the exact reviewed companion before the VM starts."""
    from .local import _archive_tool

    path = Path(archive)
    size, digest = receipt.get("bytes"), receipt.get("sha256")
    invalid = "Hosted Tart source archive differs from its writer receipt"
    if (
        type(size) is not int
        or not 0 < size < 2**64
        or not isinstance(digest, str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
    ):
        raise ValueError(invalid)
    if companion is None:
        companion = _archive_tool(protocol_cache=protocol_cache)
    if captured is None:
        source = _open_source_file(path)
    else:
        if captured.path != path or captured.receipt != receipt:
            raise ValueError(invalid)
        captured.verify()
        source = nullcontext(captured.stream)
    # Tart inherits each descriptor's actual offset, including after a retry.
    with source as stream, tempfile.TemporaryFile(buffering=0) as helper:
        if captured is None:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size != size:
                raise ValueError(invalid)
            if copy_with_digest(stream, None, maximum_bytes=size, overflow_message=invalid) != (
                size,
                digest,
            ):
                raise ValueError(invalid)
            identity = _identity(before)
        else:
            identity = captured.identity
        with _open_source_file(companion.path) as executable:
            executable_info = os.fstat(executable.fileno())
            if not stat.S_ISREG(executable_info.st_mode):
                raise ValueError("Expected an ordinary Tart source executable")
            helper_size, helper_digest = copy_with_digest(
                executable, helper, maximum_bytes=executable_info.st_size
            )
        if helper_digest != companion.sha256:
            raise ValueError("VM Runner archive executable changed during Tart source preflight")
        helper.seek(0)
        _require_mac_arm64_source_helper(helper, helper_size, os_major)
        prepared = _TartSourceInstall(path, stream, identity, size, digest, helper, helper_digest)
        prepared.verify()
        yield prepared


class Tart(TartVM):
    runner_platform = "macos"
    work_folder = "_work"

    def info(self):
        result = self.execute(
            "/bin/sh",
            "-c",
            "/usr/bin/sw_vers -productVersion; /usr/bin/uname -m; /usr/bin/id -u",
            capture_output=True,
            text=True,
            timeout=30,
        )
        version, architecture, uid = result.stdout.strip().splitlines()
        if (
            version.split(".")[0] != str(self.profile["os_major"])
            or architecture != "arm64"
            or uid == "0"
        ):
            raise RuntimeError(
                "Guest OS, architecture or non-root boundary does not match the profile"
            )
        return {"osVersion": version, "architecture": architecture, "uid": int(uid)}

    def install_runner(self, source, digest, log):
        directory = "/tmp/" + self.name
        tools = self.profile.get("tools_root")
        cache = f"{tools}/runner-cache/{digest}.tar.gz" if tools else ""

        # Keep the combined budget of the former mkdir, cache probe, copy
        # or upload, checksum and extraction commands.
        deadline = self.runtime.monotonic() + (5 if cache else 4) * DEFAULT_COMMAND_TIMEOUT

        def install(cache_path, mode, **options):
            remaining = deadline - self.runtime.monotonic()
            if remaining <= 0:
                raise TimeoutError("Tart runner installation exceeded its deadline")
            return self.execute(
                "/bin/sh",
                "-c",
                INSTALL_RUNNER,
                "ci",
                directory,
                digest,
                cache_path,
                mode,
                stdout=subprocess.PIPE,
                stderr=log,
                text=True,
                timeout=remaining,
                **options,
            ).stdout.strip()

        outcome = install(cache, "create") if cache else "missing"
        cached = outcome == "installed"
        if outcome == "missing":
            outcome = install("", "upload" if cache else "create", stdin=source)

        if outcome == "checksum-mismatch":
            raise RuntimeError("Guest runner archive checksum mismatch")
        if outcome != "installed":
            raise RuntimeError("Unknown runner cache state")
        self.receipt["runnerArchiveCacheHit"] = cached
        return directory

    def launch_runner(self, directory, secret, log):
        manifest = self.verified_prepared_manifest_sha256
        if self.prepared_base is not None and manifest != self.prepared_base["manifest_sha256"]:
            raise RuntimeError("The prepared guest manifest was not verified for this boot")
        tools = self.profile.get("tools_root")
        paths = posix_profile_path(self.profile.get("path", []))
        profile_environment = posix_profile_environment(self.profile.get("environment", {}))
        environment = (
            profile_environment
            | {"GH_TOKEN": None, "GITHUB_TOKEN": None}
            | guest_environment(
                {
                    "VM_RUNNER_ARTIFACTS_DIR": f"{directory}/artifacts",
                    "VM_RUNNER_SOURCE_MANIFEST": f"{directory}/sources/manifest.json",
                    "VM_RUNNER_TOOLS_ROOT": tools,
                    "VM_RUNNER_PREPARED_MANIFEST_SHA256": manifest,
                }
            )
        )
        setup = "".join(
            f"unset {name}; " if value is None else f"export {name}={shlex.quote(value)}; "
            for name, value in environment.items()
        )
        if paths:
            prefix = shlex.quote(":".join(paths))
            setup += f"export PATH={prefix}${{PATH:+:$PATH}}; "
        script = (
            "IFS= read -r ACTIONS_RUNNER_INPUT_JITCONFIG || exit 2; "
            'export ACTIONS_RUNNER_INPUT_JITCONFIG; cd "$1" || exit 2; '
            'export GIT_CONFIG_GLOBAL="$1/gitconfig" GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0; '
            'test -f "$GIT_CONFIG_GLOBAL" || printf "[core]\\nautocrlf = false\\n" > "$GIT_CONFIG_GLOBAL"; '
            + setup
            + "exec ./run.sh"
        )
        arguments = self._execution_arguments(
            ("/bin/sh", "-c", script, "ci", directory), input_required=True
        )
        process = self.runtime.popen(
            self.command(*arguments),
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=log,
            stderr=log,
        )
        process.stdin.write((secret + "\n").encode())
        process.stdin.close()
        return process

    def install_sources(self, directory, archive, digest, log, *, verified_archive):
        source = verified_archive
        if (Path(archive), digest) != (source.path, source.sha256):
            raise ValueError("Hosted Tart source archive does not match preflight")
        source.verify()
        deadline = self.runtime.monotonic() + DEFAULT_COMMAND_TIMEOUT * (
            3 + 4 * len(self.receipt["gitSources"])
        )

        def execute(script, stream, *arguments):
            remaining = deadline - self.runtime.monotonic()
            if remaining <= 0:
                raise TimeoutError("Tart source installation exceeded its deadline")
            stream.seek(0)
            self.execute(
                "/bin/sh",
                "-c",
                script,
                "ci",
                directory,
                *arguments,
                timeout=remaining,
                stdin=stream,
                stdout=log,
                stderr=log,
            )

        execute(TRANSFER_SOURCE_HELPER, source.helper)
        source.verify()
        execute(INSTALL_SOURCES, source.stream, source.helper_sha256, str(source.size), digest)
        source.verify()

    def collect_artifacts(self, directory, destination, *, protocol_cache=None):
        from .local import _archive_tool, collect_tart_archive, tart_archive_command

        destination = Path(destination)
        tool = _archive_tool(protocol_cache=protocol_cache)
        command = [
            "/bin/sh",
            "-c",
            STREAM_ARTIFACTS,
            "ci",
            directory + "/artifacts",
            *tart_archive_command(directory, "artifacts"),
        ]
        with staged_output(
            destination,
            prefix=".artifact-",
            optional=True,
            conflict=RuntimeError("Refusing to replace an existing artifact"),
        ) as pending:
            archive = collect_tart_archive(
                self,
                command,
                tool,
                ["--archive-tart-artifacts-v1"],
                pending,
                MAXIMUM_BYTES,
                timeout=4 * DEFAULT_COMMAND_TIMEOUT,
                log=self.log,
                optional=True,
            )
            if archive is None:
                pending.unlink()
                return None
        return {"path": str(destination), **archive}
