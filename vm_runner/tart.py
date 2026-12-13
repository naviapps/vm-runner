"""GitHub Actions runner installation on the shared owned Tart lifecycle."""

import hashlib
import re
import shlex
import subprocess
from contextlib import closing
from itertools import chain
from pathlib import Path

from .artifacts import MAXIMUM_BYTES, store_chunks
from .guest_environment import guest_environment, posix_profile_environment, posix_profile_path
from .vm import DEFAULT_COMMAND_TIMEOUT, TartVM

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

INSTALL_SOURCES = """
set -eu
umask 077
directory=$1
archive=$directory/sources.zip
expected=$2
shift 2

/bin/cat > "$archive"
actual=$(/usr/bin/shasum -a 256 "$archive")
if [ "${actual%% *}" != "$expected" ]; then
    echo 'Source archive checksum mismatch' >&2
    exit 1
fi
/usr/bin/ditto -xk "$archive" "$directory/sources"

git_local() {
    /usr/bin/env -i PATH=/usr/bin:/bin GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL=file GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1 \
        /usr/bin/git -c core.hooksPath=/dev/null "$@"
}

matches_pack() {
    [ "$#" -eq 2 ] && [ -f "$2" ] && /usr/bin/cmp -s "$1" "$2"
}

while [ "$#" -gt 0 ]; do
    member=$1
    case "${member%.*}" in
        ''|*[!0-9]*) echo 'Invalid source archive member' >&2; exit 1 ;;
    esac
    case "$member" in
        *.pack) type=pack ;;
        *.bundle) type=bundle ;;
        *) echo 'Invalid source archive member' >&2; exit 1 ;;
    esac
    input=$directory/sources/$member
    mirror=${input%.*}.git
    if [ -L "$input" ] || [ ! -f "$input" ] || [ -e "$mirror" ] || [ -L "$mirror" ]; then
        printf 'Invalid source input or mirror: %s\\n' "$member" >&2
        exit 1
    fi
    actual=$(/usr/bin/shasum -a 256 < "$input")
    if [ "${actual%% *}" != "$2" ]; then
        printf 'Source %s checksum mismatch: %s\\n' "$type" "$member" >&2
        exit 1
    fi
    if [ "$type" = pack ]; then
        branch=ci-source
        git_local init --quiet --bare --template= --object-format=sha1 --initial-branch="$branch" "$mirror"
        printf '%s\\n' "$3" > "$mirror/shallow"
        if ! git_local -C "$mirror" index-pack --stdin --strict < "$input" >/dev/null ||
            ! matches_pack "$input" "$mirror"/objects/pack/*.pack; then
            printf 'Source pack could not be imported exactly: %s\\n' "$member" >&2
            exit 1
        fi
        if [ "$(git_local -C "$mirror" cat-file -t "$3")" != commit ]; then
            printf 'Source pack does not contain the pinned commit: %s\\n' "$member" >&2
            exit 1
        fi
        git_local -C "$mirror" update-ref "refs/heads/$branch" "$3"
        if ! unreachable=$(git_local -C "$mirror" fsck --full --strict --unreachable --no-reflogs) ||
            [ -n "$unreachable" ]; then
            printf 'Source pack contains unexpected objects: %s\\n' "$member" >&2
            exit 1
        fi
    else
        git_local clone --bare -- "$input" "$mirror"
    fi
    if ! actual=$(git_local -C "$mirror" rev-parse 'HEAD^{commit}') ||
        [ "$actual" != "$3" ]; then
        printf 'Source mirror revision differs: %s\\n' "$member" >&2
        exit 1
    fi
    git_local config --file "$directory/gitconfig" "url.file://$mirror.insteadOf" "$4"
    shift 4
done
"""

SEND_ARTIFACTS = """
set -eu
source=$1
archive=$2
limit=$3
if [ -L "$source" ] || { [ -e "$source" ] && [ ! -d "$source" ]; }; then
    printf 'Expected an ordinary artifact directory: %s\\n' "$source" >&2
    exit 1
fi
if [ ! -d "$source" ]; then
    printf 'absent\\n'
    exit 0
fi
usage=$(/usr/bin/du -sk "$source")
kib=${usage%%[!0-9]*}
test -n "$kib"
if [ "$kib" -gt "$((limit / 1024))" ]; then
    printf 'input-limit\\n'
    exit 0
fi
/usr/bin/ditto -c -k --keepParent "$source" "$archive" >&2
size=$(/usr/bin/stat -f %z "$archive")
if [ "$size" -gt "$limit" ]; then
    printf 'archive-limit\\n'
    exit 0
fi
digest=$(/usr/bin/shasum -a 256 < "$archive")
printf '%s %s\\n' "$size" "${digest%% *}"
exec /bin/cat "$archive"
"""


def _artifact_header(chunks):
    header = b""
    for chunk in chunks:
        line, delimiter, body = chunk.partition(b"\n")
        if len(header) + len(line) > 80:
            break
        header += line
        if delimiter:
            return header, chain((body,), chunks)
    raise RuntimeError("Invalid Tart artifact metadata")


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

    def install_runner(self, path, digest, log):
        directory = "/tmp/" + self.name
        tools = self.profile.get("tools_root")
        cache = f"{tools}/runner-cache/{digest}.tar.gz" if tools else ""

        with Path(path).open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                raise RuntimeError("Runner archive differs from its configured checksum")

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
                source.seek(0)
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

    def install_sources(self, directory, archive, digest, log):
        # Both Actions and workspace installs use the host-validated source list.
        sources = self.receipt["gitSources"]
        arguments = [
            value
            for source in sources
            for value in (
                source.get("pack") or source["bundle"],
                source["sha256"],
                source["revision"],
                source["url"],
            )
        ]
        with Path(archive).open("rb") as stream:
            self.execute(
                "/bin/sh",
                "-c",
                INSTALL_SOURCES,
                "ci",
                directory,
                digest,
                *arguments,
                timeout=DEFAULT_COMMAND_TIMEOUT * (3 + 4 * len(sources)),
                stdin=stream,
                stdout=log,
                stderr=log,
            )

    def collect_artifacts(self, directory, destination):
        archive = directory + "/artifacts.zip"
        with closing(
            self.execute_chunks(
                "/bin/sh",
                "-c",
                SEND_ARTIFACTS,
                "ci",
                directory + "/artifacts",
                archive,
                str(MAXIMUM_BYTES),
                stderr=self.log,
                timeout=4 * DEFAULT_COMMAND_TIMEOUT,
            )
        ) as chunks:
            header, body = _artifact_header(chunks)
            if header in (b"absent", b"input-limit", b"archive-limit"):
                if any(body):
                    raise RuntimeError("Invalid Tart artifact metadata")
                if header == b"absent":
                    return None
                if header == b"input-limit":
                    raise RuntimeError("Guest artifacts exceed size limit")
                raise RuntimeError("Guest artifact exceeds size limit")
            match = re.fullmatch(rb"([0-9]{1,8}) ([0-9a-f]{64})", header)
            if match is None:
                raise RuntimeError("Invalid Tart artifact metadata")
            return store_chunks(
                destination, body, size=int(match[1]), digest=match[2].decode("ascii")
            )
