"""Private Windows runner supervision and leased immutable source setup."""

import base64
import ctypes
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

LOG_LIMIT = 64 * 1024 * 1024
LOG_CHUNK = 1024 * 1024
MONITOR_LINE_LIMIT = 32768
MONITOR_BYTES_LIMIT = 64 * 1024 * 1024
RUNNER_OWNER_FIELDS = ("nonce", "sourceSHA256")
RUNNER_PROCESS_FIELDS = ("supervisor", "runner")
RUNNER_EXIT_PHASES = ("exited", "failed")
RUNNER_STATE_PHASES = ("starting", "running", *RUNNER_EXIT_PHASES)
MONITOR_TERMINAL_PHASES = (*RUNNER_EXIT_PHASES, "lost")
MONITOR_PHASES = ("absent", *RUNNER_STATE_PHASES, "lost")
X64_TOOLING_REF = "refs/heads/ci-x64-sdk-tooling"
X64_TOOLING_CHECKOUT = "sdk-tooling-x64"
_GIT_CONFIGURATION = "[core]\nlongpaths = true\nautocrlf = false\n"


def plain(path, directory=False):
    for parent in reversed(path.parents):
        metadata = parent.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Unsafe runner parent")
    metadata = path.lstat()
    if getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT or (
        not stat.S_ISDIR(metadata.st_mode)
        if directory
        else not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
    ):
        raise ValueError("Unsafe runner control path")
    return path


def read_json(path):
    if plain(path).stat().st_size > 16384:
        raise ValueError("Runner record exceeds limit")
    return json.loads(path.read_text(encoding="utf-8"))


def write_state(control, value):
    temporary = control / "state.tmp"
    with temporary.open("x", encoding="utf-8") as stream:
        json.dump(value, stream)
    # A Windows reader can briefly deny deletion during its file read. Repeat
    # only publication of this same private record, never process creation.
    for attempt in range(10):
        try:
            os.replace(temporary, control / "state.json")
            return
        except PermissionError:
            if attempt == 9:
                raise
            time.sleep(0.01)


def process_record(pid):
    """Use creation FILETIME, never treat a reused guest PID as the owner."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE, *([ctypes.POINTER(wintypes.FILETIME)] * 4)]
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x1000 | 0x100000, False, pid)
    if not handle:
        if ctypes.get_last_error() == 87:  # No such PID; access denied is not absence.
            return None
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        created, exited, system, user = (wintypes.FILETIME() for _ in range(4))
        if not kernel.GetProcessTimes(handle, created, exited, system, user):
            raise ctypes.WinError(ctypes.get_last_error())
        result = kernel.WaitForSingleObject(handle, 0)
        if result not in (0, 258):
            raise ctypes.WinError(ctypes.get_last_error())
        return {
            "pid": pid,
            "created": (created.dwHighDateTime << 32) | created.dwLowDateTime,
            "alive": result == 258,
        }
    finally:
        kernel.CloseHandle(handle)


def identity(pid):
    value = process_record(pid)
    if value is None:
        raise RuntimeError("Runner process disappeared before identification")
    return {key: value[key] for key in ("pid", "created")}


def owner(spec):
    return {key: spec[key] for key in RUNNER_OWNER_FIELDS}


def owned(spec):
    directory = Path(spec["directory"])
    control = plain(directory / ".runner-control", True)
    if read_json(control / "owner.json") != owner(spec):
        raise ValueError("Runner ownership changed")
    helper = plain(control / "supervisor.py")
    if hashlib.sha256(helper.read_bytes()).hexdigest() != spec["sourceSHA256"]:
        raise ValueError("Runner supervisor source changed")
    return directory, control


def _verify_source_lease(path, lease, message):
    if read_json(path / "lease.json") != {"lease": lease}:
        raise ValueError(message)


def source_owned(spec):
    """Inspect both initialized upload directories without changing their state."""
    for key in ("work", "workspace"):
        _verify_source_lease(Path(spec[key]), spec["lease"], "Source directory ownership changed")


def launch(spec):
    directory = plain(Path(spec["directory"]), True)
    plain(directory / "run.cmd")
    source = spec.pop("source")
    secret = spec.pop("secret")
    breakaway = spec.pop("breakawayFromJob", True)
    if type(breakaway) is not bool:
        raise ValueError("Invalid Windows runner process flags")
    if hashlib.sha256(source.encode()).hexdigest() != spec["sourceSHA256"]:
        raise ValueError("Runner supervisor checksum differs")
    control = directory / ".runner-control"
    # Repeated frames never write/spawn after this exclusive claim, including a
    # partial or foreign claim. The host must inspect its exact owner afterward.
    try:
        control.mkdir(mode=0o700)
    except FileExistsError:
        return
    (control / "owner.json").write_text(json.dumps(owner(spec)), encoding="utf-8")
    helper = control / "supervisor.py"
    with helper.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(source)
    configuration = directory / "gitconfig"
    try:
        plain(configuration)
    except FileNotFoundError:
        with configuration.open("x", encoding="utf-8") as stream:
            stream.write(_GIT_CONFIGURATION)
    flags = subprocess.DETACHED_PROCESS
    if breakaway:
        flags |= subprocess.CREATE_BREAKAWAY_FROM_JOB
    with (control / "runner.log").open("xb") as output:
        child = subprocess.Popen(
            [sys.executable, "-I", str(helper), "supervise"],
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=output,
            cwd=directory,
            close_fds=True,
            creationflags=flags,
        )
    # The only copy of the JIT input passed to the detached supervisor is this
    # private anonymous pipe. The helper, owner, argv and state contain no JIT.
    try:
        child.stdin.write(json.dumps(dict(spec, secret=secret)).encode())
        child.stdin.close()
    finally:
        del secret


def supervise(spec):
    directory, control = owned(spec)
    secret = spec.pop("secret")
    state = dict(owner(spec), phase="starting", supervisor=identity(os.getpid()))
    write_state(control, state)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    try:
        if not kernel.SetThreadExecutionState(0x80000003):
            raise ctypes.WinError(ctypes.get_last_error())
        environment = os.environ.copy()
        environment["ACTIONS_RUNNER_INPUT_JITCONFIG"] = secret
        del secret
        command = str(Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe")
        child = subprocess.Popen(
            [command, "/d", "/c", "run.cmd"],
            cwd=directory,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=sys.stdout,
            stderr=sys.stderr,
            close_fds=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        environment.pop("ACTIONS_RUNNER_INPUT_JITCONFIG", None)
        state.update(phase="running", runner=identity(child.pid))
        write_state(control, state)
        code = child.wait()
        state.update(phase="exited", returncode=code)
        write_state(control, state)
    except Exception:
        # Never serialize exceptions or input, which may contain credentials.
        state.update(phase="failed")
        write_state(control, state)
        raise
    finally:
        kernel.SetThreadExecutionState(0x80000000)


def status(spec):
    try:
        plain(Path(spec["directory"]) / ".runner-control", True)
    except FileNotFoundError:
        return dict(owner(spec), phase="absent")
    try:
        _, control = owned(spec)
        state = read_json(control / "state.json")
    except FileNotFoundError:
        # A partial claim is never interpreted as permission to launch again.
        return dict(owner(spec), phase="starting")
    if any(state.get(key) != value for key, value in owner(spec).items()):
        raise ValueError("Runner state owner changed")
    if state["phase"] not in RUNNER_STATE_PHASES:
        raise ValueError("Unknown runner state")
    if state["phase"] in RUNNER_EXIT_PHASES:
        # These are durable historical records, not permission to signal a PID.
        # An exited PID can legitimately be reused before the next status read.
        return state
    for key in RUNNER_PROCESS_FIELDS:
        recorded = state.get(key)
        if recorded is None:
            continue
        actual = process_record(recorded["pid"])
        changed = actual is not None and actual["created"] != recorded["created"]
        if changed or actual is None or not actual["alive"]:
            # Re-read once: a runner can exit between state and process reads.
            latest = read_json(control / "state.json")
            if latest != state and latest.get("phase") in RUNNER_EXIT_PHASES:
                return status(spec)
            if changed:
                raise ValueError("Runner process owner changed")
            if key == "supervisor":
                state = dict(state, phase="lost")
            # A live supervisor may not yet have published its child's exit.
            # Let it publish the real code; the controller's deadline still
            # bounds a stuck supervisor. Child death alone is not owner loss.
    return state


def monitor(spec):
    """One bounded read-only stream, with heartbeats even when state is unchanged."""
    timeout = spec["timeout"]
    if type(timeout) is not int or not 1 <= timeout <= 86580:
        raise ValueError("Invalid monitor deadline")
    deadline, total, sequence = time.monotonic() + timeout, 0, 0
    while time.monotonic() < deadline:
        state = status(spec)
        frame = {
            "kind": "ready" if sequence == 0 else "state",
            "sequence": sequence,
            "state": state,
        }
        data = json.dumps(frame, ensure_ascii=False).encode("utf-8") + b"\n"
        total += len(data)
        if len(data) > MONITOR_LINE_LIMIT or total > MONITOR_BYTES_LIMIT:
            raise ValueError("Monitor stream exceeds its byte bounds")
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        if state["phase"] in MONITOR_TERMINAL_PHASES:
            return
        sequence += 1
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    raise TimeoutError("Runner monitor deadline exceeded")


def logs(spec):
    _, control = owned(spec)
    path = plain(control / "runner.log")
    offset = spec["offset"]
    size = path.stat().st_size
    if type(offset) is not int or not 0 <= offset <= min(size, LOG_LIMIT):
        raise ValueError("Runner log offset changed")
    with path.open("rb") as stream:
        stream.seek(offset)
        chunk = stream.read(min(LOG_CHUNK, LOG_LIMIT - offset))
    return {
        "offset": offset,
        "data": base64.b64encode(chunk).decode(),
        "size": size,
        "truncated": size > LOG_LIMIT,
    }


def prepare_sources(spec):
    """Publish one leased upload and prepare the job's local Git sources."""
    directory = plain(Path(spec["directory"]), True)
    expected = {key: spec[key] for key in ("work", "workspace", "lease", "sha256", "bytes")}
    candidate = spec.get("windowsX64SDKTooling")
    if candidate is not None:
        expected["windowsX64SDKTooling"] = candidate
    control = directory / ".source-setup"

    def publish_record(name, value):
        temporary = control / (name + ".tmp")
        with temporary.open("x", encoding="utf-8") as output:
            json.dump(value, output)
        os.replace(temporary, control / (name + ".json"))

    try:
        control.mkdir(mode=0o700)
    except FileExistsError:
        plain(control, True)
        try:
            recorded = read_json(control / "owner.json")
        except FileNotFoundError:
            return {"pending": True}
        if recorded != expected:
            raise ValueError("Source setup ownership changed")
        if not (control / "complete.json").exists():
            return {"pending": True}  # The first setup may still be running.
        complete = read_json(control / "complete.json")
    else:
        publish_record("owner", expected)
        complete = None

    source = directory / "sources"
    upload = {"lease": spec["lease"], "bytes": spec["bytes"], "sha256": spec["sha256"]}

    def transferred(path):
        message = "Source upload ownership or digest changed"
        _verify_source_lease(path, spec["lease"], message)
        if read_json(path / ".source-upload.json") != upload:
            raise ValueError(message)

    if complete is None:
        _verify_source_lease(Path(spec["work"]), spec["lease"], "Source transfer lease changed")
        workspace = Path(spec["workspace"])
        transferred(workspace)
        if source.exists() or source.is_symlink():
            raise FileExistsError("Runner sources already exist")
        workspace.rename(source)
    transferred(source)

    manifest = read_json(source / "manifest.json")
    if not isinstance(manifest, list):
        raise ValueError("Source manifest must be a list")
    configuration = _GIT_CONFIGURATION
    # Source setup accepts only this lease's local bundles and mirrors.
    environment = {
        key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")
    }
    environment.update(
        GIT_ALLOW_PROTOCOL="file",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_OPTIONAL_LOCKS="0",
        GIT_TERMINAL_PROMPT="0",
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
    )
    deadline = time.monotonic() + 90

    def git(*arguments):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Source mirror setup exceeded its deadline")
        result = subprocess.run(
            [
                spec["git"],
                "-c",
                "core.hooksPath=" + os.devnull,
                "-c",
                "credential.helper=",
                *map(str, arguments),
            ],
            env=environment,
            capture_output=True,
            timeout=remaining,
            check=False,
        )
        if result.returncode:
            raise RuntimeError("Source mirror setup failed")
        return result.stdout.decode("utf-8").strip()

    candidate_mirror = None
    for index, item in enumerate(manifest):
        if (
            item.get("bundle") != str(index) + ".bundle"
            or not re.fullmatch(r"[a-f0-9]{40}", item.get("revision", ""))
            or not re.fullmatch(r"[a-f0-9]{64}", item.get("sha256", ""))
            or not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+\.git", item.get("url", ""))
        ):
            raise ValueError("Source manifest identity changed")
        bundle = plain(source / item["bundle"])
        with bundle.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != item["sha256"]:
                raise ValueError("Source bundle checksum changed")
        mirror = bundle.with_suffix(".git")
        if complete is None:
            git("clone", "--bare", "--", bundle, mirror)
        plain(mirror, True)
        if git("-C", mirror, "rev-parse", "--verify", "HEAD^{commit}") != item["revision"]:
            raise ValueError("Source mirror revision differs")
        configuration += '[url "' + mirror.as_uri() + '"]\n insteadOf = ' + item["url"] + "\n"
        if candidate is not None and item.get("repository") == candidate["repository"]:
            if (
                candidate_mirror is not None
                or item["url"] != "https://github.com/" + candidate["repository"] + ".git"
            ):
                raise ValueError("Windows x64 SDK tooling source identity differs")
            candidate_mirror = mirror
    if candidate is not None:
        revision = candidate["revision"]
        if (
            candidate_mirror is None
            or not re.fullmatch(r"[a-f0-9]{40}", revision)
            or git("-C", candidate_mirror, "rev-parse", "--verify", X64_TOOLING_REF + "^{commit}")
            != revision
        ):
            raise ValueError("Windows x64 SDK tooling ref differs from the approved commit")
        checkout = source / X64_TOOLING_CHECKOUT
        if complete is None:
            git(
                "clone",
                "--no-local",
                "--no-checkout",
                "--config",
                "core.autocrlf=false",
                "--config",
                "core.longpaths=true",
                "--",
                candidate_mirror,
                checkout,
            )
            git("-C", checkout, "checkout", "--detach", revision)
        plain(checkout, True)
        if git("-C", checkout, "rev-parse", "--verify", "HEAD^{commit}") != revision or git(
            "-C", checkout, "status", "--porcelain=v1", "--untracked-files=all"
        ):
            raise ValueError("Windows x64 SDK tooling checkout changed")
    content = configuration.encode("utf-8")
    marker = dict(upload, configurationSHA256=hashlib.sha256(content).hexdigest())
    target = directory / "gitconfig"
    if complete is None:
        try:
            plain(target)
        except FileNotFoundError:
            pass
        temporary = control / "gitconfig"
        with temporary.open("xb") as output:
            output.write(content)
        os.replace(temporary, target)
        publish_record("complete", marker)
    elif complete != marker or plain(target).read_bytes() != content:
        raise ValueError("Completed source setup changed")
    return {"complete": True}


def main():
    try:
        spec = json.load(sys.stdin)
        action = sys.argv[1] if len(sys.argv) > 1 else spec["action"]
        result = {
            "launch": launch,
            "supervise": supervise,
            "status": status,
            "logs": logs,
            "sources": prepare_sources,
            "source-owned": source_owned,
            "monitor": monitor,
        }[action](spec)
        if result is not None:
            print(json.dumps(result))
        return 0
    except Exception:
        print("Windows runner control failed; restore the owned baseline", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
