"""Private Windows runner supervision."""

import base64
import ctypes
import hashlib
import json
import os
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

if __package__:
    from .windows_guest_files import command_environment, plain_metadata, read_json

LOG_LIMIT = 64 * 1024 * 1024
LOG_CHUNK = 1024 * 1024
STATUS_BYTES_LIMIT = 32768
RUNNER_OWNER_FIELDS = ("nonce", "sourceSHA256")
RUNNER_PROCESS_FIELDS = ("supervisor", "runner")
RUNNER_EXIT_PHASES = ("exited", "failed")
RUNNER_STATE_PHASES = ("starting", "running", *RUNNER_EXIT_PHASES)
RUNNER_TERMINAL_PHASES = (*RUNNER_EXIT_PHASES, "lost")
RUNNER_OBSERVED_PHASES = ("absent", *RUNNER_STATE_PHASES, "lost")
_GIT_CONFIGURATION = "[core]\nlongpaths = true\nautocrlf = false\n"


def plain(path, directory=False):
    plain_metadata(path, directory=directory)
    return path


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


def launch(spec):
    directory = plain(Path(spec["directory"]), True)
    plain(directory / "run.cmd")
    source = spec.pop("source")
    secret = spec.pop("secret")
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
    with (control / "runner.log").open("xb") as output:
        child = subprocess.Popen(
            [sys.executable, "-I", str(helper), "supervise"],
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=output,
            cwd=directory,
            close_fds=True,
            creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_BREAKAWAY_FROM_JOB,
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
        environment = command_environment(spec.get("environment", {}), spec.get("path", []))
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


def system_status(spec):
    # Parallels may start commands in the interactive desktop when requested.
    # Reject another session before probing a job that could be testing input.
    session = wintypes.DWORD()
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    kernel.ProcessIdToSessionId.restype = wintypes.BOOL
    if not kernel.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)) or session.value != 0:
        raise RuntimeError("Runner status requires Windows Session 0")
    return status(spec)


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


def main():
    try:
        spec = json.load(sys.stdin)
        action = sys.argv[1] if len(sys.argv) > 1 else spec["action"]
        result = {
            "launch": launch,
            "supervise": supervise,
            "status": system_status,
            "logs": logs,
        }[action](spec)
        if result is not None:
            print(json.dumps(result))
        return 0
    except Exception:
        print("Windows runner control failed; restore the owned baseline", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
