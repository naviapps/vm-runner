"""Windows-side file and console transport used inside an owned UTM clone."""

import ctypes
import hashlib
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

MAX_INPUT = 256 * 1024 * 1024
MAX_OUTPUT = 64 * 1024 * 1024
INPUT_CHUNK = 4 * 1024 * 1024
READ_SIZE = 1024 * 1024
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def ordinary(metadata, *, directory=False):
    attributes = getattr(metadata, "st_file_attributes", 0)
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    return kind(metadata.st_mode) and not attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT


def plain(path, *, directory=False):
    if not ordinary(path.lstat(), directory=directory):
        raise OSError("Bridge path is not ordinary")
    return path


def identifier(value):
    if len(value) != 32 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("Invalid bridge request identity")
    return value


def request(root, lane, identity):
    if lane not in ("interactive", "system"):
        raise ValueError("Invalid bridge execution mode")
    return plain(plain(root, directory=True) / lane, directory=True) / identifier(identity)


def metadata(path, limit):
    path = plain(path)
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size > limit:
            raise ValueError("Bridge payload exceeds its byte limit")
        return {"bytes": size, "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}


def append(path, offset, count, digest, incoming):
    if offset < 0 or not 0 < count <= INPUT_CHUNK or offset + count > MAX_INPUT:
        raise ValueError("Invalid UTM bridge write bounds")
    if any(os.path.lexists(path / marker) for marker in ("ready.json", "started")):
        raise FileExistsError("Bridge input is already published")
    data = incoming.read(count + 1)
    if len(data) != count or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Bridge input chunk differs from its size or digest")
    output_path = path / "stdin"
    previous = output_path.lstat() if offset else None
    if previous is not None and not ordinary(previous):
        raise OSError("Bridge input path is not ordinary")
    with output_path.open("r+b" if offset else "xb") as output:
        opened = os.fstat(output.fileno())
        if not ordinary(opened) or previous is not None and not os.path.samestat(previous, opened):
            raise OSError("Bridge input path changed while opening it")
        if opened.st_size != offset:
            raise ValueError("Bridge input chunk offset differs from the staged size")
        output.seek(offset)
        if output.write(data) != count:
            raise OSError("Bridge input chunk write was incomplete")


def save_json(path, value):
    temporary = path.with_suffix(".tmp")
    with temporary.open("x", encoding="ascii") as stream:
        json.dump(value, stream, separators=(",", ":"))
    os.replace(temporary, path)


def console_session():
    return ctypes.windll.kernel32.WTSGetActiveConsoleSessionId()


def current_session():
    session = ctypes.c_ulong()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)):
        raise ctypes.WinError()
    return session.value


def run(path, loader):
    with (path / "started").open("x"):
        pass
    incoming = plain(path / "stdin")
    expected = json.loads(plain(path / "ready.json").read_bytes())
    outputs = {name: path / name for name in ("stdout", "stderr")}
    try:
        if metadata(incoming, MAX_INPUT) != expected:
            raise ValueError("Bridge input identity changed before execution")
        data = incoming.read_bytes()
        incoming.unlink()
        if len(data) != expected["bytes"] or hashlib.sha256(data).hexdigest() != expected["sha256"]:
            raise ValueError("Bridge input identity changed during execution")
        with outputs["stdout"].open("xb") as stdout, outputs["stderr"].open("xb") as stderr:
            result = subprocess.run(
                [PS, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", loader],
                input=data,
                stdout=stdout,
                stderr=stderr,
                creationflags=subprocess.CREATE_NO_WINDOW,
                check=False,
            )
        stats = {name: metadata(output, MAX_OUTPUT) for name, output in outputs.items()}
        save_json(path / "result.json", {"exitCode": result.returncode, **stats})
    except Exception:
        incoming.unlink(missing_ok=True)
        save_json(path / "result.json", {"failed": True})


def work(root, loader):
    session = current_session()
    if session == 0 or session != console_session():
        raise RuntimeError("Bridge worker requires the active Windows console")
    with (root / "worker-claim").open("x"):
        pass
    save_json(root / "worker.json", {"session": session})
    while session == console_session():
        for path in (root / "interactive").iterdir():
            try:
                plain(path, directory=True)
                identifier(path.name)
                if not (path / "started").exists() and (path / "ready.json").exists():
                    run(path, loader)
            except FileNotFoundError:
                # The host can remove a finished request during enumeration.
                continue
        time.sleep(0.2)


def output(path, offset, count):
    if offset < 0 or not 0 <= count <= READ_SIZE:
        raise ValueError("Invalid bridge read bounds")
    try:
        with plain(path).open("rb") as stream:
            stream.seek(offset)
            sys.stdout.buffer.write(stream.read(count))
    except FileNotFoundError:
        if path.name not in ("worker.json", "result.json"):
            raise


def main():
    root = Path(sys.argv[1])
    action, *args = sys.argv[2:]
    if action == "work":
        work(plain(root, directory=True), args[0])
        return
    if action == "health":
        output(root / "worker.json", 0, 4096)
        return
    lane, identity, *args = args
    path = request(root, lane, identity)
    if action == "create":
        path.mkdir()
        return
    plain(path, directory=True)
    if action == "append":
        append(path, int(args[0]), int(args[1]), args[2], sys.stdin.buffer)
    elif action == "publish":
        expected = {"bytes": int(args[0]), "sha256": args[1]}
        if metadata(path / "stdin", MAX_INPUT) != expected:
            raise ValueError("Bridge input did not arrive intact")
        save_json(path / "ready.json", expected)
    elif action == "run-system" and lane == "system":
        run(path, args[0])
    elif action == "result":
        output(path / "result.json", 0, 4096)
    elif action == "read" and args[0] in ("stdout", "stderr"):
        output(path / args[0], int(args[1]), int(args[2]))
    elif action == "remove":
        for file in ("ready.json", "started", "stdout", "stderr", "result.json"):
            (path / file).unlink()
        path.rmdir()
    else:
        raise ValueError("Unknown bridge command")


if __name__ == "__main__":
    main()
