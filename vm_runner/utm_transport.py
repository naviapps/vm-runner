"""Run Windows commands through UTM's guest agent and the active console."""

import base64
import hashlib
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path, PureWindowsPath

from .utm_console_guest import INPUT_CHUNK, MAX_INPUT, MAX_OUTPUT, PS, READ_SIZE
from .windows_provisioning import is_sha256

SOURCE = Path(__file__).with_name("utm_console_guest.py")
TASK = "VMRunnerUTMConsole"
COMMAND = "UTM guest control"
LOADER = """
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);
$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';
$s=[Console]::In.ReadLine();
& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))))
"""


def _encode_powershell(script):
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def _quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired(COMMAND, 0)
    return remaining


def _output_metadata(value):
    if (
        not isinstance(value, dict)
        or type(value.get("bytes")) is not int
        or not 0 <= value["bytes"] <= MAX_OUTPUT
        or not is_sha256(value.get("sha256"))
    ):
        raise RuntimeError("Invalid UTM guest output metadata")
    return value["bytes"], value["sha256"]


class UTMTransport:
    """Install the hidden console worker only inside an already owned VM clone."""

    @property
    def _bridge_root(self):
        return PureWindowsPath(self.profile["tools_root"]) / ".vm-runner-utm"

    @property
    def _bridge_python(self):
        return PureWindowsPath(self.profile["tools_root"]) / "python" / "python.exe"

    @property
    def _bridge_source(self):
        return self._bridge_root / SOURCE.name

    def _qga(self, *command, deadline, data=None):
        try:
            return subprocess.run(
                [self.host["utmctl"], *map(str, command)],
                env=self.env,
                input=data,
                capture_output=True,
                check=True,
                timeout=_remaining(deadline),
            ).stdout
        except subprocess.CalledProcessError:
            # Do not retain the guest path, argv, input or diagnostics in failures.
            raise subprocess.CalledProcessError(255, COMMAND) from None
        except subprocess.TimeoutExpired as error:
            raise subprocess.TimeoutExpired(COMMAND, error.timeout) from None

    def _system_powershell(self, script, deadline):
        return self._qga(
            "exec",
            self.vm_id.upper(),
            "--cmd",
            PS,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            _encode_powershell(script),
            deadline=deadline,
        )

    def _bridge(self, *command, deadline, data=None):
        return self._qga(
            "exec",
            self.vm_id.upper(),
            *(["--input"] if data is not None else ()),
            "--cmd",
            self._bridge_python,
            "-I",
            self._bridge_source,
            self._bridge_root,
            *command,
            deadline=deadline,
            data=data,
        )

    def _push(self, path, content, deadline):
        self._qga("file", "push", self.vm_id.upper(), path, deadline=deadline, data=content)

    def _prepare_powershell(self, script, stage, deadline):
        try:
            self._system_powershell(script, deadline)
        except subprocess.SubprocessError:
            raise RuntimeError(f"UTM guest bridge {stage} failed") from None

    def prepare_guest(self, *, deadline=None):
        deadline = deadline if deadline is not None else time.monotonic() + 180
        self.verify(timeout=_remaining(deadline))
        console_user = (
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
            "(Get-CimInstance Win32_ComputerSystem).UserName"
        )
        while True:
            try:
                account = (
                    self._system_powershell(console_user, min(time.monotonic() + 12, deadline))
                    .decode("utf-8")
                    .strip()
                )
            except subprocess.SubprocessError:
                account = ""
            if "\\" in account and "\n" not in account:
                break
            time.sleep(min(1, _remaining(deadline)))

        setup = f"""
$ErrorActionPreference='Stop';
$ProgressPreference='SilentlyContinue';
$tools={_quote(self._bridge_root.parent)};
$root={_quote(self._bridge_root)};
$item=Get-Item -LiteralPath $tools -Force;
while($null -ne $item){{
    if(-not ($item -is [IO.DirectoryInfo]) -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){{
        throw 'Invalid UTM bridge tool path';
    }}
    $item=$item.Parent;
}}
$user=[Security.Principal.NTAccount]::new({_quote(account)});
$sid=$user.Translate([Security.Principal.SecurityIdentifier]).Value;
New-Item -ItemType Directory -Path $root | Out-Null;
& icacls.exe $root /inheritance:r /grant:r ('*'+$sid+':(OI)(CI)M') '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null;
if($LASTEXITCODE -ne 0){{throw 'UTM bridge ACL failed'}};
New-Item -ItemType Directory -Path ($root+'\\interactive'),($root+'\\system') | Out-Null;
"""
        self._prepare_powershell(setup, "directory setup", deadline)
        source = SOURCE.read_bytes()
        self._push(self._bridge_source, source, deadline)
        arguments = subprocess.list2cmdline(
            [
                "-I",
                str(self._bridge_source),
                str(self._bridge_root),
                "work",
                _encode_powershell(LOADER),
            ]
        )
        scheduler = f"""
$ErrorActionPreference='Stop';
$ProgressPreference='SilentlyContinue';
$source={_quote(self._bridge_source)};
if((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne '{hashlib.sha256(source).hexdigest()}'){{throw 'UTM bridge source checksum failed'}};
$action=New-ScheduledTaskAction -Execute {_quote(self._bridge_python.with_name("pythonw.exe"))} -Argument {_quote(arguments)};
$principal=New-ScheduledTaskPrincipal -UserId {_quote(account)} -LogonType Interactive -RunLevel Highest;
$settings=New-ScheduledTaskSettingsSet -Hidden -ExecutionTimeLimit ([TimeSpan]::Zero);
Register-ScheduledTask -TaskName '{TASK}' -Action $action -Principal $principal -Settings $settings | Out-Null;
Start-ScheduledTask -TaskName '{TASK}';
"""
        self._prepare_powershell(scheduler, "task registration", deadline)
        while not (value := self._bridge("health", deadline=deadline)):
            time.sleep(min(0.5, _remaining(deadline)))
        session = json.loads(value).get("session")
        if type(session) is not int or session <= 0:
            raise RuntimeError("UTM bridge did not acquire the active Windows console")

    def _receive_output(self, job, name, metadata, destination, deadline):
        size, expected = _output_metadata(metadata)
        if destination == subprocess.DEVNULL:
            return None
        digest = hashlib.sha256()
        captured = bytearray() if destination == subprocess.PIPE else None
        for offset in range(0, size, READ_SIZE):
            count = min(READ_SIZE, size - offset)
            chunk = self._bridge("read", *job, name, offset, count, deadline=deadline)
            if len(chunk) != count:
                raise RuntimeError("UTM guest output transfer truncated")
            digest.update(chunk)
            if captured is not None:
                captured.extend(chunk)
            else:
                destination.write(chunk)
        if digest.hexdigest() != expected:
            raise RuntimeError("UTM guest output checksum changed")
        if captured is not None:
            return bytes(captured)
        destination.flush()
        return None

    def powershell(
        self,
        script,
        *,
        user=True,
        deadline=None,
        timeout=120,
        input=b"",
        capture_output=False,
        stdout=None,
        stderr=None,
    ):
        if capture_output and (stdout is not None or stderr is not None):
            raise ValueError("capture_output cannot be combined with stdout/stderr")
        if capture_output:
            stdout = stderr = subprocess.PIPE
        stdout = sys.stdout.buffer if stdout is None else stdout
        stderr = sys.stderr.buffer if stderr is None else stderr
        now = time.monotonic()
        deadline = min(now + timeout, deadline) if deadline is not None else now + timeout
        self.verify(timeout=_remaining(deadline))
        frame = base64.b64encode(script.encode()) + b"\n" + (input or b"")
        if len(frame) > MAX_INPUT:
            raise ValueError("UTM guest input exceeds its byte limit")
        job = ("interactive" if user else "system", uuid.uuid4().hex)
        self._bridge("create", *job, deadline=deadline)
        for offset in range(0, len(frame), INPUT_CHUNK):
            chunk = frame[offset : offset + INPUT_CHUNK]
            self._bridge(
                "append",
                *job,
                offset,
                len(chunk),
                hashlib.sha256(chunk).hexdigest(),
                deadline=deadline,
                data=chunk,
            )
        self._bridge(
            "publish",
            *job,
            len(frame),
            hashlib.sha256(frame).hexdigest(),
            deadline=deadline,
        )
        if not user:
            self._bridge("run-system", *job, _encode_powershell(LOADER), deadline=deadline)
        while not (value := self._bridge("result", *job, deadline=deadline)):
            time.sleep(min(0.5, _remaining(deadline)))
        result = json.loads(value)
        exit_code = result.get("exitCode")
        if type(exit_code) is not int:
            raise RuntimeError("UTM guest console could not complete the request")
        out = self._receive_output(job, "stdout", result.get("stdout"), stdout, deadline)
        err = self._receive_output(job, "stderr", result.get("stderr"), stderr, deadline)
        self._bridge("remove", *job, deadline=deadline)
        process = subprocess.CompletedProcess(COMMAND, exit_code, out, err)
        process.check_returncode()
        return process
