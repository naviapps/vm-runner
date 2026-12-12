"""One designated Windows CI machine, restored to a stopped baseline per job."""

import base64
import hashlib
import json
import os
import re
import select
import subprocess
import threading
import time
import uuid
from contextlib import nullcontext
from pathlib import Path, PureWindowsPath

from .artifacts import MAXIMUM_BYTES, TRANSFER_BYTES, WINDOWS_ARCHIVE, store_chunks
from .guest_environment import guest_environment, reject_reserved_environment
from .local_receipt import (
    WindowsBuildEvidenceError,
    require_windows_build_evidence,
    validate_windows_build_evidence,
)
from .state import ExecutionInterrupted, process_identity
from .vm import DEFAULT_BOOT_TIMEOUT, DEFAULT_JOB_TIMEOUT
from .windows_provisioning import RECEIPT_LIMIT, RECEIPT_NAME, is_sha256, verify_provisioning
from .windows_runner_guest import (
    LOG_CHUNK,
    LOG_LIMIT,
    MONITOR_BYTES_LIMIT,
    MONITOR_LINE_LIMIT,
    MONITOR_PHASES,
    MONITOR_TERMINAL_PHASES,
    RUNNER_OWNER_FIELDS,
    RUNNER_PROCESS_FIELDS,
    X64_TOOLING_CHECKOUT,
)

RUNNER_SOURCE = Path(__file__).with_name("windows_runner_guest.py")
MONITOR_STALE_SECONDS = 10
MONITOR_RECOVERY_SECONDS = 50
ARTIFACT_RECOVERY_SECONDS = 180
STOP_OBSERVATION_SECONDS = 180
STOP_PROBE_SECONDS = 15
MONITOR_DIAGNOSTIC_BYTES_LIMIT = 64 * 1024
MONITOR_DIAGNOSTIC_LINE_LIMIT = 128
MONITOR_DIAGNOSTIC_PREFIX = b"VM_RUNNER_MONITOR_V1 "
MONITOR_INITIAL_DIAGNOSTICS = {
    "startupStage": "unobserved",
    "failureClass": "none",
    "carrierClass": "unclassified",
    "stderrObserved": False,
    "stderrTruncated": False,
}
MONITOR_DIAGNOSTIC_MARKERS = {
    MONITOR_DIAGNOSTIC_PREFIX + b"python-entered": ("startupStage", "python"),
    MONITOR_DIAGNOSTIC_PREFIX + b"source-loaded": ("startupStage", "source"),
    MONITOR_DIAGNOSTIC_PREFIX + b"monitor-entered": ("startupStage", "monitor"),
    MONITOR_DIAGNOSTIC_PREFIX + b"failed-source": ("failureClass", "source"),
    MONITOR_DIAGNOSTIC_PREFIX + b"failed-monitor": ("failureClass", "monitor"),
    b"PrlJob_GetRetCode: Invalid argument. An invalid argument was passed.": (
        "carrierClass",
        "carrier_invalid_argument",
    ),
}


def validate_machine(profile):
    """Validate an explicitly designated VM before inspecting it through Parallels."""
    home = profile.get("home")
    name = profile.get("vm_name")
    dedicated = profile.get("dedicated", False)
    if not isinstance(home, str) or "\0" in home or not Path(home).is_absolute():
        raise ValueError("Designated Windows VM home must be absolute")
    if type(dedicated) is not bool:
        raise ValueError("Windows dedicated must be true or false")
    if (
        not isinstance(name, str)
        or not name.strip()
        or re.search(r"[\x00-\x1f\x7f]", name)
        or (not name.startswith("vm-runner-") and not dedicated)
    ):
        raise ValueError(
            "Select an explicitly designated CI VM; custom names require dedicated = true"
        )
    vm_id, baseline = profile.get("vm_id"), profile.get("baseline")
    try:
        if str(uuid.UUID(vm_id)) != vm_id or "{" + str(uuid.UUID(baseline)) + "}" != baseline:
            raise ValueError("Noncanonical VM or baseline ID")
    except (ValueError, TypeError, AttributeError) as error:
        raise ValueError("Explicit designated VM and baseline UUIDs are required") from error
    environment = profile.get("environment", {})
    if isinstance(environment, dict):
        reject_reserved_environment(environment)
    validate_windows_build_evidence(profile)
    os_build = profile.get("os_build")
    if type(os_build) is not int or os_build <= 0:
        raise ValueError("Windows os_build must be a positive integer")


class LaunchUnacknowledged(RuntimeError):
    """Only transport loss permits resubmitting the same exclusive claim."""


class _MonitorFailure(RuntimeError):
    """Controller-authored diagnostic with no guest or transport payload."""


class _MonitorStartupTransportLoss(_MonitorFailure):
    """The monitor carrier returned 255 before its first complete frame."""


class WindowsRunner:
    """Guest handle, deliberately without a host PID or host signal methods.

    VM stop/restore owns termination. All transport operations here are bounded
    reads of the one launch's nonce, source hash and Windows process identities.
    """

    breakaway_from_job = True

    def __init__(self, vm, record, log):
        self.vm, self.record, self.log = vm, record, log
        self.returncode = None
        self.identities = {}
        self.offset = 0
        self.source = RUNNER_SOURCE.read_bytes()
        self.state = None
        self.monitor = None
        self.monitor_thread = None
        self.monitor_stderr_thread = None
        self.monitor_condition = threading.Condition()
        self.monitor_stop = threading.Event()
        self.monitor_ready = self.monitor_done = False
        self.monitor_error = None
        self.monitor_last = 0
        self.monitor_diagnostics = dict(MONITOR_INITIAL_DIAGNOSTICS)
        self.monitor_stderr_drained = False

    def start_monitor(self, timeout=30):
        if self.monitor is not None:
            raise RuntimeError("Windows runner monitor cannot be restarted")
        if hashlib.sha256(self.source).hexdigest() != self.record["sourceSHA256"]:
            raise RuntimeError("Windows runner supervisor source changed before monitoring")
        deadline = time.monotonic() + timeout
        spec = dict(
            self.record, timeout=self.vm.profile.get("job_timeout", DEFAULT_JOB_TIMEOUT) + 180
        )
        marker = MONITOR_DIAGNOSTIC_PREFIX.decode("ascii")
        program = (
            "stage='source'\ntry:\n"
            " import base64,hashlib,json,sys\n"
            " sys.stdin.reconfigure(encoding='utf-8')\n"
            " sys.stdout.reconfigure(encoding='utf-8',newline='\\n',write_through=True)\n"
            " source=base64.b64decode(" + repr(base64.b64encode(self.source).decode()) + ")\n"
            " assert hashlib.sha256(source).hexdigest()=="
            + repr(self.record["sourceSHA256"])
            + "\n"
            " scope={'__name__':'owned_monitor'}\n exec(compile(source,'<owned-monitor>','exec'),scope)\n"
            f" sys.stderr.write('{marker}source-loaded\\n');sys.stderr.flush()\n"
            " stage='monitor'\n"
            f" sys.stderr.write('{marker}monitor-entered\\n');sys.stderr.flush()\n"
            " scope['monitor'](json.loads(" + repr(json.dumps(spec)) + "))\n"
            "except Exception:\n"
            f" sys.stderr.write('{marker}failed-'+stage+'\\n');sys.stderr.flush()\n"
            " sys.exit(1)\n"
        )
        payload = base64.b64encode(program.encode()) + b"\n"
        if len(payload) > 256 * 1024 or time.monotonic() >= deadline:
            raise TimeoutError("Windows runner monitor startup exceeded its bounds")
        reader = (
            "import base64,sys;"
            f"sys.stderr.write('{marker}python-entered\\n');sys.stderr.flush();"
            "exec(base64.b64decode(sys.stdin.buffer.readline()))"
        )
        bootstrap = (
            "exec(__import__('base64').b64decode('"
            + base64.b64encode(reader.encode()).decode()
            + "'))"
        )
        command = [
            self.vm.host["prlctl"],
            "exec",
            self.vm.vm_id,
            "--current-user",
            str(transport_python(self.vm.profile)),
            "-I",
            "-u",
            "-c",
            bootstrap,
        ]
        for attempt in range(2):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Windows runner monitor startup exceeded its bounds")
            self.vm.verify(timeout=remaining)
            if time.monotonic() >= deadline:
                raise TimeoutError("Windows runner monitor startup exceeded its bounds")
            self.vm.receipt["guestRunnerMonitorAttempts"] = attempt + 1
            try:
                self._open_monitor(command, payload, deadline)
            except BaseException as error:
                self.close_monitor()
                # Both readers access the shared client. They must be finished
                # before replacing its pipes or admitting another attempt.
                with self.monitor_condition:
                    diagnostics = dict(self.monitor_diagnostics)
                    self.vm.receipt["guestRunnerMonitorDiagnostics"] = diagnostics
                    if (
                        attempt != 0
                        or not isinstance(error, _MonitorStartupTransportLoss)
                        or not self.monitor_stderr_drained
                        or diagnostics["stderrTruncated"]
                        or diagnostics["startupStage"] != "unobserved"
                        or diagnostics["failureClass"] != "none"
                        or self.monitor_thread.is_alive()
                        or self.monitor_stderr_thread.is_alive()
                        or time.monotonic() >= deadline
                    ):
                        raise
                    self.monitor_stop.clear()
                    self.monitor_error = None
                    self.monitor_diagnostics = dict(MONITOR_INITIAL_DIAGNOSTICS)
                    self.monitor_stderr_drained = False
            else:
                return

    def _open_monitor(self, command, payload, deadline):
        self.monitor = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.vm.env,
            close_fds=True,
            start_new_session=True,
            bufsize=0,
        )
        self.monitor_thread = threading.Thread(
            target=self._read_monitor, args=(payload, deadline), daemon=True
        )
        self.monitor_stderr_thread = threading.Thread(target=self._read_monitor_stderr, daemon=True)
        self.monitor_stderr_thread.start()
        self.monitor_thread.start()
        self._monitor_snapshot(deadline=deadline)

    def _accept_monitor_diagnostic(self, line):
        marker = MONITOR_DIAGNOSTIC_MARKERS.get(line.removesuffix(b"\r"))
        if marker is None:
            return
        key, value = marker
        with self.monitor_condition:
            if key == "startupStage":
                stages = ("unobserved", "python", "source", "monitor")
                if stages.index(value) < stages.index(self.monitor_diagnostics[key]):
                    return
            self.monitor_diagnostics[key] = value

    def _read_monitor_stderr(self):
        # Only fixed codes survive this reader. Raw bytes stay in bounded local
        # buffers and are never written to logs, receipts or exception messages.
        buffered, observed, discarding = bytearray(), 0, False
        try:
            while True:
                if not select.select([self.monitor.stderr], [], [], 0.25)[0]:
                    if self.monitor_stop.is_set() and self.monitor.poll() is not None:
                        return
                    continue
                chunk = os.read(self.monitor.stderr.fileno(), 4096)
                if not chunk:
                    if buffered and not discarding:
                        self._accept_monitor_diagnostic(bytes(buffered))
                    with self.monitor_condition:
                        self.monitor_stderr_drained = True
                    return
                eligible = chunk[: max(0, MONITOR_DIAGNOSTIC_BYTES_LIMIT - observed)]
                observed += len(eligible)
                with self.monitor_condition:
                    self.monitor_diagnostics["stderrObserved"] = True
                for byte in eligible:
                    if byte == 10:
                        if not discarding:
                            self._accept_monitor_diagnostic(bytes(buffered))
                        buffered.clear()
                        discarding = False
                    elif not discarding:
                        if len(buffered) < MONITOR_DIAGNOSTIC_LINE_LIMIT:
                            buffered.append(byte)
                        else:
                            buffered.clear()
                            discarding = True
                            with self.monitor_condition:
                                self.monitor_diagnostics["stderrTruncated"] = True
                if len(eligible) != len(chunk):
                    buffered.clear()
                    discarding = True
                    with self.monitor_condition:
                        self.monitor_diagnostics["stderrTruncated"] = True
                # Keep draining after the observation budget, including while
                # stdout waits for EOF/exit, so diagnostic output cannot block it.
        except (OSError, ValueError):
            # Closing the owned client may invalidate its pipe. Never echo errors.
            return

    def _read_monitor(self, payload, startup_deadline):
        try:
            pending = memoryview(payload)
            with self.monitor.stdin:
                while pending and not self.monitor_stop.is_set():
                    written = self.monitor.stdin.write(pending)
                    if not written:
                        raise _MonitorFailure("Windows runner monitor input pipe closed")
                    pending = pending[written:]
            buffered, total, sequence = b"", 0, 0
            while not self.monitor_stop.is_set():
                if not select.select([self.monitor.stdout], [], [], 0.25)[0]:
                    continue
                chunk = os.read(self.monitor.stdout.fileno(), 4096)
                if not chunk:
                    if buffered:
                        raise _MonitorFailure(
                            "Windows runner monitor ended with an incomplete frame"
                        )
                    if self.state is None:
                        # EOF may precede transport exit. Do not extend the
                        # startup deadline; the separate reader drains stderr.
                        try:
                            status = self.monitor.wait(
                                timeout=min(0.25, max(0, startup_deadline - time.monotonic()))
                            )
                        except subprocess.TimeoutExpired:
                            status = "unavailable"
                        failure = _MonitorStartupTransportLoss if status == 255 else _MonitorFailure
                        raise failure(
                            f"Windows runner monitor ended before readiness (transport exit status {status})"
                        )
                    if self.state["phase"] not in MONITOR_TERMINAL_PHASES:
                        raise _MonitorFailure(
                            "Windows runner monitor ended before a terminal state"
                        )
                    code = self.monitor.wait(timeout=5)
                    if code != 0:
                        raise _MonitorFailure(
                            f"Windows runner monitor transport exited with status {code}"
                        )
                    with self.monitor_condition:
                        self.monitor_done = True
                        self.monitor_condition.notify_all()
                    return
                total += len(chunk)
                if total > MONITOR_BYTES_LIMIT:
                    raise _MonitorFailure("Windows runner monitor stream exceeds its byte budget")
                buffered += chunk
                while b"\n" in buffered:
                    line, buffered = buffered.split(b"\n", 1)
                    if len(line) > MONITOR_LINE_LIMIT:
                        raise _MonitorFailure(
                            "Windows runner monitor state frame exceeds its limit"
                        )
                    frame = json.loads(line.decode("utf-8"))
                    if (
                        not isinstance(frame, dict)
                        or set(frame) != {"kind", "sequence", "state"}
                        or type(frame["sequence"]) is not int
                        or frame["sequence"] != sequence
                        or frame["kind"] != ("ready" if sequence == 0 else "state")
                    ):
                        raise _MonitorFailure("Windows runner monitor frame identity changed")
                    with self.monitor_condition:
                        self._accept_state(frame["state"])
                        self.monitor_ready = True
                        self.monitor_last = time.monotonic()
                        self.monitor_condition.notify_all()
                    sequence += 1
                if len(buffered) > MONITOR_LINE_LIMIT:
                    raise _MonitorFailure("Windows runner monitor state frame exceeds its limit")
        except Exception as error:
            # Receipts may report a safe reason, never a raw frame or transport error.
            cause = _MonitorFailure
            if isinstance(error, _MonitorFailure):
                cause = type(error)
                reason = str(error)
            elif isinstance(error, (UnicodeDecodeError, json.JSONDecodeError)):
                reason = "Windows runner monitor frame is not UTF-8 JSON"
            elif isinstance(error, BrokenPipeError):
                reason = "Windows runner monitor input pipe closed"
            elif isinstance(error, subprocess.TimeoutExpired):
                reason = "Windows runner monitor transport did not exit after its terminal frame"
            elif isinstance(error, OSError):
                reason = "Windows runner monitor transport I/O failed"
            else:
                reason = "Windows runner monitor failed unexpectedly"
            with self.monitor_condition:
                if not self.monitor_stop.is_set():
                    self.monitor_error = (cause, reason)
                self.monitor_condition.notify_all()

    def _monitor_snapshot(self, *, deadline=None):
        response_deadline = (
            time.monotonic() + MONITOR_STALE_SECONDS if deadline is None else deadline
        )
        stalled_at = None
        with self.monitor_condition:
            while True:
                if self.monitor_error:
                    failure, reason = self.monitor_error
                    raise failure(reason)
                now = time.monotonic()
                terminal = self.state is not None and self.state["phase"] in MONITOR_TERMINAL_PHASES
                if self.monitor_stop.is_set() and not (terminal and self.monitor_done):
                    raise RuntimeError("Windows runner monitor channel is closed")
                if terminal and not self.monitor_done:
                    response_deadline = min(
                        response_deadline, self.monitor_last + MONITOR_STALE_SECONDS
                    )
                if now >= response_deadline:
                    if stalled_at is None or terminal:
                        raise TimeoutError("Windows runner monitor response deadline exceeded")
                    carrier_code = self.monitor.poll()
                    carrier = "open" if carrier_code is None else f"exit status {carrier_code}"
                    raise _MonitorFailure(
                        f"Windows runner monitor stale: last valid frame {now - stalled_at:.1f} "
                        f"seconds ago (carrier {carrier})"
                    )
                if hashlib.sha256(self.source).hexdigest() != self.record["sourceSHA256"]:
                    raise RuntimeError("Windows runner monitor source changed")
                if self.monitor_ready and (not terminal or self.monitor_done):
                    if terminal or now - self.monitor_last <= MONITOR_STALE_SECONDS:
                        if stalled_at is not None:
                            key = "guestRunnerMonitorRecoveries"
                            self.vm.receipt[key] = self.vm.receipt.get(key, 0) + 1
                        return self.state
                    if stalled_at is None:
                        # Wait for the existing stream instead of trusting a stale state.
                        stalled_at = self.monitor_last
                        running = self.state["phase"] == "running"
                        grace = MONITOR_RECOVERY_SECONDS if running else MONITOR_STALE_SECONDS
                        recovery_deadline = stalled_at + MONITOR_STALE_SECONDS + grace
                        response_deadline = (
                            recovery_deadline
                            if deadline is None and running
                            else min(response_deadline, recovery_deadline)
                        )
                        continue
                self.monitor_condition.wait(response_deadline - now)

    def close_monitor(self):
        self.monitor_stop.set()
        with self.monitor_condition:
            self.monitor_condition.notify_all()
        if self.monitor is None:
            return
        if self.monitor.poll() is None:
            self.monitor.terminate()
        try:
            self.monitor.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.monitor.kill()
            self.monitor.wait(timeout=5)
        join_deadline = time.monotonic() + 1
        for thread in (self.monitor_thread, self.monitor_stderr_thread):
            if thread is not None and thread.ident is not None:
                thread.join(timeout=max(0, join_deadline - time.monotonic()))
        for stream in (self.monitor.stdin, self.monitor.stdout, self.monitor.stderr):
            if stream is not None:
                stream.close()

    def request(self, action, *, deadline=None, setup="", user=True, **values):
        if hashlib.sha256(self.source).hexdigest() != self.record["sourceSHA256"]:
            raise RuntimeError("Windows runner supervisor source changed before launch")
        script = python_stdin_script(self.vm.profile, self.source, isolated=True)
        if action == "launch" and not self.breakaway_from_job:
            values["breakawayFromJob"] = False
        payload = json.dumps(dict(self.record, action=action, **values)).encode()
        attempts = 1 if action == "launch" else 3
        identity = {} if user else {"user": False}
        for attempt in range(attempts):
            timeout = 30 if action == "launch" else 10
            if deadline is not None:
                timeout = min(timeout, deadline - time.monotonic())
                if timeout <= 0:
                    raise TimeoutError("Windows runner inspection deadline exceeded")
            try:
                result = self.vm.powershell(
                    setup + script,
                    input=payload,
                    capture_output=True,
                    timeout=timeout,
                    deadline=time.monotonic() + timeout,
                    **identity,
                )
                if action == "launch":
                    return
                return json.loads(result.stdout)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
                if action == "launch" and (
                    not isinstance(error, subprocess.CalledProcessError) or error.returncode == 255
                ):
                    raise LaunchUnacknowledged("Windows runner launch response lost") from None
                if (
                    action == "launch"
                    or isinstance(error, subprocess.CalledProcessError)
                    and error.returncode != 255
                    or isinstance(error, OSError)
                    or attempt == attempts - 1
                ):
                    # Do not put transport stdout/input/exception text in receipts.
                    raise RuntimeError(
                        "Windows runner " + action + " transport or ownership inspection failed"
                    ) from None
                time.sleep(1 if deadline is None else min(1, max(0, deadline - time.monotonic())))

    def _accept_state(self, state):
        if not isinstance(state, dict):
            raise _MonitorFailure("Invalid Windows runner state")
        if any(state.get(key) != self.record[key] for key in RUNNER_OWNER_FIELDS):
            raise _MonitorFailure("Windows runner state ownership changed")
        phase = state.get("phase")
        if phase not in MONITOR_PHASES:
            raise _MonitorFailure("Unknown Windows runner state")
        if self.state is not None:
            if self.state["phase"] in MONITOR_TERMINAL_PHASES and self.state != state:
                raise _MonitorFailure("Windows runner terminal state changed")
            if (self.state["phase"] != "absent" and phase == "absent") or (
                self.state["phase"] == "running" and phase == "starting"
            ):
                raise _MonitorFailure("Windows runner state regressed")
        for key in RUNNER_PROCESS_FIELDS:
            identity = state.get(key)
            if identity is not None:
                if (
                    not isinstance(identity, dict)
                    or set(identity) != {"pid", "created"}
                    or any(
                        type(identity[value]) is not int or identity[value] <= 0
                        for value in identity
                    )
                ):
                    raise _MonitorFailure("Invalid Windows runner process identity")
                if key in self.identities and self.identities[key] != identity:
                    raise _MonitorFailure("Windows runner process ownership changed")
                self.identities[key] = identity
        if phase in ("running", "exited") and any(
            state.get(key) is None for key in RUNNER_PROCESS_FIELDS
        ):
            raise _MonitorFailure("Windows runner process identities missing")
        if phase == "exited":
            code = state.get("returncode")
            if type(code) is not int:
                raise _MonitorFailure("Windows runner exit code missing")
            self.returncode = code
        self.state = state
        return phase

    def inspect(self, *, deadline=None):
        state = self._monitor_snapshot(deadline=deadline)
        if self.vm.receipt.get("guestRunnerState") != state:
            self.vm.receipt["guestRunnerState"] = state
            self.vm.save()
        return state["phase"]

    def poll(self, *, deadline=None):
        if deadline is not None and not self.monitor_ready:
            deadline = min(deadline, time.monotonic() + MONITOR_STALE_SECONDS)
        phase = self.inspect(deadline=deadline)
        if phase != "exited" and phase != "running":
            raise RuntimeError("Windows runner lost or failed after launch confirmation")
        return self.returncode if phase == "exited" else None

    def wait(self, timeout=None):
        deadline = time.monotonic() + (30 if timeout is None else timeout)
        try:
            while time.monotonic() < deadline:
                phase = self.inspect(deadline=deadline)
                if phase == "exited":
                    return self.returncode
                if phase != "running":
                    raise RuntimeError("Windows runner lost or failed while waiting")
                time.sleep(min(1, max(0, deadline - time.monotonic())))
            raise subprocess.TimeoutExpired("Windows guest runner", timeout)
        finally:
            self.close_monitor()

    def collect_logs(self, timeout=60):
        if (
            self.monitor_error
            or self.state is None
            or self.state["phase"] != "exited"
            or self.monitor is not None
            and not self.monitor_done
        ):
            raise RuntimeError("Runner logs may only be transported after observed exit")
        # One-off transport after observed exit, before VM stop. Never opens a
        # polling console while the runner may still be executing native input.
        deadline = time.monotonic() + timeout
        while self.offset < LOG_LIMIT:
            result = self.request("logs", deadline=deadline, offset=self.offset)
            data = result.get("data", "")
            if len(data) > (LOG_CHUNK + 2) // 3 * 4:
                raise RuntimeError("Windows runner log chunk exceeds limit")
            chunk = base64.b64decode(data, validate=True)
            if (
                result.get("offset") != self.offset
                or len(chunk) > LOG_CHUNK
                or type(result.get("size")) is not int
                or result["size"] < self.offset + len(chunk)
            ):
                raise RuntimeError("Windows runner log changed or truncated")
            self.log.write(chunk)
            self.log.flush()
            self.offset += len(chunk)
            self.vm.receipt["guestRunnerLog"] = {
                "bytes": self.offset,
                "truncated": result["truncated"],
            }
            if not chunk or self.offset >= min(result["size"], LOG_LIMIT):
                break
        self.vm.save()


DESKTOP_CHECK = """Add-Type -TypeDefinition @'
using System;using System.Text;using System.Runtime.InteropServices;
public static class CIDesktop {
[DllImport("user32.dll",SetLastError=true)] public static extern IntPtr OpenInputDesktop(uint f,bool i,uint a);
[DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool GetUserObjectInformation(IntPtr h,int n,StringBuilder s,int l,out int r);
[DllImport("user32.dll")] public static extern bool CloseDesktop(IntPtr h);
}
'@;
$h=[CIDesktop]::OpenInputDesktop(0,$false,1);if($h -eq [IntPtr]::Zero){throw 'Interactive desktop is locked or unavailable'};
$d=[Text.StringBuilder]::new(256);$size=0;try {if(-not [CIDesktop]::GetUserObjectInformation($h,2,$d,512,[ref]$size)){throw 'Cannot inspect input desktop'}} finally {[void][CIDesktop]::CloseDesktop($h)};
if($d.ToString() -ne 'Default'){throw 'Interactive desktop is not unlocked'};
"""


GUEST_PROBE_MARKER = "VM_RUNNER_GUEST_PROBE_V1 "
GUEST_PROBE_DIAGNOSTIC_LIMIT = 4096
GUEST_PROBE_STAGES = {
    (GUEST_PROBE_MARKER + stage).encode(): stage
    for stage in ("desktop", "workspace", "os-cim", "license-cim", "result", "complete")
}


def guest_probe_marker(stage):
    return f"[Console]::Error.WriteLine('{GUEST_PROBE_MARKER}{stage}');"


def record_guest_probe_failure(diagnostics, error):
    # Ignore arbitrary output and the last unterminated line, including when
    # slicing or a timed-out transport truncated a marker.
    stderr = getattr(error, "stderr", None) or b""
    if isinstance(stderr, str):
        stderr = stderr.encode("utf-8", errors="replace")
    stderr = stderr[:GUEST_PROBE_DIAGNOSTIC_LIMIT]
    stage = "unobserved"
    for line in reversed(stderr.split(b"\n")[:-1]):
        if observed := GUEST_PROBE_STAGES.get(line.removesuffix(b"\r")):
            stage = observed
            break
    stages = diagnostics.setdefault("failureStages", {})
    stages[stage] = stages.get(stage, 0) + 1
    if isinstance(error, subprocess.TimeoutExpired):
        diagnostics["timeoutCount"] = diagnostics.get("timeoutCount", 0) + 1
    elif isinstance(error, subprocess.CalledProcessError) and error.returncode == 255:
        diagnostics["exit255Count"] += 1


# Check parents before treating a missing leaf as a cache miss. LinkType also
# rejects NTFS hard links, which do not carry the ReparsePoint attribute.
RUNNER_PATH_CHECK = """function Test-RunnerPath($p,[bool]$directory){
    $parent=[IO.Path]::GetDirectoryName($p);
    if($parent -and -not(Test-RunnerPath $parent $true)){return $false};
    try {$item=Get-Item -LiteralPath $p -Force -ErrorAction Stop}
    catch [System.Management.Automation.ItemNotFoundException] {
        if($parent -and [IO.Directory]::GetFileSystemEntries($parent,[IO.Path]::GetFileName($p)).Length){
            throw 'Uninspectable runner path'
        };
        return $false
    };
    if(($directory -and $item -isnot [IO.DirectoryInfo]) -or
       (-not $directory -and $item -isnot [IO.FileInfo]) -or
       ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.LinkType){
        throw 'Unsafe runner path: links and unexpected item types are not allowed'
    };
    return $true
};
function Assert-RunnerArchive($p){
    if(-not(Test-RunnerPath $p $false) -or
       (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() -ne $h){
        throw 'Runner checksum mismatch or archive missing'
    }
};
"""


def quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def private_directory_acl(*directories, failure="Private job ACL failed"):
    paths = ",".join(map(quote, directories))
    return (
        "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;"
        f"foreach($private in @({paths})){{"
        "& icacls.exe $private /inheritance:r /grant:r ('*'+$sid+':(OI)(CI)F') '*S-1-5-18:(OI)(CI)F' "
        "'*S-1-5-32-544:(OI)(CI)F'|Out-Null;if($LASTEXITCODE -ne 0){throw " + quote(failure) + "}};"
    )


def transport_python(profile):
    return PureWindowsPath(profile["tools_root"]) / "python/python.exe"


def python_stdin_script(profile, source, *, isolated):
    encoded = base64.b64encode(source).decode()
    bootstrap = "exec(__import__('base64').b64decode('" + encoded + "'))"
    flags = " -I -c " if isolated else " -c "
    # Reuse the first frame's reader, which may already hold the remaining input.
    return (
        "$OutputEncoding=[Text.UTF8Encoding]::new($false);$data=[Console]::In.ReadToEnd();"
        "$data | & "
        + quote(transport_python(profile))
        + flags
        + quote(bootstrap)
        + ";exit $LASTEXITCODE"
    )


def invocation(prlctl, vm_id, user=True):
    # Parallels limits command arguments. A short, static bootstrap reads the
    # trusted controller script from stdin; a second frame carries its input.
    stub = (
        "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);"
        "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
        "$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';"
        "$s=[Console]::In.ReadLine();"
        "& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))))"
    )
    encoded = base64.b64encode(stub.encode("utf-16le")).decode()
    return [
        prlctl,
        "exec",
        vm_id,
        *(["--current-user"] if user else []),
        "powershell.exe",
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        encoded,
    ]


def script_frame(script):
    return base64.b64encode(script.encode()) + b"\n"


class WindowsMachine:
    runner_platform = "windows"
    runner_class = None

    @property
    def work_folder(self):
        return self.profile["workspace_root"]

    def __init__(self, host, profile, receipt, save, log):
        self.host, self.profile, self.receipt = host, profile, receipt
        self.save, self.log = save, log
        self.name = receipt["name"]
        self.process = None
        self.env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR") if key in os.environ}

    def _idempotent_powershell(
        self,
        script,
        operation,
        *,
        timeout=120,
        deadline=None,
        diagnostics=None,
        retry_timeouts=False,
    ):
        # Only inspections or an exclusive, source-bound artifact cache may use
        # this path. Never retry runner launch, input or another native effect.
        if retry_timeouts and deadline is None:
            raise ValueError("Inspection timeout retries require a shared deadline")
        for attempt in range(3):
            now = time.monotonic() if deadline is not None else None
            if deadline is not None and now >= deadline:
                raise TimeoutError(f"Windows {operation} exceeded its deadline")
            attempt_deadline = min(deadline, now + timeout) if retry_timeouts else deadline
            try:
                return self.powershell(
                    script, capture_output=True, timeout=timeout, deadline=attempt_deadline
                )
            except subprocess.TimeoutExpired as error:
                if not retry_timeouts:
                    raise
                if diagnostics is not None:
                    record_guest_probe_failure(diagnostics, error)
                if attempt == 2:
                    raise TimeoutError(f"Windows {operation} transport timed out") from None
            except subprocess.CalledProcessError as error:
                if diagnostics is not None:
                    record_guest_probe_failure(diagnostics, error)
                elif error.stderr:
                    self.log.write(error.stderr[:4096])
                    self.log.flush()
                if error.returncode != 255:
                    raise
                if attempt == 2:
                    detail = "" if diagnostics is not None else "; see vm.log"
                    raise RuntimeError(f"Windows {operation} transport failed{detail}") from None
            time.sleep(3 if deadline is None else min(3, max(0, deadline - time.monotonic())))

    def wait_for_windows_desktop(self, *, deadline=None):
        if deadline is None:
            deadline = time.monotonic() + self.profile.get("boot_timeout", DEFAULT_BOOT_TIMEOUT)
        script = (
            guest_probe_marker("desktop")
            + DESKTOP_CHECK
            + "Write-Output 'ready';"
            + guest_probe_marker("complete")
        )
        diagnostics = {"exit255Count": 0, "recovered": False}
        try:
            while (now := time.monotonic()) < deadline:
                try:
                    self.powershell(
                        script,
                        timeout=10,
                        deadline=min(now + 10, deadline),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                    )
                    diagnostics["recovered"] = True
                    return
                except subprocess.SubprocessError as error:
                    record_guest_probe_failure(diagnostics, error)
                    time.sleep(min(3, max(0, deadline - time.monotonic())))
            raise TimeoutError("Windows interactive guest control did not become ready")
        finally:
            if "failureStages" in diagnostics:
                self.receipt["windowsGuestReadinessTransport"] = diagnostics

    def info(self):
        python = transport_python(self.profile)
        script = (
            guest_probe_marker("desktop")
            + DESKTOP_CHECK
            + guest_probe_marker("workspace")
            + "$w="
            + quote(self.work_folder)
            + ";$wc=0;if(Test-Path -LiteralPath $w){$wc=@(Get-ChildItem -LiteralPath $w -Force).Count};"
            + guest_probe_marker("os-cim")
            + "$os=Get-CimInstance Win32_OperatingSystem;"
            "$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1;"
            "$arch=@{0='X86';9='X64';12='Arm64'}[[int]$cpu.Architecture];"
            + guest_probe_marker("license-cim")
            + "$lic=Get-CimInstance SoftwareLicensingProduct -Filter "
            "\"ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'\" | "
            "Where-Object {$_.Name -like 'Windows*' -and $_.PartialProductKey -and $_.LicenseStatus -eq 1};"
            + guest_probe_marker("result")
            + "[pscustomobject]@{osVersion=$os.Version;build=$os.BuildNumber;"
            "architecture=$arch;"
            "session=(Get-Process -Id $PID).SessionId;user=[Environment]::UserName;activated=($null -ne $lic);desktop=$d.ToString();"
            "toolsPythonPresent=(Test-Path -LiteralPath " + quote(python) + " -PathType Leaf);"
            "workspaceEntries=$wc;workEntries=@(Get-ChildItem -LiteralPath "
            + quote(self.profile["work_root"])
            + " -Force).Count}"
            "| ConvertTo-Json -Compress;" + guest_probe_marker("complete")
        )
        diagnostics = {"exit255Count": 0, "recovered": False}
        try:
            result = self._idempotent_powershell(
                script,
                "guest inspection",
                timeout=90,
                deadline=time.monotonic() + 180,
                diagnostics=diagnostics,
                retry_timeouts=True,
            )
            diagnostics["recovered"] = True
        finally:
            if "failureStages" in diagnostics:
                self.receipt["windowsGuestInspectionTransport"] = diagnostics
        value = json.loads(result.stdout)
        mismatch = None
        if value["architecture"] != "Arm64":
            mismatch = "architecture"
        elif value["session"] == 0:
            mismatch = "session"
        elif not value["activated"]:
            mismatch = "activated"
        elif value["build"] != str(self.profile["os_build"]):
            mismatch = "build"
        elif value["workEntries"] != 0:
            mismatch = "workEntries"
        elif value["workspaceEntries"] != 0:
            mismatch = "workspaceEntries"
        if mismatch is not None:
            self.receipt["windowsGuestInspectionProfileMismatch"] = mismatch
            raise RuntimeError(
                "Windows native, licensed, interactive baseline does not match its profile"
            )
        if value.get("toolsPythonPresent") is not True:
            self.receipt["windowsGuestInspectionProfileMismatch"] = "toolsPythonPresent"
            raise RuntimeError("Windows baseline lacks the configured transport Python")
        return value

    def _verify_provisioning_receipt(self, expected_sha256):
        path = PureWindowsPath(self.profile["tools_root"]) / RECEIPT_NAME
        script = (
            RUNNER_PATH_CHECK
            + "$p="
            + quote(path)
            + ";if(-not(Test-RunnerPath $p $false)){throw 'Missing Windows provisioning receipt'};"
            + "$f=[IO.File]::OpenRead($p);try{"
            + f"$limit={RECEIPT_LIMIT};"
            + "if($f.Length -gt $limit){throw 'Windows provisioning receipt exceeds its limit'};"
            + "$r=[IO.BinaryReader]::new($f);$data=$r.ReadBytes($limit+1);"
            + "if($data.Length -gt $limit){throw 'Windows provisioning receipt exceeds its limit'};"
            + "[Convert]::ToBase64String($data)"
            + "}finally{$f.Dispose()}"
        )
        output = self._idempotent_powershell(
            script, "provisioning receipt inspection"
        ).stdout.strip()
        if len(output) > 4 * ((RECEIPT_LIMIT + 2) // 3):
            raise ValueError("Windows provisioning receipt exceeds its limit")
        return verify_provisioning(
            base64.b64decode(output, validate=True), expected_sha256, self.profile
        )

    def install_runner(self, path, digest, log):
        content = Path(path).read_bytes()
        if hashlib.sha256(content).hexdigest() != digest:
            raise RuntimeError("Runner archive differs from its configured checksum")
        cache = str(
            PureWindowsPath(self.profile["tools_root"]) / "runner-cache" / (digest + ".zip")
        )
        checks = RUNNER_PATH_CHECK + "$h=" + quote(digest) + ";$c=" + quote(cache) + ";"
        probe = (
            checks + "if(Test-RunnerPath $c $false){Assert-RunnerArchive $c;'hit'}else{'missing'}"
        )
        cache_state = (
            self._idempotent_powershell(probe, "runner cache inspection").stdout.decode().strip()
        )
        # Only absence permits a transfer; an invalid baseline cache is fatal.
        if cache_state not in ("hit", "missing"):
            raise RuntimeError("Unexpected runner cache inspection result")
        cache_hit = cache_state == "hit"
        payload = b"" if cache_hit else base64.b64encode(content)
        directory = str(PureWindowsPath(self.profile["work_root"]) / self.name)
        archive = directory + "\\runner.zip"
        completion = directory + "\\runner.sha256"
        transfer = (
            "Assert-RunnerArchive $c;[IO.File]::Copy($c,$z,$false);"
            if cache_hit
            else "$f=[IO.File]::Open($z,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);"
            "try {$b=[Convert]::FromBase64String([Console]::In.ReadToEnd());$f.Write($b,0,$b.Length)} finally {$f.Dispose()};"
        )
        paths = (
            checks
            + "$d="
            + quote(directory)
            + ";$z="
            + quote(archive)
            + ";$m="
            + quote(completion)
            + ";"
        )
        installation_state = (
            "if(-not(Test-RunnerPath $d $true)){'absent'}"
            "elseif((Test-RunnerPath $m $false) -and "
            "(Test-RunnerPath $z $false) -and "
            "(Test-RunnerPath ($d+'\\run.cmd') $false) -and "
            "[IO.File]::ReadAllText($m) -eq $h -and "
            "(Get-FileHash -LiteralPath $z -Algorithm SHA256).Hash.ToLowerInvariant() -eq $h"
            "){'complete'}else{'incomplete'}"
        )
        script = (
            paths + "if(Test-RunnerPath $d $true){throw 'Runner directory already exists'};"
            "New-Item -ItemType Directory -Path $d -ErrorAction Stop|Out-Null;"
            "$w=" + quote(self.work_folder) + ";if(-not(Test-RunnerPath $w $true)){"
            "New-Item -ItemType Directory -Path $w -ErrorAction Stop|Out-Null};"
            + private_directory_acl(directory, self.work_folder)
            + transfer
            + "Assert-RunnerArchive $z;Expand-Archive -LiteralPath $z -DestinationPath $d;"
            "[IO.File]::WriteAllText($m,$h);" + installation_state
        )
        # A lost response can precede installation or follow its completion.
        # Inspect that exact candidate before retrying. Partial trees require
        # baseline recovery. A successful response already includes the proof.
        for attempt in range(3):
            try:
                result = self.powershell(
                    script, input=payload, timeout=720, stdout=subprocess.PIPE, stderr=log
                )
            except subprocess.CalledProcessError as error:
                if error.returncode != 255:
                    raise
                result = self._idempotent_powershell(
                    paths + installation_state, "runner installation inspection"
                )
                if result.stdout.strip() == b"absent":
                    if attempt < 2:
                        time.sleep(3)
                    continue
            if result.stdout.strip() != b"complete":
                raise RuntimeError(
                    "Runner installation is partial or changed; restore the baseline"
                )
            self.receipt["runnerCacheHit"] = cache_hit
            self.save()
            return directory
        raise RuntimeError("Runner installation transport failed; see vm.log")

    def launch_runner(self, directory, secret, log):
        expected = str(PureWindowsPath(self.profile["work_root"]) / self.name)
        if directory != expected or "guestRunner" in self.receipt:
            raise RuntimeError("Runner launch requires its exact unclaimed private job directory")
        self.verify()
        job = PureWindowsPath(directory)
        tools = PureWindowsPath(self.profile["tools_root"])
        runner_environment = {
            "VM_RUNNER_ARTIFACTS_DIR": quote(job / "artifacts"),
            "VM_RUNNER_SOURCE_MANIFEST": quote(job / "sources/manifest.json"),
        }
        verify_tool_paths = []
        has_x64_dotnet = "dotnetX64" in self.receipt.get("windowsBuildEvidence", {})
        if has_x64_dotnet:
            verify_tool_paths.append(
                "$dotnetX64=" + quote(tools / "dotnet-x64/dotnet.exe") + ";"
                "if(-not(Test-RunnerPath $dotnetX64 $false)){throw 'Missing verified Windows x64 .NET SDK'};"
            )
            runner_environment["VM_RUNNER_DOTNET_X64_BIN"] = "$dotnetX64"
        if "windowsX64SDKTooling" in self.receipt:
            source_complete = self.receipt.get("sourceTransfer", {}).get("setupComplete")
            if source_complete is not True or not has_x64_dotnet:
                raise RuntimeError("Windows x64 SDK tooling checkout was not verified")
            checkout = job / "sources" / X64_TOOLING_CHECKOUT
            verify_tool_paths.append(
                "$sdkToolingX64=" + quote(checkout) + ";"
                "if(-not(Test-RunnerPath $sdkToolingX64 $true)){throw 'Missing verified Windows x64 SDK tooling'};"
            )
            runner_environment["VM_RUNNER_SDK_TOOLING_X64_SOURCE"] = "$sdkToolingX64"
        source = RUNNER_SOURCE.read_text()
        record = {
            "directory": directory,
            "nonce": str(uuid.uuid4()),
            "sourceSHA256": hashlib.sha256(source.encode()).hexdigest(),
        }
        self.receipt["guestRunner"] = record
        self.save()  # Persist the attempt before any launch effect, including unknown outcomes.
        make_runner = self.runner_class or WindowsRunner
        process = self.process = make_runner(self, record, log)
        process.start_monitor()
        paths = ";".join(
            str(tools / suffix) for suffix in ("python", "git/cmd", "cargo/bin", "dotnet")
        )
        environment_setup = "".join(
            f"$env:{name}={expression if expression is not None else '$null'};"
            for name, expression in guest_environment(runner_environment).items()
        )
        setup = (
            RUNNER_PATH_CHECK + "$d=" + quote(directory) + ";"
            "if(-not(Test-RunnerPath $d $true) -or -not(Test-RunnerPath ($d+'\\run.cmd') $false)){throw 'Runner directory changed'};"
            "$env:GIT_CONFIG_GLOBAL=" + quote(job / "gitconfig") + ";"
            "$env:GIT_CONFIG_NOSYSTEM='1';$env:GIT_TERMINAL_PROMPT='0';$env:CARGO_NET_GIT_FETCH_WITH_CLI='true';"
            "$env:PATH=" + quote(paths + ";") + "+$env:PATH;"
            "$env:RUSTUP_HOME=" + quote(tools / "rustup") + ";"
            "$env:CARGO_HOME=" + quote(tools / "cargo-home") + ";"
            "$env:DOTNET_ROOT=" + quote(tools / "dotnet") + ";"
            "$env:DOTNET_BIN="
            + quote(tools / "dotnet/dotnet.exe")
            + ";"
            + "".join(verify_tool_paths)
            + environment_setup
            + "$env:PYTHONUTF8='1';$env:DOTNET_CLI_TELEMETRY_OPTOUT='1';$env:DOTNET_NOLOGO='1';"
            "$env:DOTNET_CLI_UI_LANGUAGE='en';Set-Location " + quote(directory) + ";"
        )
        # Resubmit only identical transport frames, under the guest's exclusive
        # claim. An existing claim performs no writes/spawn, even if incomplete.
        launch_deadline = time.monotonic() + 30
        try:
            for attempt in range(3):
                if time.monotonic() >= launch_deadline:
                    break
                self.receipt["guestRunnerLaunchRequests"] = attempt + 1
                self.save()
                try:
                    process.request(
                        "launch",
                        deadline=launch_deadline,
                        setup=setup,
                        secret=secret,
                        source=source,
                    )
                except LaunchUnacknowledged:
                    self.receipt["guestRunnerLaunch"] = "unacknowledged"
                    self.receipt["guestRunnerLaunchTransportLosses"] = attempt + 1
                    if attempt == 2 or time.monotonic() >= launch_deadline:
                        break
                    time.sleep(min(1, max(0, launch_deadline - time.monotonic())))
                else:
                    self.receipt["guestRunnerLaunch"] = "acknowledged"
                    break
        finally:
            del secret
        self.save()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            state = process.inspect(deadline=deadline)
            if state in ("running", "exited"):
                return process
            if state in ("failed", "lost"):
                raise RuntimeError("Windows runner failed or disappeared during launch")
            time.sleep(1)
        raise RuntimeError(
            "Windows runner launch remains ambiguous; restore the baseline without replay"
        )

    def install_sources(self, directory, archive, digest, log, *, verified_archive=None):
        # Keep the proven local upload protocol and its independent lease, but
        # share this provider and its single stop/restore boundary.
        from .local_windows import WindowsSession, _source_snapshot

        if (
            directory != str(PureWindowsPath(self.profile["work_root"]) / self.name)
            or "sourceTransfer" in self.receipt
            or "guestRunner" in self.receipt
        ):
            raise RuntimeError("Source setup requires its exact unused runner directory")
        candidate = self.receipt.get("windowsX64SDKTooling")
        if candidate and "dotnetX64" not in self.receipt.get("windowsBuildEvidence", {}):
            raise RuntimeError("Windows x64 SDK tooling requires sealed x64 .NET SDK evidence")
        # A direct workspace can hand over an already verified, unlinked archive.
        source = (
            _source_snapshot(archive) if verified_archive is None else nullcontext(verified_archive)
        )
        with source as (snapshot, size, checksum):
            if checksum != digest:
                raise RuntimeError("Source archive differs from its configured checksum")
            transfer = {"name": "vm-runner-" + str(uuid.uuid4()), "lease": str(uuid.uuid4())}
            self.receipt["sourceTransfer"] = transfer
            self.save()
            session = WindowsSession(Path(archive).parent, transfer, self.save, self, log)
            session._upload_snapshot(snapshot, size, checksum)

        value = {
            "action": "sources",
            "directory": directory,
            "work": session.work,
            "workspace": session.guest,
            "lease": session.lease,
            "sha256": digest,
            "bytes": size,
            "git": str(PureWindowsPath(self.profile["tools_root"]) / "git/cmd/git.exe"),
        }
        if candidate:
            value["windowsX64SDKTooling"] = candidate
        script = python_stdin_script(self.profile, RUNNER_SOURCE.read_bytes(), isolated=True)
        deadline, failures = time.monotonic() + 120, 0
        while time.monotonic() < deadline:
            try:
                result = self.powershell(
                    script,
                    input=json.dumps(value).encode(),
                    capture_output=True,
                    timeout=min(100, deadline - time.monotonic()),
                    deadline=deadline,
                )
                state = json.loads(result.stdout)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                failures += 1
                if (
                    isinstance(error, subprocess.CalledProcessError)
                    and error.returncode != 255
                    or failures >= 3
                ):
                    raise RuntimeError(
                        "Windows source setup transport or ownership inspection failed"
                    ) from None
                transfer["setupTransportRetries"] = failures
                self.save()
            else:
                if state == {"complete": True}:
                    transfer["setupComplete"] = True
                    self.save()
                    return
                if state != {"pending": True}:
                    raise RuntimeError("Unexpected Windows source setup result")
            # Only the exclusive pure source/mirror setup can be resubmitted.
            # A partial claim waits for its original request; it never reclones.
            time.sleep(min(1, max(0, deadline - time.monotonic())))
        raise TimeoutError("Windows source setup remains incomplete; restore the baseline")

    def recover_artifacts(self, destination):
        directory = str(PureWindowsPath(self.profile["work_root"]) / self.name)
        record = self.receipt.get("guestRunner")
        previous = self.receipt.get("guestRunnerState")
        if (
            not isinstance(record, dict)
            or set(record) != {"directory", *RUNNER_OWNER_FIELDS}
            or record["directory"] != directory
            or not isinstance(previous, dict)
            or previous.get("phase") not in ("running", "exited")
            or not self.is_running()
        ):
            raise RuntimeError("Recovery requires the recorded Windows job and running VM")
        self.verify()
        # The one-off status request checks the registered guest directory and
        # supervisor source without starting a monitor or any project code.
        runner = WindowsRunner(self, record, self.log)
        runner._accept_state(previous)
        deadline = time.monotonic() + 30
        while True:
            state = runner.request("status", deadline=deadline)
            phase = runner._accept_state(state)
            if phase == "exited" and self.is_running():
                break
            if phase != "running":
                raise RuntimeError("Recovery requires the same exited Windows runner")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Windows runner did not exit before recovery deadline")
            time.sleep(min(1, remaining))
        self.receipt["guestRunnerState"] = state
        self.save()
        return self.collect_artifacts(
            directory, destination, deadline=time.monotonic() + ARTIFACT_RECOVERY_SECONDS
        )

    def collect_artifacts(self, directory, destination, *, deadline=None):
        archive = PureWindowsPath(directory) / "artifacts.zip"
        python = transport_python(self.profile)
        source = base64.b64encode(WINDOWS_ARCHIVE.encode()).decode()
        # PowerShell 5's native argument binder strips embedded double quotes.
        # Keep the actual exception within the retained stderr budget.
        bootstrap = (
            f"import sys;sys.tracebacklimit=0;exec(__import__('base64').b64decode('{source}'))"
        )
        script = (
            "& "
            + quote(python)
            + " -c "
            + quote(bootstrap)
            + " "
            + quote(PureWindowsPath(directory) / "artifacts")
            + " "
            + quote(archive)
            + " "
            + str(MAXIMUM_BYTES)
            + ";if($LASTEXITCODE -ne 0){throw 'Artifact archive creation failed'}"
        )

        def check_deadline():
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("Windows artifact collection exceeded its deadline")

        def execute(script):
            try:
                return self._idempotent_powershell(
                    script, "artifact collection", deadline=deadline
                ).stdout
            except subprocess.CalledProcessError as error:
                # stdout may contain encoded artifact bytes. Keep diagnostics only.
                self.log.write((error.stderr or b"")[:16384])
                self.log.flush()
                raise RuntimeError(
                    f"Windows artifact collection failed (exit {error.returncode}); see vm.log"
                ) from None

        for attempt in range(3):
            result = json.loads(execute(script))
            if result != {"pending": True}:
                break
            if attempt == 2:
                raise RuntimeError("Owned artifact archive did not complete")
            time.sleep(3 if deadline is None else min(3, max(0, deadline - time.monotonic())))
        if result is None:
            check_deadline()
            return None
        size = result["bytes"]

        def chunks():
            for offset in range(0, size, TRANSFER_BYTES):
                count = min(TRANSFER_BYTES, size - offset)
                script = (
                    "$s=[IO.File]::OpenRead(" + quote(archive) + ");try {"
                    "[void]$s.Seek(" + str(offset) + ",[IO.SeekOrigin]::Begin);"
                    "$b=New-Object byte[] " + str(count) + ";$n=0;while($n -lt $b.Length){"
                    "$r=$s.Read($b,$n,$b.Length-$n);if($r -eq 0){throw 'Artifact transfer truncated'};$n+=$r};"
                    "[Console]::Out.Write([Convert]::ToBase64String($b))} finally {$s.Dispose()}"
                )
                encoded = execute(script)
                if len(encoded) > (count + 2) // 3 * 4:
                    raise RuntimeError("Guest artifact exceeds encoded chunk size limit")
                chunk = base64.b64decode(encoded, validate=True)
                if len(chunk) != count:
                    raise RuntimeError("Guest artifact transfer truncated")
                yield chunk

        return store_chunks(
            destination,
            chunks(),
            size=size,
            digest=result["sha256"],
            before_publish=check_deadline,
        )

    def cleanup(self):
        try:
            self._cleanup_vm()
        finally:
            if isinstance(self.process, WindowsRunner):
                self.process.close_monitor()


class Parallels(WindowsMachine):
    def __init__(self, host, profile, receipt, save, log):
        super().__init__(host, profile, receipt, save, log)
        self.vm_id = profile["vm_id"]

    def run(self, *arguments, **kwargs):
        return subprocess.run(
            [self.host["prlctl"], *arguments],
            env=self.env,
            check=True,
            timeout=kwargs.pop("timeout", 120),
            **kwargs,
        )

    def details(self, *, timeout=120):
        values = json.loads(
            self.run("list", "-i", "-j", self.vm_id, capture_output=True, timeout=timeout).stdout
        )
        if len(values) != 1 or values[0]["ID"] != self.vm_id:
            raise RuntimeError("Parallels VM identity changed")
        return values[0]

    def identity(self, *, timeout=None):
        details = self.details() if timeout is None else self.details(timeout=timeout)
        return self._identity_from_details(details)

    def _identity_from_details(self, details):
        home = Path(details["Home"]).resolve()
        if (
            details["Name"] != self.profile["vm_name"]
            or home != Path(self.profile["home"]).resolve()
        ):
            raise RuntimeError("Designated CI machine name or home changed")
        stat = home.stat()
        return {
            "id": self.vm_id,
            "path": str(home),
            "device": stat.st_dev,
            "inode": stat.st_ino,
            "name": details["Name"],
            "baseline": self.profile["baseline"],
        }

    def verify(self, *, timeout=None):
        details = self.details() if timeout is None else self.details(timeout=timeout)
        if self._identity_from_details(details) != self.receipt.get("vmIdentity"):
            raise RuntimeError("Windows CI machine ownership changed")
        return details

    def create(self):
        evidence = require_windows_build_evidence(self.profile)
        details = self.details()
        self._require_stopped(details)
        self.validate_policy(details)
        identity = self._identity_from_details(details)
        if evidence is not None and identity != evidence[0]:
            raise WindowsBuildEvidenceError("Windows build evidence belongs to a different VM")
        self._baseline_snapshot()
        details = self.details()
        if self._identity_from_details(details) != identity:
            raise RuntimeError("Windows CI machine ownership changed")
        self._require_stopped(details)
        self.receipt["vmIdentity"] = identity
        if evidence is not None:
            self.receipt["windowsBuildEvidence"] = evidence[1]
        self.save()
        self.validate_policy(self._restore_baseline())

    @staticmethod
    def _require_stopped(details):
        if details["State"] != "stopped":
            raise RuntimeError("Windows CI VM must already be stopped; refusing a running machine")

    def _baseline_snapshot(self):
        raw = self.run("snapshot-list", self.vm_id, "-j", capture_output=True).stdout
        snapshots = json.loads(raw) if raw.strip() else {}
        snapshot = snapshots.get(self.profile["baseline"])
        if snapshot is None or snapshot["state"] != "poweroff":
            raise RuntimeError("Windows baseline must be an existing powered-off snapshot")
        return snapshot

    def _restore_baseline(self):
        self._require_stopped(self.verify())
        self.run(
            "snapshot-switch",
            self.vm_id,
            "-i",
            self.profile["baseline"],
            "--skip-resume",
            stdout=self.log,
            stderr=self.log,
        )
        details = self.verify()
        if details["State"] != "stopped":
            raise RuntimeError("Windows baseline did not return to stopped state")
        return details

    @staticmethod
    def validate_policy(details):
        if (
            details["Host Shared Folders"]["enabled"]
            or details["Guest Shared Folders"]["enabled"]
            or details["Shared Profile"]["enabled"]
            or details["SmartMount"]["enabled"]
            or details["Miscellaneous Sharing"]["Shared clipboard mode"] != "off"
            or details["Miscellaneous Sharing"]["Shared cloud"] != "off"
            or details["Shared Applications"]["Host-to-guest apps sharing"] != "off"
            or details["Shared Applications"]["Guest-to-host apps sharing"] != "off"
            or any(
                details["USB and Bluetooth"][key] != "off"
                for key in (
                    "Automatic sharing cameras",
                    "Automatic sharing bluetooth",
                    "Automatic sharing smart cards",
                    "Automatic sharing gamepads",
                )
            )
            or details["Advanced"]["Share host location"] != "off"
            or details["Advanced"]["Public SSH keys synchronization"] != "off"
            or details["Hardware"].get("sound0", {}).get("enabled", False)
        ):
            raise RuntimeError("CI guest sharing policy changed")
        if details["Security"]["TPM enabled"] != "yes" or details["EFI Secure boot"] != "on":
            raise RuntimeError("Windows CI TPM/Secure Boot policy changed")

    def powershell(self, script, *, user=True, deadline=None, **kwargs):
        timeout = kwargs.pop("timeout", 120)
        if deadline is None:
            self.verify()
        else:
            remaining = min(timeout, deadline - time.monotonic())
            if remaining <= 0:
                raise subprocess.TimeoutExpired("Parallels guest control", timeout)
            self.verify(timeout=remaining)
            timeout = min(timeout, deadline - time.monotonic())
            if timeout <= 0:
                raise subprocess.TimeoutExpired("Parallels guest control", timeout)
        payload = kwargs.pop("input", b"")
        return subprocess.run(
            invocation(self.host["prlctl"], self.vm_id, user),
            env=self.env,
            check=True,
            input=script_frame(script) + payload,
            timeout=timeout,
            **kwargs,
        )

    def start(self):
        self._require_stopped(self.verify())
        self.run("start", self.vm_id, stdout=self.log, stderr=self.log)
        lines = subprocess.check_output(
            ["/bin/ps", "-axo", "pid=,command="], text=True
        ).splitlines()
        matches = [
            int(line.split()[0])
            for line in lines
            if "/prl_vm_app " in line and "--uuid {" + self.vm_id + "}" in line
        ]
        if len(matches) != 1:
            raise RuntimeError("Started Parallels VM process could not be uniquely identified")
        pid = matches[0]
        identity = process_identity(pid, require_observation=True)
        if identity is None:
            raise RuntimeError("Started Parallels VM process exited before ownership was recorded")
        self.receipt["vmProcess"] = {"pid": pid, "identity": identity}
        self.save()
        self.wait_for_windows_desktop()

    def is_running(self):
        process = self.receipt.get("vmProcess", {})
        return (
            bool(process.get("identity"))
            and process_identity(process["pid"]) == process["identity"]
            and self.details()["State"] == "running"
        )

    def publish_baseline(self, name, description, *, provisioning_sha256=None):
        """Seal an owned, stopped environment; callers explicitly adopt the UUID.

        Provisioning never promotes a baseline after arbitrary project execution.
        The caller retains the existing baseline until separate acceptance passes.
        """
        if (
            not isinstance(name, str)
            or not 1 <= len(name) <= 128
            or "\0" in name
            or not isinstance(description, str)
            or len(description) > 1024
            or "\0" in description
        ):
            raise ValueError("Explicit bounded baseline name and description are required")
        if provisioning_sha256 is not None and not is_sha256(provisioning_sha256):
            raise ValueError("Windows provisioning receipt requires a full lowercase SHA-256")
        self.validate_policy(self.verify())
        if not self.is_running():
            raise RuntimeError(
                "Baseline publication requires an owned running guest for final inspection"
            )
        self.receipt["preparedGuest"] = self.info()
        provisioning = (
            None
            if provisioning_sha256 is None
            else self._verify_provisioning_receipt(provisioning_sha256)
        )
        self.run("stop", self.vm_id, stdout=self.log, stderr=self.log)
        details = self.verify()
        if details["State"] != "stopped":
            raise RuntimeError("A new Windows baseline must be powered off")
        self.validate_policy(details)
        before = json.loads(self.run("snapshot-list", self.vm_id, "-j", capture_output=True).stdout)
        if any(item["name"] == name for item in before.values()):
            raise FileExistsError("Baseline name already exists; leave it untouched")
        self.receipt["baselinePublicationAttempted"] = name
        self.save()
        self.run(
            "snapshot",
            self.vm_id,
            "--name",
            name,
            "--description",
            description,
            timeout=600,
            stdout=self.log,
            stderr=self.log,
        )
        after = json.loads(self.run("snapshot-list", self.vm_id, "-j", capture_output=True).stdout)
        added = set(after) - set(before)
        if len(added) != 1:
            raise RuntimeError("Unknown snapshot outcome; inspect the recorded publication attempt")
        baseline = added.pop()
        if (
            not re.fullmatch(r"\{[a-f0-9-]{36}\}", baseline)
            or after[baseline]["name"] != name
            or after[baseline]["state"] != "poweroff"
        ):
            raise RuntimeError("Published baseline identity or stopped state differs")
        self.validate_policy(self.details())
        self.receipt["publishedBaseline"] = baseline
        if provisioning is None:
            self.receipt.pop("windowsProvisioning", None)
        else:
            self.receipt["windowsProvisioning"] = provisioning
        self.save()
        return baseline

    def _observe_stopped(self, process):
        if not process.get("identity"):
            raise RuntimeError("No owned Parallels process recorded; refusing baseline restoration")
        deadline = time.monotonic() + STOP_OBSERVATION_SECONDS
        while (remaining := deadline - time.monotonic()) > 0:
            try:
                details = self.verify(timeout=min(STOP_PROBE_SECONDS, remaining))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                identity = process_identity(
                    process["pid"],
                    require_observation=True,
                    timeout=min(STOP_PROBE_SECONDS, remaining),
                )
            except subprocess.TimeoutExpired:
                # A timed-out read proves neither stopped state nor process exit.
                pass
            else:
                if identity is not None and identity != process["identity"]:
                    raise RuntimeError(
                        "Parallels process ownership changed; refusing baseline restoration"
                    )
                if (
                    details["State"] == "stopped"
                    and identity is None
                    and time.monotonic() < deadline
                ):
                    return
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(1, remaining))
        raise TimeoutError("Could not observe the owned Windows VM and process stopped")

    def _cleanup_vm(self):
        restored = "restoredBaseline" in self.receipt
        if "vmIdentity" not in self.receipt and not restored:
            return
        details = self.verify()
        process = self.receipt.get("vmProcess", {})
        if restored:
            if self.receipt["restoredBaseline"] != self.profile["baseline"]:
                raise RuntimeError("Recorded Windows restore is for a different baseline")
            self._require_stopped(details)
            if self._baseline_snapshot().get("current") is not True:
                raise RuntimeError("Restored Windows baseline is no longer the current snapshot")
        state = details["State"]
        stop_timeout_recovered = False
        if (
            "windowsStopAttempt" in self.receipt
            or state == "stopping"
            or (state == "stopped" and process)
        ):
            self._observe_stopped(process)
        elif state != "stopped":
            if (
                not process.get("identity")
                or process_identity(process["pid"]) != process["identity"]
            ):
                raise RuntimeError("Parallels process ownership changed; refusing to stop it")
            # Recovery cannot know whether an interrupted caller submitted the stop.
            attempt = {"outcome": "intent"}
            self.receipt["windowsStopAttempt"] = attempt
            self.save()
            self.verify()
            try:
                self.run("stop", self.vm_id, "--kill", stdout=self.log, stderr=self.log)
            except subprocess.TimeoutExpired as error:
                attempt.update(outcome="timeout", timeoutSeconds=error.timeout)
                stop_timeout_recovered = True
            except subprocess.CalledProcessError as error:
                attempt.update(outcome="exit", exitStatus=error.returncode)
                raise
            except (ExecutionInterrupted, InterruptedError, KeyboardInterrupt):
                attempt["outcome"] = "interrupted"
                raise
            except OSError:
                attempt["outcome"] = "os-error"
                raise
            else:
                attempt["outcome"] = "returned"
            self.save()
            self._observe_stopped(process)
        if restored:
            self._require_stopped(self.verify())
            return
        self._restore_baseline()
        self.receipt["restoredBaseline"] = self.profile["baseline"]
        if stop_timeout_recovered:
            self.receipt["windowsStopTimeoutRecovered"] = True
        self.save()
