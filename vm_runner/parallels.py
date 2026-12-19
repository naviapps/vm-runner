"""One designated Windows CI machine, restored to a stopped baseline per job."""

import base64
import hashlib
import json
import os
import re
import subprocess
import time
import uuid
from dataclasses import dataclass
from itertools import batched
from pathlib import Path, PureWindowsPath

from .archive_tool import _archive_tool
from .artifacts import MAXIMUM_BYTES, TRANSFER_BYTES, store_windows_chunks
from .guest_environment import (
    guest_environment,
    windows_path,
    windows_profile_environment,
    windows_tool_path,
)
from .job_identity import local_job_lease
from .state import ExecutionInterrupted, process_identity
from .vm import DEFAULT_BOOT_TIMEOUT
from .windows_guest_files import LEASE_RECORD
from .windows_runner_guest import (
    LOG_CHUNK,
    LOG_LIMIT,
    RUNNER_OBSERVED_PHASES,
    RUNNER_OWNER_FIELDS,
    RUNNER_PROCESS_FIELDS,
    RUNNER_TERMINAL_PHASES,
    STATUS_BYTES_LIMIT,
)

RUNNER_SOURCE = Path(__file__).with_name("windows_runner_guest.py")
WINDOWS_GUEST_FILES = Path(__file__).with_name("windows_guest_files.py")
WINDOWS_INPUT_DESKTOP_SOURCE = Path(__file__).with_name("windows_input_desktop.py")
ARTIFACT_RECOVERY_SECONDS = 180
ARTIFACT_CHUNKS_PER_REQUEST = 4
STOP_OBSERVATION_SECONDS = 180
STOP_PROBE_SECONDS = 15
SOURCE_HELPER_LIMIT = 16 * 1024 * 1024
SOURCE_PACK_HELPER = "vm-runner-source-pack.exe"
WINDOWS_HELPER_DIRECTORY = ".windows-helper"
WINDOWS_HELPER_PROTOCOL = 10


class WindowsSourceHelperError(ValueError):
    """The reviewed Windows source companion is unavailable."""


@dataclass(frozen=True, init=False)
class WindowsSourceHelper:
    program: bytes
    sha256: str

    def __init__(self, path, sha256, *, companion, timeout):
        try:
            if companion is None:
                companion = _archive_tool(timeout=timeout)
            capture = companion.run(
                ["--capture-file-v1", path, str(SOURCE_HELPER_LIMIT), "--windows-helper", sha256],
                timeout=timeout,
                failure="Cannot capture the reviewed Windows source helper",
            )
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            raise WindowsSourceHelperError(str(error)) from error
        try:
            receipt = json.loads(capture.stderr)
        except ValueError as error:
            raise WindowsSourceHelperError(
                "Invalid Windows source helper capture receipt"
            ) from error
        size = len(capture.stdout)
        if not 64 <= size <= SOURCE_HELPER_LIMIT or receipt != {"bytes": size, "sha256": sha256}:
            raise WindowsSourceHelperError("Invalid Windows source helper capture receipt")
        object.__setattr__(self, "program", capture.stdout)
        object.__setattr__(self, "sha256", sha256)


def prepare_windows_source_helper(host, *, companion=None, timeout=30):
    """Capture the exact reviewed native companion before acquiring a VM for a job."""
    path, digest = host.get("windows_source_helper"), host.get("windows_source_helper_sha256")
    if (
        not isinstance(path, str)
        or not Path(path).is_absolute()
        or not isinstance(digest, str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
    ):
        raise WindowsSourceHelperError(
            "Windows source extraction and artifact collection require host.windows_source_helper "
            "and host.windows_source_helper_sha256"
        )
    return WindowsSourceHelper(path, digest, companion=companion, timeout=timeout)


def _require_windows_helper_pin(host, helper):
    if not isinstance(helper, WindowsSourceHelper):
        raise TypeError("Expected the reviewed Windows source helper captured before the job")
    if helper.sha256 != host.get("windows_source_helper_sha256"):
        raise WindowsSourceHelperError("Captured Windows source helper differs from its host pin")


def runner_source():
    # The isolated guest executes this program without a package installation.
    return b"\n".join(path.read_bytes() for path in (WINDOWS_GUEST_FILES, RUNNER_SOURCE))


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
    windows_profile_environment(profile.get("environment", {}))
    os_build = profile.get("os_build")
    if type(os_build) is not int or os_build <= 0:
        raise ValueError("Windows os_build must be a positive integer")


class LaunchUnacknowledged(RuntimeError):
    """Only transport loss permits resubmitting the same exclusive claim."""


class WindowsRunner:
    """Guest handle, deliberately without a host PID or host signal methods.

    VM stop/restore owns termination. All transport operations here are bounded
    reads of the one launch's nonce, source hash and Windows process identities.
    """

    def __init__(self, vm, record, log):
        self.vm, self.record, self.log = vm, record, log
        self.returncode = None
        self.identities = {}
        self.offset = 0
        self.source = runner_source()
        self.state = None

    def request(self, action, *, deadline=None, setup="", **values):
        if hashlib.sha256(self.source).hexdigest() != self.record["sourceSHA256"]:
            raise RuntimeError("Windows runner supervisor source changed before launch")
        script = python_stdin_script(self.vm.profile, self.source, isolated=True)
        payload = json.dumps(dict(self.record, action=action, **values)).encode()
        attempts = 1 if action == "launch" else 3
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
                    user=action != "status",
                    capture_output=True,
                    timeout=timeout,
                    deadline=time.monotonic() + timeout,
                )
                if action == "launch":
                    return
                if action == "status" and len(result.stdout) > STATUS_BYTES_LIMIT:
                    raise RuntimeError("Windows runner status exceeds its byte limit")
                try:
                    return json.loads(result.stdout)
                except ValueError:
                    raise RuntimeError("Malformed Windows runner response") from None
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
        if not isinstance(state, dict) or state.keys() - {
            *RUNNER_OWNER_FIELDS,
            *RUNNER_PROCESS_FIELDS,
            "phase",
            "returncode",
        }:
            raise RuntimeError("Invalid Windows runner state")
        if any(state.get(key) != self.record[key] for key in RUNNER_OWNER_FIELDS):
            raise RuntimeError("Windows runner state ownership changed")
        phase = state.get("phase")
        if phase not in RUNNER_OBSERVED_PHASES:
            raise RuntimeError("Unknown Windows runner state")
        if phase != "exited" and "returncode" in state:
            raise RuntimeError("Unexpected Windows runner exit code")
        if phase == "absent" and any(key in state for key in RUNNER_PROCESS_FIELDS):
            raise RuntimeError("Absent Windows runner has process identities")
        if self.state is not None:
            if self.state["phase"] in RUNNER_TERMINAL_PHASES and self.state != state:
                raise RuntimeError("Windows runner terminal state changed")
            if (self.state["phase"] != "absent" and phase == "absent") or (
                self.state["phase"] == "running" and phase == "starting"
            ):
                raise RuntimeError("Windows runner state regressed")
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
                    raise RuntimeError("Invalid Windows runner process identity")
                if key in self.identities and self.identities[key] != identity:
                    raise RuntimeError("Windows runner process ownership changed")
                self.identities[key] = identity
        if phase in ("running", "exited") and any(
            state.get(key) is None for key in RUNNER_PROCESS_FIELDS
        ):
            raise RuntimeError("Windows runner process identities missing")
        if phase == "exited":
            code = state.get("returncode")
            if type(code) is not int:
                raise RuntimeError("Windows runner exit code missing")
            self.returncode = code
        self.state = state
        return phase

    def inspect(self, *, deadline=None):
        state = self.request("status", deadline=deadline)
        phase = self._accept_state(state)
        if self.vm.receipt.get("guestRunnerState") != state:
            self.vm.receipt["guestRunnerState"] = state
            self.vm.save()
        return phase

    def poll(self, *, deadline=None):
        phase = self.inspect(deadline=deadline)
        if phase != "exited" and phase != "running":
            raise RuntimeError("Windows runner lost or failed after launch confirmation")
        return self.returncode if phase == "exited" else None

    def wait(self, timeout=None):
        deadline = time.monotonic() + (30 if timeout is None else timeout)
        while time.monotonic() < deadline:
            phase = self.inspect(deadline=deadline)
            if phase == "exited":
                return self.returncode
            if phase != "running":
                raise RuntimeError("Windows runner lost or failed while waiting")
            time.sleep(min(1, max(0, deadline - time.monotonic())))
        raise subprocess.TimeoutExpired("Windows guest runner", timeout)

    def collect_logs(self, timeout=60):
        if self.state is None or self.state["phase"] != "exited":
            raise RuntimeError("Runner logs may only be transported after observed exit")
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


GUEST_PROBE_MARKER = "VM_RUNNER_GUEST_PROBE_V1 "
MISSING_TRANSPORT_PYTHON = "Windows baseline lacks the configured transport Python"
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
    stderr = (getattr(error, "stderr", None) or b"")[:GUEST_PROBE_DIAGNOSTIC_LIMIT]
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


def _windows_helper_script(job, lease, digest, command, *, initialize=False, inspect=False):
    work = job / WINDOWS_HELPER_DIRECTORY
    owner = json.dumps({"lease": lease})
    setup = ""
    if initialize:
        setup = (
            f"if(-not(Test-RunnerPath {quote(job)} $true) -or (Test-RunnerPath {quote(work)} $true)){{"
            "throw 'Windows helper requires an unused private job path'};"
            f"New-Item -ItemType Directory -Path {quote(work)} -ErrorAction Stop|Out-Null;"
            + private_directory_acl(work, failure="Private Windows helper ACL failed")
            + "$f=[IO.File]::Open($l,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);"
            "try {$b=[Text.Encoding]::UTF8.GetBytes($owner);$f.Write($b,0,$b.Length)}"
            " finally {$f.Dispose()};"
            "$f=[IO.File]::Open($p,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);"
            "try {$b=[Convert]::FromBase64String([Console]::In.ReadToEnd());$f.Write($b,0,$b.Length)}"
            " finally {$f.Dispose()};"
        )
    elif inspect:
        setup = (
            f"if(-not(Test-RunnerPath {quote(work)} $true)){{"
            f"if(-not(Test-RunnerPath {quote(job)} $true)){{throw 'Windows helper job path missing'}};"
            "'absent';return};"
        )
    # Keep the lease marker and executable open for reading until the process exits
    # so neither file can be changed or replaced between verification and use.
    return (
        RUNNER_PATH_CHECK
        + f"$p={quote(work / SOURCE_PACK_HELPER)};$l={quote(work / LEASE_RECORD)};"
        f"$owner={quote(owner)};"
        + setup
        + "if(-not(Test-RunnerPath $l $false)){throw 'Windows helper lease changed'};"
        "$m=[IO.File]::OpenRead($l);try {"
        "if(-not(Test-RunnerPath $l $false) -or $m.Length -ne $owner.Length -or "
        "[IO.StreamReader]::new($m).ReadToEnd() -cne $owner){"
        "throw 'Windows helper lease changed'};"
        "if(-not(Test-RunnerPath $p $false)){throw 'Windows helper missing'};"
        "$f=[IO.File]::OpenRead($p);try {"
        f"if(-not(Test-RunnerPath $p $false) -or $f.Length -gt {SOURCE_HELPER_LIMIT} -or "
        "(Get-FileHash -InputStream $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne "
        f"{quote(digest)}){{throw 'Windows helper checksum mismatch'}};"
        + command
        + ";} finally {$f.Dispose()}"
        "} finally {$m.Dispose()};"
    )


def _windows_helper_command(*arguments):
    command = " ".join(map(quote, arguments))
    return f"& $p {command};if($LASTEXITCODE -ne 0){{throw 'Windows helper command failed'}}"


def _windows_helper_stdin(*arguments):
    return _pipe_stdin("& $p " + " ".join(map(quote, arguments)))


def transport_python(profile):
    return PureWindowsPath(profile["python"])


def python_bootstrap(source):
    encoded = base64.b64encode(source).decode()
    return "exec(__import__('base64').b64decode('" + encoded + "'))"


def desktop_probe(profile):
    python = quote(transport_python(profile))
    bootstrap = quote(python_bootstrap(WINDOWS_INPUT_DESKTOP_SOURCE.read_bytes()))
    return (
        guest_probe_marker("desktop")
        + f"$pythonPresent=Test-Path -LiteralPath {python} -PathType Leaf;"
        "$desktop=$null;if($pythonPresent){"
        f"$desktop=& {python} -I -c {bootstrap};"
        "if($LASTEXITCODE -ne 0){throw 'Cannot inspect input desktop'};"
        "if($desktop -isnot [string] -or $desktop -ne 'Default'){throw 'Interactive desktop is not unlocked'};};"
    )


def python_stdin_script(profile, source, *, isolated):
    flags = " -I -c " if isolated else " -c "
    return _pipe_stdin(
        "& " + quote(transport_python(profile)) + flags + quote(python_bootstrap(source))
    )


def _pipe_stdin(command):
    # Reuse the first frame's reader, which may already hold the remaining input.
    return (
        "$OutputEncoding=[Text.UTF8Encoding]::new($false);$data=[Console]::In.ReadToEnd();"
        f"$data | {command};exit $LASTEXITCODE"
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


class Parallels:
    runner_platform = "windows"

    @property
    def work_folder(self):
        return self.profile["workspace_root"]

    def __init__(self, host, profile, receipt, save, log):
        self.host, self.profile, self.receipt = host, profile, receipt
        self.save, self.log = save, log
        self.name = receipt["name"]
        self.process = None
        self.env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR") if key in os.environ}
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
        details = self.details()
        self._require_stopped(details)
        self.validate_policy(details)
        identity = self._identity_from_details(details)
        self._baseline_snapshot()
        details = self.details()
        if self._identity_from_details(details) != identity:
            raise RuntimeError("Windows CI machine ownership changed")
        self._require_stopped(details)
        self.receipt["vmIdentity"] = identity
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

    def powershell(self, script, *, user=True, deadline=None, require_running=False, **kwargs):
        timeout = kwargs.pop("timeout", 120)

        def remaining():
            budget = min(timeout, deadline - time.monotonic())
            if budget <= 0:
                raise subprocess.TimeoutExpired("Parallels guest control", timeout)
            return budget

        details = self.verify() if deadline is None else self.verify(timeout=remaining())
        if require_running and not self.is_running(
            details=details, timeout=None if deadline is None else remaining()
        ):
            raise RuntimeError("Windows VM process ownership changed; refusing local transport")
        if deadline is not None:
            timeout = remaining()
        payload = kwargs.pop("input", b"")
        return subprocess.run(
            invocation(self.host["prlctl"], self.vm_id, user),
            env=self.env,
            check=True,
            input=script_frame(script) + payload,
            timeout=timeout,
            **kwargs,
        )

    def _idempotent_powershell(
        self,
        script,
        operation,
        *,
        timeout=120,
        deadline=None,
        diagnostics=None,
        retry_timeouts=False,
        require_running=False,
    ):
        # Only inspections or no-replacement artifact publication may use this
        # path. Never retry runner launch, input or another native effect.
        if retry_timeouts and deadline is None:
            raise ValueError("Inspection timeout retries require a shared deadline")
        for attempt in range(3):
            now = time.monotonic() if deadline is not None else None
            if deadline is not None and now >= deadline:
                raise TimeoutError(f"Parallels {operation} exceeded its deadline")
            attempt_deadline = min(deadline, now + timeout) if retry_timeouts else deadline
            try:
                return self.powershell(
                    script,
                    capture_output=True,
                    timeout=timeout,
                    deadline=attempt_deadline,
                    require_running=require_running,
                )
            except subprocess.TimeoutExpired as error:
                if not retry_timeouts:
                    raise
                if diagnostics is not None:
                    record_guest_probe_failure(diagnostics, error)
                if attempt == 2:
                    raise TimeoutError(f"Parallels {operation} transport timed out") from None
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
                    raise RuntimeError(f"Parallels {operation} transport failed{detail}") from None
            time.sleep(3 if deadline is None else min(3, max(0, deadline - time.monotonic())))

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
        deadline = time.monotonic() + self.profile.get("boot_timeout", DEFAULT_BOOT_TIMEOUT)
        script = (
            desktop_probe(self.profile)
            + "if($pythonPresent){Write-Output 'ready'}else{Write-Output 'missing-python'};"
            + guest_probe_marker("complete")
        )
        diagnostics = {"exit255Count": 0, "recovered": False}
        try:
            while (now := time.monotonic()) < deadline:
                try:
                    result = self.powershell(
                        script,
                        timeout=10,
                        deadline=min(now + 10, deadline),
                        capture_output=True,
                    )
                    response = result.stdout.strip()
                    if response not in (b"ready", b"missing-python"):
                        raise RuntimeError("Unexpected Windows guest readiness response")
                    diagnostics["recovered"] = True
                    if response == b"missing-python":
                        self.receipt["windowsGuestInspectionProfileMismatch"] = "toolsPythonPresent"
                        raise RuntimeError(MISSING_TRANSPORT_PYTHON)
                    return
                except subprocess.SubprocessError as error:
                    record_guest_probe_failure(diagnostics, error)
                    time.sleep(min(3, max(0, deadline - time.monotonic())))
            raise TimeoutError("Windows interactive guest control did not become ready")
        finally:
            if "failureStages" in diagnostics:
                self.receipt["windowsGuestReadinessTransport"] = diagnostics

    def info(self):
        script = (
            desktop_probe(self.profile)
            + guest_probe_marker("workspace")
            + "$w="
            + quote(self.work_folder)
            + ";$wc=0;if(Test-Path -LiteralPath $w){$wc=@(Get-ChildItem -LiteralPath $w -Force).Count};"
            + guest_probe_marker("os-cim")
            + "$os=Get-CimInstance Win32_OperatingSystem;"
            + guest_probe_marker("license-cim")
            + "$lic=Get-CimInstance SoftwareLicensingProduct -Filter "
            "\"ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'\" | "
            "Where-Object {$_.Name -like 'Windows*' -and $_.PartialProductKey -and $_.LicenseStatus -eq 1};"
            + guest_probe_marker("result")
            + "[pscustomobject]@{osVersion=$os.Version;build=$os.BuildNumber;"
            "architecture=[Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString();"
            "session=(Get-Process -Id $PID).SessionId;user=[Environment]::UserName;activated=($null -ne $lic);desktop=$desktop;"
            "toolsPythonPresent=$pythonPresent;"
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
            raise RuntimeError(MISSING_TRANSPORT_PYTHON)
        return value

    def is_running(self, *, details=None, timeout=None):
        process = self.receipt.get("vmProcess", {})
        return (
            bool(process.get("identity"))
            and process_identity(process["pid"], timeout=timeout) == process["identity"]
            and (self.details() if details is None else details)["State"] == "running"
        )

    def publish_baseline(self, name, description):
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
        self.validate_policy(self.verify())
        if not self.is_running():
            raise RuntimeError(
                "Baseline publication requires an owned running guest for final inspection"
            )
        self.receipt["preparedGuest"] = self.info()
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
        self.save()
        return baseline

    def install_runner(self, source, digest, log):
        directory = str(PureWindowsPath(self.profile["work_root"]) / self.name)
        archive = directory + "\\runner.zip"
        completion = directory + "\\runner.sha256"
        paths = (
            RUNNER_PATH_CHECK
            + "$h="
            + quote(digest)
            + ";$d="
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
        prepare_job = (
            "New-Item -ItemType Directory -Path $d -ErrorAction Stop|Out-Null;"
            "$w=" + quote(self.work_folder) + ";if(-not(Test-RunnerPath $w $true)){"
            "New-Item -ItemType Directory -Path $w -ErrorAction Stop|Out-Null};"
            + private_directory_acl(directory, self.work_folder)
        )

        def install(cache=None):
            if cache is None:
                check_cache = ""
                transfer = (
                    "$f=[IO.File]::Open($z,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);"
                    "try {$b=[Convert]::FromBase64String([Console]::In.ReadToEnd());$f.Write($b,0,$b.Length)} finally {$f.Dispose()};"
                )
                payload = base64.b64encode(source.read())
            else:
                check_cache = (
                    "$c=" + quote(cache) + ";"
                    "if(-not(Test-RunnerPath $c $false)){'cache-missing';return};"
                    "Assert-RunnerArchive $c;"
                )
                transfer = (
                    "if(-not(Test-RunnerPath $c $false)){throw 'Runner cache changed before copy'};"
                    "[IO.File]::Copy($c,$z,$false);"
                )
                payload = b""
            script = (
                paths
                + "if(Test-RunnerPath $d $true){throw 'Runner directory already exists'};"
                + check_cache
                + prepare_job
                + transfer
                + "Assert-RunnerArchive $z;Expand-Archive -LiteralPath $z -DestinationPath $d;"
                "[IO.File]::WriteAllText($m,$h);" + installation_state
            )
            # After a lost reply, inspect the exact job before repeating anything.
            for attempt in range(3):
                try:
                    result = self.powershell(
                        script, input=payload, timeout=720, stdout=subprocess.PIPE, stderr=log
                    ).stdout.strip()
                except subprocess.CalledProcessError as error:
                    if error.returncode != 255:
                        raise
                    result = self._idempotent_powershell(
                        paths + installation_state, "runner installation inspection"
                    ).stdout.strip()
                    if result == b"absent":
                        if attempt < 2:
                            time.sleep(3)
                        continue
                else:
                    if cache is not None and result == b"cache-missing":
                        # An earlier unacknowledged attempt may have seen a cache entry.
                        if attempt:
                            raise RuntimeError(
                                "Runner cache missing after an unacknowledged installation"
                            )
                        return False
                if result != b"complete":
                    raise RuntimeError(
                        "Runner installation is partial or changed; restore the baseline"
                    )
                return True
            raise RuntimeError("Runner installation transport failed; see vm.log")

        cache_root = self.profile.get("runner_cache")
        cache_hit = bool(cache_root) and install(PureWindowsPath(cache_root) / (digest + ".zip"))
        if not cache_hit:
            install()
        self.receipt["runnerCacheHit"] = cache_hit
        self.save()
        return directory

    def launch_runner(self, directory, secret, log):
        expected = str(PureWindowsPath(self.profile["work_root"]) / self.name)
        if directory != expected or "guestRunner" in self.receipt:
            raise RuntimeError("Runner launch requires its exact unclaimed private job directory")
        self.verify()
        job = PureWindowsPath(directory)
        paths = windows_tool_path(self.profile)
        environment = windows_profile_environment(self.profile.get("environment", {})) | {
            "GH_TOKEN": None,
            "GITHUB_TOKEN": None,
            "GIT_CONFIG": None,
            "GIT_CONFIG_COUNT": None,
            "GIT_CONFIG_PARAMETERS": None,
            "GIT_CONFIG_GLOBAL": str(job / "gitconfig"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            **guest_environment(
                {
                    "VM_RUNNER_ARTIFACTS_DIR": str(job / "artifacts"),
                    "VM_RUNNER_SOURCE_MANIFEST": str(job / "sources/manifest.json"),
                }
            ),
        }
        source = runner_source()
        record = {
            "directory": directory,
            "nonce": str(uuid.uuid4()),
            "sourceSHA256": hashlib.sha256(source).hexdigest(),
        }
        self.receipt["guestRunner"] = record
        self.save()  # Persist the attempt before any launch effect, including unknown outcomes.
        process = self.process = WindowsRunner(self, record, log)
        setup = (
            RUNNER_PATH_CHECK + "$d=" + quote(directory) + ";"
            "if(-not(Test-RunnerPath $d $true) -or -not(Test-RunnerPath ($d+'\\run.cmd') $false)){throw 'Runner directory changed'};"
            "[void](Test-RunnerPath " + quote(job / "gitconfig") + " $false);"
            "Set-Location -LiteralPath $d;"
        )
        # Prove the Session 0 inspection channel before sending launch input.
        # An unacknowledged frame only permits a replay if the exact claim is absent.
        launch_deadline = time.monotonic() + 30
        try:
            if process.inspect(deadline=launch_deadline) != "absent":
                raise RuntimeError("Windows runner control is already claimed")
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
                        path=paths,
                        environment=environment,
                        secret=secret,
                        source=source.decode("utf-8"),
                    )
                except LaunchUnacknowledged:
                    self.receipt["guestRunnerLaunch"] = "unacknowledged"
                    self.receipt["guestRunnerLaunchTransportLosses"] = attempt + 1
                    if attempt == 2 or time.monotonic() >= launch_deadline:
                        break
                    if process.inspect(deadline=launch_deadline) != "absent":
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

    def _windows_helper_job(self, directory):
        lease = local_job_lease(self.name)
        if lease is None or self.receipt.get("lease", lease) != lease:
            raise RuntimeError("Invalid Windows helper job lease")
        job = PureWindowsPath(windows_path(self.profile["work_root"])) / self.name
        if str(PureWindowsPath(directory)) != str(job):
            raise RuntimeError("Windows helper requires its exact job directory")
        return job, lease

    def _windows_helper_args(self, directory):
        job, lease = self._windows_helper_job(directory)
        helper = self.receipt.get("windowsHelper")
        if helper is None:
            raise RuntimeError(
                "Windows helper receipt missing; recover older jobs with their original controller"
            )
        digest = self.host.get("windows_source_helper_sha256")
        if (
            not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(helper, dict)
            or type(helper.get("protocol")) is not int
            or helper != {"lease": lease, "sha256": digest, "protocol": WINDOWS_HELPER_PROTOCOL}
        ):
            raise RuntimeError(
                "Windows helper receipt is incomplete or differs from its job or host pin"
            )
        return job, lease, digest

    def install_windows_helper(self, directory, helper, *, deadline=None):
        _require_windows_helper_pin(self.host, helper)
        job, lease = self._windows_helper_job(directory)
        if "windowsHelper" in self.receipt or "guestRunner" in self.receipt:
            raise RuntimeError("Windows helper installation requires an unused job lease")
        record = self.receipt["windowsHelper"] = {"lease": lease, "sha256": helper.sha256}
        self.save()
        args = job, lease, helper.sha256, _windows_helper_command("--source-pack-protocol")
        install = _windows_helper_script(*args, initialize=True)
        payload = base64.b64encode(helper.program)
        acknowledgment_recovered = False
        for attempt in range(2):
            try:
                response = self.powershell(
                    install,
                    input=payload,
                    capture_output=True,
                    deadline=deadline,
                    require_running=True,
                )
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                if isinstance(error, subprocess.CalledProcessError) and error.returncode != 255:
                    raise
                response = self._idempotent_powershell(
                    _windows_helper_script(*args, inspect=True),
                    "Windows helper inspection",
                    deadline=deadline,
                    require_running=True,
                )
                if response.stdout.strip() == b"absent":
                    # Creation remains exclusive if the original request arrives late.
                    if attempt == 0:
                        continue
                    raise
                acknowledgment_recovered = True
            break
        if response.stdout.strip() != str(WINDOWS_HELPER_PROTOCOL).encode():
            raise WindowsSourceHelperError(
                f"Windows source helper must support protocol {WINDOWS_HELPER_PROTOCOL}"
            )
        if acknowledgment_recovered:
            self.receipt["windowsHelperAcknowledgmentRecovered"] = True
        record["protocol"] = WINDOWS_HELPER_PROTOCOL
        self.save()

    def install_sources(self, directory, archive, digest, log, *, source_helper, verified_archive):
        # Keep the proven local upload protocol and its independent lease, but
        # share this provider and its single stop/restore boundary.
        from .local_windows import WindowsSession, _VerifiedGitSources

        if not isinstance(verified_archive, _VerifiedGitSources):
            raise TypeError("Expected a VM Runner verified Git source archive")
        if not (git := self.profile.get("git")):
            raise ValueError("Windows profile git is required to install offline Git sources")
        _require_windows_helper_pin(self.host, source_helper)
        helper_args = self._windows_helper_args(directory)
        job, helper_lease, helper_digest = helper_args
        if "sourceTransfer" in self.receipt or "guestRunner" in self.receipt:
            raise RuntimeError("Source setup requires its exact unused runner directory")
        if verified_archive.sha256 != digest:
            raise RuntimeError("Source archive differs from its configured checksum")
        if verified_archive.stream.closed:
            raise ValueError("Verified Git source archive is closed")
        verified_archive.verify()
        transfer = {"name": "vm-runner-" + str(uuid.uuid4()), "lease": str(uuid.uuid4())}
        self.receipt["sourceTransfer"] = transfer
        self.save()
        session = WindowsSession(Path(archive).parent, transfer, self.save, self, log)
        session._upload_snapshot(verified_archive, helper_args=helper_args)

        value = {
            "directory": directory,
            "work": session.work,
            "workspace": session.guest,
            "lease": session.lease,
            "sha256": digest,
            "bytes": verified_archive.size,
            "manifestSHA256": verified_archive.manifest_sha256,
            "git": git,
            "helperLease": helper_lease,
            "sourceHelperSHA256": helper_digest,
        }
        script = _windows_helper_script(
            job,
            helper_lease,
            helper_digest,
            _windows_helper_stdin("--setup-source-git-packs-windows-v1"),
        )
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
        self._windows_helper_args(directory)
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
        # The read-only system request rechecks ownership before retaining artifacts.
        runner = WindowsRunner(self, record, self.log)
        runner._accept_state(previous)
        deadline = time.monotonic() + 30
        while True:
            phase = runner.inspect(deadline=deadline)
            if phase == "exited" and self.is_running():
                break
            if phase != "running":
                raise RuntimeError("Recovery requires the same exited Windows runner")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Windows runner did not exit before recovery deadline")
            time.sleep(min(1, remaining))
        return self.collect_artifacts(
            directory, destination, deadline=time.monotonic() + ARTIFACT_RECOVERY_SECONDS
        )

    def collect_artifacts(self, directory, destination, *, deadline=None, protocol_cache=None):
        job, lease, helper_digest = self._windows_helper_args(directory)
        archive = job / "artifacts.zip"
        script = _windows_helper_script(
            job,
            lease,
            helper_digest,
            _windows_helper_command(
                "--archive-artifacts-windows-v1", job / "artifacts", archive, MAXIMUM_BYTES
            ),
        )

        def execute(script):
            try:
                output = self._idempotent_powershell(
                    script, "artifact collection", deadline=deadline
                ).stdout
            except subprocess.CalledProcessError as error:
                # stdout may contain encoded artifact bytes. Keep diagnostics only.
                self.log.write((error.stderr or b"")[:16384])
                self.log.flush()
                raise RuntimeError(
                    f"Windows artifact collection failed (exit {error.returncode}); see vm.log"
                ) from None
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("Windows artifact collection exceeded its deadline")
            return output

        result = json.loads(execute(script))
        if result is None:
            return None
        if not isinstance(result, dict) or set(result) != {"bytes", "sha256"}:
            raise RuntimeError("Unexpected Windows artifact collection result")
        size = result["bytes"]
        if type(size) is not int or not 0 < size <= MAXIMUM_BYTES:
            raise RuntimeError("Guest artifact exceeds size limit")
        digest = result["sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise RuntimeError("Unexpected Windows artifact collection checksum")

        def chunks():
            for offsets in batched(range(0, size, TRANSFER_BYTES), ARTIFACT_CHUNKS_PER_REQUEST):
                command = _windows_helper_command(
                    "--read-artifact-chunks-windows-v1", job, size, offsets[0], len(offsets)
                )
                # PowerShell reads native output as strings. Preserve LF framing on the wire.
                script = (
                    f"$chunks=@({command});foreach($chunk in $chunks)"
                    "{[Console]::Out.Write($chunk);[Console]::Out.Write([char]10)}"
                )
                response = execute(_windows_helper_script(job, lease, helper_digest, script))
                lengths = [
                    4 * ((min(size - offset, TRANSFER_BYTES) + 2) // 3) for offset in offsets
                ]
                malformed = "Guest artifact transfer truncated or malformed"
                if len(response) != sum(lengths) + len(offsets):
                    raise RuntimeError(malformed)
                frames = response.split(b"\n", len(offsets))
                if [len(frame) for frame in frames] != [*lengths, 0]:
                    raise RuntimeError(malformed)
                yield from frames[:-1]

        return store_windows_chunks(
            destination,
            chunks(),
            size=size,
            digest=digest,
            deadline=deadline,
            protocol_cache=protocol_cache,
        )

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

    def cleanup(self):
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
            except ExecutionInterrupted, InterruptedError, KeyboardInterrupt:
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
