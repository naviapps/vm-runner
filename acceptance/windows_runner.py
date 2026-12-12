"""Explicit parent-run acceptance only. Importing this file performs no I/O.

Call exercise(owned_running_parallels_vm, new_results_directory). The caller
holds the host lease and owns final stop/restore in its existing finally block.
No registration, GitHub calls, VM start/stop or baseline publication occur here.
"""

import base64
import copy
import hashlib
import json
import subprocess
import uuid
from pathlib import Path, PureWindowsPath

from vm_runner import parallels
from vm_runner.parallels import RUNNER_PATH_CHECK, Parallels, quote
from vm_runner.state import write_json


def exercise(vm, results):
    vm.verify()
    if not vm.is_running():
        raise RuntimeError("Acceptance requires the parent's owned running guest")
    results = Path(results)
    results.mkdir(mode=0o700)  # Never replace another acceptance result.
    receipts = []
    for code, loss in ((7, "before-start"), (7, "after-ack"), (0, None)):
        name = "vm-runner-" + str(uuid.uuid4())
        output = results / name
        output.mkdir(mode=0o700)
        record = {
            key: copy.deepcopy(vm.receipt[key])
            for key in ("vmIdentity", "vmProcess", "owner", "controllerSHA256")
            if key in vm.receipt
        }
        provider_source = Path(parallels.__file__).resolve()
        record.update(
            name=name,
            fixtureExpectedExit=code,
            fixtureInjectedLoss=loss,
            fixtureProviderSource=str(provider_source),
            fixtureProviderSHA256=hashlib.sha256(provider_source.read_bytes()).hexdigest(),
        )
        save = lambda: write_json(output / "receipt.json", record)
        save()
        directory = str(PureWindowsPath(vm.profile["work_root"]) / name)
        python = str(PureWindowsPath(vm.profile["tools_root"]) / "python/python.exe")
        probe = (
            "import ctypes,json,os,time;k=ctypes.WinDLL('kernel32');"
            "k.GetConsoleWindow.restype=ctypes.c_void_p;h=k.GetConsoleWindow() or 0;"
            "u=ctypes.WinDLL('user32');u.IsWindowVisible.argtypes=[ctypes.c_void_p];"
            "print('fixture-console='+json.dumps(dict(handle=h,visible=bool(u.IsWindowVisible(h)),"
            "pid=os.getpid(),parent=os.getppid())),flush=True);time.sleep(3)"
        )
        bootstrap = (
            "exec(__import__('base64').b64decode('"
            + base64.b64encode(probe.encode()).decode()
            + "'))"
        )
        command = (
            "@echo off\r\necho started>>startup-count.txt\r\n"
            "echo fixture-stdout\r\necho fixture-stderr 1>&2\r\n"
            '"' + python + '" -I -c "' + bootstrap + '"\r\n'
            "exit /b " + str(code) + "\r\n"
        )
        setup = (
            RUNNER_PATH_CHECK + "$d=" + quote(directory) + ";"
            "if(Test-RunnerPath $d $true){throw 'Acceptance directory exists'};"
            "New-Item -ItemType Directory -Path $d -ErrorAction Stop|Out-Null;"
            "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;"
            "& icacls.exe $d /inheritance:r /grant:r ('*'+$sid+':(OI)(CI)F') "
            "'*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null;"
            "if($LASTEXITCODE -ne 0){throw 'Private fixture ACL failed'};"
            "[IO.File]::WriteAllText(($d+'\\run.cmd')," + quote(command) + ")"
        )
        with (
            (output / "vm.log").open("wb") as log,
            (output / "runner.log").open("wb") as runner_log,
        ):
            fixture = Parallels(vm.host, vm.profile, record, save, log)
            fixture.powershell(setup, stdout=log, stderr=log)
            normal = fixture.powershell
            launches = []

            def transport(script, **options):
                payload = json.loads(options["input"])
                if payload["action"] == "launch":
                    launches.append(payload["nonce"])
                    if loss == "before-start" and len(launches) == 1:
                        raise subprocess.CalledProcessError(255, ["fixture-dropped-launch"])
                result = normal(script, **options)
                if loss == "after-ack" and payload["action"] == "launch" and len(launches) == 1:
                    # The real RPC returned. The Session 0 probe must confirm
                    # the existing claim before the host can proceed.
                    record["fixtureRealLaunchAcknowledged"] = True
                    save()
                    raise subprocess.CalledProcessError(255, ["fixture-lost-ack"])
                return result

            fixture.powershell = transport
            try:
                handle = fixture.launch_runner(directory, "fixture-no-credentials", runner_log)
                actual = handle.wait(timeout=20)
                handle.collect_logs()
                counter = str(PureWindowsPath(directory) / "startup-count.txt")
                script = (
                    RUNNER_PATH_CHECK + "$p=" + quote(counter) + ";"
                    "if(-not(Test-RunnerPath $p $false)){throw 'Missing fixture count'};"
                    "[pscustomobject]@{count=@(Get-Content -LiteralPath $p).Count}|ConvertTo-Json -Compress"
                )
                count = json.loads(normal(script, capture_output=True, timeout=10).stdout)["count"]
                record.update(
                    fixtureActualExit=actual,
                    fixtureStartupCount=count,
                    fixtureLaunchCalls=len(launches),
                )
                runner_log.flush()
                content = (output / "runner.log").read_bytes()
                consoles = [
                    json.loads(line.split(b"=", 1)[1])
                    for line in content.splitlines()
                    if line.startswith(b"fixture-console=")
                ]
                record["fixtureConsole"] = consoles
                # Console handle/visibility are observations, not WM acceptance
                # conditions. A pseudoconsole may expose a nonzero handle.
                expected_requests = 2 if loss == "before-start" else 1
                if (
                    actual != code
                    or count != 1
                    or len(launches) != expected_requests
                    or len(set(launches)) != 1
                    or len(consoles) != 1
                    or consoles[0]["parent"] != record["guestRunnerState"]["runner"]["pid"]
                    or b"fixture-stdout" not in content
                    or b"fixture-stderr" not in content
                ):
                    raise AssertionError(
                        "Detached runner acceptance differs; inspect the retained receipt/logs"
                    )
                record["fixtureOutcome"] = "passed"
            except BaseException:
                record["fixtureOutcome"] = "failed"
                raise
            finally:
                save()
        receipts.append(output / "receipt.json")
    return receipts
