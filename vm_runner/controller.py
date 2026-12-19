"""One job, one VM, one cleanup boundary. GitHub remains the scheduler."""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .archive_tool import _archive_tool
from .config import DEFAULT_POLL_SECONDS
from .github import GitHub, GitHubError, GitHubPaginationChanged, match_profiles, queued_job_reason
from .parallels import (
    Parallels,
    WindowsRunner,
    WindowsSourceHelperError,
    _require_windows_helper_pin,
    prepare_windows_source_helper,
)
from .sources import prepared as prepare_sources
from .state import (
    ExecutionInterrupted,
    Lease,
    LeaseBusy,
    controller_fingerprint,
    interruptible,
    phase,
    process_identity,
    sync_parent_directories,
    unfinished_action_receipts,
    write_json,
)
from .tart import Tart, prepare_tart_source_install
from .vm import (
    DEFAULT_JOB_TIMEOUT,
    StorageUnavailable,
    TartExecutableError,
    external_mount,
    require_external_storage,
    require_native_tart,
    require_tart_volume,
)
from .workspace_source import copy_stream


def _runner_archive(companion, stream, *arguments):
    result = companion.run(
        ["--runner-archive-v1", *arguments],
        stdin=stream,
        failure="Cannot verify the official runner archive",
    )
    version = json.loads(result.stdout)
    return None if version is None else tuple(version)


def _archive_version(stream, *, protocol_cache=None):
    return _runner_archive(_archive_tool(protocol_cache=protocol_cache), stream, "version")


@contextmanager
def archive(config, platform, *, protocol_cache=None):
    """Keep the verified runner archive open until the job finishes transferring it."""
    asset = config["runner"][platform]
    digest = asset["sha256"]
    directory = Path(config["host"]["state"]) / "downloads"
    directory.mkdir(mode=0o700, exist_ok=True)
    path = directory / (digest + (".zip" if platform == "windows" else ".tar.gz"))
    companion = _archive_tool(protocol_cache=protocol_cache)
    try:
        stream = os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb", buffering=0)
    except FileNotFoundError:
        pass
    else:
        with stream:
            version = _runner_archive(companion, stream, "verify", digest)
            if version is not None:
                yield stream, digest, version
                return
    with tempfile.TemporaryDirectory(prefix=".runner-", dir=directory) as staging:
        temporary = Path(staging) / path.name
        with temporary.open("x+b", buffering=0) as stream:
            with urllib.request.urlopen(asset["url"], timeout=60) as source:
                copy_stream(source, stream)
            try:
                version = _runner_archive(companion, stream, "publish", digest, temporary, path)
            except ValueError as error:
                if str(error) == "Official runner archive checksum mismatch":
                    raise RuntimeError(str(error)) from error
                raise
            yield stream, digest, version


def virtual_machine(host, profile, receipt, save, log):
    provider = Parallels if profile["provider"] == "parallels" else Tart
    return provider(host, profile, receipt, save, log)


def new_receipt(config, profile, *, repository=None, run=None, job=None):
    name = "vm-runner-" + str(uuid.uuid4())
    directory = Path(config["host"]["state"]) / "jobs" / name
    directory.mkdir(mode=0o700, parents=True)
    receipt = {
        "schema": 1,
        "name": name,
        "profile": profile,
        "state": "preparing",
        "started": time.time(),
        "controllerSHA256": controller_fingerprint(),
        "owner": {"pid": os.getpid(), "identity": process_identity(os.getpid())},
        "host": {
            key: config["host"][key]
            for key in ("tart", "tart_home", "tart_volume_uuid", "prlctl")
            if key in config["host"]
        },
        "vmProfile": config["profiles"][profile],
        "image": config["profiles"][profile].get(
            "image", config["profiles"][profile].get("baseline")
        ),
    }
    if job is not None:
        receipt.update(
            repository=repository,
            repositoryID=config["repositories"][repository]["id"],
            runID=run["id"],
            attempt=run["run_attempt"],
            jobID=job["id"],
            headSHA=run["head_sha"],
            workflow=run["path"],
            labels=job["labels"],
        )
    # Persist the new directory entries before publishing the recovery receipt.
    sync_parent_directories(directory)
    write_json(directory / "receipt.json", receipt)
    return directory, receipt


def finish(vm, receipt, save, github=None, *, repository_error=None):
    errors = [str(repository_error)] if repository_error is not None else []
    interruption = repository_error if isinstance(repository_error, ExecutionInterrupted) else None
    guest_stopped = False
    try:
        try:
            with phase(receipt, "cleanup-vm"):
                vm.cleanup()
            guest_stopped = True
        except Exception as error:
            errors.append(str(error))
        if github is not None and receipt.get("jobID"):
            if receipt.get("outcome") in ("controller-failed", "controller-lost"):
                try:
                    with phase(receipt, "cancel"):
                        cancel_owned_job(github, receipt, guest_stopped=guest_stopped)
                    receipt.pop("cancelError", None)
                except Exception as error:
                    receipt["cancelError"] = str(error)
                    errors.append(str(error))
            if receipt.get("registrationAttempted"):
                try:
                    with phase(receipt, "deregister"):
                        github.remove(
                            receipt["repository"], receipt["name"], receipt.get("runnerID")
                        )
                except Exception as error:
                    errors.append(str(error))
    except ExecutionInterrupted as error:
        errors.append(str(error))
        interruption = error
    receipt["finished"] = time.time()
    if errors:
        receipt.update(state="cleanup-required", cleanupErrors=errors)
    else:
        receipt["state"] = "finished"
        receipt.pop("cleanupErrors", None)
    save()
    if interruption is not None:
        raise interruption
    if errors:
        raise RuntimeError("Cleanup incomplete: " + "; ".join(errors))


def cancel_owned_job(github, receipt, *, guest_stopped=False):
    actions = f"repos/{receipt['repository']}/actions"
    run_path = f"{actions}/runs/{receipt['runID']}"
    job_path = f"{actions}/jobs/{receipt['jobID']}"

    def require_owned_runner(job):
        if job is not None and job.get("runner_id") not in (None, 0, receipt.get("runnerID")):
            raise RuntimeError("Job moved to another runner; refusing cancellation")

    def job_is_active():
        job = github.request(job_path, missing_ok=True)
        if job is None or job["status"] == "completed":
            return False
        require_owned_runner(job)
        return True

    def wait_for_terminal_job(attempts):
        for _ in range(attempts):
            time.sleep(2)
            if not job_is_active():
                return True
        return False

    def cancel(action):
        try:
            github.request(f"{run_path}/{action}", "POST")
        except GitHubError as error:
            if error.status != 409:
                raise
            # A terminal transition or rerun can race either cancellation POST.
            # Inspect this exact run/job; never repeat the rejected mutation.
            current_run = github.request(run_path)
            current_job = github.request(job_path, missing_ok=True)
            require_owned_runner(current_job)
            if (
                current_run["run_attempt"] > receipt["attempt"]
                or current_run["run_attempt"] == receipt["attempt"]
                and (
                    current_run["status"] == "completed"
                    or current_job is not None
                    and current_job["status"] == "completed"
                )
            ):
                return False
            raise
        return True

    if not job_is_active():
        return
    run = github.request(run_path)
    # Recovery of an old attempt must never cancel a later rerun.
    if run["run_attempt"] != receipt["attempt"] or run["status"] == "completed":
        return
    if not cancel("cancel") or wait_for_terminal_job(5 if guest_stopped else 45):
        return
    if not guest_stopped:
        raise TimeoutError("Runner did not acknowledge graceful cancellation")
    # A stopped/lost guest cannot acknowledge normal cancellation. GitHub otherwise
    # keeps the runner busy and rejects deregistration. Never force-cancel while an
    # unverified/foreign VM may still be running, or after a new attempt starts.
    run = github.request(run_path)
    if run["run_attempt"] != receipt["attempt"]:
        return
    if run["status"] != "completed" and (not job_is_active() or not cancel("force-cancel")):
        return
    # GitHub documents a five-minute server-side cancellation timeout for lost
    # workers. Keep the receipt and allow that bounded propagation window.
    if not wait_for_terminal_job(165):
        raise TimeoutError("GitHub did not finish cancellation; keep this receipt for recovery")


def _recover_terminal_windows_job(config, github, expected, vm, directory):
    receipt, save = vm.receipt, vm.save
    head = receipt.get("headSHA")
    if (
        vm.profile["provider"] != "parallels"
        or receipt["state"] != "running"
        or not receipt["owner"].get("identity")
        or not receipt.get("registrationAttempted")
        or any(
            type(receipt.get(key)) is not int or receipt[key] <= 0
            for key in ("runID", "attempt", "jobID", "runnerID")
        )
        or not isinstance(head, str)
        or not re.fullmatch(r"[a-f0-9]{40}", head)
    ):
        return
    repository = receipt["repository"]
    try:
        job = github.request(f"repos/{repository}/actions/jobs/{receipt['jobID']}", missing_ok=True)
        if not isinstance(job, dict) or any(
            job.get(key) != value
            for key, value in {
                "id": receipt["jobID"],
                "run_id": receipt["runID"],
                "run_attempt": receipt["attempt"],
                "head_sha": head,
                "runner_id": receipt["runnerID"],
                "runner_name": receipt["name"],
                "status": "completed",
            }.items()
        ):
            return
        run = github.request(f"repos/{repository}/actions/runs/{receipt['runID']}")
        run_repository = run.get("repository") if isinstance(run, dict) else None
        if (
            not isinstance(run_repository, dict)
            or run_repository.get("id") != receipt["repositoryID"]
            or run.get("id") != receipt["runID"]
            or run.get("run_attempt") != receipt["attempt"]
            or run.get("head_sha") != head
            or run.get("path") != receipt["workflow"]
            or not isinstance(job.get("conclusion"), str)
            or not job["conclusion"]
            or not isinstance(job.get("completed_at"), str)
            or not job["completed_at"]
        ):
            return
    except InterruptedError:
        raise
    except RuntimeError, OSError, ValueError:
        # Optional evidence must not block recovery of a known VM and runner.
        return

    receipt.update(
        outcome=job["conclusion"],
        githubConclusion=job["conclusion"],
        githubCompleted=job["completed_at"],
    )
    save()
    destination = directory / "artifacts.zip"
    if (
        not expected.get("collect_artifacts", False)
        or receipt["profile"] not in expected["profiles"]
        or receipt["workflow"] not in expected["workflows"]
        or vm.profile != config["profiles"].get(receipt["profile"])
        or vm.host.get("prlctl") != config["host"].get("prlctl")
        or "artifacts" in receipt
        or os.path.lexists(destination)
    ):
        return
    try:
        with phase(receipt, "recover-artifacts"):
            receipt["artifacts"] = vm.recover_artifacts(destination)
    except InterruptedError:
        raise
    except Exception:
        receipt["artifactRecoveryError"] = "Could not verify or retain recovered Windows artifacts"
    save()


def recover(config, github):
    from .local import recover_local

    recover_local(config["host"])
    for path, receipt in unfinished_action_receipts(config["host"]["state"]):
        if (
            not re.fullmatch(r"vm-runner-[a-f0-9-]{36}", receipt["name"])
            or path.parent.name != receipt["name"]
        ):
            raise RuntimeError("Invalid recovery receipt")
        owner = receipt["owner"]
        if (
            owner.get("identity")
            and process_identity(owner["pid"], require_observation=True) == owner["identity"]
        ):
            raise RuntimeError("Recorded controller is still alive")
        receipt["recovered"] = time.time()
        receipt.setdefault("outcome", "controller-lost")
        save = lambda: write_json(path, receipt)
        with (path.parent / "vm.log").open("ab") as log:
            recovered_profile = receipt.get("vmProfile", {"provider": "tart"})
            recovered_host = receipt["host"]
            if recovered_profile["provider"] == "parallels":
                # Recovery may execute only the producer still authorized by the current host pin.
                recovered_host = recovered_host | {
                    "windows_source_helper_sha256": config["host"].get(
                        "windows_source_helper_sha256"
                    )
                }
            vm = virtual_machine(recovered_host, recovered_profile, receipt, save, log)
            verified_github = None
            repository_error = None
            try:
                if "repository" in receipt:
                    repository = receipt["repository"]
                    try:
                        expected = config["repositories"].get(repository)
                        if expected is None or receipt["repositoryID"] != expected["id"]:
                            raise RuntimeError("Repository was removed from recovery scope")
                        github.verify_repository(repository, expected)
                    except (Exception, ExecutionInterrupted) as error:
                        repository_error = error
                    else:
                        verified_github = github
                        _recover_terminal_windows_job(config, github, expected, vm, path.parent)
            finally:
                finish(vm, receipt, save, verified_github, repository_error=repository_error)


def probe(config, profile):
    directory, receipt = new_receipt(config, profile)
    save = lambda: write_json(directory / "receipt.json", receipt)
    with (directory / "vm.log").open("wb") as log:
        vm = virtual_machine(config["host"], config["profiles"][profile], receipt, save, log)
        try:
            vm.create()
            receipt["state"] = "booting"
            save()
            vm.start()
            receipt["guest"] = vm.info()
            receipt["outcome"] = "passed"
        except BaseException as error:
            receipt.update(outcome="failed", error=str(error))
            raise
        finally:
            finish(vm, receipt, save)
    return directory


def require_worker_resources(config, profile, *, protocol_cache=None):
    worker = config["profiles"][profile]
    host = config["host"]
    options = {} if protocol_cache is None else {"protocol_cache": protocol_cache}
    if worker["provider"] == "tart":
        require_tart_volume(host, **options)
        require_native_tart(host["tart"], **options)
        return
    if mount := external_mount(worker["home"]):
        tart_home = host.get("tart_home")
        uuid = (
            host.get("tart_volume_uuid")
            if tart_home is not None and mount == external_mount(tart_home)
            else None
        )
        require_external_storage(worker["home"], uuid, **options)


def _windows_source_helper_for_job(config, profile):
    worker = config["profiles"][profile]
    if worker["provider"] == "parallels":
        return prepare_windows_source_helper(config["host"])
    return None


def run_job(config, repository, run, job, profile, github, *, windows_source_helper=None):
    archive_options = (
        {"protocol_cache": set()} if config["profiles"][profile]["provider"] == "tart" else {}
    )
    require_worker_resources(config, profile, **archive_options)
    if windows_source_helper is None:
        windows_source_helper = _windows_source_helper_for_job(config, profile)
    else:
        _require_windows_helper_pin(config["host"], windows_source_helper)
    github.verify_repository(repository, config["repositories"][repository])
    directory, receipt = new_receipt(config, profile, repository=repository, run=run, job=job)
    save = lambda: write_json(directory / "receipt.json", receipt)
    process = None

    def still_queued():
        current = github.request(f"repos/{repository}/actions/jobs/{job['id']}")
        reason = queued_job_reason(run, current, expected_id=job["id"], **archive_options)
        if reason is None:
            return True
        receipt.update(outcome="no-longer-queued", queueRejection=reason)
        return False

    with (
        (directory / "vm.log").open("wb") as log,
        (directory / "runner.log").open("wb") as runner_log,
        ExitStack() as inputs,
    ):
        vm = virtual_machine(config["host"], config["profiles"][profile], receipt, save, log)
        try:
            if not still_queued():
                return directory
            with phase(receipt, "sources"):
                source_archive, source_receipt, snapshot = inputs.enter_context(
                    prepare_sources(
                        config,
                        repository,
                        run["head_sha"],
                        github,
                        directory,
                        windows_upload=vm.runner_platform == "windows",
                        **archive_options,
                    )
                )
                if source_archive is not None and vm.runner_platform == "macos":
                    snapshot = inputs.enter_context(
                        prepare_tart_source_install(
                            source_archive,
                            source_receipt,
                            os_major=config["profiles"][profile]["os_major"],
                            captured=snapshot,
                            **archive_options,
                        )
                    )
                    receipt["sourceHelperSHA256"] = snapshot.helper_sha256
            if windows_source_helper is not None and source_archive is not None:
                receipt["sourceHelperSHA256"] = windows_source_helper.sha256
            receipt["gitSources"] = source_receipt["manifest"]
            save()
            with phase(receipt, "runner-archive"):
                runner_archive, runner_digest, runner_version = inputs.enter_context(
                    archive(config, vm.runner_platform, **archive_options)
                )
            with phase(receipt, "create"):
                require_worker_resources(config, profile, **archive_options)
                vm.create()
            receipt["state"] = "booting"
            save()
            with phase(receipt, "boot"):
                vm.start()
            with phase(receipt, "inspect-guest"):
                receipt["guest"] = vm.info()
            with phase(receipt, "install-runner"):
                if _archive_version(runner_archive, **archive_options) != runner_version:
                    raise RuntimeError("Verified runner archive changed before installation")
                destination = vm.install_runner(runner_archive, runner_digest, log)
            if windows_source_helper is not None:
                with phase(receipt, "install-windows-helper"):
                    vm.install_windows_helper(destination, windows_source_helper)
            if source_archive is not None:
                options = {}
                digest = source_receipt["sha256"]
                if snapshot is not None:
                    options["verified_archive"] = snapshot
                if windows_source_helper is not None:
                    options["source_helper"] = windows_source_helper
                with phase(receipt, "install-sources"):
                    vm.install_sources(destination, source_archive, digest, log, **options)
                receipt["sourceArchiveSHA256"] = digest
                save()
            inputs.close()
            # Recheck cancellation and repository identity immediately before registration.
            github.verify_repository(repository, config["repositories"][repository])
            if not still_queued():
                return directory
            receipt.update(state="registering", registrationAttempted=True)
            save()
            with phase(receipt, "register"):
                jit = github.jit(repository, receipt["name"], job["labels"], vm.work_folder)
            receipt.update(runnerID=jit["runner"]["id"], state="running")
            save()
            # The runner consumes and clears ACTIONS_RUNNER_INPUT_* before job execution.
            # The encoded secret never enters argv or host disk; decoded runner credentials
            # remain only inside this disposable guest.
            process = vm.launch_runner(destination, jit.pop("encoded_jit_config"), runner_log)
            if not isinstance(process, WindowsRunner):
                receipt["workerClient"] = {
                    "pid": process.pid,
                    "identity": process_identity(process.pid),
                }
            save()
            del jit
            deadline = time.monotonic() + vm.profile.get("job_timeout", DEFAULT_JOB_TIMEOUT)
            exited_at = None
            while time.monotonic() < deadline:
                current = github.request(f"repos/{repository}/actions/jobs/{job['id']}")
                if current["runner_id"] not in (None, 0, receipt["runnerID"]):
                    raise RuntimeError("A different runner claimed the queued job")
                if current["status"] == "completed":
                    receipt["outcome"] = current["conclusion"]
                    receipt["githubConclusion"] = current["conclusion"]
                    receipt["githubCompleted"] = current["completed_at"]
                    save()
                    try:
                        process.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        if isinstance(process, WindowsRunner):
                            raise
                    if config["repositories"][repository].get("collect_artifacts", False):
                        with phase(receipt, "artifacts"):
                            receipt["artifacts"] = vm.collect_artifacts(
                                destination, directory / "artifacts.zip", **archive_options
                            )
                        save()
                    break
                if isinstance(process, WindowsRunner):
                    returncode = process.poll(deadline=deadline)
                else:
                    returncode = process.poll()
                if returncode is not None:
                    if exited_at is None:
                        exited_at = time.monotonic()
                    # Runner exit can precede GitHub's terminal propagation. Only
                    # the server conclusion is success, with a bounded grace.
                    if time.monotonic() - exited_at >= 90:
                        raise RuntimeError(
                            f"Runner exited before a terminal GitHub result ({returncode})"
                        )
                time.sleep(5)
            else:
                raise TimeoutError("Job exceeded the controller deadline")
        except BaseException as error:
            if not receipt.get("registrationAttempted") and (
                isinstance(error, TartExecutableError)
                or isinstance(error, StorageUnavailable)
                and not receipt.get("cloneAttempted")
                and "vmIdentity" not in receipt
            ):
                receipt.update(
                    outcome=(
                        "tart-unavailable"
                        if isinstance(error, TartExecutableError)
                        else "storage-unavailable"
                    ),
                    error=str(error),
                )
                return directory
            receipt.update(state="cancelling", outcome="controller-failed", error=str(error))
            save()
            if receipt.get("registrationAttempted") and vm.is_running():
                try:
                    vm.verify()
                    cancel_owned_job(github, receipt)
                except Exception as cancel_error:
                    receipt["cancelError"] = str(cancel_error)
            raise
        finally:
            # Stop the guest before unregistering: it must not remain capable of running work.
            try:
                guest_runner = (
                    process if isinstance(process, WindowsRunner) else getattr(vm, "process", None)
                )
                if isinstance(guest_runner, WindowsRunner):
                    try:
                        guest_runner.collect_logs()
                    except Exception:
                        receipt["guestRunnerLogError"] = (
                            "Runner log retention incomplete before baseline restoration"
                        )
                        save()
            finally:
                try:
                    finish(vm, receipt, save, github)
                finally:
                    if process is not None and not isinstance(process, WindowsRunner):
                        if process.poll() is None:
                            process.terminate()
                        try:
                            process.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
    return directory


def ready_jobs(config, github, *, once):
    unavailable = set()
    candidates = list(github.queued(config))
    for (repository, run, job), profile in zip(
        candidates, match_profiles(config, candidates), strict=True
    ):
        if profile is None:
            continue
        provider = config["profiles"][profile]["provider"]
        storage = "tart" if provider == "tart" else profile
        if storage in unavailable:
            continue
        try:
            require_worker_resources(config, profile)
        except (StorageUnavailable, TartExecutableError) as error:
            if once:
                raise
            print(f"{profile}: {error}; leaving jobs queued", file=sys.stderr, flush=True)
            unavailable.add(storage)
            continue
        yield repository, run, job, profile


def serve(config, once=False):
    github = GitHub(config["host"].get("gh", "gh"))
    # Polling is singleton, but an idle daemon must not occupy a native worker.
    with Lease(config["host"]["state"], daemon=True), interruptible():
        recovered = False
        selected = None
        while True:
            if not recovered:
                try:
                    with Lease(config["host"]["state"]):
                        recover(config, github)
                    recovered = True
                except LeaseBusy:
                    if once:
                        raise
                    time.sleep(1)
                    continue
            if selected is None:
                try:
                    for candidate in ready_jobs(config, github, once=once):
                        try:
                            source_helper = _windows_source_helper_for_job(config, candidate[-1])
                        except WindowsSourceHelperError as error:
                            if once:
                                raise
                            print(
                                f"{candidate[-1]}: {error}; leaving jobs queued",
                                file=sys.stderr,
                                flush=True,
                            )
                            continue
                        selected = candidate
                        break
                except GitHubPaginationChanged as error:
                    if once:
                        raise
                    print(f"{error}; skipping this poll", file=sys.stderr, flush=True)
            if selected is not None:
                try:
                    with Lease(config["host"]["state"]):
                        recover(config, github)
                        options = {"windows_source_helper": source_helper} if source_helper else {}
                        directory = run_job(config, *selected, github, **options)
                        selected = None
                        source_helper = None
                except LeaseBusy:
                    if once:
                        raise
                    time.sleep(1)
                    continue
                except (StorageUnavailable, TartExecutableError) as error:
                    if once:
                        raise
                    print(
                        f"{selected[-1]}: {error}; leaving jobs queued", file=sys.stderr, flush=True
                    )
                    selected = None
                    continue
                print(directory, flush=True)
                if once:
                    return directory
            elif once:
                return None
            else:
                time.sleep(config["host"].get("poll_seconds", DEFAULT_POLL_SECONDS))
