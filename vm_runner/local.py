"""Local VM jobs: shared ownership, transport, diagnostics and cleanup.

Callers own payload validation, command selection and result acceptance. This module
never imports a product or treats a successful guest command as product acceptance.
"""

import argparse
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from .artifacts import copy_with_digest, staged_output, synced_artifact_output
from .local_artifacts import tart_artifact_members
from .parallels import Parallels
from .state import (
    LOCAL_RECEIPT_IDENTITY_FIELDS,
    ExecutionInterrupted,
    Lease,
    digest_process_identity,
    interruptible,
    local_host_settings,
    local_receipt_matches_pointer,
    phase,
    process_identity,
    process_matches_identity,
    registered_local_receipt_path,
    require_finished_actions,
    sync_directory,
    sync_parent_directories,
    valid_process_identity,
    write_json,
)
from .vm import (
    DEFAULT_COMMAND_TIMEOUT,
    DEFAULT_JOB_TIMEOUT,
    TartVM,
    validate_tart_resources,
    validate_tart_source,
    vm_name,
)

MAXIMUM_UPLOAD_TIMEOUT = 86400
TART_SOURCE_SETUP = """
/bin/mkdir -m 700 "$1" || exit 73
if [ "$3" = tar ]; then
    /usr/bin/tar -xf - -C "$1" || exit 66
fi
(umask 077; set -C; printf '%s' "$2" > "$1/lease.json") || exit 74
"""


def _check_upload_timeout(timeout):
    if type(timeout) is not int or not 1 <= timeout <= MAXIMUM_UPLOAD_TIMEOUT:
        raise ValueError(f"Tart archive upload timeout must be 1..{MAXIMUM_UPLOAD_TIMEOUT} seconds")


def _check_artifact_root(root):
    vm_name(root)
    if root.casefold() in {"lease.json", "vm.log", "guest-results.tar"}:
        raise ValueError("Artifact root collides with an execution record")


def _receipt_error(error, stage):
    # Subprocess exceptions render the full argv, which can include environment
    # assignments and inline guest programs. The receipt only needs the outcome.
    if isinstance(error, subprocess.CalledProcessError):
        if error.returncode < 0:
            return f"{stage}: subprocess terminated by signal {-error.returncode}"
        return f"{stage}: subprocess exited with status {error.returncode}"
    if isinstance(error, subprocess.TimeoutExpired):
        return f"{stage}: subprocess timed out after {error.timeout}s"
    return str(error) or type(error).__name__


@dataclass
class Session:
    directory: Path
    receipt: dict
    save: object
    vm: object
    log: object
    uploaded: bool = False

    @property
    def lease(self):
        return self.receipt["lease"]

    @property
    def guest(self):
        return "/tmp/" + self.receipt["name"]

    def execute(self, command, **options):
        options.setdefault("stdout", self.log)
        options.setdefault("stderr", self.log)
        return self.vm.execute(*command, **options)

    def upload_archive(self, payload, *, timeout=DEFAULT_COMMAND_TIMEOUT):
        _check_upload_timeout(timeout)
        with Path(payload).open("rb") as source:
            self._prepare_workspace(source, timeout=timeout)

    def _prepare_workspace(self, source=None, *, timeout=DEFAULT_COMMAND_TIMEOUT):
        options = {} if source is None else {"stdin": source}
        with phase(self.receipt, "source-transfer"):
            try:
                self.execute(
                    [
                        "/bin/sh",
                        "-c",
                        TART_SOURCE_SETUP,
                        "vm-execution",
                        self.guest,
                        json.dumps({"lease": self.lease}),
                        "empty" if source is None else "tar",
                    ],
                    timeout=timeout,
                    **options,
                )
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                stage = {73: "source-directory", 74: "source-marker"}.get(
                    getattr(error, "returncode", None), "source-transfer"
                )
                raise RuntimeError(_receipt_error(error, stage)) from error
        self.uploaded = True

    def collect_tar(self, command, *, root="results", maximum_bytes=16 * 1024**3, timeout=300):
        _check_artifact_root(root)
        destination = self.directory / root
        retained = self.directory / "guest-results.tar"
        if (
            destination.exists()
            or destination.is_symlink()
            or retained.exists()
            or retained.is_symlink()
        ):
            raise FileExistsError("Guest artifact destination already exists")
        with staged_output(retained, prefix=".guest-results-") as pending:
            with (
                synced_artifact_output(pending, permissions=0o600) as output,
                closing(
                    self.vm.execute_chunks(*command, timeout=timeout, stderr=self.log)
                ) as chunks,
            ):
                received, digest = copy_with_digest(
                    chunks,
                    output,
                    maximum_bytes=maximum_bytes,
                    overflow_message="Guest artifact archive exceeds size limit",
                )
            with tarfile.open(pending) as archive:
                members = [member for member, _ in tart_artifact_members(archive, root=root)]
                if sum(member.size for member in members) > maximum_bytes:
                    raise ValueError("Expanded guest artifacts exceed size limit")
                with tempfile.TemporaryDirectory(
                    dir=self.directory, prefix=".guest-extract-"
                ) as staging:
                    archive.extractall(staging, members=members, filter="data")
                    if not (Path(staging) / root).is_dir():
                        raise ValueError("Guest artifact root must be a directory")
                    os.rename(Path(staging) / root, destination)
        self.receipt["artifactArchive"] = {
            "file": retained.name,
            "sha256": digest,
            "bytes": received,
        }
        return destination


def collect_tart_directory(session, root, *, exclude=(), **options):
    command = ["/usr/bin/tar", "-cf", "-", "--no-mac-metadata"]
    command.extend("--exclude=" + item for item in exclude)
    return session.collect_tar([*command, "-C", session.guest, root], root=root, **options)


def _owned_path(path, *, directory=False, private=False):
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != os.getuid() or private and info.st_mode & 0o077:
        raise RuntimeError("Unsafe local recovery path: " + str(path))
    return {"device": info.st_dev, "inode": info.st_ino}


def _registered_local(host, pointer):
    # The single execution lease permits at most one outstanding local job.
    # Validate the pointer before opening anything outside the host state.
    _owned_path(pointer, private=True)
    record = json.loads(pointer.read_text())
    try:
        path = registered_local_receipt_path(host, record)
        owner = record["owner"]
        if (
            any(
                not Path(value).is_absolute()
                for key, value in record["host"].items()
                if key != "tart_volume_uuid"
            )
            or type(owner["pid"]) is not int
            or owner["pid"] <= 0
            or not valid_process_identity(
                owner["identity"], allow_digest=record["backend"] == "tart"
            )
            or path.resolve() != path
        ):
            raise ValueError("Local registry identity mismatch")
        if _owned_path(path.parent, directory=True, private=True) != record["directoryIdentity"]:
            raise ValueError("Local receipt directory changed")
        _owned_path(path, private=True)
        receipt = json.loads(path.read_text())
        if not local_receipt_matches_pointer(receipt, record, path):
            raise ValueError("Local receipt does not match registry")
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise RuntimeError("Invalid registered local receipt") from error
    return path, receipt


def _remove_local_pointer(pointer):
    pointer.unlink()
    sync_directory(pointer.parent)


@contextmanager
def _finish_local_job(pointer, receipt, save):
    try:
        yield
        receipt["state"] = "finished"
        receipt.pop("cleanupError", None)
    except (Exception, ExecutionInterrupted, KeyboardInterrupt) as error:
        receipt.update(
            cleanupError=_receipt_error(error, "cleanup"), state="cleanup-required", exitCode=1
        )
    finally:
        receipt["finished"] = time.time()
        # Keep the recovery pointer until the finished receipt is durable.
        save()
        if receipt["state"] == "finished":
            _remove_local_pointer(pointer)


def recover_local(host):
    """Recover the registered local job while the caller holds the execution Lease.

    No lease is acquired here, so controller recovery can use the same boundary.
    Recovery only cleans up; guest operations/results are never replayed or reused.
    """
    pointer = Path(host["state"]) / "local-job.json"
    if not pointer.exists() and not pointer.is_symlink():
        return
    path, receipt = _registered_local(host, pointer)
    owner = receipt["owner"]
    identity = process_identity(owner["pid"], require_observation=True)
    if process_matches_identity(identity, owner["identity"]):
        raise RuntimeError("Recorded local job owner is still alive")
    finished = receipt["state"] == "finished"
    receipt.update(recovered=time.time(), exitCode=1)
    receipt.setdefault("error", "Local job owner lost; recovered results cannot be accepted")
    save = lambda: write_json(path, receipt)
    with _finish_local_job(pointer, receipt, save):
        if not finished:
            log_path = path.parent / "vm.log"
            if log_path.exists() or log_path.is_symlink():
                _owned_path(log_path)
            with log_path.open("ab") as log:
                factory = Parallels if receipt["backend"] == "parallels" else TartVM
                vm = factory(host, receipt["vmProfile"], receipt, save, log)
                with phase(receipt, "cleanup-vm"):
                    vm.cleanup()
    if receipt["state"] != "finished":
        raise RuntimeError("Local cleanup incomplete: " + receipt["cleanupError"])


def execute_job(
    host,
    profile,
    results,
    operation,
    *,
    collect=None,
    prepare=None,
    context=None,
    prefix="vm-job-",
    clone_source=None,
    provider_factory=None,
    guest_offline=False,
    digest_owner_identity=False,
):
    """Execute one caller-defined operation under the same lease used by Actions.

    prepare runs under the lease before any VM operation; returning False reuses a
    caller-validated retained result. collect runs after success, failure or signal
    once upload completed. Cleanup always runs, including checkpoint failures.
    An explicit, identity-bound clone_source can replace the registry image input.
    guest_offline uses Tart's discard-only Ethernet attachment for a fresh boot.
    digest_owner_identity preserves exact owner matching without persisting its argv.
    """
    provider = profile.get("provider", "tart")
    if provider not in ("tart", "parallels"):
        raise ValueError("Unsupported local VM provider")
    if type(guest_offline) is not bool or guest_offline and provider != "tart":
        raise ValueError("Guest offline mode requires an explicit boolean and Tart")
    if type(digest_owner_identity) is not bool or digest_owner_identity and provider != "tart":
        raise ValueError("Digesting the owner identity requires an explicit boolean and Tart")
    settings = local_host_settings(host, provider)
    for key, value in settings.items():
        if key != "tart_volume_uuid" and not Path(value).is_absolute():
            raise ValueError(f"host.{key} must be absolute")
    if provider == "parallels":
        from .local_windows import WindowsSession, validate

        validate(host, profile)
        if clone_source is not None:
            raise ValueError("Prepared Tart clones cannot be used with Parallels")
    else:
        validate_tart_source(profile, clone_source)
        validate_tart_resources(profile)
    with Lease(host["state"]), interruptible("VM execution"):
        recover_local(host)
        require_finished_actions(host["state"])
        pid = os.getpid()
        identity = process_identity(pid, require_observation=digest_owner_identity)
        if not identity:
            raise RuntimeError("Local job owner identity could not be recorded")
        # Older recovery code rejects an object identity before any VM operation.
        owner = {
            "pid": pid,
            "identity": digest_process_identity(identity) if digest_owner_identity else identity,
        }
        lease = str(uuid.uuid4())
        name = vm_name(prefix + lease)
        directory = Path(results).resolve() / name
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        receipt = {
            "schema": 1,
            "lease": lease,
            "name": name,
            "vmName": profile["vm_name"] if provider == "parallels" else name,
            "backend": provider,
            "owner": owner,
            "receiptPath": str(directory / "lease.json"),
            "host": settings,
            "vmProfile": profile,
            "started": time.time(),
            "state": "preparing",
            "exitCode": 1,
            "context": dict(context or {}),
        }
        save = lambda: write_json(directory / "lease.json", receipt)
        # Open diagnostics before publishing ownership; failure here cannot leave a live job.
        with (directory / "vm.log").open("xb") as log:
            save()
            # Persist both directory chains before publishing the durable pointer.
            sync_parent_directories(directory)
            sync_parent_directories(Path(host["state"]))
            pointer = Path(host["state"]) / "local-job.json"
            write_json(
                pointer,
                {key: receipt[key] for key in LOCAL_RECEIPT_IDENTITY_FIELDS}
                | {
                    "state": "registered",
                    "path": receipt["receiptPath"],
                    "directoryIdentity": _owned_path(directory, directory=True, private=True),
                },
            )
            vm = None
            session = None
            try:
                factory = provider_factory or (Parallels if provider == "parallels" else TartVM)
                if provider == "parallels":
                    vm = factory(host, profile, receipt, save, log)
                    session = WindowsSession(directory, receipt, save, vm, log)
                else:
                    vm = factory(host, profile, receipt, save, log, clone_source=clone_source)
                    session = Session(directory, receipt, save, vm, log)
                if prepare is None or prepare(session) is not False:
                    receipt["state"] = "creating"
                    save()
                    with phase(receipt, "create"):
                        if guest_offline:
                            vm.require_guest_offline()
                        vm.create()
                    receipt["state"] = "booting"
                    save()
                    with phase(receipt, "boot"):
                        if guest_offline:
                            vm.start(guest_offline=True)
                        else:
                            vm.start()
                    if provider == "parallels":
                        with phase(receipt, "inspect-guest"):
                            receipt["guest"] = vm.info()
                    receipt["state"] = "running"
                    save()
                    with phase(receipt, "operation"):
                        operation(session)
                receipt["exitCode"] = 0
            except (Exception, ExecutionInterrupted, KeyboardInterrupt) as error:
                receipt.update(error=_receipt_error(error, receipt["state"]), exitCode=1)
            finally:
                try:
                    if session is not None and session.uploaded and collect is not None:
                        receipt["state"] = "collecting"
                        save()
                        with phase(receipt, "artifacts"):
                            collect(session)
                except (Exception, ExecutionInterrupted, KeyboardInterrupt) as error:
                    receipt.update(artifactError=_receipt_error(error, "collecting"), exitCode=1)
                finally:
                    with _finish_local_job(pointer, receipt, save):
                        if vm is not None:
                            with phase(receipt, "cleanup-vm"):
                                vm.cleanup()
        return directory, receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--state", required=True, help="The Actions controller's host state directory"
    )
    parser.add_argument("--tart-home", required=True)
    parser.add_argument("--tart", required=True, help="Absolute path to the native Tart executable")
    parser.add_argument("--image", required=True, help="Immutable vendor image digest")
    parser.add_argument("--cpu", type=int, default=6)
    parser.add_argument("--memory", type=int, default=16384)
    parser.add_argument("--results", required=True)
    parser.add_argument("--payload", type=Path, help="Caller-validated tar payload")
    parser.add_argument(
        "--upload-timeout",
        type=int,
        default=DEFAULT_COMMAND_TIMEOUT,
        help=f"Tart workspace upload timeout in seconds (default {DEFAULT_COMMAND_TIMEOUT}, "
        f"maximum {MAXIMUM_UPLOAD_TIMEOUT})",
    )
    parser.add_argument("--timeout", type=int, default=DEFAULT_JOB_TIMEOUT)
    parser.add_argument("--collect", help="Top-level guest directory to collect as regular files")
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Guest argv; {workspace} and {lease} are substituted",
    )
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command or args.timeout <= 0:
        parser.error("A guest command and positive timeout are required")
    profile = {"image": args.image, "cpu": args.cpu, "memory": args.memory}
    try:
        validate_tart_resources(profile)
        if args.collect is not None:
            _check_artifact_root(args.collect)
        _check_upload_timeout(args.upload_timeout)
    except ValueError as error:
        parser.error(str(error))
    host = {"state": args.state, "tart_home": args.tart_home, "tart": args.tart}

    def operation(session):
        if args.payload:
            session.upload_archive(args.payload, timeout=args.upload_timeout)
        else:
            session._prepare_workspace()
        session.execute(
            [
                part.replace("{workspace}", session.guest).replace("{lease}", session.lease)
                for part in command
            ],
            timeout=args.timeout,
        )

    def collect(session):
        collect_tart_directory(session, args.collect, exclude=args.exclude)

    directory, receipt = execute_job(
        host, profile, args.results, operation, collect=collect if args.collect else None
    )
    print(directory)
    return receipt["exitCode"]


if __name__ == "__main__":
    sys.exit(main())
