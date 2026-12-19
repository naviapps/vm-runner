import base64
import hashlib
import io
import json
import os
import plistlib
import signal
import subprocess
import tarfile
import tempfile
import unittest
from contextlib import contextmanager, nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

from tests._parallels_fixtures import windows_source_helper_fixture
from tests._receipt_fixture import allow_non_macos_tart_helper, hosted_source_zip, receipt_binary
from tests.test_github import fake_github
from vm_runner.__main__ import launch_agent
from vm_runner.archive_tool import _ArchiveTool
from vm_runner.config import load, match_profile, run_label
from vm_runner.controller import (
    archive,
    cancel_owned_job,
    finish,
    new_receipt,
    probe,
    ready_jobs,
    recover,
    require_worker_resources,
    run_job,
    serve,
)
from vm_runner.github import GitHub, GitHubError, GitHubPaginationChanged
from vm_runner.parallels import Parallels, WindowsRunner
from vm_runner.sources import prepared
from vm_runner.state import (
    ExecutionInterrupted,
    Lease,
    LeaseBusy,
    _state_journal,
    interruptible,
    phase,
    write_json,
)
from vm_runner.tart import Tart
from vm_runner.vm import StorageUnavailable, TartExecutableError


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}))
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config = load(Path(__file__).resolve().parents[1] / "vm_runner/config.example.toml")
        self.config["host"]["state"] = str(self.root / "state")
        self.config["host"]["tart_home"] = str(self.root / "tart")
        self.tart = self.root / "tart-executable"
        self.tart.write_bytes(b"\xca\xfe\xba\xbe")
        self.tart.chmod(0o700)
        self.config["host"]["tart"] = str(self.tart)

    def corrupt_runner_cache(self, content, platform="windows"):
        digest = hashlib.sha256(content).hexdigest()
        self.config["runner"][platform]["sha256"] = digest
        suffix = ".zip" if platform == "windows" else ".tar.gz"
        path = self.root / "state" / "downloads" / (digest + suffix)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"corrupt cache")
        return path

    @contextmanager
    def runner_archive_fixture(self, config, platform, **options):
        with tempfile.TemporaryFile() as stream:
            info = os.fstat(stream.fileno())
            yield stream, config["runner"][platform]["sha256"], (info.st_size, info.st_mtime_ns)

    def test_corrupt_runner_cache_is_replaced_by_the_verified_download(self):
        content = b"pinned runner archive"
        for platform in ("windows", "macos"):
            with self.subTest(platform=platform):
                path = self.corrupt_runner_cache(content, platform)
                with patch(
                    "vm_runner.controller.urllib.request.urlopen", return_value=io.BytesIO(content)
                ) as fetch:
                    for _ in range(2):
                        with archive(self.config, platform) as (stream, digest, _):
                            self.assertEqual(digest, hashlib.sha256(content).hexdigest())
                            self.assertEqual(stream.tell(), 0)
                            self.assertEqual(stream.read(), content)
                            self.assertEqual(path.read_bytes(), content)
                        self.assertTrue(stream.closed)
                fetch.assert_called_once()
                self.assertEqual(list(path.parent.glob(".runner-*")), [])

    def test_verified_open_runner_archive_survives_path_replacement(self):
        content = b"pinned runner archive"
        path = self.corrupt_runner_cache(content)
        path.write_bytes(content)
        with archive(self.config, "windows") as (stream, digest, version):
            replacement = path.with_suffix(".replacement")
            replacement.write_bytes(b"replacement archive")
            replacement.replace(path)
            info = os.fstat(stream.fileno())
            self.assertEqual((info.st_size, info.st_mtime_ns), version)
            self.assertEqual(stream.read(), content)
            self.assertEqual(digest, hashlib.sha256(content).hexdigest())
        self.assertTrue(stream.closed)
        self.assertEqual(path.read_bytes(), b"replacement archive")

    def test_unsuccessful_runner_download_preserves_the_corrupt_cache(self):
        path = self.corrupt_runner_cache(b"pinned runner archive")

        @contextmanager
        def interrupted():
            yield Mock(read=Mock(side_effect=[b"partial bytes", InterruptedError("cancelled")]))

        for response, error, message in (
            (
                io.BytesIO(b"invalid replacement"),
                RuntimeError,
                "Official runner archive checksum mismatch",
            ),
            (interrupted(), InterruptedError, "cancelled"),
        ):
            with (
                self.subTest(error=error),
                patch(
                    "vm_runner.controller.urllib.request.urlopen", return_value=response
                ) as fetch,
            ):
                with self.assertRaisesRegex(error, message), archive(self.config, "windows"):
                    self.fail("Unverified runner archive reached the worker")
                fetch.assert_called_once()
                self.assertEqual(path.read_bytes(), b"corrupt cache")
                self.assertEqual(list(path.parent.iterdir()), [path])

    def test_runner_download_rejects_replaced_staging_file_before_publication(self):
        content = b"pinned runner archive"
        path = self.corrupt_runner_cache(content)
        run = _ArchiveTool.run

        def substitute(companion, arguments, **options):
            if arguments[:2] == ["--runner-archive-v1", "publish"]:
                staged = Path(arguments[3])
                replacement = staged.with_name("replacement")
                replacement.write_bytes(content)
                replacement.replace(staged)
            return run(companion, arguments, **options)

        with (
            patch("vm_runner.controller.urllib.request.urlopen", return_value=io.BytesIO(content)),
            patch.object(_ArchiveTool, "run", substitute),
            self.assertRaisesRegex(ValueError, "changed before publication"),
            archive(self.config, "windows"),
        ):
            self.fail("Replaced runner archive reached the worker")
        self.assertEqual(path.read_bytes(), b"corrupt cache")
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_job_receipt_and_ancestors_are_synced_before_constructing_the_provider(self):
        repository = "example/desktop-app"
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40, "path": "workflow.yml"}
        job = {"id": 2, "labels": []}
        github = Mock(request=Mock(return_value={"status": "completed"}))

        def probe_profile():
            return probe(self.config, "macos-26")

        def run_actions_job():
            return run_job(self.config, repository, run, job, "macos-26", github)

        for launch in (probe_profile, run_actions_job):
            for checkpoint_fails in (False, True):
                with self.subTest(launch=launch.__name__, checkpoint_fails=checkpoint_fails):
                    state = self.root / f"{launch.__name__}-{checkpoint_fails}" / "state"
                    self.config["host"]["state"] = str(state)
                    synced = []

                    def record_checkpoint(operation, path, **options):
                        if checkpoint_fails and operation == "sync-parents":
                            raise OSError("Could not persist the job directory entry")
                        _state_journal(operation, path, **options)
                        synced.append((operation, Path(path)))

                    def provider(host, profile, receipt, save, log):
                        path = state / "jobs" / receipt["name"] / "receipt.json"
                        self.assertEqual(json.loads(path.read_text()), receipt)
                        self.assertEqual(synced, [("sync-parents", path.parent), ("write", path)])
                        return Mock(info=Mock(return_value={}))

                    with (
                        patch("vm_runner.state._state_journal", side_effect=record_checkpoint),
                        patch("vm_runner.controller.virtual_machine", side_effect=provider) as vm,
                    ):
                        if checkpoint_fails:
                            with self.assertRaisesRegex(OSError, "persist the job directory"):
                                launch()
                            vm.assert_not_called()
                            self.assertFalse(any(state.glob("jobs/*/receipt.json")))
                        else:
                            launch()
                            vm.assert_called_once()
        github.jit.assert_not_called()

    def test_example_can_start_under_another_home_without_enrolling_repositories(self):
        home = self.root / "new user"
        example = Path(__file__).resolve().parents[1] / "vm_runner/config.example.toml"
        with patch.dict(os.environ, {"HOME": str(home)}):
            config = load(example)
        self.assertEqual(
            config["host"]["state"], str(home / "Library/Application Support/vm-runner/state")
        )
        self.assertEqual(config["host"]["tart_home"], str(home / ".tart"))
        self.assertEqual(
            config["profiles"]["windows-11"]["home"],
            str(home / "Parallels/vm-runner-windows-11-arm64.pvm"),
        )
        self.assertFalse(
            any(repository["enabled"] for repository in config["repositories"].values())
        )
        self.assertFalse(any(profile["enabled"] for profile in config["profiles"].values()))
        self.assertFalse(home.exists())

    def test_explicit_storage_environment_preserves_spaces_and_service_paths(self):
        example = Path(__file__).resolve().parents[1] / "vm_runner/config.example.toml"
        config_path = self.root / "local.toml"
        config_path.write_text(
            example.read_text()
            .replace('tart_home = "~/.tart"', 'tart_home = "${TART_HOME}"')
            .replace(
                'home = "~/Parallels/vm-runner-windows-11-arm64.pvm"',
                'home = "${VM_RUNNER_WINDOWS_VM_HOME}"',
            )
            .replace(
                "poll_seconds = 60",
                'windows_source_helper = "${VM_RUNNER_WINDOWS_SOURCE_HELPER}"\n'
                f'windows_source_helper_sha256 = "{"a" * 64}"\npoll_seconds = 60',
            )
        )
        paths = {
            "TART_HOME": str(self.root / "External Disk/Tart"),
            "VM_RUNNER_WINDOWS_VM_HOME": str(self.root / "External Disk/Parallels/Windows 11.pvm"),
            "VM_RUNNER_WINDOWS_SOURCE_HELPER": str(
                self.root / "VM tools/vm-runner-source-pack.exe"
            ),
        }
        with patch.dict(os.environ, paths | {"GH_TOKEN": "management-secret"}):
            captured = {}
            config = load(config_path, path_environment=captured)
            literal = load(example)
        self.assertEqual(captured, paths)
        self.assertNotEqual(literal["host"]["tart_home"], paths["TART_HOME"])
        self.assertEqual(config["host"]["tart_home"], paths["TART_HOME"])
        self.assertEqual(
            config["host"]["windows_source_helper"], paths["VM_RUNNER_WINDOWS_SOURCE_HELPER"]
        )
        self.assertEqual(
            config["profiles"]["windows-11"]["home"], paths["VM_RUNNER_WINDOWS_VM_HOME"]
        )
        config["host"]["state"] = str(self.root / "state")
        _, receipt = new_receipt(config, "windows-11")
        self.assertEqual(receipt["vmProfile"]["home"], paths["VM_RUNNER_WINDOWS_VM_HOME"])
        data = launch_agent(config_path, path_environment=captured)
        self.assertNotIn(b"management-secret", data)
        environment = plistlib.loads(data)["EnvironmentVariables"]
        self.assertEqual({k: v for k, v in environment.items() if k != "PATH"}, paths)
        with (
            patch.dict(os.environ, {"VM_RUNNER_RECEIPT_BIN": str(receipt_binary())}, clear=True),
            self.assertRaisesRegex(ValueError, "TART_HOME"),
        ):
            load(config_path)
        for path in ("relative/tart", "/Volumes/Outside/../Tart"):
            with (
                patch.dict(os.environ, paths | {"TART_HOME": path}),
                self.assertRaisesRegex(ValueError, "absolute path"),
            ):
                load(config_path)

    def test_local_prepared_config_has_one_explicit_source_and_exact_identity(self):
        example = Path(__file__).resolve().parents[1] / "vm_runner/config.example.toml"
        image = self.config["profiles"]["macos-26"]["image"]
        original = example.read_text()
        local = original.replace(f'image = "{image}"\n', "", 1).replace(
            "[profiles.macos-26]\n", '[profiles.macos-26]\ntools_root = "/tools"\n', 1
        )
        prepared = f'''
[profiles.macos-26.prepared_base]
name = "local-apple-base"
manifest_sha256 = "{"a" * 64}"
[profiles.macos-26.prepared_base.identity]
path = {json.dumps(str(self.root / "vms/local-apple-base"))}
device = 41
inode = 42
ecid = "fixture-ecid"
macAddress = "00:00:00:00:00:01"
'''
        config_file = self.root / "local.toml"
        config_file.write_text(local + prepared)
        profile = load(config_file)["profiles"]["macos-26"]
        self.assertNotIn("image", profile)
        self.assertEqual(profile["prepared_base"]["identity"]["inode"], 42)
        for document, error in (
            (local, "immutable digest"),
            (local.replace("os_major = 26\n", "", 1) + prepared, "explicit macOS major"),
            (local + prepared.replace("inode = 42", "inode = true"), "exact disk identity"),
            (
                local
                + prepared.replace(
                    "[profiles.macos-26.prepared_base.identity]",
                    f'image = "{image}"\n[profiles.macos-26.prepared_base.identity]',
                ),
                "omit vendor",
            ),
            (original + prepared, "different vendor"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                config_file.write_text(document)
                load(config_file)
        config_file.write_text(
            local
            + prepared
            + '\n[profiles.macos-26.environment]\nVM_RUNNER_PREPARED_MANIFEST_SHA256 = "override"\n'
        )
        with self.assertRaisesRegex(ValueError, "reserved"):
            load(config_file)

    def test_lease_survives_stale_file_and_rejects_parallel_owner(self):
        with Lease(self.root):
            with self.assertRaisesRegex(RuntimeError, "Another controller"):
                with Lease(self.root):
                    self.fail("Concurrent controller acquired the lease")
        with Lease(self.root):
            self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)

    def test_idle_daemon_and_local_worker_use_distinct_exclusive_leases(self):
        with Lease(self.root, daemon=True):
            with Lease(self.root):
                for daemon in (False, True):
                    with self.assertRaises(LeaseBusy), Lease(self.root, daemon=daemon):
                        self.fail("An active resource acquired twice")
        with Lease(self.root), Lease(self.root, daemon=True):
            pass

    def test_idle_discovery_releases_worker_but_keeps_singleton_daemon(self):
        def queued(config):
            with Lease(config["host"]["state"]):
                pass
            with self.assertRaises(LeaseBusy), Lease(config["host"]["state"], daemon=True):
                self.fail("Concurrent daemon")
            return []

        with patch("vm_runner.controller.GitHub") as github, patch("vm_runner.controller.recover"):
            github.return_value.queued.side_effect = queued
            self.assertIsNone(serve(self.config, once=True))

    def test_daemon_waits_one_poll_after_discovery_stays_incomplete(self):
        candidate = ("example/desktop-app", {}, {})
        error = GitHubPaginationChanged("repos/example/desktop-app/actions/runs", 1, "truncated")
        with (
            patch("vm_runner.controller.GitHub") as github,
            patch("vm_runner.controller.match_profiles", return_value=["macos-26"]) as match,
            patch("vm_runner.controller.recover"),
            patch("vm_runner.controller.sys.stderr"),
            patch("vm_runner.controller.time.sleep") as sleep,
            patch(
                "vm_runner.controller.run_job", side_effect=InterruptedError("fixture stop")
            ) as run,
        ):
            github.return_value.queued.side_effect = [error, [candidate]]

            def no_partial_job(_):
                match.assert_not_called()
                run.assert_not_called()

            sleep.side_effect = no_partial_job
            with self.assertRaisesRegex(InterruptedError, "fixture stop"):
                serve(self.config)
            self.assertEqual(github.return_value.queued.call_count, 2)
            sleep.assert_called_once_with(self.config["host"].get("poll_seconds", 30))
            run.assert_called_once()

    def test_once_still_reports_incomplete_discovery_and_daemon_surfaces_auth_failure(self):
        endpoint = "repos/example/desktop-app/actions/runs"
        for once, error in (
            (True, GitHubPaginationChanged(endpoint, 1, "truncated")),
            (False, GitHubError("GET", endpoint, 403, 1)),
        ):
            with (
                self.subTest(once=once),
                patch("vm_runner.controller.GitHub") as github,
                patch("vm_runner.controller.recover"),
                patch("vm_runner.controller.time.sleep") as sleep,
                patch("vm_runner.controller.run_job") as run,
            ):
                github.return_value.queued.side_effect = error
                with self.assertRaises(type(error)) as raised:
                    serve(self.config, once=once)
                self.assertIs(raised.exception, error)
                sleep.assert_not_called()
                run.assert_not_called()

    def test_local_worker_contention_does_not_start_recovery_or_polling(self):
        with Lease(self.config["host"]["state"]):
            with (
                patch("vm_runner.controller.GitHub") as github,
                patch("vm_runner.controller.recover") as recovery,
            ):
                with self.assertRaises(LeaseBusy):
                    serve(self.config, once=True)
                recovery.assert_not_called()
                github.return_value.queued.assert_not_called()

    def test_daemon_captures_windows_source_helper_before_the_worker_lease(self):
        repository = "example/desktop-app"
        self.config["repositories"][repository]["sources"] = {"example/dep": {"id": 2}}
        candidate = (repository, {}, {}, "windows-11")
        executable = self.root / "vm-runner-source-pack.exe"
        self.config["host"].update(windows_source_helper_fixture(executable))
        expected = executable.read_bytes()
        state = self.config["host"]["state"]
        real_lease = Lease

        def replace_after_preflight(path, *, daemon=False):
            if recover.call_count == 1 and not daemon:
                executable.write_bytes(b"helper replaced when acquiring worker lease")
            return real_lease(path, daemon=daemon)

        with (
            patch("vm_runner.controller.GitHub"),
            patch("vm_runner.controller.recover") as recover,
            patch("vm_runner.controller.ready_jobs", return_value=[candidate]),
            patch("vm_runner.controller.run_job", return_value=self.root / "job") as run,
            patch("vm_runner.controller.Lease", side_effect=replace_after_preflight),
            patch("sys.stdout"),
        ):
            self.assertEqual(serve(self.config, once=True), self.root / "job")
            self.assertEqual(run.call_args.kwargs["windows_source_helper"].program, expected)
            run.assert_called_once()
        self.assertTrue(executable.read_bytes().startswith(b"helper replaced"))
        with real_lease(state):
            pass

    def test_missing_windows_artifact_helper_pin_does_not_block_macos(self):
        repository = "example/desktop-app"
        self.config["repositories"][repository]["collect_artifacts"] = True
        executable = self.root / "vm-runner-source-pack.exe"
        pin = windows_source_helper_fixture(executable)
        self.config["host"]["windows_source_helper"] = pin["windows_source_helper"]
        candidates = [(repository, {}, {}, profile) for profile in ("windows-11", "macos-26")]
        with (
            patch("vm_runner.controller.GitHub") as github,
            patch("vm_runner.controller.recover"),
            patch("vm_runner.controller.ready_jobs", return_value=candidates),
            patch("vm_runner.controller.run_job", side_effect=InterruptedError("done")) as run,
            patch("vm_runner.controller.Lease", side_effect=Lease) as lease,
            patch("sys.stderr"),
        ):
            with self.assertRaisesRegex(ValueError, "host.windows_source_helper_sha256"):
                serve(self.config, once=True)
            self.assertEqual(lease.call_count, 2)  # Daemon and initial recovery only.
            run.assert_not_called()
            with self.assertRaisesRegex(InterruptedError, "done"):
                serve(self.config)
            run.assert_called_once_with(self.config, *candidates[1], github.return_value)

    def test_unmounted_tart_leaves_mac_jobs_queued_without_blocking_windows(self):
        github = Mock()
        repository = "example/desktop-app"
        jobs = [(repository, {"id": i}, {"id": i * 10}) for i in (1, 2, 3)]
        github.queued.return_value = jobs
        with (
            patch(
                "vm_runner.controller.match_profiles",
                return_value=["macos-26", "macos-27", "windows-11"],
            ),
            patch(
                "vm_runner.controller.require_tart_volume",
                side_effect=StorageUnavailable("Unmounted"),
            ) as volume,
            patch("sys.stderr"),
        ):
            self.assertEqual(
                list(ready_jobs(self.config, github, once=False)), [(*jobs[-1], "windows-11")]
            )
        volume.assert_called_once_with(self.config["host"])
        github.request.assert_not_called()

    def test_tart_launcher_leaves_mac_jobs_queued_without_blocking_windows(self):
        self.tart.write_text('#!/bin/sh\nexec /some/tart "$@"\n')
        github = Mock()
        repository = "example/desktop-app"
        jobs = [(repository, {"id": i}, {"id": i * 10}) for i in (1, 2, 3)]
        github.queued.return_value = jobs
        with (
            patch(
                "vm_runner.controller.match_profiles",
                return_value=["macos-26", "macos-27", "windows-11"],
            ),
            patch("sys.stderr") as errors,
        ):
            self.assertEqual(
                list(ready_jobs(self.config, github, once=False)), [(*jobs[-1], "windows-11")]
            )
        self.assertIn("leaving jobs queued", errors.write.call_args_list[0].args[0])
        with self.assertRaises(TartExecutableError):
            run_job(self.config, *jobs[0], "macos-26", github)
        github.request.assert_not_called()
        github.verify_repository.assert_not_called()
        self.assertFalse((Path(self.config["host"]["state"]) / "jobs").exists())

    def test_locked_shared_volume_defers_windows_as_well(self):
        self.config["host"]["tart_home"] = "/Volumes/Fixture/Tart"
        self.config["host"]["tart_volume_uuid"] = "00000000-0000-0000-0000-000000000001"
        self.config["profiles"]["windows-11"]["home"] = "/Volumes/Fixture/Parallels/Windows 11.pvm"
        github = Mock()
        github.queued.return_value = [("example/desktop-app", {}, {})]
        with (
            patch("vm_runner.controller.match_profiles", return_value=["windows-11"]),
            patch(
                "vm_runner.controller.require_external_storage", side_effect=StorageUnavailable
            ) as volume,
            patch("sys.stderr"),
        ):
            self.assertEqual(list(ready_jobs(self.config, github, once=False)), [])
        volume.assert_called_once_with(
            self.config["profiles"]["windows-11"]["home"], self.config["host"]["tart_volume_uuid"]
        )
        github.request.assert_not_called()

    def test_windows_external_storage_needs_no_tart_configuration(self):
        self.config["host"] = {"state": str(self.root / "state"), "prlctl": "/bin/prlctl"}
        home = "/Volumes/Fixture/Parallels/Windows 11.pvm"
        self.config["profiles"]["windows-11"]["home"] = home
        with (
            patch("vm_runner.controller.require_external_storage") as storage,
            patch("vm_runner.controller.require_tart_volume") as tart,
        ):
            require_worker_resources(self.config, "windows-11")
        storage.assert_called_once_with(home, None)
        tart.assert_not_called()

    def test_worker_unavailable_before_creation_does_not_cancel_the_queued_job(self):
        repository = "example/desktop-app"
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40, "path": "workflow.yml"}
        job = {"id": 2, "labels": []}
        for profile, error, outcome in (
            ("macos-26", StorageUnavailable("Unmounted"), "storage-unavailable"),
            ("macos-26", TartExecutableError("Launcher"), "tart-unavailable"),
        ):
            github = Mock()
            github.request.return_value = {"status": "queued"}
            with (
                self.subTest(outcome=outcome),
                patch(
                    "vm_runner.controller.virtual_machine",
                    return_value=Mock(runner_platform="macos"),
                ) as provider,
                patch(
                    "vm_runner.controller.prepare_sources",
                    return_value=nullcontext((None, {"manifest": []}, None)),
                ),
                patch("vm_runner.controller.archive", side_effect=self.runner_archive_fixture),
                patch(
                    "vm_runner.controller.require_worker_resources",
                    side_effect=[None, error],
                ),
            ):
                result = run_job(self.config, repository, run, job, profile, github)
                receipt = json.loads((result / "receipt.json").read_text())
                self.assertEqual((receipt["state"], receipt["outcome"]), ("finished", outcome))
                provider.return_value.create.assert_not_called()
                github.request.assert_called_once_with(f"repos/{repository}/actions/jobs/2")

    def test_phase_records_failures_without_checkpoint_side_effects(self):
        receipt = {}
        with phase(receipt, "success"):
            pass
        with self.assertRaisesRegex(RuntimeError, "fixture"), phase(receipt, "failure"):
            raise RuntimeError("fixture")
        self.assertEqual([step["status"] for step in receipt["timings"]], ["completed", "failed"])
        self.assertTrue(all(step["seconds"] >= 0 for step in receipt["timings"]))

    def test_receipt_replace_failure_keeps_previous_name_and_removes_unpublished_file(self):
        path = self.root / "receipt.json"
        path.mkdir()
        original = path / "prior"
        original.write_bytes(b"existing")
        before = set(self.root.iterdir())
        with self.assertRaises(OSError):
            write_json(path, {"state": "finished"})
        self.assertEqual(original.read_bytes(), b"existing")
        self.assertEqual(set(self.root.iterdir()), before)

    def test_checkpoint_replaces_its_private_receipt_without_leaving_staging(self):
        path = self.root / "receipt.json"
        write_json(path, {"state": "running"})
        before = set(self.root.iterdir())
        write_json(path, {"state": "finished"})
        self.assertEqual(json.loads(path.read_bytes()), {"state": "finished"})
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(self.root.iterdir()), before)

    def test_waiting_for_local_execution_does_not_repeat_discovery(self):
        acquisitions = 0

        @contextmanager
        def lease(directory, *, daemon=False):
            nonlocal acquisitions
            if not daemon:
                acquisitions += 1
                if acquisitions == 2:
                    raise LeaseBusy("Local worker")
            with Lease(directory, daemon=daemon):
                yield

        with (
            patch("vm_runner.controller.Lease", side_effect=lease),
            patch("vm_runner.controller.GitHub") as github,
            patch("vm_runner.controller.match_profiles", return_value=["macos-26"]),
            patch("vm_runner.controller.recover"),
            patch("vm_runner.controller.time.sleep"),
            patch(
                "vm_runner.controller.run_job", side_effect=InterruptedError("fixture stop")
            ) as run,
        ):
            github.return_value.queued.return_value = [("example/desktop-app", {}, {})]
            with self.assertRaisesRegex(InterruptedError, "fixture stop"):
                serve(self.config)
            github.return_value.queued.assert_called_once()
            run.assert_called_once()

    def test_cancelled_candidate_does_not_transfer_sources_or_boot(self):
        repository = "example/desktop-app"
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40, "path": "workflow.yml"}
        job = {"id": 2, "labels": []}
        github = Mock()
        github.request.return_value = {"status": "completed"}
        with (
            patch("vm_runner.controller.virtual_machine") as provider,
            patch("vm_runner.controller.prepare_sources") as sources,
        ):
            directory = run_job(self.config, repository, run, job, "macos-26", github)
            sources.assert_not_called()
            provider.return_value.create.assert_not_called()
            provider.return_value.start.assert_not_called()
        receipt = json.loads((directory / "receipt.json").read_text())
        self.assertEqual(receipt["outcome"], "no-longer-queued")
        self.assertEqual(receipt["queueRejection"], "job_not_queued")
        self.assertEqual(receipt["state"], "finished")

    def test_only_allowlisted_main_jobs_with_exact_run_labels_match(self):
        self.config["profiles"]["macos-26"]["enabled"] = True
        run = {"id": 123, "run_attempt": 2, "event": "workflow_dispatch", "head_branch": "main"}
        labels = [
            "self-hosted",
            "macOS",
            "ARM64",
            "vm-runner",
            "macos-26",
            run_label(123, 2, "macos-26"),
        ]
        repository = "example/desktop-app"
        self.assertEqual(
            match_profile(self.config, repository, run, {"labels": labels}), "macos-26"
        )
        for mutation in (
            dict(event="pull_request"),
            dict(head_branch="feature"),
            dict(run_attempt=3),
        ):
            self.assertIsNone(
                match_profile(self.config, repository, run | mutation, {"labels": labels})
            )
        for altered in (labels[:-1], labels + ["extra"], [x for x in labels if x != "vm-runner"]):
            self.assertIsNone(match_profile(self.config, repository, run, {"labels": altered}))
        self.config["profiles"]["macos-26"]["enabled"] = False
        self.assertIsNone(match_profile(self.config, repository, run, {"labels": labels}))
        self.config["profiles"]["macos-26"]["enabled"] = True
        self.config["repositories"][repository]["profiles"] = ["windows-11"]
        self.assertIsNone(match_profile(self.config, repository, run, {"labels": labels}))

    def test_cleanup_stops_guest_before_deregistering_and_records_both_failures(self):
        order = []
        vm = Mock()
        vm.cleanup.side_effect = lambda: order.append("vm")
        github = Mock()
        github.remove.side_effect = lambda *args: order.append("github")
        receipt = {
            "registrationAttempted": True,
            "repository": "test/repo",
            "name": "name",
            "runnerID": 7,
            "jobID": 8,
        }
        save = Mock()
        finish(vm, receipt, save, github)
        self.assertEqual(order, ["vm", "github"])
        self.assertEqual(receipt["state"], "finished")
        vm.cleanup.side_effect = RuntimeError("VM ownership changed")
        github.remove.side_effect = RuntimeError("Network unavailable")
        with self.assertRaisesRegex(RuntimeError, "Cleanup incomplete"):
            finish(vm, receipt, save, github)
        self.assertEqual(receipt["state"], "cleanup-required")
        self.assertEqual(len(receipt["cleanupErrors"]), 2)

    def test_shutdown_during_cleanup_saves_recovery_and_skips_later_phases(self):
        repository = "example/desktop-app"
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40, "path": ".github/workflows/ci.yml"}
        job = {"id": 2, "labels": []}
        stages = ("cleanup-vm", "cancel", "deregister")
        for interrupted_stage in stages:
            with self.subTest(stage=interrupted_stage):
                directory, receipt = new_receipt(
                    self.config, "macos-26", repository=repository, run=run, job=job
                )
                receipt.update(
                    state="cancelling",
                    outcome="controller-failed",
                    registrationAttempted=True,
                    runnerID=3,
                )
                path = directory / "receipt.json"
                write_json(path, receipt)
                calls = []

                def record(stage, result=None):
                    def operation(*_args, **_kwargs):
                        calls.append(stage)
                        if stage == interrupted_stage and not recovering:
                            signal.raise_signal(signal.SIGTERM)
                        return result

                    return operation

                recovering = False
                vm = Mock(profile={"provider": "tart"})
                vm.cleanup.side_effect = record("cleanup-vm")
                github = Mock()
                github.request.side_effect = record("cancel", {"status": "completed"})
                github.remove.side_effect = record("deregister")
                with interruptible(), self.assertRaises(ExecutionInterrupted):
                    finish(vm, receipt, lambda: write_json(path, receipt), github)

                stored = json.loads(path.read_text())
                self.assertEqual(stored["state"], "cleanup-required")
                self.assertEqual(stored["cleanupErrors"], ["Controller received signal 15"])
                self.assertEqual(stored["timings"][-1]["name"], interrupted_stage)
                self.assertEqual(stored["timings"][-1]["status"], "failed")
                self.assertEqual(calls, list(stages[: stages.index(interrupted_stage) + 1]))

                recovering = True
                calls.clear()
                with (
                    patch("vm_runner.controller.virtual_machine", return_value=vm),
                    patch("vm_runner.controller.process_identity", return_value=None),
                ):
                    recover(self.config, github)
                recovered = json.loads(path.read_text())
                self.assertEqual(recovered["state"], "finished")
                self.assertNotIn("cleanupErrors", recovered)
                self.assertEqual(calls, list(stages))

    def parallels_cleanup_fixture(self):
        profile = self.config["profiles"]["windows-11"]
        home = self.root / profile["vm_name"]
        home.mkdir()
        profile["home"] = str(home)
        details = {
            "ID": profile["vm_id"],
            "Name": profile["vm_name"],
            "Home": str(home),
            "State": "stopped",
        }
        prlctl = Mock(
            return_value=Mock(
                stdout=json.dumps({profile["baseline"]: {"state": "poweroff", "current": True}})
            )
        )

        def provider(host, selected, record, save, log):
            vm = Parallels(host, selected, record, save, log)
            vm.details = Mock(return_value=details)
            vm.run = prlctl
            return vm

        return profile, provider, prlctl

    def test_deregistration_recovery_does_not_restore_a_completed_windows_baseline_twice(self):
        profile, provider, prlctl = self.parallels_cleanup_fixture()
        repository = "example/desktop-app"
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40, "path": ".github/workflows/ci.yml"}
        directory, receipt = new_receipt(
            self.config, "windows-11", repository=repository, run=run, job={"id": 2, "labels": []}
        )
        path = directory / "receipt.json"

        def interrupt_deregistration(*_args):
            checkpoints.append(json.loads(path.read_text()).get("restoredBaseline"))
            signal.raise_signal(signal.SIGTERM)

        checkpoints = []
        github = Mock()
        github.remove.side_effect = interrupt_deregistration
        with (
            (directory / "vm.log").open("wb") as log,
            interruptible(),
            self.assertRaises(ExecutionInterrupted),
        ):
            save = lambda: write_json(path, receipt)
            vm = provider(self.config["host"], profile, receipt, save, log)
            receipt.update(
                state="running",
                outcome="success",
                vmIdentity=vm.identity(),
                registrationAttempted=True,
                runnerID=3,
            )
            save()
            finish(vm, receipt, save, github)

        self.assertEqual(json.loads(path.read_text())["state"], "cleanup-required")
        github.remove.side_effect = None
        with (
            patch("vm_runner.controller.virtual_machine", side_effect=provider),
            patch("vm_runner.controller.process_identity", return_value=None),
        ):
            recover(self.config, github)

        recovered = json.loads(path.read_text())
        self.assertEqual(
            [command.args[0] for command in prlctl.call_args_list],
            ["snapshot-switch", "snapshot-list"],
        )
        self.assertEqual(checkpoints, [profile["baseline"]])
        self.assertEqual(github.remove.call_count, 2)
        self.assertEqual(recovered["restoredBaseline"], profile["baseline"])
        self.assertEqual(recovered["state"], "finished")

    def test_repository_verification_failure_recovers_windows_before_retrying_remote_cleanup(self):
        profile, provider, prlctl = self.parallels_cleanup_fixture()
        repository = "example/desktop-app"
        enrollment = self.config["repositories"][repository]
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40, "path": ".github/workflows/ci.yml"}
        directory, receipt = new_receipt(
            self.config, "windows-11", repository=repository, run=run, job={"id": 2, "labels": []}
        )
        path = directory / "receipt.json"
        vm = provider(self.config["host"], profile, receipt, Mock(), None)
        details = vm.details.return_value
        details["State"] = "running"
        receipt.update(
            state="running",
            vmIdentity=vm.identity(),
            vmProcess={"pid": 14, "identity": "owned"},
            registrationAttempted=True,
            runnerID=3,
        )
        write_json(path, receipt)
        github = Mock(request=Mock(return_value={"status": "completed"}))

        def run_parallels(command, *_args, **_kwargs):
            if command == "stop":
                details["State"] = "stopped"
            return prlctl.return_value

        def observe_vm_process(_pid, **_kwargs):
            return "owned" if details["State"] == "running" else None

        prlctl.side_effect = run_parallels
        with (
            patch("vm_runner.controller.virtual_machine", side_effect=provider),
            patch("vm_runner.controller.process_identity", return_value=None),
            patch("vm_runner.parallels.process_identity", side_effect=observe_vm_process),
        ):
            github.verify_repository.side_effect = RuntimeError(
                "GitHub repository lookup timed out"
            )
            with self.assertRaisesRegex(RuntimeError, "GitHub repository lookup timed out"):
                recover(self.config, github)
            self.assertEqual(
                [command.args[0] for command in prlctl.call_args_list], ["stop", "snapshot-switch"]
            )
            recovered = json.loads(path.read_text())
            self.assertEqual(recovered["state"], "cleanup-required")
            self.assertIn("GitHub repository lookup timed out", recovered["cleanupErrors"][0])
            self.assertEqual(recovered["restoredBaseline"], profile["baseline"])
            github.request.assert_not_called()
            github.remove.assert_not_called()

            del self.config["repositories"][repository]
            github.verify_repository.reset_mock(side_effect=True)
            with self.assertRaisesRegex(RuntimeError, "removed from recovery scope"):
                recover(self.config, github)
            github.verify_repository.assert_not_called()
            github.request.assert_not_called()
            github.remove.assert_not_called()
            self.assertEqual(json.loads(path.read_text())["state"], "cleanup-required")

            self.config["repositories"][repository] = enrollment
            recover(self.config, github)

        recovered = json.loads(path.read_text())
        self.assertEqual(
            [command.args[0] for command in prlctl.call_args_list],
            ["stop", "snapshot-switch", "snapshot-list", "snapshot-list"],
        )
        github.remove.assert_called_once_with(repository, receipt["name"], 3)
        self.assertEqual(recovered["state"], "finished")
        self.assertNotIn("cleanupErrors", recovered)

    def test_recovery_refuses_a_live_owner(self):
        directory = (
            Path(self.config["host"]["state"])
            / "jobs/vm-runner-12345678-1234-1234-1234-123456789abc"
        )
        directory.mkdir(parents=True)
        write_json(
            directory / "receipt.json",
            {
                "name": directory.name,
                "state": "running",
                "owner": {"pid": 7, "identity": "still alive"},
            },
        )
        with patch("vm_runner.controller.process_identity", return_value="still alive"):
            with self.assertRaisesRegex(RuntimeError, "still alive"):
                recover(self.config, Mock())

    def windows_recovery_fixture(self):
        repository = "example/desktop-app"
        self.config["repositories"][repository]["collect_artifacts"] = True
        job = {
            "id": 2,
            "run_id": 1,
            "run_attempt": 1,
            "head_sha": "a" * 40,
            "runner_id": 3,
            "status": "completed",
            "conclusion": "success",
            "completed_at": "2026-11-20T17:36:00Z",
            "labels": [],
        }
        run = {
            "id": 1,
            "run_attempt": 1,
            "head_sha": job["head_sha"],
            "path": ".github/workflows/ci.yml",
            "repository": {"id": 1},
        }
        directory, receipt = new_receipt(
            self.config, "windows-11", repository=repository, run=run, job=job
        )
        receipt.update(
            owner={"pid": 7, "identity": "departed"},
            state="running",
            registrationAttempted=True,
            runnerID=job["runner_id"],
        )
        job["runner_name"] = receipt["name"]
        path = directory / "receipt.json"
        write_json(path, receipt)
        github = Mock()
        github.request.side_effect = lambda endpoint, **_: job if "/jobs/" in endpoint else run
        vm = Mock()

        def machine(host, profile, receipt, save, log):
            vm.host, vm.profile, vm.receipt, vm.save = host, profile, receipt, save
            return vm

        self.enterContext(patch("vm_runner.controller.virtual_machine", side_effect=machine))
        self.enterContext(patch("vm_runner.controller.process_identity", return_value=None))
        return path, github, vm, run, job

    def test_recovery_collects_an_exact_terminal_windows_job_before_restoring(self):
        path, github, vm, _, job = self.windows_recovery_fixture()
        archive = path.with_name("artifacts.zip")
        recorded_host = json.loads(path.read_text())["host"]
        pin = windows_source_helper_fixture(self.root / "vm-runner-source-pack.exe")
        self.config["host"].update(pin, tart=str(self.root / "new-tart-executable"))
        expected_host = recorded_host | {
            "windows_source_helper_sha256": pin["windows_source_helper_sha256"]
        }
        vm.recover_artifacts.return_value = {"path": str(archive), "bytes": 42}

        def collect(destination):
            self.assertEqual(destination, archive)
            self.assertEqual(json.loads(path.read_text())["githubConclusion"], job["conclusion"])
            vm.cleanup.assert_not_called()
            return vm.recover_artifacts.return_value

        vm.recover_artifacts.side_effect = collect
        recover(self.config, github)
        receipt = json.loads(path.read_text())
        self.assertEqual(receipt["githubCompleted"], job["completed_at"])
        self.assertEqual(receipt["outcome"], "success")
        self.assertEqual(receipt["state"], "finished")
        self.assertEqual(vm.host, expected_host)
        self.assertEqual(receipt["host"], recorded_host)
        self.assertEqual(receipt["artifacts"], {"path": str(archive), "bytes": 42})
        vm.cleanup.assert_called_once_with()
        github.remove.assert_called_once_with(receipt["repository"], receipt["name"], 3)
        self.assertEqual(github.request.call_count, 2)
        self.assertTrue(all(len(call.args) == 1 for call in github.request.call_args_list))

    def test_recovery_refuses_to_collect_if_the_run_attempt_or_runner_changed(self):
        path, github, vm, run, job = self.windows_recovery_fixture()
        original = path.read_bytes()
        for response, key, replacement in (
            (run, "run_attempt", 2),
            (run, "path", ".github/workflows/foreign.yml"),
            (job, "run_attempt", 2),
            (job, "head_sha", "b" * 40),
            (job, "runner_id", 4),
            (job, "runner_name", "foreign"),
        ):
            with self.subTest(key=key):
                current = response[key]
                response[key] = replacement
                path.write_bytes(original)
                recover(self.config, github)
                receipt = json.loads(path.read_text())
                self.assertNotIn("githubConclusion", receipt)
                self.assertEqual(receipt["outcome"], "controller-lost")
                self.assertEqual(receipt["state"], "finished")
                response[key] = current
        vm.recover_artifacts.assert_not_called()
        self.assertEqual(vm.cleanup.call_count, 6)
        self.assertTrue(all(len(call.args) == 1 for call in github.request.call_args_list))

    def test_recovery_preserves_conclusion_and_restores_after_artifact_failure(self):
        path, github, vm, _, _ = self.windows_recovery_fixture()
        vm.recover_artifacts.side_effect = RuntimeError("private transport context")
        recover(self.config, github)
        receipt = json.loads(path.read_text())
        self.assertEqual(receipt["state"], "finished")
        self.assertEqual(receipt["githubConclusion"], "success")
        self.assertIn("artifactRecoveryError", receipt)
        self.assertNotIn("private transport context", path.read_text())
        vm.cleanup.assert_called_once_with()
        github.remove.assert_called_once()

    def test_recovery_does_not_collect_over_an_existing_destination(self):
        path, github, vm, _, _ = self.windows_recovery_fixture()
        archive = path.with_name("artifacts.zip")
        archive.symlink_to(path.with_name("absent.zip"))
        recover(self.config, github)
        self.assertTrue(archive.is_symlink())
        self.assertEqual(json.loads(path.read_text())["githubConclusion"], "success")
        vm.recover_artifacts.assert_not_called()
        vm.cleanup.assert_called_once_with()

    def test_recovery_cleans_up_when_the_optional_server_verification_fails(self):
        path, github, vm, _, job = self.windows_recovery_fixture()
        github.request.side_effect = [job, RuntimeError("job lookup failed"), job]
        recover(self.config, github)
        receipt = json.loads(path.read_text())
        self.assertNotIn("githubConclusion", receipt)
        self.assertEqual(receipt["state"], "finished")
        self.assertEqual(receipt["outcome"], "controller-lost")
        vm.recover_artifacts.assert_not_called()
        vm.cleanup.assert_called_once_with()
        github.remove.assert_called_once()

    def test_replaced_repository_and_failed_local_cleanup_are_both_reported(self):
        path, github, vm, _, _ = self.windows_recovery_fixture()
        repository = json.loads(path.read_text())["repository"]
        self.config["repositories"][repository]["id"] += 1
        vm.cleanup.side_effect = RuntimeError("VM ownership changed")
        with self.assertRaisesRegex(
            RuntimeError, "Repository was removed from recovery scope; VM ownership changed"
        ):
            recover(self.config, github)
        receipt = json.loads(path.read_text())
        self.assertEqual(receipt["state"], "cleanup-required")
        self.assertEqual(
            receipt["cleanupErrors"],
            ["Repository was removed from recovery scope", "VM ownership changed"],
        )
        vm.cleanup.assert_called_once_with()
        github.verify_repository.assert_not_called()
        github.request.assert_not_called()
        github.remove.assert_not_called()

    def test_shutdown_during_repository_verification_runs_only_local_cleanup(self):
        path, github, vm, _, _ = self.windows_recovery_fixture()
        github.verify_repository.side_effect = lambda *_: signal.raise_signal(signal.SIGTERM)
        with interruptible(), self.assertRaisesRegex(ExecutionInterrupted, "received signal"):
            recover(self.config, github)
        receipt = json.loads(path.read_text())
        self.assertEqual(receipt["state"], "cleanup-required")
        self.assertEqual(receipt["cleanupErrors"], ["Controller received signal 15"])
        vm.cleanup.assert_called_once_with()
        github.request.assert_not_called()
        github.remove.assert_not_called()

    def test_jit_error_does_not_expose_response_or_credentials(self):
        result = subprocess.CompletedProcess(
            [], 1, '{"encoded_jit_config":"secret"}', "HTTP 500 secret"
        )
        github = fake_github(self)
        github.request.return_value = result
        with self.assertRaises(RuntimeError) as raised:
            github.jit("test/repo", "name", ["self-hosted"])
        self.assertNotIn("secret", str(raised.exception))

    def test_service_uses_explicit_paths_without_embedding_ambient_credentials(self):
        with patch.dict(
            "os.environ", {"GH_TOKEN": "management-secret", "PATH": "/ambient-shell-only"}
        ):
            data = launch_agent(self.root / "local.toml")
        self.assertNotIn(b"management-secret", data)
        settings = plistlib.loads(data)
        self.assertEqual(
            settings["ProgramArguments"][-3:],
            ["--config", str((self.root / "local.toml").resolve()), "serve"],
        )
        self.assertEqual(
            settings["EnvironmentVariables"],
            {
                "PATH": (
                    "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
                    ":/run/current-system/sw/bin"
                )
            },
        )
        self.assertEqual(settings["ProcessType"], "Standard")
        self.assertEqual(
            settings["StandardOutPath"], str(Path.home() / "Library/Logs/vm-runner/controller.log")
        )

    def test_deregister_refuses_a_changed_runner_identity(self):
        github = fake_github(self)
        github.request = Mock(return_value={"id": 7, "name": "someone-else"})
        with self.assertRaisesRegex(RuntimeError, "identity changed"):
            github.remove("test/repo", "owned", 7)
        self.assertEqual(github.request.call_count, 1)

    def test_recovery_never_cancels_a_new_attempt_or_another_runner(self):
        receipt = {"repository": "test/repo", "runID": 1, "attempt": 1, "jobID": 2, "runnerID": 3}
        github = fake_github(self)
        github.request = Mock(
            side_effect=[
                {"status": "in_progress", "runner_id": 3},
                {"status": "in_progress", "run_attempt": 2},
            ]
        )
        cancel_owned_job(github, receipt)
        self.assertEqual(github.request.call_count, 2)
        github.request = Mock(return_value={"status": "in_progress", "runner_id": 4})
        with self.assertRaisesRegex(RuntimeError, "another runner"):
            cancel_owned_job(github, receipt)
        self.assertEqual(github.request.call_count, 1)

    def test_cancellation_rechecks_runner_during_graceful_and_forced_waits(self):
        receipt = {"repository": "test/repo", "runID": 1, "attempt": 1, "jobID": 2, "runnerID": 3}
        owned = {"status": "in_progress", "runner_id": 3}
        run = {"status": "in_progress", "run_attempt": 1}
        foreign = {"status": "in_progress", "runner_id": 4}
        for stage in ("graceful", "graceful-live", "before-force", "forced"):
            with self.subTest(stage=stage):
                job_reads = 0

                def reply(endpoint, *args, **options):
                    nonlocal job_reads
                    if endpoint.endswith("/jobs/2"):
                        job_reads += 1
                        threshold = {"before-force": 7, "forced": 8}.get(stage, 2)
                        return foreign if job_reads >= threshold else owned
                    if endpoint.endswith("/runs/1"):
                        return run
                    return None

                github = Mock()
                github.request.side_effect = reply
                with (
                    patch("vm_runner.controller.time.sleep"),
                    self.assertRaisesRegex(RuntimeError, "another runner"),
                ):
                    cancel_owned_job(github, receipt, guest_stopped=stage != "graceful-live")
                mutations = [
                    call.args[0]
                    for call in github.request.call_args_list
                    if len(call.args) > 1 and call.args[1] == "POST"
                ]
                expected = ["repos/test/repo/actions/runs/1/cancel"]
                if stage == "forced":
                    expected.append("repos/test/repo/actions/runs/1/force-cancel")
                self.assertEqual(mutations, expected)

    def test_cancellation_does_not_force_a_job_that_finishes_during_run_refresh(self):
        receipt = {"repository": "test/repo", "runID": 1, "attempt": 1, "jobID": 2, "runnerID": 3}
        owned = {"status": "in_progress", "runner_id": 3}
        run = {"status": "in_progress", "run_attempt": 1}
        for finished in (None, {"status": "completed", "runner_id": 3}):
            with self.subTest(finished=finished):
                job_reads = 0

                def reply(endpoint, *args, **options):
                    nonlocal job_reads
                    if endpoint.endswith("/jobs/2"):
                        job_reads += 1
                        return finished if job_reads >= 7 else owned
                    if endpoint.endswith("/runs/1"):
                        return run
                    return None

                github = Mock()
                github.request.side_effect = reply
                with patch("vm_runner.controller.time.sleep"):
                    cancel_owned_job(github, receipt, guest_stopped=True)
                mutations = [
                    call.args for call in github.request.call_args_list if len(call.args) > 1
                ]
                self.assertEqual(mutations, [("repos/test/repo/actions/runs/1/cancel", "POST")])

    def cancellation_conflict(self, action, current_run, current_job, *, status=409):
        receipt = {
            "repository": "test/repo",
            "runID": 1,
            "attempt": 1,
            "jobID": 2,
            "runnerID": 3,
            "registrationAttempted": True,
            "name": "owned",
            "outcome": "controller-lost",
        }
        result = subprocess.CompletedProcess(
            [], 1, "private response", f"HTTP {status} private token"
        )
        transport = fake_github(self)
        transport.request.return_value = result
        try:
            GitHub.request(transport, f"repos/test/repo/actions/runs/1/{action}", "POST")
        except RuntimeError as error:
            conflict = error
        job = {"status": "in_progress", "runner_id": 3, "run_id": 1, "run_attempt": 1}
        run = {"status": "in_progress", "run_attempt": 1}
        replies = [job, run]
        if action == "force-cancel":
            replies += [None] + [job] * 5 + [run, job]
        replies += [conflict, current_run, current_job]
        github = Mock()
        github.request.side_effect = replies
        return receipt, github, conflict

    def assert_cancellation_conflict_requests(self, github, action, *, refreshed=True):
        mutations = [call.args for call in github.request.call_args_list if len(call.args) > 1]
        expected = [("repos/test/repo/actions/runs/1/cancel", "POST")]
        if action == "force-cancel":
            expected.append(("repos/test/repo/actions/runs/1/force-cancel", "POST"))
        self.assertEqual(mutations, expected)
        if refreshed:
            self.assertEqual(
                [call.args[0] for call in github.request.call_args_list[-2:]],
                ["repos/test/repo/actions/runs/1", "repos/test/repo/actions/jobs/2"],
            )
            self.assertTrue(github.request.call_args.kwargs["missing_ok"])
        else:
            self.assertEqual(github.request.call_args.args, expected[-1])

    def test_settlement_cancel_conflict_accepts_only_terminal_or_new_attempt(self):
        for action in ("cancel", "force-cancel"):
            for observation in ("terminal-job", "terminal-run", "new-attempt"):
                with self.subTest(action=action, observation=observation):
                    run = {
                        "run_attempt": 2 if observation == "new-attempt" else 1,
                        "status": "completed" if observation == "terminal-run" else "in_progress",
                    }
                    job = {
                        "runner_id": 3,
                        "status": "completed" if observation == "terminal-job" else "in_progress",
                    }
                    receipt, github, _ = self.cancellation_conflict(action, run, job)
                    with patch("vm_runner.controller.time.sleep"):
                        cancel_owned_job(github, receipt, guest_stopped=action == "force-cancel")
                    self.assert_cancellation_conflict_requests(github, action)

    def test_settlement_cancel_conflict_nonterminal_rethrows_same_error(self):
        for action in ("cancel", "force-cancel"):
            for job in ({"status": "in_progress", "runner_id": 3}, None):
                with self.subTest(action=action, job=job):
                    receipt, github, conflict = self.cancellation_conflict(
                        action, {"status": "in_progress", "run_attempt": 1}, job
                    )
                    with (
                        patch("vm_runner.controller.time.sleep"),
                        self.assertRaises(RuntimeError) as raised,
                    ):
                        cancel_owned_job(github, receipt, guest_stopped=action == "force-cancel")
                    self.assertIs(raised.exception, conflict)
                    self.assert_cancellation_conflict_requests(github, action)

    def test_settlement_cancel_conflict_nonterminal_retains_cleanup_required(self):
        for action in ("cancel", "force-cancel"):
            with self.subTest(action=action):
                receipt, github, _ = self.cancellation_conflict(
                    action,
                    {"status": "in_progress", "run_attempt": 1},
                    {"status": "in_progress", "runner_id": 3},
                )
                vm, save = Mock(), Mock()
                if action == "cancel":
                    vm.cleanup.side_effect = RuntimeError("VM ownership changed")
                with (
                    patch("vm_runner.controller.time.sleep"),
                    self.assertRaisesRegex(RuntimeError, "Cleanup incomplete"),
                ):
                    finish(vm, receipt, save, github)
                self.assertEqual(receipt["state"], "cleanup-required")
                self.assertIn("HTTP 409", receipt["cancelError"])
                self.assertNotIn("private", receipt["cancelError"])
                vm.cleanup.assert_called_once()
                save.assert_called_once()
                self.assert_cancellation_conflict_requests(github, action)

    def test_settlement_cancel_conflict_retains_runner_and_attempt_boundaries(self):
        observations = [
            (
                {"status": "in_progress", "run_attempt": 1},
                {"status": "in_progress", "runner_id": 4},
                "another runner",
            ),
            (
                {"status": "completed", "run_attempt": 0},
                {"status": "completed", "runner_id": 3},
                "HTTP 409",
            ),
        ]
        for action in ("cancel", "force-cancel"):
            for run, job, message in observations:
                with self.subTest(action=action, run=run, job=job):
                    receipt, github, _ = self.cancellation_conflict(action, run, job)
                    with (
                        patch("vm_runner.controller.time.sleep"),
                        self.assertRaisesRegex(RuntimeError, message),
                    ):
                        cancel_owned_job(github, receipt, guest_stopped=action == "force-cancel")
                    self.assert_cancellation_conflict_requests(github, action)

    def test_settlement_other_cancel_errors_never_replay_or_observe_success(self):
        for action in ("cancel", "force-cancel"):
            for status in (403, 503):
                with self.subTest(action=action, status=status):
                    receipt, github, conflict = self.cancellation_conflict(
                        action,
                        {"status": "completed", "run_attempt": 1},
                        {"status": "completed"},
                        status=status,
                    )
                    with (
                        patch("vm_runner.controller.time.sleep"),
                        self.assertRaises(RuntimeError) as raised,
                    ):
                        cancel_owned_job(github, receipt, guest_stopped=action == "force-cancel")
                    self.assertIs(raised.exception, conflict)
                    self.assert_cancellation_conflict_requests(github, action, refreshed=False)

    def test_settlement_exit_zero_waits_beyond_cache_window_for_actual_failure(self):
        args, vm, process, github, events, clock = self.runner_fixture(guest=True)
        initial = iter([{"status": "queued"}, {"status": "queued"}])
        terminal = {
            "status": "completed",
            "runner_id": 3,
            "conclusion": "failure",
            "completed_at": "actual-completion",
        }

        def reply(*args, **options):
            stale = {
                "status": "in_progress",
                "runner_id": 3,
                "steps": [{"status": "completed", "conclusion": "failure"}],
            }
            return next(initial, terminal if clock[0] >= 65 else stale)

        github.request.side_effect = reply
        directory = run_job(*args)
        receipt = json.loads((directory / "receipt.json").read_text())
        self.assertEqual(clock[0], 65)
        self.assertEqual(receipt["outcome"], "failure")
        self.assertEqual(receipt["githubConclusion"], "failure")
        self.assertEqual(receipt["githubCompleted"], "actual-completion")
        self.assertEqual(receipt["state"], "finished")
        self.assertNotIn("error", receipt)
        self.assertEqual(events, ["logs", "vm-stop-restore", "unregister"])
        vm.launch_runner.assert_called_once()

    def test_settlement_immediate_terminal_failure_stays_fast(self):
        args, vm, process, github, events, clock = self.runner_fixture(guest=True)
        github.request.side_effect = [
            {"status": "queued"},
            {"status": "queued"},
            {"status": "completed", "runner_id": 3, "conclusion": "failure", "completed_at": "now"},
        ]
        directory = run_job(*args)
        receipt = json.loads((directory / "receipt.json").read_text())
        self.assertEqual(receipt["outcome"], "failure")
        self.assertEqual(clock[0], 0)
        process.poll.assert_not_called()
        self.assertEqual(events, ["logs", "vm-stop-restore", "unregister"])

    def test_settlement_remains_within_overall_job_deadline(self):
        args, vm, process, github, events, clock = self.runner_fixture(guest=True)
        vm.profile["job_timeout"] = 20
        initial = iter([{"status": "queued"}, {"status": "queued"}])
        github.request.side_effect = lambda *a, **k: next(
            initial, {"status": "in_progress", "runner_id": 3}
        )
        with self.assertRaisesRegex(TimeoutError, "controller deadline"):
            run_job(*args)
        receipt = json.loads(
            next(Path(self.config["host"]["state"]).glob("jobs/*/receipt.json")).read_text()
        )
        self.assertEqual(clock[0], 20)
        self.assertEqual(receipt["outcome"], "controller-failed")
        self.assertNotIn("githubConclusion", receipt)
        self.assertEqual(events, ["cancel", "logs", "vm-stop-restore", "cancel", "unregister"])

    def test_cancel_failure_remains_recoverable(self):
        receipt = {
            "registrationAttempted": True,
            "repository": "test/repo",
            "name": "owned",
            "runnerID": 3,
            "outcome": "controller-lost",
            "runID": 1,
            "attempt": 1,
            "jobID": 2,
        }
        with patch(
            "vm_runner.controller.cancel_owned_job", side_effect=RuntimeError("network unavailable")
        ):
            with self.assertRaisesRegex(RuntimeError, "Cleanup incomplete"):
                finish(Mock(), receipt, Mock(), Mock())
        self.assertEqual(receipt["state"], "cleanup-required")
        self.assertIn("network unavailable", receipt["cancelError"])

    def test_unprovisioned_repository_is_not_polled_or_registered(self):
        self.config["repositories"] = {"test/repo": {"enabled": False, "id": 7, "workflows": []}}
        github = fake_github(self)
        github.request = Mock()
        self.assertEqual(list(github.queued(self.config)), [])
        github.request.assert_not_called()

    def test_pending_workflow_with_a_queued_job_is_discovered(self):
        self.config["repositories"] = {
            "test/repo": {"enabled": True, "id": 7, "workflows": [".github/workflows/check.yml"]}
        }
        run = {
            "id": 123,
            "run_attempt": 1,
            "repository": {"id": 7},
            "head_repository": {"id": 7},
            "path": ".github/workflows/check.yml",
            "status": "pending",
            "head_branch": "main",
            "event": "push",
        }
        job = {"id": 456, "status": "queued"}

        def reply(endpoint):
            if endpoint == "repos/test/repo":
                return {
                    "id": 7,
                    "full_name": "test/repo",
                    "private": True,
                    "default_branch": "main",
                }
            if "/actions/runs?" in endpoint:
                runs = [run] if "status=pending&" in endpoint else []
                return {"workflow_runs": runs, "total_count": len(runs)}
            return {"jobs": [job], "total_count": 1}

        github = fake_github(self)
        github.request = Mock(side_effect=reply)
        self.assertEqual(list(github.queued(self.config)), [("test/repo", run, job)])

    def test_stalled_cancellation_only_forces_the_same_attempt_after_guest_cleanup(self):
        receipt = {"repository": "test/repo", "runID": 1, "attempt": 1, "jobID": 2, "runnerID": 3}
        github = fake_github(self)
        replies = (
            [
                {"status": "in_progress", "runner_id": 3},
                {"status": "in_progress", "run_attempt": 1},
                None,
            ]
            + [{"status": "in_progress"}] * 5
            + [
                {"status": "in_progress", "run_attempt": 1},
                {"status": "in_progress", "runner_id": 3},
                None,
                {"status": "completed"},
            ]
        )
        github.request = Mock(side_effect=replies)
        with patch("vm_runner.controller.time.sleep"):
            cancel_owned_job(github, receipt, guest_stopped=True)
        mutations = [
            call.args[0]
            for call in github.request.call_args_list
            if len(call.args) > 1 and call.args[1] == "POST"
        ]
        self.assertEqual(
            mutations,
            [
                "repos/test/repo/actions/runs/1/cancel",
                "repos/test/repo/actions/runs/1/force-cancel",
            ],
        )

    def test_busy_runner_deregistration_waits_for_the_terminal_server_state(self):
        github = fake_github(self)
        github.request = Mock(
            side_effect=[
                {"id": 3, "name": "owned", "busy": True},
                {"id": 3, "name": "owned", "busy": False},
                None,
            ]
        )
        github.remove("test/repo", "owned", 3)
        self.assertEqual(
            github.request.call_args.args[:2], ("repos/test/repo/actions/runners/3", "DELETE")
        )

    def test_transient_reads_retry_but_registration_never_duplicates_a_mutation(self):
        unavailable = subprocess.CompletedProcess([], 1, "sensitive", "HTTP 503 sensitive")
        healthy = subprocess.CompletedProcess([], 0, '{"status":"in_progress"}', "")
        github = fake_github(self)
        github.request.side_effect = [unavailable, healthy]
        self.assertEqual(
            GitHub.request(github, "repos/test/repo/actions/jobs/1")["status"], "in_progress"
        )
        self.assertEqual(github.request.call_count, 2)
        github.request = Mock(return_value=unavailable)
        with self.assertRaisesRegex(RuntimeError, "HTTP 503"):
            github.jit("test/repo", "owned", ["self-hosted"])
        self.assertEqual(github.request.call_count, 1)

    def test_artifact_failure_preserves_the_terminal_github_conclusion_and_cleans_up(self):
        args, vm, _, github, _, _ = self.runner_fixture(guest=True)
        self.config["repositories"][args[1]]["collect_artifacts"] = True
        executable = self.root / "vm-runner-source-pack.exe"
        pin = windows_source_helper_fixture(executable)
        self.config["host"].update(pin)
        vm.collect_artifacts.side_effect = RuntimeError("artifact failed")
        github.request.side_effect = [
            {"status": "queued"},
            {"status": "queued"},
            {"status": "completed", "runner_id": 3, "conclusion": "success", "completed_at": "now"},
        ]

        def register(*_):
            vm.install_windows_helper.assert_called_once()
            destination, helper = vm.install_windows_helper.call_args.args
            self.assertIs(destination, vm.install_runner.return_value)
            self.assertEqual(helper.program, executable.read_bytes())
            self.assertEqual(helper.sha256, pin["windows_source_helper_sha256"])
            return github.jit.return_value

        github.jit.side_effect = register
        with self.assertRaisesRegex(RuntimeError, "artifact failed"):
            run_job(*args)
        receipt = json.loads(
            next(Path(self.config["host"]["state"]).glob("jobs/*/receipt.json")).read_text()
        )
        self.assertEqual(receipt["githubConclusion"], "success")
        self.assertEqual(receipt["outcome"], "controller-failed")
        self.assertEqual(receipt["state"], "finished")
        self.assertNotIn("sourceHelperSHA256", receipt)
        vm.install_sources.assert_not_called()
        vm.cleanup.assert_called_once()

    def test_windows_artifact_helper_failure_prevents_runner_registration(self):
        args, vm, _, github, _, _ = self.runner_fixture(guest=True)
        self.config["repositories"][args[1]]["collect_artifacts"] = True
        self.config["host"].update(
            windows_source_helper_fixture(self.root / "vm-runner-source-pack.exe")
        )
        github.request.return_value = {"status": "queued"}
        github.jit.side_effect = AssertionError(
            "runner registered before the artifact helper handshake"
        )
        vm.install_windows_helper.side_effect = RuntimeError("artifact helper handshake failed")

        with self.assertRaisesRegex(RuntimeError, "artifact helper handshake failed"):
            run_job(*args)

        receipt = json.loads(
            next(Path(self.config["host"]["state"]).glob("jobs/*/receipt.json")).read_text()
        )
        self.assertNotIn("registrationAttempted", receipt)
        vm.install_runner.assert_called_once()
        vm.install_windows_helper.assert_called_once()
        github.jit.assert_not_called()
        vm.launch_runner.assert_not_called()
        vm.cleanup.assert_called_once()

    def runner_fixture(self, *, guest=False):
        repository = "example/desktop-app"
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40, "path": "workflow.yml"}
        job = {"id": 2, "labels": []}
        vm = Mock(profile={"job_timeout": 120}, runner_platform="windows" if guest else "macos")
        vm.info.return_value = {}
        events = []
        vm.cleanup.side_effect = lambda: events.append("vm-stop-restore")
        if guest:
            self.config["host"].update(
                windows_source_helper_fixture(self.root / "vm-runner-source-pack.exe")
            )
            process = WindowsRunner(vm, {}, Mock())
            process.poll = Mock(return_value=0)
            process.wait = Mock(return_value=0)
            process.collect_logs = Mock(side_effect=lambda: events.append("logs"))
            process.returncode = 0
        else:
            process = Mock(pid=123, returncode=0, poll=Mock(return_value=0))
        vm.launch_runner.return_value = process
        github = Mock()
        github.jit.return_value = {"runner": {"id": 3}, "encoded_jit_config": "one-job-secret"}
        github.remove.side_effect = lambda *args: events.append("unregister")
        clock = [0]

        def sleep(seconds):
            clock[0] += seconds

        patches = [
            patch("vm_runner.controller.virtual_machine", return_value=vm),
            patch(
                "vm_runner.controller.prepare_sources",
                return_value=nullcontext((None, {"manifest": []}, None)),
            ),
            patch("vm_runner.controller.archive", side_effect=self.runner_archive_fixture),
            patch("vm_runner.controller.process_identity", return_value="host-identity"),
            patch("vm_runner.controller.time.monotonic", side_effect=lambda: clock[0]),
            patch("vm_runner.controller.time.sleep", side_effect=sleep),
            patch(
                "vm_runner.controller.cancel_owned_job",
                side_effect=lambda *a, **k: events.append("cancel"),
            ),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        args = (self.config, repository, run, job, "windows-11" if guest else "macos-26", github)
        return args, vm, process, github, events, clock

    def test_runner_archive_modified_during_boot_is_closed_and_not_installed(self):
        args, vm, _, github, _, _ = self.runner_fixture(guest=True)
        github.request.return_value = {"status": "queued"}
        content = b"pinned runner archive"
        path = self.corrupt_runner_cache(content)
        path.write_bytes(content)
        streams = []

        @contextmanager
        def captured_archive(config, platform, **options):
            with archive(config, platform, **options) as observed:
                streams.append(observed[0])
                yield observed

        vm.start.side_effect = lambda: path.write_bytes(b"truncated")
        with (
            patch("vm_runner.controller.archive", side_effect=captured_archive),
            self.assertRaisesRegex(RuntimeError, "Verified runner archive changed"),
        ):
            run_job(*args)
        self.assertEqual(len(streams), 1)
        self.assertTrue(streams[0].closed)
        vm.install_runner.assert_not_called()
        vm.cleanup.assert_called_once()
        github.jit.assert_not_called()

    def test_candidate_assigned_during_vm_setup_does_not_register_or_cancel(self):
        args, vm, _, github, events, _ = self.runner_fixture()
        github.request.side_effect = [
            {"status": "queued", "runner_id": None},
            {"status": "queued", "runner_id": 78},
        ]
        directory = run_job(*args)
        receipt = json.loads((directory / "receipt.json").read_text())
        self.assertEqual(receipt["outcome"], "no-longer-queued")
        self.assertEqual(receipt["queueRejection"], "runner_already_assigned")
        self.assertNotIn("registrationAttempted", receipt)
        github.jit.assert_not_called()
        vm.launch_runner.assert_not_called()
        self.assertEqual(events, ["vm-stop-restore"])

    def test_macos_exit_zero_waits_for_terminal_github_propagation(self):
        args, vm, process, github, events, clock = self.runner_fixture()
        github.request.side_effect = [
            {"status": "queued"},
            {"status": "queued"},
            {"status": "in_progress", "runner_id": 3},
            {"status": "completed", "runner_id": 3, "conclusion": "success", "completed_at": "now"},
        ]
        directory = run_job(*args)
        receipt = json.loads((directory / "receipt.json").read_text())
        self.assertEqual(receipt["outcome"], "success")
        self.assertEqual(receipt["githubConclusion"], "success")
        self.assertEqual(clock[0], 5)
        self.assertEqual(events, ["vm-stop-restore", "unregister"])
        vm.launch_runner.assert_called_once()

    def test_exit_zero_with_nonterminal_github_fails_after_bounded_settlement(self):
        args, vm, process, github, events, clock = self.runner_fixture()
        replies = iter([{"status": "queued"}, {"status": "queued"}])
        github.request.side_effect = lambda *a, **k: next(
            replies, {"status": "in_progress", "runner_id": 3}
        )
        with self.assertRaisesRegex(RuntimeError, "before a terminal GitHub result \\(0\\)"):
            run_job(*args)
        receipt = json.loads(
            next(Path(self.config["host"]["state"]).glob("jobs/*/receipt.json")).read_text()
        )
        self.assertEqual(clock[0], 90)
        self.assertEqual(receipt["outcome"], "controller-failed")
        self.assertNotIn("githubConclusion", receipt)
        self.assertEqual(events, ["cancel", "vm-stop-restore", "cancel", "unregister"])
        vm.launch_runner.assert_called_once()

    def test_guest_handle_settles_to_github_failure_without_host_pid_or_post_restore_reads(self):
        args, vm, process, github, events, clock = self.runner_fixture(guest=True)
        process.poll.return_value = process.returncode = 7
        github.request.side_effect = [
            {"status": "queued"},
            {"status": "queued"},
            {"status": "in_progress", "runner_id": 3},
            {"status": "completed", "runner_id": 3, "conclusion": "failure", "completed_at": "now"},
        ]
        directory = run_job(*args)
        receipt = json.loads((directory / "receipt.json").read_text())
        self.assertEqual(receipt["outcome"], "failure")
        self.assertNotIn("workerClient", receipt)
        self.assertEqual(events, ["logs", "vm-stop-restore", "unregister"])
        process.poll.assert_called_once_with(deadline=120)
        vm.install_windows_helper.assert_called_once()
        vm.launch_runner.assert_called_once()

    def test_guest_exit_timeout_refuses_artifacts_after_github_success(self):
        args, vm, process, github, events, clock = self.runner_fixture(guest=True)
        self.config["repositories"]["example/desktop-app"]["collect_artifacts"] = True
        self.config["host"].update(
            windows_source_helper_fixture(self.root / "vm-runner-source-pack.exe")
        )
        github.request.side_effect = [
            {"status": "queued"},
            {"status": "queued"},
            {"status": "completed", "runner_id": 3, "conclusion": "success", "completed_at": "now"},
        ]
        process.wait.side_effect = subprocess.TimeoutExpired("Windows guest runner", 30)
        with self.assertRaises(subprocess.TimeoutExpired):
            run_job(*args)
        receipt = json.loads(
            next(Path(self.config["host"]["state"]).glob("jobs/*/receipt.json")).read_text()
        )
        self.assertEqual(receipt["githubConclusion"], "success")
        self.assertEqual(receipt["outcome"], "controller-failed")
        vm.collect_artifacts.assert_not_called()
        vm.cleanup.assert_called_once()

    def test_guest_status_ownership_failure_restores_only_the_owned_vm(self):
        args, vm, process, github, events, clock = self.runner_fixture(guest=True)
        replies = iter([{"status": "queued"}, {"status": "queued"}])
        github.request.side_effect = lambda *a, **k: next(
            replies, {"status": "in_progress", "runner_id": 3}
        )
        process.poll.side_effect = RuntimeError("guest owner changed")
        with self.assertRaisesRegex(RuntimeError, "guest owner changed"):
            run_job(*args)
        self.assertEqual(events, ["cancel", "logs", "vm-stop-restore", "cancel", "unregister"])
        vm.verify.assert_called_once()
        vm.launch_runner.assert_called_once()

    def test_guest_cancellation_and_log_failure_cannot_bypass_vm_cleanup(self):
        args, vm, process, github, events, clock = self.runner_fixture(guest=True)
        github.request.side_effect = [
            {"status": "queued"},
            {"status": "queued"},
            InterruptedError("stop fixture"),
        ]
        process.collect_logs.side_effect = RuntimeError("read disconnected")
        with self.assertRaisesRegex(InterruptedError, "stop fixture"):
            run_job(*args)
        receipt = json.loads(
            next(Path(self.config["host"]["state"]).glob("jobs/*/receipt.json")).read_text()
        )
        self.assertEqual(receipt["outcome"], "controller-failed")
        self.assertIn("guestRunnerLogError", receipt)
        self.assertEqual(events, ["cancel", "vm-stop-restore", "cancel", "unregister"])
        process.poll.assert_not_called()
        self.assertNotIn("workerClient", receipt)

    def test_ambiguous_guest_launch_retains_available_logs_then_restores_before_unregistering(self):
        args, vm, process, github, events, clock = self.runner_fixture(guest=True)
        vm.process = process
        vm.launch_runner.side_effect = RuntimeError("launch remains ambiguous")
        github.request.side_effect = [{"status": "queued"}, {"status": "queued"}]
        with self.assertRaisesRegex(RuntimeError, "launch remains ambiguous"):
            run_job(*args)
        self.assertEqual(events, ["cancel", "logs", "vm-stop-restore", "cancel", "unregister"])
        vm.launch_runner.assert_called_once()
        process.poll.assert_not_called()

    def test_source_transfer_failure_restores_vm_before_any_jit_or_native_runner(self):
        args, vm, process, github, events, clock = self.runner_fixture()
        archive = self.root / "sources.zip"
        archive.write_bytes(b"source archive fixture")
        github.request.return_value = {"status": "queued"}
        vm.install_sources.side_effect = RuntimeError("source setup remains incomplete")
        source_receipt = {
            "manifest": [],
            "bytes": archive.stat().st_size,
            "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        }
        snapshot = Mock(helper_sha256="f" * 64)
        source = Mock()

        def bind(path, receipt, *, os_major, captured, protocol_cache):
            vm.create.assert_not_called()
            self.assertEqual((path, receipt, os_major), (archive, source_receipt, 26))
            self.assertIs(captured, source)
            return nullcontext(snapshot)

        vm.create.side_effect = lambda: archive.write_bytes(b"retained archive replaced")
        prepared_source = nullcontext((archive, source_receipt, source))
        with (
            patch("vm_runner.controller.prepare_sources", return_value=prepared_source),
            patch("vm_runner.controller.prepare_tart_source_install", side_effect=bind),
        ):
            with self.assertRaisesRegex(RuntimeError, "source setup remains incomplete"):
                run_job(*args)
        github.jit.assert_not_called()
        github.remove.assert_not_called()
        vm.launch_runner.assert_not_called()
        vm.install_sources.assert_called_once()
        self.assertEqual(vm.install_sources.call_args.args[2], source_receipt["sha256"])
        self.assertIs(vm.install_sources.call_args.kwargs["verified_archive"], snapshot)
        self.assertEqual(events, ["vm-stop-restore", "cancel"])
        receipt = json.loads(
            next(Path(self.config["host"]["state"]).glob("jobs/*/receipt.json")).read_text()
        )
        self.assertEqual(receipt["outcome"], "controller-failed")
        self.assertEqual(receipt["state"], "finished")
        self.assertNotIn("registrationAttempted", receipt)
        self.assertEqual(receipt["sourceHelperSHA256"], snapshot.helper_sha256)

    def test_hosted_tart_sources_and_artifacts_share_one_protocol_probe(self):
        args, vm, _, github, _, _ = self.runner_fixture()
        self.config["host"]["gh"] = "/usr/bin/false"
        self.config["repositories"][args[1]].update(
            source_manifest="ci/sources.json",
            sources={"example/source": {"id": 7}},
            collect_artifacts=True,
        )
        pins = b'{"https://github.com/example/source.git":"' + b"a" * 40 + b'"}'
        github.request.side_effect = [
            {"status": "queued"},
            {"encoding": "base64", "size": len(pins), "content": base64.b64encode(pins).decode()},
            {"status": "queued"},
            {"status": "completed", "runner_id": 3, "conclusion": "success", "completed_at": "now"},
        ]

        @contextmanager
        def stream_artifacts(*command, **options):
            with tempfile.TemporaryFile() as stream:
                with tarfile.open(fileobj=stream, mode="w") as archive:
                    archive.addfile(tarfile.TarInfo("artifacts/result.txt"))
                stream.seek(0)
                yield Mock(stdout=stream), lambda: 5

        vm.install_runner.return_value = "/tmp/hosted-tart-fixture"
        vm.execute_stream.side_effect = stream_artifacts
        vm.collect_artifacts.side_effect = lambda *a, **kw: Tart.collect_artifacts(vm, *a, **kw)
        with (
            patch("vm_runner.controller.prepare_sources", wraps=prepared),
            patch("vm_runner.sources._source_zip", hosted_source_zip),
            allow_non_macos_tart_helper(),
            patch("subprocess.run", wraps=subprocess.run) as run,
        ):
            directory = run_job(*args)

        self.assertEqual(
            [
                call.args[0][1]
                for call in run.call_args_list
                if call.args[0][1] != "--state-journal-v1"
            ],
            [
                "--tart-extractor-protocol",
                "--tart-host-v1",
                "--github-policy-v1",
                "--validate-source-manifest-v1",
                "--capture-file-v1",
                "--tart-host-v1",
                "--runner-archive-v1",
                "--github-policy-v1",
                "--archive-tart-artifacts-v2",
                "--publish-tart-collection-v1",
            ],
        )
        receipt = json.loads((directory / "receipt.json").read_text())
        self.assertEqual(receipt["outcome"], "success")
        self.assertEqual(
            receipt["sourceHelperSHA256"],
            vm.install_sources.call_args.kwargs["verified_archive"].helper_sha256,
        )
        self.assertTrue((directory / "artifacts.zip").is_file())

    def test_windows_upload_and_receipt_reuse_the_prepared_source_snapshot(self):
        args, vm, _, github, _, _ = self.runner_fixture(guest=True)
        self.config["host"]["gh"] = "/usr/bin/false"
        repository = args[1]
        self.config["repositories"][repository].update(
            source_manifest="ci/sources.json", sources={"example/source": {"id": 7}}
        )
        executable = self.root / "vm-runner-source-pack.exe"
        self.config["host"].update(windows_source_helper_fixture(executable))
        expected_helper = executable.read_bytes()
        pins = (
            b'{"https://github.com/example/source.git":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
        )
        github.request.side_effect = [
            {"status": "queued"},
            {"encoding": "base64", "size": len(pins), "content": base64.b64encode(pins).decode()},
            {"status": "completed"},
        ]
        original = None
        uploaded = None

        def replace_retained_archive():
            nonlocal original
            archive = next(Path(self.config["host"]["state"]).glob("jobs/*/sources.zip"))
            original = archive.read_bytes()
            archive.write_bytes(b"changed retained archive")
            executable.write_bytes(b"changed retained helper")

        def install(destination, archive, digest, log, *, source_helper, verified_archive):
            nonlocal uploaded
            vm.install_windows_helper.assert_called_once_with(destination, source_helper)
            self.assertEqual(source_helper.program, expected_helper)
            self.assertEqual(source_helper.sha256, hashlib.sha256(expected_helper).hexdigest())
            uploaded = verified_archive.stream
            size, checksum = verified_archive.size, verified_archive.sha256
            self.assertEqual(digest, hashlib.sha256(original).hexdigest())
            self.assertEqual((checksum, size), (digest, len(original)))
            self.assertEqual(uploaded.read(), original)
            self.assertEqual(archive.read_bytes(), b"changed retained archive")

        vm.create.side_effect = replace_retained_archive
        vm.install_sources.side_effect = install
        with (
            patch("vm_runner.controller.prepare_sources", wraps=prepared),
            patch("vm_runner.sources._source_zip", hosted_source_zip),
        ):
            directory = run_job(*args)
        vm.install_sources.assert_called_once()
        self.assertTrue(uploaded.closed)
        receipt = json.loads((directory / "receipt.json").read_text())
        self.assertEqual(receipt["sourceArchiveSHA256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(receipt["sourceHelperSHA256"], hashlib.sha256(expected_helper).hexdigest())
        self.assertEqual(receipt["gitSources"][0]["repository"], "example/source")
        self.assertEqual(receipt["gitSources"][0]["pack"], "0.pack")
        github.jit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
