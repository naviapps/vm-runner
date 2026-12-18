import hashlib
import io
import json
import os
import struct
import subprocess
import tarfile
import tempfile
import unittest
import warnings
import zipfile
import zlib
from pathlib import Path

from tests._receipt_fixture import receipt_binary
from vm_runner.workspace_source import _identity

LEASE = "00000000-0000-4000-8000-000000000001"
OTHER_COMMIT = "1" * 40
WORKSPACE = "2" * 40
DIGEST = "3" * 64


@unittest.skipUnless(os.name == "posix", "Receipt verifier requires POSIX no-follow reads")
class LocalReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = receipt_binary()

    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = self.directory / "lease.json"

    def write_receipt(self, **fields):
        record = {"schema": 1, "lease": LEASE, "state": "finished", "exitCode": 0, **fields}
        data = json.dumps(record).encode() + b"\n\n"
        self.path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def inspect(self, *args):
        return self.inspect_at(str(self.directory), *args)

    def run_receipt(self, *argv):
        return subprocess.run(
            [self.binary, *argv],
            cwd=self.directory,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def inspect_at(self, *argv):
        result = self.run_receipt(*argv)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def assert_rejected(self, message, *args):
        self.assert_rejected_at(message, str(self.directory), *args)

    def assert_rejected_at(self, message, *argv):
        result = self.run_receipt(*argv)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        self.assertEqual(result.stdout, "")

    def make_job(self, root):
        job = root / ("workspace-" + LEASE)
        job.mkdir(parents=True)
        self.write_receipt(name=job.name)
        (job / "lease.json").write_bytes(self.path.read_bytes())
        return job

    def retain_tar(self, members, *, tail=b""):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as archive:
            for name, data, kind in members:
                member = tarfile.TarInfo(name)
                member.type = kind
                if kind in (tarfile.REGTYPE, tarfile.XHDTYPE):
                    member.size = len(data)
                if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    member.linkname = "elsewhere"
                archive.addfile(member, io.BytesIO(data) if member.size else None)
        data = raw.getvalue() + tail
        descriptor = {
            "file": "guest-results.tar",
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        (self.directory / descriptor["file"]).write_bytes(data)
        self.write_receipt(backend="tart", artifactArchive=descriptor)
        return descriptor

    def retain_zip(self, members):
        path = self.directory / "artifacts.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in members:
                archive.writestr(name, data)
        data = path.read_bytes()
        descriptor = {
            "file": path.name,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        self.write_receipt(backend="parallels", artifactArchive=descriptor)
        return descriptor

    def test_collect_tart_retains_exact_bytes_and_extracts_with_private_modes(self):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
            member = tarfile.TarInfo("artifacts/build/run.sh")
            member.mode = 0o4777
            member.size = len(data := b"#!/bin/sh\n")
            archive.addfile(member, io.BytesIO(data))
        packed = raw.getvalue()
        retained = self.directory / "guest-results.tar"
        staging = self.directory / "pending"
        staging.mkdir(mode=0o700)
        result = subprocess.run(
            [
                self.binary,
                "--collect-tart-v3",
                staging,
                "artifacts",
                str(len(packed)),
            ],
            input=packed,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = {"bytes": len(packed), "sha256": hashlib.sha256(packed).hexdigest()}
        pending = staging / retained.name
        self.assertEqual(pending.read_bytes(), packed)
        self.assertFalse(retained.exists())
        self.assertFalse((self.directory / "artifacts").exists())
        self.assertEqual(
            json.loads(result.stdout),
            expected
            | {
                "stagedIdentity": list(_identity(pending.stat())),
                "directoryIdentity": list(_identity((staging / "artifacts").stat())),
                "stageIdentity": list(_identity(staging.stat())),
            },
        )
        published = subprocess.run(
            [self.binary, "--publish-tart-collection-v1", staging, "artifacts"],
            input=result.stdout,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(published.returncode, 0, published.stderr)
        self.assertEqual(json.loads(published.stdout), expected)
        self.assertEqual(retained.read_bytes(), packed)
        self.assertEqual(retained.stat().st_mode & 0o7777, 0o600)
        extracted = self.directory / member.name
        self.assertEqual(extracted.read_bytes(), data)
        self.assertEqual(extracted.stat().st_mode & 0o7777, 0o700)
        self.assertEqual(extracted.parent.stat().st_mode & 0o777, 0o700)

    def test_tart_member_verification_binds_multiple_existing_files_and_raw_tail(self):
        files = {"artifacts/summary.json": b"{}", "artifacts/logs/unit.log": b"passed"}
        entries = [(name, data, tarfile.REGTYPE) for name, data in files.items()]
        entries.append(("artifacts/logs", b"", tarfile.DIRTYPE))
        archive = self.retain_tar(entries, tail=b"covered after the TAR end marker")
        for name, data in files.items():
            path = self.directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        args = (
            "--verify-artifact-member",
            "artifacts/logs/unit.log",
            "--verify-artifact-member",
            "artifacts/summary.json",
        )
        summary = self.inspect("--verify-artifact-archive", *args)
        self.assertEqual(summary["artifactArchive"], archive)
        self.assertEqual(
            summary["artifactMembers"],
            [
                {
                    "file": name,
                    "bytes": len(files[name]),
                    "sha256": hashlib.sha256(files[name]).hexdigest(),
                }
                for name in ("artifacts/logs/unit.log", "artifacts/summary.json")
            ],
        )
        self.assertEqual(self.inspect(*args), summary)
        archive_path = self.directory / archive["file"]
        raw = archive_path.read_bytes()
        archive_path.write_bytes(raw[:-1] + b"!")
        self.assert_rejected("Retained artifact archive SHA-256 differs", *args)
        archive_path.write_bytes(raw)
        (self.directory / "artifacts/logs/unit.log").write_bytes(b"failed")
        self.assertEqual(self.inspect("--verify-artifact-archive")["artifactArchive"], archive)
        self.assert_rejected("Extracted artifact member SHA-256 differs", *args)

    def test_tart_member_verification_rejects_ambiguous_or_linked_archive_names(self):
        selected = ("artifacts/Report.txt", b"data", tarfile.REGTYPE)
        for other, message in (
            (selected, "unsafe or duplicate member"),
            (("artifacts/report.txt", b"data", tarfile.REGTYPE), "ambiguous member names"),
            (("artifacts/link", b"", tarfile.SYMTYPE), "ordinary non-sparse files or directories"),
            (("artifacts/link", b"", tarfile.LNKTYPE), "ordinary non-sparse files or directories"),
            (("./artifacts/other", b"data", tarfile.REGTYPE), "exact relative POSIX paths"),
            (("artifacts/Report.txt/child", b"data", tarfile.REGTYPE), "file as a parent"),
        ):
            with self.subTest(other=other):
                self.retain_tar([selected, other])
                self.assert_rejected(message, "--verify-artifact-member", selected[0])
        for directory, alias in (
            ("Café", "Cafe\u0301"),
            ("Straße", "STRASSE"),
            ("\U00016ea0", "\U00016ebb"),
        ):
            with self.subTest(directory=directory, alias=alias):
                self.retain_tar(
                    [
                        selected,
                        (f"artifacts/{directory}/one.txt", b"x", tarfile.REGTYPE),
                        (f"artifacts/{alias}/two.txt", b"y", tarfile.REGTYPE),
                    ]
                )
                self.assert_rejected(
                    "ambiguous member names", "--verify-artifact-member", selected[0]
                )
        self.retain_tar([("artifacts/Report.txt/child", b"data", tarfile.REGTYPE), selected])
        self.assert_rejected("file as a parent", "--verify-artifact-member", selected[0])
        self.retain_tar([("artifacts", b"data", tarfile.REGTYPE)])
        self.assert_rejected("root must be a directory", "--verify-artifact-member", selected[0])

        value = b" path=artifacts/Report.txt\n"
        record = str(len(value) + 2).encode() + value
        for override in (record, record * 2):
            with self.subTest(override=override):
                self.retain_tar([("pax", override, tarfile.XHDTYPE), selected])
                if override == record:
                    (self.directory / "artifacts").mkdir()
                    (self.directory / selected[0]).write_bytes(selected[1])
                    self.inspect("--verify-artifact-member", selected[0])
                else:
                    self.assert_rejected(
                        "duplicate or conflicting PAX metadata",
                        "--verify-artifact-member",
                        selected[0],
                    )

    def test_windows_members_bind_existing_file_bytes_to_the_retained_zip(self):
        files = {"summary.json": b"{}", "native/ARM64.txt": b"passed"}
        archive = self.retain_zip(files.items())
        for name, data in files.items():
            path = self.directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        args = (
            "--verify-artifact-member",
            "native/ARM64.txt",
            "--verify-artifact-member",
            "summary.json",
        )
        summary = self.inspect(*args)
        self.assertEqual(summary["artifactArchive"], archive)
        self.assertEqual(
            summary["artifactMembers"],
            [
                {
                    "file": name,
                    "bytes": len(files[name]),
                    "sha256": hashlib.sha256(files[name]).hexdigest(),
                }
                for name in ("native/ARM64.txt", "summary.json")
            ],
        )
        (self.directory / "native/ARM64.txt").write_bytes(b"failed")
        self.assert_rejected("Extracted artifact member SHA-256 differs", *args)
        (self.directory / "native/ARM64.txt").unlink()
        (self.directory / "native/ARM64.txt").symlink_to(self.directory / "summary.json")
        self.assert_rejected("Cannot read extracted artifact member", *args)

    def test_windows_members_share_the_expanded_byte_budget(self):
        chunk = b"0" * (1024 * 1024)
        entries = [("summary.json", b"{}")]
        entries.extend((f"native/chunk-{index}.txt", chunk) for index in range(64))
        descriptor = self.retain_zip(entries)
        self.assertEqual(self.inspect("--verify-artifact-archive")["artifactArchive"], descriptor)
        self.assert_rejected(
            "Expanded source archive exceeds size limit",
            "--verify-artifact-member",
            "summary.json",
        )

    def test_windows_members_reject_ambiguous_names_and_match_exact_spelling(self):
        selected = ("native/Report.txt", b"data")
        for other, message in (
            (selected, "Duplicate Windows"),
            (("Native/run.log", b"data"), "ambiguous Windows directory names"),
            (("native/./run.log", b"data"), "exact relative POSIX paths"),
        ):
            with self.subTest(other=other), warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                self.retain_zip([selected, other])
                self.assert_rejected(message, "--verify-artifact-member", selected[0])
        self.retain_zip([selected])
        self.assert_rejected(
            "missing from the retained ZIP", "--verify-artifact-member", "native/report.txt"
        )

        member = zipfile.ZipInfo(selected[0])
        alias = b"native/report.txt"
        payload = struct.pack("<BI", 1, zlib.crc32(selected[0].encode())) + alias
        member.extra = struct.pack("<HH", 0x7075, len(payload)) + payload
        self.retain_zip([(member, selected[1])])
        self.assert_rejected(
            "exact relative POSIX paths", "--verify-artifact-member", alias.decode()
        )

    def test_tart_member_verification_never_follows_extracted_directory_or_file_links(self):
        name = "artifacts/result.txt"
        self.retain_tar([(name, b"data", tarfile.REGTYPE)])
        unrelated = self.directory / "unrelated"
        unrelated.mkdir()
        (unrelated / "result.txt").write_bytes(b"data")
        extracted = self.directory / "artifacts"
        extracted.symlink_to(unrelated, target_is_directory=True)
        self.assert_rejected(
            "Cannot read extracted artifact member", "--verify-artifact-member", name
        )
        extracted.unlink()
        extracted.mkdir()
        (extracted / "result.txt").symlink_to(unrelated / "result.txt")
        self.assert_rejected(
            "Cannot read extracted artifact member", "--verify-artifact-member", name
        )
        self.assert_rejected(
            "exact relative POSIX paths", "--verify-artifact-member", "../result.txt"
        )
        self.assert_rejected(
            "Select distinct artifact files",
            "--verify-artifact-member",
            name,
            "--verify-artifact-member",
            name,
        )
        self.assert_rejected(
            "missing from the retained TAR", "--verify-artifact-member", "artifacts/missing"
        )

    def test_exact_receipt_file_matches_the_directory_form_and_refuses_links(self):
        self.write_receipt()
        expected = self.inspect()
        self.assertEqual(self.inspect_at(str(self.path)), expected)
        alias = self.directory / "alias"
        alias.symlink_to(self.directory, target_is_directory=True)
        self.assertEqual(self.inspect_at(str(alias)), expected)
        self.assert_rejected_at("ordinary local job directory", str(alias / "lease.json"))
        renamed = self.directory / "renamed.json"
        self.path.rename(renamed)
        self.assert_rejected_at("ordinary local lease receipt", str(renamed))
        self.path.symlink_to(renamed)
        self.assert_rejected_at("ordinary local lease receipt", str(self.path))

    def test_result_root_finds_a_single_direct_job_and_checks_its_identity(self):
        root = self.directory / "results"
        job = self.make_job(root)
        (root / "unrelated").mkdir()
        self.make_job(root / "unrelated")
        receipt = job / "lease.json"
        expected = self.inspect_at(str(receipt))
        self.assertEqual(self.inspect_at("--result-root", str(root)), expected)
        data = json.loads(receipt.read_bytes())
        for replacement in (
            {"name": "unrelated"},
            {"lease": "00000000-0000-4000-8000-000000000002"},
        ):
            with self.subTest(replacement=replacement):
                receipt.write_text(json.dumps(data | replacement))
                self.assert_rejected_at(
                    "Local job identity differs from its receipt", "--result-root", str(root)
                )

    def test_result_root_never_skips_an_incomplete_or_linked_job(self):
        root = self.directory / "results"
        root.mkdir()
        args = ("--result-root", str(root))
        self.assert_rejected_at("found 0", *args)
        job = self.make_job(root)
        pending = root / "vm-job-00000000-0000-4000-8000-000000000002"
        pending.mkdir()
        self.assert_rejected_at("found 2", *args)
        self.assertEqual(self.inspect_at(str(job / "lease.json"))["lease"], LEASE)
        (job / "lease.json").unlink()
        job.rmdir()
        self.assert_rejected_at("ordinary local lease receipt", *args)
        pending.rmdir()
        other = self.make_job(self.directory / "outside")
        (root / other.name).symlink_to(other, target_is_directory=True)
        self.assert_rejected_at("ordinary local job directory in the result root", *args)
        alias = self.directory / "result-alias"
        alias.symlink_to(root, target_is_directory=True)
        self.assert_rejected_at("ordinary result root", "--result-root", str(alias))

    def test_summary_hashes_receipt_bytes_without_interpreting_caller_context(self):
        context = {"sources": {"commits": {"app": "caller-owned"}}, "suite": ["legacy"]}
        digest = self.write_receipt(context=context)
        self.assertEqual(
            self.inspect("--require-success"),
            {
                "receipt": str(self.path),
                "receiptSHA256": digest,
                "lease": LEASE,
                "state": "finished",
                "exitCode": 0,
            },
        )
        self.assertEqual(json.loads(self.path.read_bytes())["context"], context)

    def test_direct_workspace_reports_its_own_commit_and_dirty_state(self):
        self.write_receipt(
            context={"kind": "direct-workspace"},
            workspace={
                "kind": "direct-workspace",
                "source": {
                    "commit": WORKSPACE,
                    "contentSha256": DIGEST,
                    "dirty": True,
                    "fingerprint": "4" * 64,
                },
            },
        )
        summary = self.inspect(
            "--expect-commit", WORKSPACE, "--expect-source-sha256", DIGEST, "--require-success"
        )
        self.assertEqual(
            summary["source"],
            {
                "kind": "direct-workspace",
                "commit": WORKSPACE,
                "contentSha256": DIGEST,
                "dirty": True,
            },
        )
        self.assert_rejected(f"found {WORKSPACE}", "--expect-commit", OTHER_COMMIT)
        self.assert_rejected(f"found contentSha256 {DIGEST}", "--expect-source-sha256", "4" * 64)

    def test_windows_source_digest_requires_a_completed_upload(self):
        archive = {"bytes": 848, "sha256": DIGEST, "complete": True}
        self.write_receipt(
            backend="parallels",
            sourceArchive=archive | {"transportRetries": [{"offset": 0, "attempt": 2}]},
        )
        args = ("--expect-source-sha256", DIGEST, "--require-success")
        self.assertEqual(self.inspect(*args)["sourceArchive"], archive)
        self.assert_rejected(
            f"found sourceArchive.sha256 {DIGEST}", "--expect-source-sha256", "4" * 64
        )
        self.write_receipt(backend="parallels", sourceArchive=archive | {"complete": False})
        self.assertFalse(self.inspect()["sourceArchive"]["complete"])
        self.assert_rejected("Windows source archive upload is incomplete", *args)
        self.write_receipt(
            backend="parallels",
            context={"payloadSHA256": DIGEST},
        )
        self.assert_rejected("found no source SHA-256", *args)
        self.write_receipt(backend="tart", sourceArchive=archive)
        self.assertNotIn("sourceArchive", self.inspect())
        self.assert_rejected("found no source SHA-256", *args)

    def test_windows_source_archive_has_a_bounded_valid_receipt(self):
        archive = {"bytes": 848, "sha256": DIGEST, "complete": True}
        for changes in (
            {"bytes": True},
            {"bytes": 0},
            {"bytes": 64 * 1024 * 1024 + 1},
            {"sha256": "xyz"},
            {"complete": 1},
        ):
            with self.subTest(changes=changes):
                self.write_receipt(backend="parallels", sourceArchive=archive | changes)
                self.assert_rejected("Invalid Windows source archive metadata")
        self.write_receipt(backend="parallels", sourceArchive=None)
        self.assert_rejected("Invalid Windows source archive metadata")

    def test_summarizes_published_windows_snapshot_identity(self):
        vm_id = "00000000-0000-4000-8000-000000000002"
        snapshot = "{00000000-0000-4000-8000-000000000003}"
        fields = {
            "backend": "parallels",
            "publishedBaseline": snapshot,
            "vmIdentity": {"id": vm_id},
        }
        for metadata in ({}, {"windowsProvisioning": {"buildTargets": "legacy"}}):
            self.write_receipt(**fields, **metadata)
            self.assertEqual(
                self.inspect("--require-success")["windowsBaseline"],
                {"vmID": vm_id, "snapshot": snapshot},
            )
        for invalid in (
            {"publishedBaseline": snapshot.strip("{}")},
            {"vmIdentity": {"id": "not-a-uuid"}},
            {"backend": "tart"},
        ):
            with self.subTest(invalid=invalid):
                self.write_receipt(**(fields | invalid))
                self.assert_rejected("Invalid local lease receipt")

    def test_failed_or_unfinished_runs_remain_readable_without_the_success_guard(self):
        for state, exit_code in (("finished", 1), ("collecting", 0), ("cleanup-required", 1)):
            with self.subTest(state=state):
                self.write_receipt(state=state, exitCode=exit_code)
                summary = self.inspect()
                self.assertEqual((summary["state"], summary["exitCode"]), (state, exit_code))
                self.assert_rejected(f"state {state} and exit {exit_code}", "--require-success")

    def test_diagnostics_distinguishes_operation_and_collection_failures_without_echoing_errors(
        self,
    ):
        phases = [
            {"name": "boot", "status": "completed", "seconds": 26.25},
            {"name": "operation", "status": "failed", "seconds": 7},
            {"name": "artifacts", "status": "failed", "seconds": 1},
            {"name": "cleanup-vm", "status": "completed", "seconds": 3},
        ]
        log = self.directory / "vm.log"
        log.write_text("fixture log contents")
        self.write_receipt(
            exitCode=1,
            error="legacy inline guest program " * 500,
            artifactError="private collector output",
            timings=[dict(phase, started=1.0) for phase in phases],
        )
        self.assertNotIn("diagnostics", self.inspect())
        summary = self.inspect("--diagnostics")
        self.assertEqual(
            summary["diagnostics"],
            {"phases": phases, "failureFields": ["error", "artifactError"], "vmLog": str(log)},
        )
        serialized = json.dumps(summary)
        for secret in (
            "legacy inline guest program",
            "private collector output",
            "fixture log contents",
        ):
            self.assertNotIn(secret, serialized)

    def test_diagnostics_uses_recorded_progress_and_omits_missing_or_linked_logs(self):
        phase = {"name": "artifacts", "status": "running"}
        self.write_receipt(state="collecting", timings=[phase])
        diagnostic = {"phases": [phase], "failureFields": [], "vmLog": None}
        self.assertEqual(self.inspect("--diagnostics")["diagnostics"], diagnostic)
        target = self.directory / "other.log"
        target.write_text("other diagnostics")
        (self.directory / "vm.log").symlink_to(target)
        self.assertEqual(self.inspect("--diagnostics")["diagnostics"], diagnostic)

    def test_diagnostics_shows_the_tart_source_upload_failure_stage(self):
        phases = [
            {"name": "source-directory", "status": "completed", "seconds": 0.5},
            {"name": "source-transfer", "status": "failed", "seconds": 120},
        ]
        self.write_receipt(exitCode=1, error="fixture", timings=phases)
        diagnostic = self.inspect("--diagnostics")["diagnostics"]
        self.assertEqual(diagnostic["phases"], phases)
        self.assertEqual(diagnostic["failureFields"], ["error"])

    def test_invalid_phase_details_fail_only_when_diagnostics_are_requested(self):
        for phase in (
            {"name": "operation", "status": "failed", "seconds": True},
            {"name": "operation", "status": "failed", "seconds": -1},
            {"name": "arbitrary recorded text", "status": "failed", "seconds": 1},
        ):
            with self.subTest(phase=phase):
                self.write_receipt(timings=[phase])
                self.assertNotIn("diagnostics", self.inspect())
                self.assert_rejected("Invalid local VM phase", "--diagnostics")

    def test_artifact_verification_is_opt_in_and_accepts_diagnostics_from_failed_jobs(self):
        data = b"retained fixture archive\n"
        for backend, name in (("tart", "guest-results.tar"), ("parallels", "artifacts.zip")):
            with self.subTest(backend=backend):
                archive = self.directory / name
                archive.write_bytes(data)
                artifact = {
                    "file": name,
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
                receipt = self.write_receipt(backend=backend, artifactArchive=artifact, exitCode=1)
                self.assertNotIn("artifactArchive", self.inspect())
                summary = self.inspect("--verify-artifact-archive")
                self.assertEqual(summary["artifactArchive"], artifact)
                self.assertEqual(summary["receiptSHA256"], receipt)
                self.assertEqual(summary["exitCode"], 1)
                self.assertEqual(archive.read_bytes(), data)
                if backend == "parallels":
                    self.assert_rejected(
                        "Invalid retained Windows artifact ZIP",
                        "--verify-artifact-member",
                        "artifacts/file",
                    )

    def test_artifact_verification_detects_wrong_bytes_without_affecting_default_summary(self):
        name = "guest-results.tar"
        archive = self.directory / name
        artifact = {"file": name, "bytes": 4, "sha256": hashlib.sha256(b"kept").hexdigest()}
        self.write_receipt(backend="tart", artifactArchive=artifact)
        archive.write_bytes(b"lost")
        self.assert_rejected("SHA-256 differs", "--verify-artifact-archive")
        archive.write_bytes(b"k")
        self.assert_rejected("size differs", "--verify-artifact-archive")
        archive.unlink()
        self.assertNotIn("artifactArchive", self.inspect())
        self.assert_rejected(name, "--verify-artifact-archive")
        self.write_receipt(backend="tart")
        self.assert_rejected(
            "No retained artifact archive is recorded", "--verify-artifact-archive"
        )

    def test_artifact_verification_refuses_paths_from_receipt_and_nonregular_files(self):
        name = "guest-results.tar"
        archive = self.directory / name
        target = self.directory / "other.tar"
        target.write_bytes(b"data")
        artifact = {"file": name, "bytes": 4, "sha256": hashlib.sha256(b"data").hexdigest()}
        for invalid in ({"file": "../other.tar"}, {"bytes": True}):
            with self.subTest(invalid=invalid):
                self.write_receipt(backend="tart", artifactArchive=artifact | invalid)
                self.assert_rejected(
                    "Invalid retained artifact archive metadata", "--verify-artifact-archive"
                )
        self.write_receipt(backend="tart", artifactArchive=artifact)
        archive.symlink_to(target)
        self.assert_rejected("ordinary retained artifact archive", "--verify-artifact-archive")
        archive.unlink()
        if hasattr(os, "mkfifo"):
            os.mkfifo(archive)
            self.assert_rejected("ordinary retained artifact archive", "--verify-artifact-archive")

    def test_source_expectation_refuses_receipts_without_a_known_commit(self):
        self.write_receipt(context={"sources": ["caller-owned source metadata"]})
        self.assertNotIn("source", self.inspect())
        self.assert_rejected("found no source commit", "--expect-commit", OTHER_COMMIT)
        self.assert_rejected("found no source SHA-256", "--expect-source-sha256", DIGEST)
        self.assert_rejected("requires a full lowercase SHA-256", "--expect-source-sha256", "bad")

    def test_invalid_records_are_not_reported_as_successful_evidence(self):
        self.path.write_text("{")
        self.assert_rejected("Invalid local lease receipt")
        self.write_receipt(timings=[{"seconds": float("inf")}])
        self.assert_rejected("Invalid local lease receipt")
        self.write_receipt(exitCode=False)
        self.assert_rejected("Invalid local lease receipt", "--require-success")
        self.write_receipt()
        original = self.path.read_text()
        self.path.write_text('{"state":"cleanup-required","exitCode":7,' + original[1:])
        self.assert_rejected("contains duplicate JSON fields", "--require-success")
