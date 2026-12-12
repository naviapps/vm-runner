import base64
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vm_runner import utm_console_guest
from vm_runner.utm_transport import INPUT_CHUNK, READ_SIZE, UTMTransport


def describe(value):
    return {"bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()}


class Guest(UTMTransport):
    profile = {"tools_root": r"C:\tools"}

    def __init__(self, stdout=b"out", stderr=b"error", exit_code=0):
        self.outputs = {"stdout": stdout, "stderr": stderr}
        self.result = {"exitCode": exit_code, **{k: describe(v) for k, v in self.outputs.items()}}
        self.requests = []
        self.input_content = bytearray()

    def verify(self, *, timeout):
        assert timeout > 0

    def _bridge(self, action, *arguments, deadline, data=None):
        self.requests.append((action, *arguments))
        if action == "append":
            self.input_content.extend(data)
        if action == "result":
            return json.dumps(self.result).encode()
        if action == "read":
            name, offset, count = arguments[2:]
            return self.outputs[name][offset : offset + count]
        return b""


class TransportTests(unittest.TestCase):
    def test_directory_setup_validates_directory_info_and_reports_safe_failure(self):
        guest = Guest()
        failure = subprocess.CalledProcessError(255, "private guest argv", stderr=b"guest detail")
        with (
            patch.object(
                guest, "_system_powershell", side_effect=[b"WINDOWS\\developer", failure]
            ) as powershell,
            self.assertRaisesRegex(
                RuntimeError, "UTM guest bridge directory setup failed"
            ) as error,
        ):
            guest.prepare_guest()
        setup = powershell.call_args.args[0]
        self.assertIn("$item -is [IO.DirectoryInfo]", setup)
        self.assertIn("[IO.FileAttributes]::ReparsePoint", setup)
        self.assertNotIn("$item.PSIsContainer", setup)
        self.assertTrue(error.exception.__suppress_context__)

    def test_calls_use_the_uuid_spelling_expected_by_utmctl(self):
        guest = UTMTransport()
        guest.vm_id = "255546ff-932a-4ae3-9668-e12df5594d2e"
        guest.profile = {"tools_root": r"C:\tools"}
        with patch.object(guest, "_qga") as qga:
            guest._system_powershell("exit 0", deadline=30)
            guest._bridge("health", deadline=30)
            guest._push(r"C:\tools\example", b"", 30)
            guest._bridge("append", deadline=30, data=b"private binary")
        commands = [call.args for call in qga.call_args_list]
        self.assertEqual([command[1] for command in commands[:2]], [guest.vm_id.upper()] * 2)
        self.assertEqual(commands[2][2], guest.vm_id.upper())
        self.assertEqual(commands[3][:4], ("exec", guest.vm_id.upper(), "--input", "--cmd"))
        self.assertEqual(qga.call_args.kwargs["data"], b"private binary")
        self.assertNotIn(b"private binary", commands[3])

    def test_frames_binary_input_and_reads_bounded_verified_output(self):
        data = bytes(range(256)) * (READ_SIZE // 256 + 1)
        guest = Guest(stdout=data)
        result = guest.powershell("Write-Output 'é'", input=b"\0\xff", capture_output=True)
        source, payload = guest.input_content.split(b"\n", 1)
        self.assertEqual(base64.b64decode(source), "Write-Output 'é'".encode())
        self.assertEqual(payload, b"\0\xff")
        _, mode, tag = guest.requests[0]
        self.assertEqual(mode, "interactive")
        frame = bytes(guest.input_content)
        self.assertEqual(
            guest.requests[1], ("append", mode, tag, 0, len(frame), describe(frame)["sha256"])
        )
        reads = [item for item in guest.requests if item[0] == "read" and item[3] == "stdout"]
        self.assertEqual([item[-1] for item in reads], [READ_SIZE, 256])
        self.assertEqual(result.stdout, data)
        self.assertEqual(guest.requests[-1], ("remove", mode, tag))

    def test_large_upload_uses_bounded_chunks_before_publishing_complete_digest(self):
        guest = Guest()
        data = b"u" * (INPUT_CHUNK + 10)
        guest.powershell("true", input=data, capture_output=True)
        _, mode, tag = guest.requests[0]
        frame = bytes(guest.input_content)
        self.assertEqual(frame, b"dHJ1ZQ==\n" + data)
        self.assertEqual(
            guest.requests[1:4],
            [
                ("append", mode, tag, 0, INPUT_CHUNK, describe(frame[:INPUT_CHUNK])["sha256"]),
                (
                    "append",
                    mode,
                    tag,
                    INPUT_CHUNK,
                    len(frame) - INPUT_CHUNK,
                    describe(frame[INPUT_CHUNK:])["sha256"],
                ),
                ("publish", mode, tag, len(frame), describe(frame)["sha256"]),
            ],
        )

    def test_system_request_reports_process_exit_and_requested_streams(self):
        guest = Guest(exit_code=756)
        stderr = io.BytesIO()
        with self.assertRaises(subprocess.CalledProcessError) as error:
            guest.powershell("exit 756", user=False, stdout=subprocess.DEVNULL, stderr=stderr)
        self.assertEqual(error.exception.returncode, 756)
        self.assertEqual(stderr.getvalue(), b"error")
        self.assertIn("run-system", [item[0] for item in guest.requests])
        self.assertNotIn("stdout", [item[3] for item in guest.requests if item[0] == "read"])

    def test_does_not_accept_different_output_with_same_size(self):
        guest = Guest()
        guest.result["stdout"] = describe(b"old")
        with self.assertRaisesRegex(RuntimeError, "checksum changed"):
            guest.powershell("true", capture_output=True)
        self.assertNotIn("remove", [item[0] for item in guest.requests])


class GuestTests(unittest.TestCase):
    def test_append_writes_exact_bytes_only_at_the_expected_offset(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            first, second = b"one\x00", b"\xfftwo"
            first_digest = describe(first)["sha256"]
            second_digest = describe(second)["sha256"]
            utm_console_guest.append(path, 0, len(first), first_digest, io.BytesIO(first))
            with self.assertRaises(FileExistsError):
                utm_console_guest.append(path, 0, len(first), first_digest, io.BytesIO(first))
            with self.assertRaisesRegex(ValueError, "offset differs"):
                utm_console_guest.append(path, 1, len(second), second_digest, io.BytesIO(second))
            utm_console_guest.append(
                path, len(first), len(second), second_digest, io.BytesIO(second)
            )
            self.assertEqual((path / "stdin").read_bytes(), first + second)
            (path / "ready.json").touch()
            with self.assertRaisesRegex(FileExistsError, "already published"):
                utm_console_guest.append(
                    path, len(first + second), len(second), second_digest, io.BytesIO(second)
                )

    def test_append_rejects_oversized_corrupt_and_nonordinary_inputs(self):
        input_data = b"data"
        digest = describe(input_data)["sha256"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with self.assertRaisesRegex(ValueError, "write bounds"):
                utm_console_guest.append(
                    path, utm_console_guest.MAX_INPUT - 1, 4, digest, io.BytesIO(input_data)
                )
            with self.assertRaisesRegex(ValueError, "size or digest"):
                utm_console_guest.append(path, 0, 4, digest, io.BytesIO(input_data + b"x"))
            with self.assertRaisesRegex(ValueError, "size or digest"):
                utm_console_guest.append(path, 0, 4, digest, io.BytesIO(b"else"))
            (path / "stdin").mkdir()
            with self.assertRaisesRegex(OSError, "path is not ordinary"):
                utm_console_guest.append(path, 1, 4, digest, io.BytesIO(input_data))

    def test_worker_consumes_request_before_launch_and_never_replays(self):
        with tempfile.TemporaryDirectory() as directory:
            request = Path(directory)
            frame = b"frame\nwith\0bytes"
            (request / "stdin").write_bytes(frame)
            (request / "ready.json").write_text(json.dumps(describe(frame)), encoding="ascii")

            def execute(*args, input, stdout, stderr, **kwargs):
                self.assertFalse((request / "stdin").exists())
                self.assertEqual(input, frame)
                stdout.write(b"\xff")
                stderr.write(b"\xfe")
                return subprocess.CompletedProcess(args, 4)

            with (
                patch.object(utm_console_guest.subprocess, "run", side_effect=execute) as child,
                patch.object(utm_console_guest.subprocess, "CREATE_NO_WINDOW", 0, create=True),
            ):
                utm_console_guest.run(request, "loader")
                with self.assertRaises(FileExistsError):
                    utm_console_guest.run(request, "loader")
            self.assertEqual(child.call_count, 1)
            self.assertEqual(
                json.loads((request / "result.json").read_bytes()),
                {"exitCode": 4, "stdout": describe(b"\xff"), "stderr": describe(b"\xfe")},
            )

    def test_worker_rejects_a_changed_request_before_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            request = Path(directory)
            (request / "stdin").write_bytes(b"tampered")
            (request / "ready.json").write_text(json.dumps(describe(b"original")), encoding="ascii")
            with patch.object(utm_console_guest.subprocess, "run") as child:
                utm_console_guest.run(request, "loader")
            child.assert_not_called()
            self.assertFalse((request / "stdin").exists())
            self.assertEqual(json.loads((request / "result.json").read_bytes()), {"failed": True})
