import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, call

from vm_runner.parallels import record_guest_probe_failure
from vm_runner.windows_runner_guest import RUNNER_PROCESS_FIELDS
from vm_runner.windows_utm import UTMWindowsRunner


class UTMRunnerTests(unittest.TestCase):
    def test_guest_probe_can_report_failed_apple_event_without_binary_guest_logs(self):
        diagnostics = {"exit255Count": 0}
        transport_failure = subprocess.CalledProcessError(1, "osascript", stderr="read failed")
        record_guest_probe_failure(diagnostics, transport_failure)
        self.assertEqual(diagnostics["failureStages"], {"unobserved": 1})

    def test_status_reads_use_the_system_session_and_keep_terminal_state(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "runner.log"
            with log.open("wb") as stream:
                machine = Mock(receipt={})
                record = {
                    "directory": r"C:\work\test-job",
                    "nonce": "fixture",
                    "sourceSHA256": "a" * 64,
                }
                runner = UTMWindowsRunner(machine, record, stream)
                processes = {
                    field: {"pid": index, "created": index}
                    for index, field in enumerate(RUNNER_PROCESS_FIELDS, start=1)
                }
                absent = dict(record, phase="absent")
                running = dict(record, phase="running", **processes)
                exited = dict(record, phase="exited", returncode=0, **processes)
                runner.request = Mock(side_effect=[absent, running, exited])
                runner.start_monitor()
                deadline = time.monotonic() + 5
                self.assertIsNone(runner.poll(deadline=deadline))
                self.assertEqual(runner.poll(deadline=deadline), 0)
                self.assertEqual(runner.poll(deadline=deadline), 0)
                self.assertEqual(
                    runner.request.call_args_list[1:],
                    [call("status", deadline=deadline, user=False)] * 2,
                )
                self.assertEqual(machine.receipt["guestRunnerState"], exited)
