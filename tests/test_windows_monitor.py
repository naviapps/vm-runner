import hashlib
import inspect
import io
import json
import subprocess
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from vm_runner import parallels
from vm_runner import windows_runner_guest as guest
from vm_runner.parallels import Parallels, WindowsRunner


class MonitorGuestTests(unittest.TestCase):
    def setUp(self):
        self.output = io.BytesIO()
        self.clock = 0
        self.status = self.enterContext(patch.object(guest, "status"))
        self.enterContext(patch.object(guest.sys, "stdout", SimpleNamespace(buffer=self.output)))
        clock = SimpleNamespace(monotonic=lambda: self.clock, sleep=self.advance)
        self.enterContext(patch.object(guest, "time", clock))

    def advance(self, seconds):
        self.clock += seconds

    def test_ready_heartbeats_and_terminal_record_reuse_status_for_every_frame(self):
        owner = {"nonce": "owned", "sourceSHA256": "a" * 64}
        states = [dict(owner, phase=phase) for phase in ("absent", "running", "running", "exited")]
        self.status.side_effect = states
        guest.monitor(dict(owner, timeout=10))
        frames = [json.loads(line) for line in self.output.getvalue().splitlines()]
        self.assertEqual([frame["kind"] for frame in frames], ["ready", "state", "state", "state"])
        self.assertEqual([frame["sequence"] for frame in frames], [0, 1, 2, 3])
        self.assertEqual([frame["state"] for frame in frames], states)
        self.assertEqual(self.status.call_count, 4)
        self.assertEqual(self.clock, 3)

    def test_owner_or_source_guard_failure_stops_stream_without_another_frame(self):
        self.status.side_effect = [{"phase": "absent"}, ValueError("ownership changed")]
        with self.assertRaises(ValueError):
            guest.monitor({"timeout": 10})
        self.assertEqual(len(self.output.getvalue().splitlines()), 1)

    def test_guest_deadline_bounds_even_unchanged_state(self):
        self.status.return_value = {"phase": "running"}
        with self.assertRaises(TimeoutError):
            guest.monitor({"timeout": 2})
        self.assertEqual(self.clock, 2)
        self.assertEqual(len(self.output.getvalue().splitlines()), 2)

    def test_guest_rejects_unbounded_deadlines_and_oversized_states(self):
        for timeout in (0, -1, 86581, True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                guest.monitor({"timeout": timeout})
        self.status.assert_not_called()
        self.status.return_value = {"phase": "running", "extra": "x" * 32768}
        with self.assertRaisesRegex(ValueError, "byte bounds"):
            guest.monitor({"timeout": 1})


class MonitorHostTests(unittest.TestCase):
    def setUp(self):
        self.processes, self.commands = [], []
        self.real_popen = subprocess.Popen
        self.vm = Mock(
            host={"prlctl": "/fixture/prlctl"},
            vm_id="owned-vm",
            env={},
            receipt={},
            profile={"tools_root": r"C:\tools", "work_root": r"C:\work", "job_timeout": 9},
        )
        self.record = {"directory": r"C:\work\owned", "nonce": "owned-nonce", "sourceSHA256": ""}
        self.runner = WindowsRunner(self.vm, self.record, io.BytesIO())
        self.addCleanup(self.cleanup)
        self.enterContext(patch.object(parallels.subprocess, "Popen", side_effect=self.spawn))

    def cleanup(self):
        self.runner.close_monitor()
        for process in self.processes:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=2)

    def spawn(self, command, **options):
        self.commands.append((command, options))
        # Substitute only the owned host executable: retain the exact -I/-u/-c
        # bootstrap, source frame, raw pipes and EOF used by the prlctl carrier.
        process = self.real_popen([sys.executable, *command[command.index("-I") :]], **options)
        self.processes.append(process)
        return process

    def source(
        self,
        rows,
        *,
        after=0,
        before=0,
        raw=b"",
        padding=0,
        exit_status=0,
        stderr=b"",
        close_stdout=False,
    ):
        program = f"""\
import json, os, sys, time

def monitor(spec):
    assert sys.stdin.buffer.read() == b''
    time.sleep({before!r})
    owner = dict(nonce=spec["nonce"], sourceSHA256=spec["sourceSHA256"])
    for row in {rows!r}:
        frame = dict(row, state=owner | row["state"] | row.get("owner", {{}}))
        frame.pop("owner", None)
        print(json.dumps(frame, ensure_ascii=False), flush=True)
        time.sleep(.01)
    sys.stdout.buffer.write({raw!r})
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write({stderr!r})
    sys.stderr.buffer.flush()
    if {close_stdout!r}:
        os.close(sys.stdout.fileno())
    time.sleep({after!r})
    raise SystemExit({exit_status!r})
{"#" * padding}
"""
        self.runner.source = program.encode()
        self.record["sourceSHA256"] = hashlib.sha256(self.runner.source).hexdigest()
        return program

    def start_running_monitor(self):
        self.source([self.row(0, "running")], after=60)
        self.runner.start_monitor(timeout=2)

    @staticmethod
    def row(sequence, phase, **values):
        if phase in ("running", "exited"):
            values = {
                "supervisor": {"pid": 10, "created": 100},
                "runner": {"pid": 11, "created": 101},
                **values,
            }
        return {
            "kind": "ready" if sequence == 0 else "state",
            "sequence": sequence,
            "state": {"phase": phase, **values},
        }

    def rejected(self, rows, *, reason="", **options):
        self.source(rows, **options)
        with self.assertRaisesRegex(RuntimeError, reason) as error:
            self.runner.start_monitor(timeout=2)
            with self.runner.monitor_condition:
                self.assertTrue(
                    self.runner.monitor_condition.wait_for(
                        lambda: self.runner.monitor_error, timeout=2
                    )
                )
            self.runner.inspect()
        self.assertEqual(len(self.commands), 1)
        self.vm.powershell.assert_not_called()
        return error.exception

    def spawn_carrier_failure(self, command, *, diagnostic=b"", noise_bytes=0, raw=b"", **options):
        self.commands.append((command, options))
        program = (
            "import sys\nsys.stdin.buffer.read()\n"
            "sys.stdout.buffer.write(" + repr(raw) + ")\nsys.stdout.buffer.flush()\n"
            "sys.stderr.buffer.write(b'x'*" + repr(noise_bytes) + ")\n"
            "sys.stderr.buffer.write(" + repr(diagnostic) + ")\n"
            "sys.stderr.buffer.flush()\nraise SystemExit(255)\n"
        )
        process = self.real_popen([sys.executable, "-c", program], **options)
        self.processes.append(process)
        return process

    def carrier_failure(self, stderr, *, noise_bytes=0, attempts=2):
        self.source([])

        def failed(command, **options):
            return self.spawn_carrier_failure(
                command, diagnostic=stderr, noise_bytes=noise_bytes, **options
            )

        with (
            patch.object(parallels.subprocess, "Popen", side_effect=failed),
            self.assertRaisesRegex(RuntimeError, r"before readiness \(transport exit status 255\)"),
        ):
            self.runner.start_monitor(timeout=2)
        self.assertEqual(len(self.commands), attempts)
        self.assertEqual(self.vm.receipt["guestRunnerMonitorAttempts"], attempts)
        self.vm.powershell.assert_not_called()
        self.assertFalse(self.runner.monitor_thread.is_alive())
        self.assertFalse(self.runner.monitor_stderr_thread.is_alive())
        self.assertTrue(all(process.poll() == 255 for process in self.processes))
        return self.vm.receipt["guestRunnerMonitorDiagnostics"]

    def test_unobserved_pre_readiness_exit_255_reconnects_after_reaping(self):
        program = self.source([self.row(0, "absent"), self.row(1, "running")], after=60)
        vm, source = self.launch_vm(program)

        def disconnect_once(command, **options):
            if not self.processes:
                return self.spawn_carrier_failure(command, diagnostic=b"unclassified\n", **options)
            self.assertEqual(self.processes[0].poll(), 255)
            self.assertFalse(vm.process.monitor_thread.is_alive())
            self.assertFalse(vm.process.monitor_stderr_thread.is_alive())
            vm.powershell.assert_not_called()
            return self.spawn(command, **options)

        with (
            patch.object(parallels, "RUNNER_SOURCE", source),
            patch.object(parallels.subprocess, "Popen", side_effect=disconnect_once),
        ):
            process = vm.launch_runner(r"C:\work\owned", "private-jit", io.BytesIO())

        self.assertIsNone(process.poll())
        self.assertEqual(len(self.commands), 2)
        self.assertEqual(self.commands[0][0], self.commands[1][0])
        first_verify, second_verify = vm.verify.call_args_list[-2:]
        self.assertLess(second_verify.kwargs["timeout"], first_verify.kwargs["timeout"])
        self.assertEqual(vm.receipt["guestRunnerMonitorAttempts"], 2)
        self.assertEqual(vm.receipt["guestRunnerLaunchRequests"], 1)
        self.assertEqual(vm.receipt["guestRunnerMonitorDiagnostics"]["startupStage"], "unobserved")
        vm.powershell.assert_called_once()
        self.assertNotIn("private-jit", " ".join(self.commands[0][0]))
        self.assertNotIn("private-jit", json.dumps(vm.receipt))

    def test_one_source_frame_eof_utf8_coalescing_and_exit_reaping(self):
        label = '日本語\x00\n"\\'
        self.source(
            [
                self.row(0, "absent"),
                self.row(1, "running"),
                self.row(2, "running"),
                self.row(3, "exited", returncode=7, label=label),
            ]
        )
        self.runner.start_monitor(timeout=2)
        with self.runner.monitor_condition:
            self.assertTrue(
                self.runner.monitor_condition.wait_for(
                    lambda: self.runner.state["phase"] != "absent", timeout=1
                )
            )
        self.assertEqual(self.runner.wait(timeout=2), 7)
        self.assertEqual(self.runner.state["label"], label)
        self.assertFalse(self.runner.monitor_thread.is_alive())
        self.assertIsNotNone(self.processes[0].poll())
        self.assertEqual(self.runner.log.getvalue(), b"")
        command = self.commands[0][0]
        self.assertEqual(
            command[:5],
            [
                "/fixture/prlctl",
                "exec",
                "owned-vm",
                "--current-user",
                r"C:\tools\python\python.exe",
            ],
        )
        self.assertNotIn(" ", command[-1])
        self.assertNotIn(self.record["nonce"], " ".join(command))
        self.vm.powershell.assert_not_called()

    def test_invalid_intermediate_state_cannot_be_hidden_by_coalescing(self):
        bad = self.row(2, "running")
        bad["owner"] = {"nonce": "foreign"}
        self.rejected([self.row(0, "absent"), self.row(1, "running"), bad, self.row(3, "running")])

    def test_changed_process_creation_time_is_rejected(self):
        self.rejected(
            [
                self.row(0, "absent"),
                self.row(1, "running"),
                self.row(2, "running", runner={"pid": 11, "created": 999}),
            ]
        )

    def test_changed_source_identity_is_rejected(self):
        bad = self.row(1, "running")
        bad["owner"] = {"sourceSHA256": "f" * 64}
        self.rejected([self.row(0, "absent"), bad], reason="state ownership changed")

    def test_eof_before_readiness_reports_zero_transport_exit_status(self):
        self.rejected([], reason=r"ended before readiness \(transport exit status 0\)")

    def test_eof_before_readiness_keeps_only_safe_stderr_facts(self):
        error = self.rejected(
            [],
            reason=r"ended before readiness \(transport exit status 255\)",
            exit_status=255,
            stderr=b"fixture-private-stderr",
        )
        self.assertNotIn("fixture-private-stderr", str(error))
        self.assertEqual(self.commands[0][1]["stderr"], subprocess.PIPE)
        self.assertEqual(
            self.vm.receipt["guestRunnerMonitorDiagnostics"],
            {
                "startupStage": "monitor",
                "failureClass": "none",
                "carrierClass": "unclassified",
                "stderrObserved": True,
                "stderrTruncated": False,
            },
        )
        self.assertNotIn("fixture-private-stderr", json.dumps(self.vm.receipt))
        self.assertEqual(self.runner.log.getvalue(), b"")

    def test_verified_carrier_literal_is_classified_before_python_without_retaining_it(self):
        diagnostic = self.carrier_failure(
            b"PrlJob_GetRetCode: Invalid argument. An invalid argument was passed.\r\n"
        )
        self.assertEqual(diagnostic["startupStage"], "unobserved")
        self.assertEqual(diagnostic["carrierClass"], "carrier_invalid_argument")
        self.assertEqual(diagnostic["failureClass"], "none")
        self.assertTrue(diagnostic["stderrObserved"])
        self.assertNotIn("PrlJob_GetRetCode", json.dumps(self.vm.receipt))
        self.assertEqual(self.runner.log.getvalue(), b"")

    def test_unknown_or_decorated_stderr_cannot_spoof_fixed_diagnostics(self):
        diagnostic = self.carrier_failure(
            b"private-prefix VM_RUNNER_MONITOR_V1 python-entered\n"
            b"VM_RUNNER_MONITOR_V1 source-loaded private-suffix\n"
            b"VM_RUNNER_MONITOR_V1 unknown-code\n"
            b"PrlJob_GetRetCode: Invalid argument. An invalid argument was passed. extra\n"
            b"\x1b[0mVM_RUNNER_MONITOR_V1 failed-monitor\n"
        )
        self.assertEqual(diagnostic["startupStage"], "unobserved")
        self.assertEqual(diagnostic["failureClass"], "none")
        self.assertEqual(diagnostic["carrierClass"], "unclassified")
        self.assertNotIn("private", json.dumps(self.vm.receipt))
        self.assertEqual(self.runner.log.getvalue(), b"")

    def test_pre_readiness_exit_255_with_undrained_stderr_never_retries(self):
        with patch.object(self.runner, "_read_monitor_stderr"):
            self.carrier_failure(b"", attempts=1)

    def test_pre_readiness_exit_255_with_a_partial_frame_never_retries(self):
        self.source([])

        def failed(command, **options):
            return self.spawn_carrier_failure(command, raw=b'{"kind":"ready"', **options)

        with (
            patch.object(parallels.subprocess, "Popen", side_effect=failed),
            self.assertRaisesRegex(RuntimeError, "incomplete frame"),
        ):
            self.runner.start_monitor(timeout=2)
        self.assertEqual(len(self.commands), 1)
        self.vm.powershell.assert_not_called()

    def test_stderr_drains_after_observation_budget_without_classifying_later_bytes(self):
        diagnostic = self.carrier_failure(
            b"\nVM_RUNNER_MONITOR_V1 python-entered\n"
            b"PrlJob_GetRetCode: Invalid argument. An invalid argument was passed.\n",
            noise_bytes=parallels.MONITOR_DIAGNOSTIC_BYTES_LIMIT * 16,
            attempts=1,
        )
        self.assertTrue(diagnostic["stderrObserved"])
        self.assertTrue(diagnostic["stderrTruncated"])
        self.assertEqual(diagnostic["startupStage"], "unobserved")
        self.assertEqual(diagnostic["carrierClass"], "unclassified")
        self.assertEqual(self.runner.log.getvalue(), b"")

    def test_oversized_stderr_line_is_dropped_and_next_exact_line_is_classified(self):
        diagnostic = self.carrier_failure(
            b"\nPrlJob_GetRetCode: Invalid argument. An invalid argument was passed.\n",
            noise_bytes=parallels.MONITOR_DIAGNOSTIC_LINE_LIMIT + 1,
            attempts=1,
        )
        self.assertTrue(diagnostic["stderrTruncated"])
        self.assertEqual(diagnostic["carrierClass"], "carrier_invalid_argument")

    def test_source_compile_failure_reports_only_fixed_bootstrap_stage(self):
        self.runner.source = b"fixture-private-source! invalid syntax\n"
        self.record["sourceSHA256"] = hashlib.sha256(self.runner.source).hexdigest()
        with self.assertRaisesRegex(RuntimeError, r"before readiness \(transport exit status 1\)"):
            self.runner.start_monitor(timeout=2)
        diagnostic = self.vm.receipt["guestRunnerMonitorDiagnostics"]
        self.assertEqual(diagnostic["startupStage"], "python")
        self.assertEqual(diagnostic["failureClass"], "source")
        self.assertNotIn("fixture-private-source", json.dumps(self.vm.receipt))
        self.assertEqual(self.runner.log.getvalue(), b"")
        self.assertEqual(len(self.commands), 1)
        self.vm.powershell.assert_not_called()

    def test_first_status_errors_and_invalid_deadline_report_fixed_monitor_failure(self):
        for failure in ("ValueError", "PermissionError", "invalid-deadline"):
            with self.subTest(failure=failure):
                self.runner = WindowsRunner(self.vm, self.record, io.BytesIO())
                program = (
                    "import json,sys,time\nLOG_LIMIT=67108864\n"
                    "def status(spec):\n raise "
                    + (failure if failure != "invalid-deadline" else "ValueError")
                    + "('fixture-private-path-or-owner')\n"
                    + inspect.getsource(guest.monitor)
                )
                self.runner.source = program.encode()
                self.record["sourceSHA256"] = hashlib.sha256(self.runner.source).hexdigest()
                self.vm.profile["job_timeout"] = 3600.0 if failure == "invalid-deadline" else 9
                with self.assertRaisesRegex(RuntimeError, "before readiness"):
                    self.runner.start_monitor(timeout=2)
                diagnostic = self.vm.receipt["guestRunnerMonitorDiagnostics"]
                self.assertEqual(diagnostic["startupStage"], "monitor")
                self.assertEqual(diagnostic["failureClass"], "monitor")
                self.assertNotIn("fixture-private", json.dumps(self.vm.receipt))
                self.assertEqual(self.runner.log.getvalue(), b"")
                self.assertIsNotNone(self.processes[-1].poll())
        self.assertEqual(len(self.commands), 3)
        self.vm.powershell.assert_not_called()

    def test_eof_before_readiness_reports_when_transport_status_is_unavailable(self):
        self.rejected(
            [],
            reason=r"ended before readiness \(transport exit status unavailable\)",
            close_stdout=True,
            after=60,
        )
        self.assertIsNotNone(self.processes[0].poll())
        self.assertFalse(self.runner.monitor_thread.is_alive())

    def test_carrier_loss_after_readiness_never_retries(self):
        self.rejected(
            [self.row(0, "absent")],
            reason="ended before a terminal state",
            exit_status=255,
        )

    def test_malformed_frame_reports_its_kind_without_echoing_content(self):
        error = self.rejected(
            [self.row(0, "absent")],
            raw=b'{"fixture-private-frame":}\n',
            reason="frame is not UTF-8 JSON",
        )
        self.assertNotIn("fixture-private-frame", str(error))

    def test_terminal_state_is_not_trusted_before_clean_stream_end(self):
        self.rejected(
            [
                self.row(0, "absent"),
                self.row(1, "exited", returncode=0),
                self.row(2, "exited", returncode=7),
            ]
        )

    def test_sequence_change_and_premature_eof_fail_closed(self):
        self.rejected([self.row(0, "absent"), self.row(4, "running")])

    def test_ansi_or_partial_frames_fail_closed(self):
        self.rejected([self.row(0, "absent")], raw=b'\x1b[0m{"partial":')

    def test_oversized_frame_is_bounded(self):
        self.rejected([self.row(0, "absent")], raw=b"x" * 32769)

    def test_startup_timeout_kills_and_reaps_silent_channel(self):
        self.source([], before=60)
        with self.assertRaises(TimeoutError):
            self.runner.start_monitor(timeout=0.05)
        self.assertIsNotNone(self.processes[0].poll())
        self.assertFalse(self.runner.monitor_thread.is_alive())
        self.assertEqual(len(self.commands), 1)

    def test_stale_snapshot_waits_for_a_fresh_frame_on_the_same_stream(self):
        self.start_running_monitor()
        clock = [11]
        self.runner.monitor_last = 0

        def receive_frame(_):
            clock[0] = 25
            self.runner._accept_state(dict(self.runner.state))
            self.runner.monitor_last = clock[0]

        with (
            patch.object(parallels.time, "monotonic", side_effect=lambda: clock[0]),
            patch.object(self.runner.monitor_condition, "wait", side_effect=receive_frame) as wait,
        ):
            self.assertIsNone(self.runner.poll())
            wait.assert_called_once_with(49)
        self.assertEqual(self.vm.receipt["guestRunnerMonitorRecoveries"], 1)
        self.assertEqual(len(self.commands), 1)
        self.vm.powershell.assert_not_called()

    def test_monitor_wait_rejects_protocol_failure_immediately(self):
        self.start_running_monitor()
        self.runner.monitor_last = 0
        reason = "Windows runner state ownership changed"

        def reject_frame(_):
            self.runner.monitor_error = (parallels._MonitorFailure, reason)

        with (
            patch.object(parallels.time, "monotonic", return_value=11),
            patch.object(self.runner.monitor_condition, "wait", side_effect=reject_frame) as wait,
            self.assertRaisesRegex(RuntimeError, reason),
        ):
            self.runner.poll()
        wait.assert_called_once_with(49)
        self.assertEqual(len(self.commands), 1)
        self.vm.powershell.assert_not_called()

    def test_silent_monitor_keeps_the_heartbeat_and_caller_deadlines(self):
        self.start_running_monitor()
        with self.assertRaises(TimeoutError):
            self.runner.inspect(deadline=time.monotonic() - 1)
        self.runner.monitor_last = 0
        for deadline, cutoff in ((120, 60), (15, 15)):
            with self.subTest(deadline=deadline):
                clock = [11]
                with (
                    patch.object(parallels.time, "monotonic", side_effect=lambda: clock[0]),
                    patch.object(
                        self.runner.monitor_condition,
                        "wait",
                        side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
                    ) as wait,
                    self.assertRaisesRegex(
                        RuntimeError, rf"stale: last valid frame {cutoff}\.0 seconds ago.*open"
                    ),
                ):
                    self.runner.poll(deadline=deadline)
                wait.assert_called_once_with(cutoff - 11)
        self.assertEqual(len(self.commands), 1)
        self.vm.powershell.assert_not_called()

    def test_terminal_frame_during_recovery_requires_prompt_clean_eof(self):
        self.start_running_monitor()
        clock = [11]
        self.runner.monitor_last = 0

        def receive_terminal_without_eof(seconds):
            if clock[0] == 11:
                clock[0] = 25
                self.runner._accept_state(dict(self.runner.state, phase="exited", returncode=0))
                self.runner.monitor_last = clock[0]
            else:
                clock[0] += seconds

        with (
            patch.object(parallels.time, "monotonic", side_effect=lambda: clock[0]),
            patch.object(
                self.runner.monitor_condition, "wait", side_effect=receive_terminal_without_eof
            ) as wait,
            self.assertRaisesRegex(TimeoutError, "monitor response deadline exceeded"),
        ):
            self.runner.poll(deadline=120)
        self.assertEqual([waited.args for waited in wait.call_args_list], [(49,), (10,)])

    def test_cleanup_reaps_monitor_even_when_vm_ownership_check_fails(self):
        self.start_running_monitor()
        vm = Parallels(
            {"prlctl": "/fixture/prlctl"},
            {"vm_id": "owned"},
            {"name": "owned", "vmIdentity": {}},
            Mock(),
            io.BytesIO(),
        )
        vm.process = self.runner
        vm.verify = Mock(side_effect=RuntimeError("VM ownership changed"))
        with self.assertRaisesRegex(RuntimeError, "VM ownership changed"):
            vm.cleanup()
        self.assertIsNotNone(self.processes[0].poll())
        self.assertFalse(self.runner.monitor_thread.is_alive())

    def test_logs_cannot_create_an_rpc_before_observed_terminal_exit(self):
        with self.assertRaisesRegex(RuntimeError, "after observed exit"):
            self.runner.collect_logs()
        self.vm.powershell.assert_not_called()

    def test_close_wakes_a_waiter_without_waiting_for_its_deadline(self):
        self.source([])
        errors = []
        waiting = threading.Event()
        condition = self.runner.monitor_condition
        condition_wait = condition.wait

        def observed_wait(timeout):
            waiting.set()
            return condition_wait(timeout)

        def wait():
            try:
                self.runner._monitor_snapshot(deadline=time.monotonic() + 60)
            except RuntimeError as error:
                errors.append(error)

        waiter = threading.Thread(target=wait, daemon=True)
        with patch.object(condition, "wait", side_effect=observed_wait):
            waiter.start()
            try:
                self.assertTrue(waiting.wait(timeout=1))
            finally:
                self.runner.close_monitor()
                waiter.join(timeout=1)
        self.assertFalse(waiter.is_alive())
        self.assertEqual(
            [str(error) for error in errors], ["Windows runner monitor channel is closed"]
        )

    def test_wait_timeout_reaps_the_monitor_without_native_effects_or_restart(self):
        self.start_running_monitor()
        with self.assertRaises(subprocess.TimeoutExpired):
            self.runner.wait(timeout=0.05)
        self.assertIsNotNone(self.processes[0].poll())
        self.assertFalse(self.runner.monitor_thread.is_alive())
        self.vm.powershell.assert_not_called()
        self.assertEqual(len(self.commands), 1)

    def test_poll_cannot_expose_a_terminal_code_received_after_its_running_snapshot(self):
        self.start_running_monitor()
        self.vm.save.side_effect = lambda: setattr(self.runner, "returncode", 7)
        self.assertIsNone(self.runner.poll())

    def test_blocked_source_frame_write_is_unblocked_by_startup_timeout(self):
        self.source([], padding=60000)

        def blocked(command, **options):
            self.commands.append((command, options))
            process = self.real_popen(
                [sys.executable, "-c", "import time;time.sleep(60)"], **options
            )
            self.processes.append(process)
            return process

        with (
            patch.object(parallels.subprocess, "Popen", side_effect=blocked),
            self.assertRaises(TimeoutError),
        ):
            self.runner.start_monitor(timeout=0.05)
        self.assertIsNotNone(self.processes[0].poll())
        self.assertFalse(self.runner.monitor_thread.is_alive())

    def test_only_owned_monitor_client_is_killed_if_termination_times_out(self):
        process = Mock()
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired("owned-monitor", 5), 0]
        self.runner.monitor = process
        self.runner.close_monitor()
        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()
        self.assertEqual(
            [call.kwargs for call in process.wait.call_args_list], [{"timeout": 5}, {"timeout": 5}]
        )
        process.stdin.close.assert_called_once()
        process.stdout.close.assert_called_once()
        process.stderr.close.assert_called_once()
        self.runner.monitor = None

    def launch_vm(self, program):
        profile = {
            "vm_id": "owned-vm",
            "work_root": r"C:\work",
            "tools_root": r"C:\tools",
            "job_timeout": 9,
        }
        vm = Parallels(
            {"prlctl": "/fixture/prlctl"}, profile, {"name": "owned"}, Mock(), io.BytesIO()
        )
        vm.verify = Mock()
        self.addCleanup(vm.cleanup)

        def launch(script, **options):
            self.assertTrue(vm.process.monitor_ready)
            self.assertEqual(json.loads(options["input"])["action"], "launch")
            return Mock(stdout=b"")

        vm.powershell = Mock(side_effect=launch)
        source = SimpleNamespace(read_text=lambda: program, read_bytes=lambda: program.encode())
        return vm, source

    def test_ready_stream_precedes_exactly_one_unchanged_jit_launch(self):
        program = self.source([self.row(0, "absent"), self.row(1, "running")], after=60)
        vm, source = self.launch_vm(program)
        with patch.object(parallels, "RUNNER_SOURCE", source):
            process = vm.launch_runner(r"C:\work\owned", "private-jit", io.BytesIO())
        self.assertIsNone(process.poll())
        vm.powershell.assert_called_once()
        self.assertEqual(len(self.commands), 1)
        self.assertNotIn("private-jit", " ".join(self.commands[0][0]))
        self.assertNotIn("private-jit", json.dumps(vm.receipt))

    def test_invalid_ready_channel_never_reaches_launch(self):
        row = self.row(0, "absent")
        row["kind"] = "state"
        vm, source = self.launch_vm(self.source([row]))
        with patch.object(parallels, "RUNNER_SOURCE", source), self.assertRaises(RuntimeError):
            vm.launch_runner(r"C:\work\owned", "private-jit", io.BytesIO())
        vm.powershell.assert_not_called()
        self.assertEqual(len(self.commands), 1)


if __name__ == "__main__":
    unittest.main()
