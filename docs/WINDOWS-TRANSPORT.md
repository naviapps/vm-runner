# Windows transport and acceptance

Use this reference when diagnosing [local verification](LOCAL-VERIFICATION.md)
or [Actions controller](OPERATIONS.md) transport receipts.

## Runner setup and ownership

Windows runner setup checks the configured archive hash before transfer and writes
a completion marker after verified extraction. The installation command returns
the result of checking the marker, archive hash and runner entry point. If
guest control loses a response, the controller makes the same checks on that exact
job candidate. It reuses a completed installation or retries only an absent job
directory, with bounded attempts. A partial or changed
installation or a guest policy failure requires worker cleanup. Runner launch
and native effects are never retried by this mechanism.

Windows runner lifetime is tracked inside the guest. One exclusive private `.runner-control` directory holds a
checksummed supervisor, nonce, process creation times, state and stdout/stderr.
JIT input reaches the detached supervisor through an anonymous pipe and enters
only the runner child's environment. A lost launch acknowledgement permits up to
three submissions of the identical nonce/source/input within a shared 30-second
budget, followed by up to 60 seconds of ownership/state inspection. An existing
exclusive claim performs no writes or runner startup, including a partial or
foreign claim. A partial claim stays unknown and requires worker cleanup;
it is never replaced. The receipt's `guestRunnerLaunchRequests` distinguishes
transport submissions from the single native startup. The receipt's
`guestRunner` and `guestRunnerState` identify guest processes within the worker.

### UTM guest control

UTM uses the QEMU guest agent for noninteractive commands and file transfer.
After an unlocked console is available, VM Runner stages a checksummed Python
bridge in the job clone and starts it via a hidden interactive task under the
logged-in Windows account. The job runs in that console session. The bridge
uses separate command directories, verifies each input's byte count and
SHA-256 before opening a request, and checks collected output against its
recorded size and digest. Runner monitoring reads the guest ownership files
from session 0, so the status command does not open a window in the console.
The bridge, task and runner are discarded with the clone.

### Existing Parallels monitoring

Before launch, one current-user Python channel starts read-only, source- and
nonce-checked state streaming. Host polling reuses its validated heartbeats instead
of repeatedly opening guest consoles that can steal foreground from native tests.
Startup, freshness, frame size and lifetime are bounded. Before the first ready
frame, stdout EOF with carrier exit status 255 permits one new read-only
connection within the original startup deadline. The controller first reaps
the client, checks that both readers finished and stderr was drained without
truncation or a guest bootstrap marker, then revalidates VM ownership. The
runner launch request still requires a ready frame with the matching nonce and
source. If a running channel misses its 10-second heartbeat window, the controller
waits on the same channel for up to 60 seconds from the last valid frame, within the
job deadline. After a terminal frame, the channel has at most 10 seconds to close
cleanly. A protocol error, ownership error or premature EOF still leads to cleanup.
`guestRunnerMonitorAttempts` records connection attempts,
and `guestRunnerMonitorRecoveries` counts stalls recovered on the same connection.
The failure receipt reports the heartbeat age or startup failure and the carrier's
exit status when available.
The most recent failed startup records `guestRunnerMonitorDiagnostics`: `startupStage`
(`unobserved`, `python`, `source` or `monitor`), `failureClass` (`none`, `source`
or `monitor`), `carrierClass` (`unclassified` or `carrier_invalid_argument`), and
Boolean `stderrObserved`/`stderrTruncated` flags. These are fixed codes, not raw
stderr. Exact bootstrap markers distinguish Python entry, loaded supervisor source
and monitor entry. The one verified Parallels invalid-argument message maps only
to `carrier_invalid_argument`; unknown messages remain unclassified. An unobserved
stage does not prove whether the carrier or interpreter failed to start.
The separate stderr reader observes at most 64 KiB using lines of at most 128 bytes,
accepting only complete allowlisted lines. It continues draining and discarding
after those limits so diagnostic output cannot block the channel. No exception
text, paths, ownership nonces, source or JIT input enters diagnostics.
The owned host client is
reaped on every completion, failure and cleanup path. After observed runner exit,
log retention runs before VM stop/restore, is limited to 64 MiB and 60 seconds,
and records incomplete retention explicitly. VM cleanup remains the termination
boundary; no guest service, scheduled task or baseline setting is added.
The `cmd.exe` runner child uses `CREATE_NO_WINDOW` to avoid an incidental CI
console.

## Local native commands

The [local Windows API](LOCAL-VERIFICATION.md#local-windows-arm64-acceptance)
submits `execute` once and waits for its result over the same transport. Exit
255 or a transport timeout can leave the guest command's outcome unknown. The
receipt records the invocation failure. A collection callback can retain
available output before the runner cleans up the worker.

When a long-running command needs to survive a lost launch response, the caller
can supervise it inside one `execute_job` operation. Give the guest launcher an
exclusive claim under the job's workspace, bound to the lease and captured
inputs. Have it atomically publish a completion record with the command's
actual exit status under the job's artifact directory. After a lost response,
inspect the original claim and result read-only within the same lease and
deadline. Require the matching completion record and the project's own
acceptance evidence. An incomplete record at the deadline leaves the outcome
unknown. Fail the operation so the runner can collect diagnostics and clean up
the worker.

## Source transfer

Local uploads and Actions private Git sources use `WindowsSession.upload_archive`
with the same ZIP checks. The archive and declared expanded contents each have a
64 MiB limit. The transport accepts regular files and directories, rejecting
path escapes, links, duplicates, reserved ownership names and Windows aliases,
including conflicting implicit directory names. It freezes the archive and sends
immutable chunks of up to 8 MiB in one upload deadline. An exclusive claim writes
each range directly to the guest ZIP and publishes a completion marker after
syncing the bytes. A retry checks the recorded range against the same bytes.
Extraction claims the ZIP once and requires every range to be complete. It checks
the SHA-256 and byte count before writing to the workspace.

Workspace initialization permits at most three creation submissions. After
exit 255, read-only inspection can acknowledge a complete empty workspace or
prove both exact directories absent, which permits another creation attempt.
A partial or foreign workspace fails closed. The same bundled guest helper
initializes the workspace and verifies both lease markers before every scoped
ACL replacement. That verification rejects links or reparse points. A lost
response to that ownership check allows one retry. The identical ACL
replacement permits up to three attempts on exit 255 within the deadline.

After a lost extraction response, the transport checks the exact lease and
archive. It accepts a verified completion, retries once on proven absence,
or fails closed for incomplete or foreign extraction. The `sourceArchive`
receipt records the transferred hash and completion state.

## Private source transfer

Actions private Git sources use a distinct nested `sourceTransfer` name and lease.
An exclusive source setup moves the leased upload to the runner's `sources`
directory, checks bundle hashes and each mirror's `HEAD` against its pinned
revision, then publishes Git configuration with a completion marker. Repeated
setup frames perform the same checks before acknowledging completion, or wait
for the original setup. Source setup allows
three transport failures within a 120-second deadline. Partial ownership/setup
fails closed and the existing VM cleanup discards the transfer directories.

## Acceptance fixture

The opt-in fixture in `acceptance/windows_runner.py` checks a real
launch dropped before its body, a discarded acknowledged reply, both exit codes,
retained output and console handle/visibility evidence. Loss cases require two
transport submissions with the same nonce and startup count one; the ordinary
success case requires one submission and startup count one.
Console handle and visibility are recorded diagnostics, not pass/fail conditions
or evidence that a window-management failure is fixed. This fixture exercises a
fake runner and does not validate the complete Actions Worker pipeline.
Call `exercise(vm, new_results_directory)` only inside an owned host lease and
running CI VM lifecycle. The caller owns cleanup in `finally`. This
fixture makes no GitHub requests or runner registrations. Actual listener and
native desktop acceptance remain separate checks.
