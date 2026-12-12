# Windows transport and acceptance

Use this reference when diagnosing [local verification](LOCAL-VERIFICATION.md)
or [Actions controller](OPERATIONS.md) transport receipts.

## Runner setup and ownership

Windows runner setup checks the configured archive hash before transfer and writes
a completion marker after verified extraction. The installation command returns
the result of checking the marker, archive hash and runner entry point. If
Parallels loses a response, the controller makes the same checks on that exact
job candidate. It reuses a completed installation or retries only an absent job
directory, with bounded attempts. A partial or changed
installation or a guest policy failure requires baseline recovery. Runner launch
and native effects are never retried by this mechanism.

Windows runner lifetime is tracked inside the guest, independently of the short
Parallels launch RPC. One exclusive private `.runner-control` directory holds a
checksummed supervisor, nonce, process creation times, state and stdout/stderr.
JIT input reaches the detached supervisor through an anonymous pipe and enters
only the runner child's environment. Before launch, an authenticated read-only
status request verifies that the job control directory is absent and that the
probe runs in Windows Session 0. A lost launch acknowledgement permits up to three
submissions of the identical nonce, source and input within a shared 30-second
budget. Each resubmission requires a fresh `absent` result. The guest also
enforces an exclusive claim. A partial claim is inspected within the separate
60-second confirmation window and requires baseline restoration if it remains
incomplete. The receipt's `guestRunnerLaunchRequests` records transport submissions.

Subsequent status requests use the same Session 0 channel. The controller
revalidates VM ownership before each call. The guest checks the nonce, supervisor
source and recorded process creation times. The controller bounds each response
and checks that state and process identities agree with its earlier observations.
Status reads allow three attempts within the caller's deadline. The runner
launch still uses the logged-in desktop, and the child uses `CREATE_NO_WINDOW`
to avoid opening a separate console. Windows log collection starts after
observed runner exit and is limited to 64 MiB and 60 seconds. VM cleanup owns
termination.

## Local native commands

The [local Windows API](LOCAL-VERIFICATION.md#local-windows-arm64-acceptance)
submits `execute` once and waits for its result over the same transport. Exit
255 or a transport timeout can leave the guest command's outcome unknown. The
receipt records the invocation failure. A collection callback can retain
available output before the runner restores the stopped baseline.

When a long-running command needs to survive a lost launch response, the caller
can supervise it inside one `execute_job` operation. Give the guest launcher an
exclusive claim under the job's workspace, bound to the lease and captured
inputs. Have it atomically publish a completion record with the command's
actual exit status under the job's artifact directory. After a lost response,
inspect the original claim and result read-only within the same lease and
deadline. Require the matching completion record and the project's own
acceptance evidence. An incomplete record at the deadline leaves the outcome
unknown. Fail the operation so the runner can collect diagnostics and restore
the baseline.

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
retained output and console handle/visibility evidence. The dropped launch uses
two submissions with the same nonce. The discarded reply is confirmed through
the existing claim and uses one submission, as does ordinary success. All three
cases require one startup.
Console handle and visibility are recorded diagnostics, not pass/fail conditions
or evidence that a window-management failure is fixed. This fixture exercises a
fake runner and does not validate the complete Actions Worker pipeline.
Call `exercise(vm, new_results_directory)` only inside an owned host lease and
running CI VM lifecycle; the caller must stop/restore the VM in `finally`. This
fixture makes no GitHub requests or runner registrations. Actual listener and
native desktop acceptance remain separate checks.
