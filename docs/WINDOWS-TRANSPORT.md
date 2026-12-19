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
Parallels launch RPC. The pinned Rust guest helper supervises the runner. One
exclusive private `.runner-control` directory holds the nonce, supervisor helper
SHA-256, process creation times, state and stdout/stderr.
JIT input reaches the detached supervisor through an anonymous pipe and enters
only the runner child's environment. Before launch, an authenticated read-only
status request verifies that the job control directory is absent and that the
probe runs in Windows Session 0. A lost launch acknowledgement permits up to three
submissions of the identical nonce, helper digest and input within a shared 30-second
budget. Each resubmission requires a fresh `absent` result. The guest also
enforces an exclusive claim. A partial claim is inspected within the separate
60-second confirmation window and requires baseline restoration if it remains
incomplete. The receipt's `guestRunnerLaunchRequests` records transport submissions.

Subsequent status requests use the same Session 0 channel. The controller
revalidates VM identity and the recorded VM process before each RPC and transmits
the script and its input through one bounded Parallels command. The guest checks the exact job lease,
nonce, supervisor executable digest and recorded process creation times.
The controller bounds each response
and checks that state and process identities agree with its earlier observations.
Status reads allow three attempts within the caller's deadline. The runner
launch still uses the logged-in desktop, and the child uses `CREATE_NO_WINDOW`
to avoid opening a separate console. Windows log collection starts after
observed runner exit and is limited to 64 MiB and 60 seconds. VM cleanup owns
termination.

Complete artifact recovery for protocol 10 or 11 jobs with their original
controller before switching releases. The native controller can stop and restore
an older owned VM using its durable host receipt.

## Local native commands

The pinned Rust guest helper launches the caller's exact argv without a shell.
It applies environment overrides and the configured tool PATH, and waits for the
command until its deadline. It propagates the native exit code. Local plans
admit the helper before sending source data or running commands. PowerShell
provides the initial desktop probe, baseline inspection and protected transfer
bootstrap. The baseline needs an unlocked interactive ARM64 Windows desktop,
the configured OS build, an activated installation and empty job roots.

Exit 255 or a transport timeout can leave a native command's outcome unknown.
The [local Windows plan](LOCAL-VERIFICATION.md#local-windows-arm64-acceptance)
executes each native command once, records transport diagnostics in the lease
receipt and collects available artifacts before restoring the owned baseline.
A successful command response and matching project evidence are required for
acceptance. A lost response stops execution of the plan.

## Source transfer

Local and Actions source uploads send the same private ZIP bytes validated by
the host. For dependency ZIPs built for Actions, one Rust process writes the ZIP
and checks the retained file's size and SHA-256 while copying it to a separate,
unlinked upload file. The host binds both files to the writer's receipt.
The archive and declared expanded contents each have a 64 MiB limit. The transport accepts
Stored or Deflated regular files and directories, rejecting path escapes, links, duplicates,
reserved ownership names and Windows aliases,
including conflicting implicit directory names. The native host reads up to 8 MiB at a time from the captured ZIP descriptor,
checks the same file identity throughout, and streams bounded JSON frames with
chunk digests. It retains each frame for retries within the upload deadline.
The protected Parallels transport passes it directly to the pinned Rust guest
helper. The controller requires the complete verified frame stream before
requesting extraction.
The guest helper decodes the base64 chunk bytes, exclusively claims each range,
writes it to the guest ZIP and
publishes its marker after syncing the bytes. A retry sends the identical frame
and checks the recorded range against the same bytes. The helper
claims extraction once and requires every range to be complete. It checks the
SHA-256, byte count and ZIP members on the same protected file before writing
to the workspace, then publishes completion for read-only recovery.

For a ZIP supplied by path, the host copies and validates its exact bytes
in a private snapshot before acquiring the VM lease. It verifies the declared
size and SHA-256 and retains the snapshot through upload. Installing Git
dependencies requires a verified source archive. The native guest helper checks the exact manifest bytes against the
recorded checksum before restoring the pinned packs. Before the VM boots, the
hosted Windows ZIP writer enforces the same 16 KiB manifest limit as offline
verification.

Workspace initialization permits at most three creation submissions. After
exit 255, read-only inspection can acknowledge a complete empty workspace or
prove both exact directories absent, which permits another creation attempt.
A partial or foreign workspace fails closed. The PowerShell bootstrap initializes
the workspace and verifies both lease markers before every scoped ACL replacement.
That verification rejects links or reparse points. A lost
response to that ownership check allows one retry. The identical ACL
replacement permits up to three attempts on exit 255 within the deadline.

After a lost extraction response, the transport checks the exact lease and
archive. It accepts a verified completion, retries once on proven absence,
or fails closed for incomplete or foreign extraction. The `sourceArchive`
receipt records the transferred hash and completion state.

## Private source transfer

Local and Actions private Git sources use a distinct nested `sourceTransfer` name and lease.
ZIP extraction uses the helper admitted under the outer job lease and the
workspace authorized under the transfer lease. One native helper call claims
setup, moves the leased upload to the runner's `sources` directory, and checks
each pack's size and digest. After verifying every restored mirror's shallow
boundary and exact commit `HEAD`, it publishes Git configuration and a
completion marker. When acknowledging a completed setup, it verifies the
retained packs, mirrors and configuration without rewriting them.
A repeated frame waits for an incomplete setup. Source setup allows three
transport failures within a 120-second deadline. Partial ownership or setup
fails closed and the existing VM cleanup discards the transfer directories.

## Native helper

VM Runner captures the pinned ARM64 executable on the host and installs those
exact bytes in a private `.windows-helper` directory under the job's work root. The
`windowsHelper` receipt records the job lease and executable SHA-256. It records
protocol 12 only after the uploaded executable answers the native probe.
A lost upload response permits read-only inspection of the same job and one
retry if the entire helper directory is absent. A caller deadline applies to
both attempts and the inspection.
A partial or foreign installation requires baseline restoration.

Local jobs install the helper after workspace initialization, before source
upload or the first native command. Source upload uses its
existing deadline. Each Parallels helper request checks the exact job lease and pins the
executable against writes and deletion while checking its SHA-256 and running
the command. One helper invocation reads up to four consecutive artifact ranges
from an aligned offset and holds the archive and its parent directories open
for the whole batch. The helper checks the archive's size and reads at most
1 MiB per range. The host validates each complete LF-delimited Base64 response, including the
line framing and each chunk's exact length, before acknowledging the batch.
It verifies the complete ZIP's size and digest as it stages the decoded bytes.
The host waits for acknowledgment before requesting more ranges.
A transport retry repeats the same batch.
The host publishes the synced archive only within the collection deadline.
Actions recovery uses the recorded producer only if its digest still matches
the host pin. Complete pending recoveries with
their original controller before upgrading. The current controller restores the
baseline when an earlier or incomplete receipt cannot authorize collection.

## Acceptance checks

Native host fixture tests exercise ownership refusal, baseline restoration,
source retransmission, lost native command responses and checksummed artifact
publication with a disposable Parallels CLI stub. Native Windows helper tests
cover exact command execution, source extraction, runner supervision and
artifact range reads. These fixtures require no configured VM or GitHub runner.
Use the [native lifecycle check](OPERATIONS.md#native-lifecycle-check) and a real
local verification plan to validate transport and baseline restoration on a
dedicated Windows ARM64 worker.
