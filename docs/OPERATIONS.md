# Host and controller operation

Use the installed `vm-runner` command for normal operation. Commands under `tools/`
and base-image builders run from a reviewed source checkout.

Use this guide to prepare profiles for local jobs as well as Actions. The
[local verification guide](LOCAL-VERIFICATION.md) owns source capture, commands
and result inspection; [controller releases](CONTROLLER-RELEASE.md) owns
launchd installation, switches and rollback.

## Host setup

### Host tools

Install [VM Runner](../README.md#install) for normal operation. Use the
[development checks](../README.md#develop-vm-runner) when working from a checkout.
Install only the host tools for the jobs you will run:

| Use                                          | Host tools                                                          |
| -------------------------------------------- | ------------------------------------------------------------------- |
| Checkout and checks                          | Git and `mise` for Python and check tools.                          |
| Actions management and private source export | Authenticated `gh`.                                                 |
| macOS workers                                | Native Tart on Apple Silicon.                                       |
| Rebuild macOS bases                          | Pinned Xcode; Packer only for the macOS 26 restore.                 |
| Windows workers                              | UTM and its `utmctl` CLI. Existing Parallels profiles use `prlctl`. |

Set `host.tart` to the native [Tart executable](https://github.com/openai/tart/releases/tag/2.41.1).
The Apple base builders require this exact 2.41.1 release and its guest-agent
and networking support.
The Homebrew example points to the app executable rather than the shell launcher.
With another Homebrew prefix, append `/libexec/tart.app/Contents/MacOS/tart` to
`brew --prefix tart`.
An `exec` transition after process capture changes command identity and prevents
cleanup from assuming ownership. Xcode, Python and project tools used by jobs
run in the guest. The controller does not accept OS or Xcode agreements, change
permissions or install host services.

`preflight` checks the native executable for enabled Tart profiles and verifies
the identities of enabled repositories. Its summary lists all configured profiles
and repositories. VM Runner also checks the executable before cloning and
starting a guest. When this check fails, the controller leaves affected macOS
jobs queued and continues evaluating Windows jobs. For a shell launcher error,
set `host.tart` to the executable inside `tart.app`.
If an interrupted job still needs cleanup, run `recover` with its previous
configuration before changing the path.

### Configuration and first probe

Generate a private copy of the installed package's example without overwriting
an existing host configuration:

```sh
(
  umask 077
  set -C
  vm-runner config-example >local.toml
)
```

[`vm_runner/config.example.toml`](../vm_runner/config.example.toml) is the canonical bundled template; `config-example`
prints it unchanged. It contains disabled examples and placeholder identities,
not a ready-to-run host configuration. A checkout ignores its root `local.toml`
and `mise.local.toml`. Keep host configurations in private storage.

The example puts state, leases and receipts under
`~/Library/Application Support/vm-runner/state`. Keep this directory on internal
storage. Actions and direct verification must share its exact path. The example
Tart inventory is `~/.tart`; an Apple build uses the `tart/` directory under its
work directory. Windows storage is set separately by the Windows profile's
`home`.

On an existing host, retain its configured state path when upgrading or renaming
the controller. A new package name or example default does not create a separate
execution domain for the same VMs.

Keep only the profiles and host resources you intend to use. A UTM-only
configuration needs `host.state` and `host.utmctl`, without Tart paths or tools.
Existing Parallels profiles use `host.prlctl`. Set each Windows profile's
`os_build` to the integer Windows build measured in its base.
Local verification needs neither repository enrollment nor Actions runner assets;
omit `repositories` and `runner` when using only `verify-workspace` or `probe`.

To select VM storage in the environment, set `host.tart_home = "${TART_HOME}"`
and/or `profiles.windows-11.home = "${VM_RUNNER_WINDOWS_VM_HOME}"` in `local.toml`.
Export absolute paths before running the controller or generating its LaunchAgent:

```sh
export TART_HOME='/Volumes/CI Storage/Tart'
export VM_RUNNER_WINDOWS_VM_HOME='/Volumes/CI Storage/UTM/Windows 11.utm'
```

The generated LaunchAgent records only the path variables that the configuration
explicitly references. A literal TOML path takes no override from the environment.
Regenerate the agent to change its paths. Keep state and logs on internal storage.
For an external Tart store, set `host.tart_volume_uuid` to the APFS **Volume UUID**
reported by `diskutil info` for the mounted volume. The pinned store must already
exist on that volume. While the volume is unavailable, the controller leaves
its macOS jobs and any Windows jobs using unavailable external storage queued.
A remount of the same
volume can change its device number; the stopped base still has to match its
registered path, inode and guest identifiers. Moving the files to another volume
requires verifying and recording the bases at the new location.

A profile with an immutable vendor `image` can fetch that image if missing
when it first clones. A local Apple prepared profile takes its inventory and
identity from the [Apple build receipt](../provisioning/README.md#build-or-recover-macos-bases).

Validate a candidate configuration before touching host state. This mode uses
the same configuration loader as ordinary `preflight` and can run without a
controller lease, VM tools or GitHub access. It reports unknown settings with
their table names. When upgrading, review any reported settings and remove
obsolete entries from a copy before using it on the host.

```sh
vm-runner --config local.toml preflight --config-only
```

On a new, dedicated host with no controller running, try the macOS probe:

```sh
vm-runner --config local.toml probe macos-26
```

The sample disables all Actions repositories and profiles. The explicit probe
checks the selected host executable before opening the shared controller state.
It does not enroll a repository or start the daemon. Replace the placeholder
Windows VM and snapshot IDs before any Windows probe.

## macOS profile adoption and storage migration

Use a separate candidate configuration. [Build the Apple bases](../provisioning/README.md#build-or-recover-macos-bases)
into one private internal work directory for both macOS profiles. Set
`host.tart_home` to the absolute path of that directory's `tart/`. Keep
`host.state`, the repository allowlists, runner pins and every Windows profile
field unchanged during the move.

For each Apple profile, set `os_major` to `26` or `27` and set
`tools_root = "/Users/admin/navi-ci-tools"`, the path installed by both Apple
recipes. Use `VM_RUNNER_TOOLS_ROOT` when reading the path from the guest
environment. Copy
`name`, `manifest_sha256` and the complete `identity` from its own successful
`<name>.json` into `profiles.<profile>.prepared_base` and its `identity` table.
Remove both the profile's `image` and the old `prepared_base.image`. For a
vendor-derived profile, retain the immutable vendor digest in both places if
using a prepared base. Do not set an Apple base to the vendor's manifest digest.
The identity includes device and inode as well as the path and guest identifiers;
an old receipt cannot register a base at a new location.

1. Verify a fresh clone of each candidate and run representative checks for its
   intended consumers. Cover the product's actual native toolchain and any
   cold dependency setup: the Apple build verifies runtime tools and an offline
   clone, not the projects that use them. If a consumer pins the old manifest,
   update its approved value together with the profile after verifying the
   candidate. Do not make a different manifest appear to be the old one.
2. Keep the original configuration, release and stopped Tart inventory for
   rollback. Use the [idle switch](CONTROLLER-RELEASE.md#switch-an-idle-host)
   to point launchd at the verified release and candidate configuration. Do
   not move controller state as part of the VM storage change. If state must be
   moved separately, recover outstanding jobs and stop the idle controller,
   then move its state intact and update every configuration that uses it.
3. Verify real self-hosted jobs for the enabled macOS profiles and representative
   consumers. Check the GitHub results against the controller receipts: source
   commit, profile, clone source and the candidate controller fingerprint.
   Confirm clone cleanup and runner deregistration. A local probe or successful
   UI test alone does not establish that Actions no longer use the old store.
4. Retire the old Tart inventory only after macOS CI works without it. Check
   the live configuration, process and outstanding recovery records for old
   storage references. Stop or finish all jobs that can still use that inventory,
   and check that all VMs in it are stopped. Delete only the identified Tart VMs
   and the owned Tart storage. Preserve unrelated VM storage and its backups;
   retiring a Tart inventory does not retire a Parallels VM or its snapshots.

## Operation

### Start and recover the controller

Keep base images stopped and free of repositories, runner registrations and secrets.
Enable a profile only after its native OS checks pass. Enable a repository only
when its workflows' toolchains and source-access credentials are provisioned.
Select those ready profiles in each repository's `profiles` list. Before relying on
a profile for builds or UI tests, verify those workloads on the prepared guest.

```sh
vm-runner --config local.toml preflight
vm-runner --config local.toml probe macos-27
vm-runner --config local.toml probe windows-11
vm-runner --config local.toml serve --once
vm-runner --config local.toml serve
vm-runner --config local.toml recover
```

`serve --once` processes one currently queued eligible job and exits; without an
eligible job it exits immediately. `serve` waits for more jobs. Stop with Ctrl-C
or SIGTERM. The controller stops its worker, discards the Tart or UTM clone or
restores the designated Parallels baseline, and deregisters its runner. SIGKILL/power loss requires
`recover` (also run before every serve/probe). Local jobs additionally publish a
durable `local-job.json` pointer before creating a VM. A new local job or controller
recovery cleans up a dead owner through that exact receipt; changed identities or
incomplete cleanup block execution. Recovered results are always failures. A live
owner is never stopped, and a pending Actions receipt requires the CI service
rather than making local verification call GitHub.
Recovery checks disk identity and PID/start-time/command identity before stopping
anything. Local recovery and queue diagnostics verify the registered receipt
through its opened directory. Linked or replaced receipts invalidate that read.
An unverified partial clone or changed identity needs inspection. Keep one state
directory per host.
If GitHub identity verification fails, recovery still cleans up its verified
local VM. The receipt stays pending with the verification error. Restore the
approved repository enrollment and GitHub access to retry runner cleanup.

If a stopped/lost guest cannot acknowledge cancellation, the controller waits for
normal cancellation and then force-cancels that same run attempt before removing
its busy registration. It never force-cancels a newer attempt or a VM with changed ownership.
Normal deadline/shutdown first gives the live worker time to acknowledge
cancellation. Lost workers can require GitHub's five-minute server cancellation
window; incomplete provider cleanup remains explicit and blocks new execution.

If GitHub pagination returns an inconsistent inventory, discovery discards all
candidates and scans again from the first page once. If the second scan is also
inconsistent, the daemon logs it and waits for the normal polling interval.
`serve --once` reports the failure instead. Neither command starts a job from an
incomplete scan. Discovery runs at most four concurrent reads and selects the
oldest eligible run. Idle repositories need no metadata request. The controller
rechecks candidate identity, workflow and run attempt before execution. It
skips assigned jobs and rechecks the selected job before preparing sources and
before registering a runner. A rejected refresh records its reason in
`queueRejection`. Set `host.poll_seconds` for the enrolled repository count and
API budget.
Interrupting discovery reaps its owned reads; mutations are never replayed
automatically.

### Diagnose a queued run

For a run that appears stuck in the queue, use the read-only diagnostic from the
reviewed VM Runner checkout root, with that checkout's Python environment:

```sh
python3 -B -m tools.queue_status --config local.toml OWNER/REPO RUN_ID
```

The diagnostic writes JSON to stdout. Exit status 0 means the diagnostic
completed, even if it found a queue stall. Invalid configuration or a GitHub API
error exits nonzero. It compares the direct run and its exact-attempt jobs with
the enrolled branch's workflow-run indexes for `queued`, `in_progress`, and `pending`. Each
index and the exact-attempt job list is bounded to three pages (300 entries),
and an incomplete or changing snapshot is reported explicitly. The report also
checks canonical repository identity, its configured visibility/default branch, and the
controller's repository, workflow, and profile allowlists.

Read `finding` first: `not_in_controller_index` means the direct API showed a
queued eligible job but the run was absent from all three complete lists.
`job_profile_not_allowed` means no queued job matched the permitted runner labels;
`worker_busy` means another execution was observed on the host. An incomplete
index or job list is inconclusive, even when no matching entry was seen.

An eligible job visible to discovery may still be waiting; visibility does not
mean the controller selected it. Local state is observed without taking an
execution lease, so it does not prove the host is idle. If the run is changing
state, repeat the diagnostic once after a polling interval. It reports the
current snapshot only; a terminal run cannot reconstruct a missing queue entry
from earlier in the run. The diagnostic does not dispatch or cancel runs,
restart the controller, or change local state.

### Run under launchd

For the first installation or a later switch, use [Controller releases](CONTROLLER-RELEASE.md).
It stages and verifies a versioned release and plist before installing it.

The generated agent uses a fixed `PATH`. Homebrew and macOS system directories
keep their precedence, with the Nix system profile `/run/current-system/sw/bin`
as a fallback. Set an absolute [`host.gh`](#github-access) to select a different
GitHub CLI without changing which other tools the agent finds.

The agent uses standard scheduling so native guest-control subprocesses do not
inherit launchd's Background resource class. It still releases the execution
lease while idle.

For a new installation, set `host.launch_agent_label` to use your own launchd
identity. Omitting it uses `com.naviapps.vm-runner`. Keep the same label when
switching an existing controller. Use the label and live plist path from
[release staging](CONTROLLER-RELEASE.md#stage-and-identify-the-release) to inspect
the service with `launchctl print "gui/$(id -u)/$launch_label"` and stop it while
idle with `launchctl bootout "gui/$(id -u)" "$live_plist"`.
launchd opens `~/Library/Logs/vm-runner/controller.log` before Python can receive
volume access, so the log stays in the user Library even when VMs are on an external disk.
Stop the agent before manual `probe`, `recover` or `serve --once` operations.
The daemon lease permits only one poller. A separate execution lease serializes
Actions and local VM jobs; idle polling releases it, so `verify-workspace` needs no
service restart. A busy execution fails locally before creating a VM or result.
Recreate the agent when changing its immutable release path, config path or
interpreter. It contains no credentials
and does not install a VM runner service or change host power/security settings.

### Receipts and artifacts

Receipts and VM/runner output live in the configured state directory; each receipt identifies
the exact repository ID, source SHA, run, attempt, job, VM and runner. Successful
runner exit alone is not job success: GitHub's terminal conclusion is authoritative.
Both providers allow up to 90 seconds for GitHub's terminal result to propagate
after runner exit, within the overall job deadline.
Job timeout and boot timeout are separate. Tart guest readiness and prepared-tool
manifest verification share one boot deadline. No source checkout, host folder,
clipboard, audio or USB sharing is configured. No GitHub artifact/cache upload is
added by this controller. Retain or remove local logs under the owner's retention policy.

Repositories can explicitly enable local artifact collection. A workflow writes
its native results/packages below `VM_RUNNER_ARTIFACTS_DIR`; after GitHub reports a terminal
job result, the controller retains a checksummed ZIP beside the local receipt before
restoring the guest. Only a complete archive is published; an existing destination,
including a symbolic link, is never replaced. Transfers are limited to 64 MiB. The host never extracts or
executes those guest outputs. This is local retention, not a GitHub artifact upload
or proof that a particular packaged runtime passed acceptance.
Windows collection requires the provisioned Python runtime under `tools_root`;
it supports long paths and hidden files, rejects links and transfers bounded chunks.
The ZIP clamps modification times to its supported date range while leaving the
original files untouched.
Windows collection also applies the 64 MiB limit to the total uncompressed inputs
before hashing or creating the ZIP. Keep build caches outside the artifact directory.
The owner file reserves the source root. Windows fingerprints the source bytes
while writing the entries and records the result in the ZIP comment. It also
hashes the ZIP as it writes it, including its final directory, within the archive
size limit. Before reusing a completed archive after a lost transport response,
Windows retention verifies ownership, current source bytes and ZIP entries.
Bounded transport retries never repeat
runner startup or native OS effects. The [local Windows API reference](LOCAL-VERIFICATION.md#local-windows-arm64-acceptance)
describes its workspace, upload and collection recovery rules.
The receipt preserves GitHub's terminal conclusion even if artifact retention fails;
the overall controller outcome and VM cleanup are recorded separately. The Tart
collector reports an invalid artifact root or failed size probe as a collection
failure, with probe diagnostics in `vm.log`.

If a controller dies during a Windows Actions job, recovery checks the exact
GitHub job, run attempt, commit and runner. For a verified terminal job, it can
retain enabled artifacts before cleaning up the VM if the recorded guest runner
is also verified to have exited. Recovery limits the transfer to three minutes
and preserves the server conclusion if artifacts cannot be retained. It then
discards the UTM clone or restores the Parallels baseline and removes the runner.

See [Windows transport and acceptance](WINDOWS-TRANSPORT.md) for guest runner
ownership, loss recovery, and the opt-in lifecycle fixture.

## GitHub access

Authenticate `gh` on the host only. Set `host.gh` to an absolute executable path
to use the same CLI for controller API requests, private dependency bundles and
the controller's maintenance commands. The default resolves `gh` on `PATH`.
A dedicated GitHub App installation token
or fine-grained token can be supplied to `gh` through `GH_TOKEN`, restricted to the
selected repositories: repository Administration write for JIT runner
registration/removal, Actions write for cancellation/readback, and Metadata read.
For private dependency bundles, grant the host credential Contents read on each
private repository whose pin files or source the controller reads.
Existing host CLI authentication also works for supervised setup. Do not give the
management credential to a guest, a workflow secret, a command-line argument or a
base image. The controller transmits a one-job JIT configuration through stdin;
the official runner consumes and clears its environment input before running a job.
Workflow checkout uses its own `GITHUB_TOKEN`; cross-repository checkout needs a
separate read-only credential unless using the source-bundle path below. Update a
runner archive's official URL and SHA-256 together. VM Runner verifies host-cached
archives against the configured digest and repairs a mismatched cache with a
verified download. An interrupted download or a mismatched replacement leaves the
existing cache file in place.

Prepared guests can supply the official archive at `tools_root/runner-cache/<sha256>.zip`
(Windows) or `.tar.gz` (macOS). A hit avoids transfer from the host, but the worker
still copies the archive into a fresh private job directory and verifies its hash
before extraction. Only an absent guest cache allows transfer; an unsafe or corrupt
guest cache fails. Runner registration is ephemeral for every Actions job.

### Private dependency enrollment

Enroll dependency repositories by exact repository ID under the consumer's
configuration. The host reads the pin files from the job's exact commit and
exports complete Git bundles using host `gh` authentication.

| Enrollment        | Consumer pin file            | Selection                                                                                                              |
| ----------------- | ---------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `cargo_sources`   | `Cargo.lock`                 | Every Git dependency needs an enrolled `https://github.com/OWNER/REPO.git` URL with the full resolved commit as `rev`. |
| `swift_sources`   | `tools/swift-packages.json`  | Export only enrolled pins. The consumer may omit enrolled repositories from its pins.                                  |
| `tooling_sources` | `tools/tooling-sources.json` | The pin set must match the consumer's tooling allowlist exactly.                                                       |

The Swift and tooling files map names to full lowercase commit SHAs, for example
`{"example/build-tools":"<full 40-character lowercase commit SHA>"}`. Configure
`[repositories."example/desktop-app".tooling_sources."example/build-tools"]` with
the dependency's ID and expected visibility and default branch. Update revision
pins in the consumer file. A repository shared across dependency kinds must use
the same identity and commit. Conflicting entries fail before VM startup.

The controller checks repository identities sequentially and prepares up to four
verified Git bundles at a time. It writes the entries in pin order and publishes
the source archive only after every bundle succeeds. A failed export stops and
reaps the active Git processes and removes the temporary staging directory.

Guests verify archive and bundle hashes and revisions, then redirect pinned
dependency URLs to job-private bare mirrors. Credentials and controller
configuration stay on the host. Dependency checkout and execution take place
in the guest. Cargo uses the Git CLI, and public downloads use their usual
sources. For bundled jobs, `VM_RUNNER_SOURCE_MANIFEST` points to
`sources/manifest.json` with repository revisions, bundle names and SHA-256
digests. Direct workspace checks expose their
[captured workspace source](LOCAL-VERIFICATION.md#verify-the-captured-source) separately.

Enroll tools separately from runtime packages, including VM Runner when the
consumer imports its local verification API. Consumers and dependency producers
own their build and artifact checks.

### Approved Windows x64 SDK tooling

For a separately reviewed Windows x64 SDK tooling revision, add
`windows_x64_sdk_tooling` to the consumer's repository enrollment on the host.
The repository must already be present in that enrollment's `tooling_sources`
allowlist.

```toml
windows_x64_sdk_tooling = { repository = "example/build-tools", revision = "<full commit SHA>" }
```

Use a full lowercase SHA that the host can fetch from the enrolled repository.
The controller takes the approval from its local configuration. For a Windows
job it fetches the approved commit into a second ref in that tooling bundle.
The source manifest, bare mirror HEAD and URL redirect continue to use the
consumer's ordinary immutable tooling pin.

The owned Windows guest verifies the second ref and creates a separate detached
checkout. A successful source setup and sealed x64 .NET evidence allow the
runner to set `VM_RUNNER_SDK_TOOLING_X64_SOURCE` to that checkout and
`VM_RUNNER_DOTNET_X64_BIN` to the x64 SDK executable. A workflow can compare the
checkout's commit with its own approved SHA before importing tooling.

### Workflow eligibility

Only allowlisted workflows in selected repository IDs and exact ARM64
profile/run/attempt labels are eligible. Each repository selects its expected
`visibility`, `default_branch` and `events`. The defaults are private, `main`,
and push/manual runs. Explicit scheduled runs and public repositories are also
supported; fork/PR and workflow-run events are rejected. Each eligible run must
originate in the enrolled repository on its expected default branch.

`host.runner_label` defaults to `vm-runner`; `host.run_label_prefix` defaults to
`vm-runner-run`. For example, a macOS job using those defaults and a `macos-26`
profile selects:

```yaml
runs-on:
  - self-hosted
  - macOS
  - ARM64
  - vm-runner
  - macos-26
  - ${{ format('vm-runner-run-{0}-{1}-{2}', github.run_id, github.run_attempt, 'macos-26') }}
```

All labels must match exactly. Give each profile one job per workflow run. The
run-specific label prevents an unrelated queued run from claiming a new VM.
Use `self-hosted` labels exclusively; there is no hosted fallback. Repository
identity, visibility and default-branch changes fail closed until enrollment
is updated.

The project's workflow supplies its checkout and commands. Changing a label
requires coordinating the workflow and controller.

### Native lifecycle check

Use the [runner lifecycle workflow](../.github/workflows/runner-check.yml) from
an enrolled controller. It runs only by manual dispatch. Enroll
`.github/workflows/runner-check.yml` for `workflow_dispatch`. Its label inputs
match the bundled defaults. For a controller with custom labels, enter the
values from `host.runner_label` and `host.run_label_prefix` when dispatching.

Before dispatching, confirm the host owner has authorized the selected profile
and that the controller can take the execution lease. A Windows profile must
refer to the designated VM and its clean baseline. Use the success case to
verify normal execution, the failure case to observe the guest's nonzero exit,
and the wait case to observe cancellation after the job has started. Check
both the GitHub conclusion and the controller receipt for runner deregistration
and VM cleanup. For an unfinished receipt, follow the
[interrupted-job recovery procedure](#start-and-recover-the-controller).

## Platform boundary

### macOS ARM64

The macOS provider uses Tart/ARM64. The OS is measured inside each guest, never
inferred from a VM name or image tag. The example macOS 27 vendor image is for
lifecycle checks; the Apple 27 recipe installs Xcode. Follow the
[readiness checks](#start-and-recover-the-controller) before enabling a profile.

### Windows ARM64

#### UTM worker

Use a dedicated, registered [UTM](https://getutm.app/) QEMU VM with hardware
virtualization, Windows 11 ARM64, UEFI, TPM 2.0 and an activated Windows license.
Install UTM Guest Tools and verify that the guest agent runs. Set `host.utmctl`
to the executable in the UTM app bundle, normally
`/Applications/UTM.app/Contents/MacOS/utmctl`. Open UTM as the controller user
and complete any macOS Automation prompts before unattended use.

Use a Windows account reserved for this VM and configure it to reach an unlocked
console when the VM boots. VM Runner waits for the console and installs its
command bridge only inside the job clone. Prepare native ARM64 `python.exe` and
`pythonw.exe` in `tools_root/python` as described in the
[Windows provisioning recipe](../provisioning/windows/README.md). Keep the
configured `work_root` present and empty. Keep `workspace_root` short, for
example `C:\w`, and empty if present. Prepare Git, Rust, .NET and MSVC for jobs
that use them. Do not save project sources or runner credentials in the base.

Before shutdown, remove the installer and Guest Tools media, keeping only
internal writable QCOW2 disks without backing images. Disable directory sharing,
clipboard sharing, USB sharing and audio. Remove custom QEMU arguments. Select
emulated networking without port forwarding. The stopped bundle must retain its
EFI and TPM data and belong to the controller user. Keep day-to-day interactive
work in a separate VM.

Find the stopped VM's UUID with `utmctl list`, then inspect its registered
identity and full bundle digest from the reviewed VM Runner environment:

```sh
python3 -m vm_runner.utm "$vm_id"
```

Use the reported `vm_id`, `vm_name`, `home` and `baseline` in the UTM profile.
The ID is a lowercase UUID, `home` is the canonical absolute `.utm` path, and
`baseline` is the digest of the stopped bundle, including EFI and TPM files.
Set `dedicated = true` for names without the `vm-runner-` prefix. Set
`clone_timeout` if the default 1800 seconds is insufficient. For a toolchain
profile, record `provisioning_sha256` and follow the
[build evidence procedure](LOCAL-VERIFICATION.md#seal-a-windows-baseline-with-build-evidence).

Start from the disabled `[profiles.windows-11]` block in the
[bundled example](../vm_runner/config.example.toml). Use the inspector's fields
and the actual guest paths and build number.

Each job uses a fresh clone and leaves the base stopped. VM Runner verifies the
clone's registered identity and isolation settings, then removes the clone and
checks the original base digest during cleanup. Run `probe windows-11` using the
candidate configuration, followed by a representative local job. Before
switching an enrolled controller, verify the intended Actions job and its
cleanup. Use the same state directory and the
[idle release switch procedure](CONTROLLER-RELEASE.md#switch-an-idle-host).

#### Existing Parallels worker

Recover existing Parallels leases with their original host profile and `prlctl`.
The existing configuration can remain in service while validating a UTM base.

Use a **dedicated Parallels VM** with stable hardware identity, a licensed and
activated OS, installed tools and a clean, powered-off baseline. Use a
[Parallels edition with `prlctl` support](https://kb.parallels.com/en/129781).
Open Parallels Desktop as the controller user and complete any first-run prompts
before probing. If `prlctl` cannot initialize in unattended mode, open Parallels
Desktop in that user's logged-in session and confirm that `prlctl list -a` sees
the designated stopped VM before retrying. If
converting an existing VM, keep a backup until the replacement passes native
acceptance. Set `dedicated = true` explicitly if its registered name does not
start with `vm-runner-`. The controller still requires the exact registered UUID,
name, home and baseline. Jobs restore that baseline, so keep interactive work in
a separate VM. Enable
Parallels guest control explicitly while disabling folder, clipboard, app, audio
and automatic peripheral sharing. Preserve TPM, Secure Boot and activation.
Boot readiness waits for a logged-in, unlocked input desktop as well as guest
control. An early PowerShell response alone does not make the desktop ready.
The controller checks the native session; it does not unlock
Windows or change passwords, lock or sleep policies. It keeps the system awake
only for the lifetime of a job. Install a standard ARM64 Python runtime at
`tools_root/python/python.exe` for the transport helpers. Install Git, Rust,
.NET, MSVC and other tools as required by
the consumer's command. The [Windows provisioning recipe](../provisioning/windows/README.md)
stages and verifies these tools on an already activated worker.
Configure [sealed build evidence](LOCAL-VERIFICATION.md#seal-a-windows-baseline-with-build-evidence)
for profiles that require a verified native ARM64 or x64 build target. The
controller leaves affected Actions jobs queued if their evidence is unavailable.
The official ARM64 runner is installed in a
new private work directory for each job. Do not seal sources or runner credentials
into the baseline. Keep `workspace_root` short (for example `C:\w`): GitHub nests
repository names inside it, and SDK artifacts add deep framework paths. Git's
long-path setting is isolated in a per-job config file; no host or guest global
Git configuration or Windows policy is changed. The profile's `work_root` must
exist and be empty in the stopped baseline. Its `workspace_root` must be empty
if present.
Shut down the prepared VM and record its powered-off snapshot GUID, exact
home/name/UUID and OS build in the [local profile](#configuration-and-first-probe).
The provider refuses a running machine or a changed identity and restores that
same baseline after each job.
Do not clone an active human VM or create a chain of job snapshots. Run
`vm-runner --config local.toml probe windows-11` to check the transport Python
at the configured `tools_root`. Run a representative local command before
adopting a profile. For Actions use, also verify an actual self-hosted job.
Native x64 hosts are outside this single-Mac deployment. Existing SDK x64 artifacts
and cross-build capabilities remain product concerns.
