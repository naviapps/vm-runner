# Host and controller operation

Use the installed `vm-runner` for local jobs, Actions, and controller maintenance.
See [local verification](LOCAL-VERIFICATION.md) for source capture and results,
and [controller releases](CONTROLLER-RELEASE.md) for launchd installation,
switches and rollback.

## Host setup

### Host tools

Install [VM Runner](../README.md#install) for normal operation. Use the
[development checks](../README.md#develop-vm-runner) when working from a checkout.
Install only the host tools for the jobs you will run:

| Use                                          | Host tools                                   |
| -------------------------------------------- | -------------------------------------------- |
| Checkout and checks                          | Git and `mise` for Rust and check tools.     |
| Actions management and private source export | Authenticated `gh`.                          |
| Actions runner archive download              | System `/usr/bin/curl`.                      |
| macOS workers                                | Native Tart on Apple Silicon.                |
| Receipt discovery and transfers              | [`vm-runner-receipt`](../README.md#install). |
| Windows workers                              | Parallels Desktop and `prlctl`.              |

Set `host.tart` to the native [Tart executable](https://github.com/openai/tart/releases/tag/2.41.1).
This release supports guest-agent execution and offline guest networking.
The Homebrew example points to the app executable rather than the shell launcher.
With another Homebrew prefix, append `/libexec/tart.app/Contents/MacOS/tart` to
`brew --prefix tart`.
An `exec` transition after process capture changes command identity and prevents
cleanup from assuming ownership. Xcode and other project tools used by jobs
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

Generate a private copy of the bundled example without overwriting
an existing host configuration:

```sh
(
  umask 077
  set -C
  vm-runner config-example >local.toml
)
```

[`config.example.toml`](../config.example.toml) is the bundled template.
`config-example` prints it unchanged, with disabled examples and placeholder
identities that require host-specific configuration. A checkout ignores its root `local.toml`
and `mise.local.toml`. Keep host configurations in private storage.

The example puts state, leases and receipts under
`~/Library/Application Support/vm-runner/state`. Keep this directory on internal
storage. Actions and direct verification must share its exact path. The example
Tart inventory is `~/.tart`. Windows storage is set by the Parallels profile's
`home`.

On an existing host, retain its configured state path when upgrading or renaming
the controller. Keep the same execution domain for all jobs using those VMs.

Keep only the profiles and host resources you intend to use. A Parallels-only
configuration needs `host.state` and `host.prlctl`, without Tart paths or tools.
Set each Parallels profile's `os_build` to the integer Windows build number
expected in its configured baseline.
Local verification needs neither repository enrollment nor Actions runner assets;
omit `repositories` and `runner` when using only `verify-workspace` or `probe`.

To select VM storage in the environment, set `host.tart_home = "${TART_HOME}"`
and/or `profiles.windows-11.home = "${VM_RUNNER_WINDOWS_VM_HOME}"` in `local.toml`.
Export absolute paths before running the controller or generating its LaunchAgent:

```sh
export TART_HOME='/Volumes/CI Storage/Tart'
export VM_RUNNER_WINDOWS_VM_HOME='/Volumes/CI Storage/Parallels/Windows 11.pvm'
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

A profile with an immutable vendor `image` can fetch that image when it first
clones. A profile with a [prepared base](#macos-profile-adoption-and-storage-migration)
uses the exact identity of a stopped VM in its configured Tart inventory.

Validate a candidate configuration before touching host state. This mode uses
the same native TOML loader as ordinary `preflight` and can run without a
controller lease, VM tools or GitHub access. Configuration uses strings,
booleans, signed 64-bit integers, finite numbers, arrays and tables. The loader
reports unknown settings with their table names. When upgrading, review any
reported settings and remove obsolete entries from a copy before using it on
the host.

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

Use a separate candidate configuration and set `host.tart_home` to the absolute
path of its Tart inventory. Keep the same `host.state` to share the execution
lease. During a Tart storage move, retain the repository allowlists, runner
pins and Windows profiles.

A pinned vendor image can run directly. Use `prepared_base` when a project
needs a locally prepared VM with a sealed tool manifest.

### Create a candidate base

Run a project-owned [local plan](LOCAL-VERIFICATION.md#local-execution-api-and-cli)
with `publishBase` to install tools in an owned Tart clone and retain a new
stopped base. The selected profile must specify `os_major` and an absolute
guest `tools_root`. Start from its pinned vendor image or existing prepared
base. The guest account must be able to shut down macOS noninteractively with
`sudo -n /sbin/shutdown -h now`.

Keep the provisioning recipe and inputs outside controller state. Install and
check the tools, write `manifest.json` under `tools_root` describing their
inputs and revisions, and remove temporary setup files. Keep repositories,
credentials and runner registrations out of the resulting image. The runner
removes its lease-owned guest work directory before publication. Leave its
lease marker intact.

For example, in a private copy of the current configuration `provision.toml`, set
`tools_root = "/Users/admin/tools"` in the macOS 26 vendor image profile,
adjusting the path to its guest account. The following source-free recipe
installs a small executable and its manifest. Choose a new base name for each
candidate.

```sh
recipe=$(mktemp -d)
cat >"$recipe/provision.sh" <<'SH'
set -eu
tools_root=$1
mkdir -p "$tools_root"
cat >"$tools_root/example-check" <<'TOOL'
#!/bin/sh
set -eu
test "$(/usr/bin/uname -m)" = arm64
printf 'example-check 1\n'
TOOL
chmod 755 "$tools_root/example-check"
"$tools_root/example-check"
tool_sha256=$(shasum -a 256 "$tools_root/example-check" | cut -d ' ' -f 1)
printf '{"example-check":{"sha256":"%s"}}\n' "$tool_sha256" >"$tools_root/manifest.json"
SH
recipe_bytes=$(stat -f %z "$recipe/provision.sh")
recipe_sha256=$(shasum -a 256 "$recipe/provision.sh" | cut -d ' ' -f 1)

cat >"$recipe/plan.json" <<EOF
{
  "schema": 1,
  "commandInput": {
    "path": "$recipe/provision.sh",
    "bytes": $recipe_bytes,
    "sha256": "$recipe_sha256"
  },
  "steps": [
    { "argv": ["/bin/sh", "-s", "--", "{tools_root}"], "stdin": true, "timeout": 60 }
  ],
  "publishBase": { "name": "macos-26-example-v1" }
}
EOF
vm-runner --config provision.toml preflight --config-only
job_directory=$(vm-runner --config provision.toml run-local-plan macos-26 \
  --results "$recipe/results" --candidate-config candidate.toml <"$recipe/plan.json")
```

The execution lease is shared with local jobs and Actions. Publication follows
successful installation, checks and any requested collection and postprocessing.
The runner hashes the nonempty JSON manifest (an ordinary file of at most 1 MiB),
checks the optional `manifestSha256`, syncs the guest and observes clean shutdown
before cloning. The destination must be a new name. An existing base is
preserved. A failed or interrupted publication can require inspection of a
partial destination through the recovery receipt. When the recipe needs
additional files, supply a checksummed source TAR as for a regular local plan.

### Start from a local seed

For a VM created from an Apple restore image, complete the initial
[macOS setup](#macos-arm64) and shut it down cleanly. Read the stopped seed's
identity from the Tart inventory used by the runner.

```sh
vm-runner-receipt --tart-host-v1 fingerprint "$tart_home/vms/$seed"
```

Add `seed` to the plan's `publishBase` object with its local VM `name` and the
complete fingerprint as `identity`. Use a valid configured Tart profile with
the seed's observed `os_major`, desired `tools_root` and resource settings.
The seed overrides the profile's clone source for this plan. Provisioning
uses the same steps and does not require an existing tool manifest in the seed.
The published candidate has no vendor image provenance.

### Use an externally built Tart base

Packer or another image builder can prepare a local base directly in the
configured Tart inventory. Keep the build recipe and inputs, including the exact
SHA-256 of the final guest `tools_root/manifest.json`. The manifest must be an
ordinary, nonempty JSON file of at most 1 MiB. Shut down the candidate cleanly
and complete the build before capturing its fingerprint. Wait for native
acceptance before enabling an Actions profile.

Use a valid configuration template with the same `host.state` as the controller,
the candidate's `host.tart_home`, and a Tart profile with the candidate's
`os_major`, absolute guest `tools_root` and tool settings. Capture the
fingerprint in a private directory:

```sh
(
  umask 077
  set -C
  vm-runner-receipt --tart-host-v1 fingerprint "$tart_home/vms/$base_name" >base-identity.json
)
vm-runner --config template.toml candidate-config macos-27 \
  --local-base "$base_name" base-identity.json "$manifest_sha256" --output candidate.toml
vm-runner --config candidate.toml preflight --config-only
vm-runner --config candidate.toml probe macos-27
```

The command checks the exact fingerprint and stopped Tart inventory entry
without starting the guest. It writes a new mode-0600 configuration with
`prepared_base` in the chosen profile and removes that profile's previous
vendor `image` pin, if present. The template and VM are read-only inputs.
The probe takes the shared execution lease and boots a disposable clone. It
checks the manifest against the configured SHA-256 before running guest
inspection and records the observed digest in `preparedManifestSHA256`.
Retain the fingerprint and probe receipt alongside the build evidence.

### Verify and adopt the candidate

The result directory printed by `run-local-plan` contains `lease.json` and
`vm.log`. Retain the plan, exact provisioning inputs and finished receipt in
private maintenance storage. `provisioningInputs` records the exact plan digest
and the size and SHA-256 of supplied archives and command input.
`guestShutdownCompleted` records clean shutdown, and `publishedClone` includes
the base `name`, `manifest_sha256`, disk `identity` and vendor image provenance
when present.

The optional `--candidate-config OUTPUT` creates a new mode-0600 configuration
from the exact successful publication receipt. The output parent directory
must already exist, and the output name must be unused before provisioning.
If candidate configuration creation fails, the finished receipt and published
base remain available. For an earlier successful job, generate the configuration
separately instead:

```sh
(
  umask 077
  set -C
  vm-runner --config provision.toml candidate-config macos-26 \
    "$job_directory/lease.json" >candidate.toml
)
```

`candidate-config` requires a finished successful receipt matching the selected
configured profile and host storage settings. It prints an updated configuration
with the published `prepared_base` and its image provenance. Temporary plan
overrides of `path` and `environment` apply only to provisioning. Keep the
source configuration and the previous base available for rollback.

If relocating a previously prepared stopped base to another Tart inventory,
refresh its `identity` with the same `fingerprint` command at the new path.
The candidate still needs to pass verification with its recorded tool manifest.

1. Verify a fresh clone of each candidate and run representative checks for its
   intended consumers. Cover the project's native toolchain and any cold
   dependency setup. For the sample tool, use an existing Git workspace:

   ```sh
   vm-runner --config candidate.toml preflight --config-only
   vm-runner --config candidate.toml verify-workspace macos-26 \
     --workspace /absolute/path/to/project --results "$recipe/acceptance" \
     -- '{tools_root}/example-check'
   ```

   If a consumer pins the old manifest, update its approved value together with
   the profile after verifying the candidate.
2. Keep the original configuration, release and stopped Tart base for
   rollback. Use the [idle switch](CONTROLLER-RELEASE.md#switch-an-idle-host)
   to point launchd at the verified release and candidate configuration. Do
   not move controller state as part of the VM storage change. If state must be
   moved separately, recover outstanding jobs and stop the idle controller,
   then move its state intact and update every configuration that uses it.
3. [Verify the switched release](CONTROLLER-RELEASE.md#verify-and-roll-back)
   with self-hosted jobs for the affected profiles and consumers. Ensure each
   receipt's clone source identifies the candidate inventory. Local probes and
   UI tests provide separate evidence.
4. Retire the old base or inventory only after macOS CI works without it. Check
   the live configuration, process and outstanding recovery records for old
   base or storage references, and stop or finish any jobs that still use them.
   Delete only the identified stopped Tart VMs. For a storage migration, retire
   the old owned Tart storage after checking all VMs in it are stopped. Preserve
   unrelated storage, Parallels VMs, snapshots and their backups.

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
or SIGTERM; the controller stops its worker, deletes a Tart clone or restores the
designated Windows baseline, and deregisters its runner. SIGKILL/power loss requires
`recover` (also run before every serve/probe). Both local and Actions jobs keep
their recovery receipts under the private `state/jobs` directory. A local job
writes `active-lease.json` before creating a VM and renames it to `lease.json`
after cleanup. A new local job or controller recovery uses that journal to
clean up a dead owner. Changed identities or incomplete cleanup block execution.
Recovery of a lost local job records a failure. Actions recovery can
retain a terminal GitHub conclusion after verifying the exact job and
runner. A live owner retains its lease, and a pending Actions receipt
requires controller recovery. If a prior version left a
`local-job.json` entry, finish its recovery with that version before upgrading.
Recovery checks disk identity and PID/start-time/command identity before stopping
anything. VM Runner reads the private jobs directory for recovery and queue
diagnostics and rejects linked, replaced or conflicting records. Queue reports
use stable receipt snapshots and bounded owner process observations. Actions
recovery checks unfinished receipts before cleanup.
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

VM Runner invokes the configured GitHub CLI with host credentials,
collects and validates queue inventories, and performs registration and removal.
Mutation payloads travel on stdin. API errors retain only the HTTP status and
command exit status alongside the requested endpoint. Each API invocation has a
60-second deadline and captures at most 64 MiB of response data and 1 MiB of
diagnostics. An oversized response fails the API request.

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

For a run that appears stuck in the queue, use the installed VM Runner
read-only diagnostic.

```sh
vm-runner --config local.toml queue-status OWNER/REPO RUN_ID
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
switching an existing controller. Follow the [idle switch procedure](CONTROLLER-RELEASE.md#switch-an-idle-host)
for service inspection and shutdown.
launchd opens `~/Library/Logs/vm-runner/controller.log` before the controller starts,
so the log stays in the user Library even when VMs are on an external disk.
Stop the agent before manual `probe`, `recover` or `serve --once` operations.
The daemon lease permits only one poller. A separate execution lease serializes
Actions and local VM jobs; idle polling releases it, so `verify-workspace` needs no
service restart. A busy execution fails locally before creating a VM or result.
Recreate the agent when changing its immutable release or config path. The
generated plist contains no credentials and leaves host power and security
settings to the operator.

### Receipts and artifacts

Receipts and VM/runner output live in the configured state directory; each receipt identifies
the exact repository ID, source SHA, run, attempt, job, VM and runner.
`controllerSHA256` records the running executable's SHA-256. Successful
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
restoring the guest. The host enforces a 64 MiB transfer limit and publishes only a
complete archive at a fresh path. Symlinks also reserve the destination. Project
acceptance verifies the retained output separately.

VM Runner writes and syncs each archive in a private staging
directory. Publication checks the staged file's identity and retains it with
mode `0600`.

Tart streams TAR to the controller. The controller applies the same path
and file validation as local Tart collection, caps both the transport and expanded
bytes, and writes the hosted ZIP without extracting artifact files on the host.
Hosted TAR input and retained ZIP output may each use up to 64 MiB. After a
successful Tart exit, the controller rechecks the staged ZIP and publishes it
without replacing an existing path.

Windows collection uses the reviewed ARM64 Rust helper. It supports long paths
and hidden files, rejects reparse points and transfers bounded chunks. It clamps
timestamps in the ZIP while preserving the originals and checks the 64 MiB
uncompressed limit before packing. The controller writes and verifies the ZIP's
exact length and SHA-256 in the same pass, checks the collection deadline and
helper identity, and publishes the verified staged file at a fresh path.
Keep build caches outside the artifact directory. The guest helper runs under the job's lease.
The ZIP comment binds the artifact and archive paths, and the archive hash
covers all bytes including the final directory. A retry after a lost response
accepts an existing ZIP only when it matches the archive regenerated within that job.

The receipt preserves GitHub's terminal conclusion even if artifact retention fails;
the overall controller outcome and VM cleanup are recorded separately. The Tart
collector reports an invalid directory or archive stream as a collection failure,
with guest-command diagnostics in `vm.log`.

If a controller dies during a Windows Actions job, recovery checks the exact
GitHub job, run attempt, commit and runner. For a verified terminal job, it can
retain enabled artifacts before restoring the VM if the recorded guest runner
is also verified to have exited and the receipt records the helper pinned by
the current host configuration. Recovery limits the transfer to three minutes
and preserves the server conclusion if artifacts cannot be retained. It then
restores the baseline and removes the runner.

See [Windows transport and acceptance](WINDOWS-TRANSPORT.md) for guest runner
ownership, loss recovery, and the opt-in lifecycle fixture.

## GitHub access

Authenticate `gh` on the host only. Set `host.gh` to an absolute executable path
to use the same CLI for controller API requests, private dependency sources and
the controller's maintenance commands. The default resolves `gh` on `PATH`.
A dedicated GitHub App installation token
or fine-grained token can be supplied to `gh` through `GH_TOKEN`, restricted to the
selected repositories: repository Administration write for JIT runner
registration/removal, Actions write for cancellation/readback, and Metadata read.
For private dependency sources, grant the host credential Contents read on each
private repository whose pin files or source the controller reads.
Existing host CLI authentication also works for supervised setup. Do not give the
management credential to a guest, a workflow secret, a command-line argument or a
base image. The controller transmits a one-job JIT configuration through stdin;
the official runner consumes and clears its environment input before running a job.
Workflow checkout uses its own `GITHUB_TOKEN`; cross-repository checkout needs a
separate read-only credential unless using the source archive below. Update a
runner archive's official URL and SHA-256 together. VM Runner verifies host-cached
archives against the configured digest and repairs a mismatched cache with a
verified download. An interrupted download or a mismatched replacement leaves the
existing cache file in place.

Prepared guests can supply the official archive at `runner_cache\<sha256>.zip`
on Windows or `tools_root/runner-cache/<sha256>.tar.gz` on macOS. A hit avoids transfer from the host, but the worker
still copies the archive into a fresh private job directory and verifies its hash
before extraction. Only an absent guest cache allows transfer; an unsafe or corrupt
guest cache fails. Runner registration is ephemeral for every Actions job.

### Private dependency enrollment

To deliver Git dependencies, set `source_manifest` in the enrolled project's
host configuration. Each source entry binds a GitHub repository to its numeric
ID, expected visibility and default branch. For example, add these settings to
the corresponding tables in the host configuration.

```toml
[repositories."example/desktop-app"]
# Keep the project's existing ID, workflows and profiles here.
source_manifest = "ci/sources.json"

[repositories."example/desktop-app".sources."example/build-tools"]
id = 2
visibility = "private"
default_branch = "main"
```

Commit the manifest at that project-relative path. Map each enrolled GitHub
repository's exact HTTPS clone URL to its full lowercase commit SHA. This binds
host-authenticated fetches to the URLs approved by the enrollment.

```json
{
  "https://github.com/example/build-tools.git": "0123456789abcdef0123456789abcdef01234567"
}
```

The host reads the bounded file at the job's exact commit and validates its pins
against the enrolled repository set. The controller verifies each batch's
repository identities through GitHub before approving those fetches. It uses
host `gh` authentication to fetch and verify up to four Git packs concurrently.
Each pack contains the pinned commit and its tree. The controller writes the
packs in document order and records the ZIP's checksum. Before transferring a
Tart archive, it checks the retained file's bytes and identity. For Windows,
it verifies the ZIP while copying it to a separate detached, read-only file
and checks both file identities before publishing the retained ZIP. A failed
export stops the pending Git processes and removes their staging directory.

The guest checks archive and source hashes and restores each pinned commit to a
job-private bare repository. It rewrites each enrolled GitHub URL to that
repository for Git checkout. Credentials and
controller configuration stay on the host. `VM_RUNNER_SOURCE_MANIFEST` points to
`sources/manifest.json` with the captured `revision`, `pack` filename and `sha256`
for each entry.

When migrating an enrollment, consolidate its build and runtime pins into the
project manifest and replace the host's previous dependency tables with
`sources`. In existing pin maps, expand GitHub names such as `example/build-tools`
to `https://github.com/example/build-tools.git`. Use the same pinned tooling revision in the workflow and this
manifest. Validate the new configuration before switching the idle controller.
Projects can also use this manifest for
[local source delivery](LOCAL-VERIFICATION.md#prepare-private-source-inputs).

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

Use a pinned ARM64 [Tart vendor image](https://tart.run/quick-start/#vm-images) with a
working guest agent, such as the image in the macOS 26 example profile. For a
custom toolchain, follow [candidate base creation](#create-a-candidate-base).
To [start from a reviewed Apple restore image](https://tart.run/quick-start/#creating-a-macos-vm-image-from-scratch),
create a dedicated seed VM with the native Tart executable and the inventory
configured in the candidate host settings.

```sh
tart='/absolute/path/to/tart.app/Contents/MacOS/tart'
tart_home='/absolute/path/to/tart-inventory'
seed=macos-arm64-seed
TART_HOME="$tart_home" "$tart" create --from-ipsw=/absolute/path/to/restore.ipsw "$seed"
TART_HOME="$tart_home" "$tart" run "$seed"
```

Finish macOS setup in the guest with a dedicated non-root account. Install
the [Tart guest agent](https://github.com/openai/tart-guest-agent) so Tart can
execute commands after login. With Homebrew use
`brew install openai/tools/tart-guest-agent`. Install the vendor's
[LaunchAgent plist](https://github.com/cirruslabs/macos-image-templates/blob/main/data/tart-guest-agent.plist)
under `~/Library/LaunchAgents`. In `ProgramArguments`, use the installed agent
path and `--run-rpc`. Set `WorkingDirectory` to the guest account's home.
Load it in that account with
`launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/org.cirruslabs.tart-guest-agent.plist"`.
The guest account must log in after each boot, including when the controller
starts a headless clone. Enable automatic login for that isolated account if
needed. From a second host terminal, confirm `tart exec` can run `/usr/bin/id -u` as the
non-root account, `/usr/bin/uname -m` returns `arm64`, and
`/usr/bin/sw_vers -productVersion` reports the intended OS.
Complete any required OS setup and agreements in the guest. When the seed is
ready, shut it down through macOS and use the [local seed](#start-from-a-local-seed)
procedure to create a prepared base.

Profiles that install Git source archives need `/usr/bin/git` from the
guest's selected Xcode or Command Line Tools. Build the reviewed native
controller for ARM64 and a macOS deployment target that the oldest selected
guest supports. Before boot, the controller captures
the executable and archive bytes, validating the executable's architecture and
deployment target. The guest checks both transferred files before publishing
Git URL rewrites.

Set `path` and `environment` for tools required by both Actions and
`verify-workspace`. For example, a guest with Homebrew tools and Xcode can use
the following settings in its existing macOS profile.

```toml
[profiles.macos-26]
path = ["/opt/homebrew/bin"]

[profiles.macos-26.environment]
DEVELOPER_DIR = "/Applications/Xcode.app/Contents/Developer"
```

An optional `tools_root` is available as the `{tools_root}` local command
placeholder and through `VM_RUNNER_TOOLS_ROOT`, including for a
[prepared base](#macos-profile-adoption-and-storage-migration).
Verify the profile with the [independent project example](../examples/minimal/README.md)
and follow the [readiness checks](#start-and-recover-the-controller) before
enabling it for Actions.

### Windows ARM64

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
only for the lifetime of a job. For offline Git source delivery, install
[Git for Windows](https://gitforwindows.org/) and set `git` to the executable's
absolute path. Build the native ARM64 guest helper from the same reviewed
VM Runner revision in an MSVC environment with the ARM64 Rust target. The
controller uses PowerShell for guest transport and the helper for native runner
supervision, local commands, source ZIP transfer, and artifact collection.

```powershell
cargo build --locked --release --target aarch64-pc-windows-msvc --features windows-source-pack --bin vm-runner-source-pack
Get-FileHash target\aarch64-pc-windows-msvc\release\vm-runner-source-pack.exe -Algorithm SHA256
```

The [source checks](https://github.com/naviapps/vm-runner/actions/workflows/check.yml)
also retain a tested ARM64 helper for successful main pushes. Verify that the
run's event is `push`, its head SHA is the reviewed revision, and its conclusion
is `success`. Download only the artifact from that run and compare the local
SHA-256 with the hash in its Windows helper build log.

```sh
gh run view --repo naviapps/vm-runner RUN_ID --json event,headSha,conclusion
gh run download --repo naviapps/vm-runner RUN_ID --name vm-runner-source-pack-arm64 \
  --dir /absolute/path/to/new-helper-directory
shasum -a 256 /absolute/path/to/new-helper-directory/vm-runner-source-pack.exe
```

Copy the reviewed executable to the controller. Set
`host.windows_source_helper` to its absolute path and
`host.windows_source_helper_sha256` to its lowercase SHA-256. VM Runner
validates the native ARM64 executable and digest while capturing the exact
bytes for transfer before acquiring the Windows worker. The guest requires
protocol 12 before using the helper. With the example profile, create empty
work and workspace directories.

```powershell
New-Item -ItemType Directory -Force -Path 'C:\vm-runner\work', 'C:\w'
```

When upgrading an existing profile, complete any pending artifact recovery with
its previous controller first. Keep the approved `git` and `runner_cache` paths
if you use them. Keep `tools_root` if your commands use the `{tools_root}`
placeholder or `VM_RUNNER_TOOLS_ROOT`. Remove the legacy `python` profile setting
and add its directory to `path` if a project still uses that interpreter.

Install the tools each project requires and set the profile's `path` and
`environment` for local and Actions jobs. Windows jobs also prepend the
configured Git directory when present. For example, this profile adds an
operator-installed bin directory and enables backtraces for Rust programs.

```toml
[profiles.windows-11]
path = ['C:\vm-runner\tools\bin']

[profiles.windows-11.environment]
RUST_BACKTRACE = "1"
```

Run the project's own toolchain checks and native acceptance on the selected
worker before adopting a [published baseline](LOCAL-VERIFICATION.md#publish-a-windows-baseline).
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
`vm-runner --config local.toml probe windows-11` to check the native guest
identity and desktop readiness. Run the
[independent project example](../examples/minimal/README.md) or a representative
local command before adopting a profile. For Actions use,
also verify an actual self-hosted job.
