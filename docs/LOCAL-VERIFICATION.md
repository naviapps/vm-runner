# Local verification

[Install VM Runner](../README.md#install) and
[configure a profile](OPERATIONS.md#configuration-and-first-probe). The `vm-runner`
and `vm-runner-receipt` commands work outside a checkout.

## Direct development feedback

Run the workspace's command with its required guest tools. The
[independent example](../examples/minimal/README.md) uses each platform's built-in shell.
A profile's `path` prepends tool directories. On Windows, use absolute local-drive
paths such as `C:\Tools\bin`. [Prepare a source ZIP](#prepare-private-source-inputs)
for private dependencies.

Local source includes tracked and unignored working files, including dirty edits,
and leaves HEAD, the index and user files unchanged. Use `.gitignore` or the
repository's `info/exclude` for required exclusions because capture ignores
system and global Git configuration, including any `core.excludesFile` set there.
Every invocation captures fresh bytes and executes the command, even with an
unchanged fingerprint. The receipt records [source identity](#verify-the-captured-source),
tool base, argv and actual VM phase timings. Artifacts written below
`VM_RUNNER_ARTIFACTS_DIR` are retained after failure as well as success when
collection passes.
Tart verification stops an artifact transfer before the host archive exceeds
64 MiB and discards the partial transfer. Collection and retained-member
verification both require exact relative POSIX paths and ordinary non-sparse
files or directories. They reject file or directory names that collide after
case folding or Unicode normalization.
Collection diagnostics remain in `vm.log`. Source archives use fixed timestamps
and normalized permissions. Packaging leaves the originals' modification times,
file modes and ownership unchanged.

### Observe a run

For long runs, add `--announce-job-directory` before `--`. After recording the
lease and before creating the VM, the runner prints `Job directory: PATH` to
standard error. Use that state directory to follow `vm.log` from another
terminal. Once cleanup finishes, standard output prints the exported job
directory under `--results`. If cleanup fails, it prints the active state
directory with the recovery journal and log.
For a lost Windows command response, see [local native commands](WINDOWS-TRANSPORT.md#local-native-commands).

### Supply standard input

For Tart, pass `--guest-stdin FILE` before `--` when a command reads from standard
input. For example, send a shell script kept outside the source workspace.

```sh
vm-runner --config local.toml verify-workspace macos-26 \
  --workspace /absolute/path/to/sdk --results /absolute/path/to/results \
  --guest-stdin /absolute/path/to/guest-check.sh \
  -- /bin/sh -s -- '{workspace}'
```

The host runner copies a regular file's exact bytes before acquiring the
VM lease and applies `--maximum-bytes` to this input separately. `workspace.commandInput` in
`lease.json` and `commandInput` in `workspace.json` record only the byte count
and SHA-256. Source checks cover the workspace. Supply the stdin file for each run.
For these runs, local recovery records a digest of the owner process identity
instead of its command line. Use this version of the runner to recover an
interrupted `--guest-stdin` run.

## Verify the captured source

To require previously recorded source content, pass `--expect-content-sha256 SHA256`
before `--`. Use `workspace.source.contentSha256` from `lease.json`, the same digest
provided to the guest as `VM_RUNNER_SOURCE_FINGERPRINT`. The receipt also records a
broader `workspace.source.fingerprint` that includes Git and index metadata.
The host runner reads and rechecks the local Git selection, index, and
actual file bytes before packaging or acquiring the VM lease. It determines
whether the index or worktree differs from the recorded commit without running
project filters or hooks. A content match binds the captured file map, including dirty files. The receipt preserves
the dirty and index state and each captured file's hash. The guest receives the
observed Git `HEAD` as `VM_RUNNER_SOURCE_COMMIT`. Producer reports can use that
commit and `VM_RUNNER_SOURCE_FINGERPRINT` together without copying Git metadata.

For a direct Tart run, preview the exact source identity with the
[matching host companion](../README.md#install) installed:

```sh
vm-runner-receipt snapshot-workspace /absolute/path/to/sdk
```

The report contains `snapshotSha256`, which binds the commit, dirty flag,
`contentSha256`, file and byte counts, and the `sourceFiles` descriptor. The
preview reads the workspace without creating an archive or acquiring a lease.
If you save the report, keep it outside the workspace.

Copy `snapshotSha256` from a trusted preview and pass it before `--`:

```sh
vm-runner --config local.toml verify-workspace macos-26 \
  --workspace /absolute/path/to/sdk --results /absolute/path/to/results \
  --expect-snapshot-sha256 SNAPSHOT_SHA256 \
  -- /usr/bin/make check
```

The runner compares that digest with its fresh capture before packaging or
acquiring the lease. The preview's byte limit applies to captured source files.
The run also checks the archive and VM profile.
Before acquiring the lease, the host runner captures and validates the
selection, creates its manifest and writes one checksummed archive, a TAR for
Tart or a ZIP for Parallels. Packaging rechecks bytes, permissions, links and
missing tracked files against the capture. The runner checks Git and index state again before accepting the archive and its
provenance.
Creating the guest artifacts directory shares the guest command's timeout.

For a repeat run, use `workspace.source.snapshotSha256` from a trusted, finished
direct Tart `lease.json`. The digest is available even if the guest command
failed. Supply the command and any stdin file or offline source ZIP again.
Older receipts and previews remain readable. For a record without
`snapshotSha256`, use its `contentSha256` with `--expect-content-sha256` to check
the files, or preview the same trusted source to obtain the snapshot digest.

The guest also receives `VM_RUNNER_SOURCE_FILES`, the absolute path to the reserved
root file `.vm-runner-source-files.json`, and `VM_RUNNER_SOURCE_FILES_SHA256`, the digest
of its exact bytes. This bounded selection metadata contains version 1 and a sorted
`files` array of captured POSIX names. It is not part of the original source files
or their content fingerprint. Each invocation creates a fresh file; unchanged
names can produce the same digest even when file contents change. The fixed list
supports checks and formatting without Git metadata, and does not attest later
source bytes. Files added after capture are not listed; run a fresh invocation to include them.
Windows lists only files actually transferred, excluding omitted
framework links. Reserved root file or directory collisions, including case variants,
are rejected before boot. The selection file is limited to 16 MiB.
When `--sources` supplies an offline dependency archive, `VM_RUNNER_SOURCE_MANIFEST` points
to its separate [Git source manifest](#prepare-private-source-inputs).

Source selection, bounded sizes, secret filenames, links and result collisions
are checked before boot. A source change during capture requires a fresh attempt.
macOS preserves validated internal framework links. Windows explicitly omits those
macOS framework links and records each omission; it cannot validate the macOS
framework receipt. Other Windows source links, submodules and unresolved Git index
entries are rejected. [Prepare an offline source archive](#prepare-private-source-inputs)
for private Git dependencies.

### Verify source inside Tart

An owned Tart acceptance check can run the matching `vm-runner-receipt` executable
before and after its command. Use a reviewed macOS arm64 executable from the same
VM Runner revision as the host. Keep it outside the captured source root. Pass
the exact commit, content SHA-256 and selection SHA-256 from the trusted host plan
(`commit`, `contentSha256` and `sourceFiles.sha256` in the preview).

For a direct Tart run, supply the executable as [command input](#supply-standard-input)
and stage it in a temporary guest directory:

```sh
vm-runner --config local.toml verify-workspace macos-26 \
  --workspace /absolute/path/to/sdk --results /absolute/path/to/results \
  --expect-snapshot-sha256 SNAPSHOT_SHA256 \
  --guest-stdin /trusted/macos-arm64/vm-runner-receipt \
  -- /bin/sh -c '
    set -eu
    helper=$(/usr/bin/mktemp -d /tmp/vm-runner-verify.XXXXXXXX)
    trap "/bin/rm -f $helper/receipt; /bin/rmdir $helper" EXIT
    /bin/cat > "$helper/receipt"
    /bin/chmod 700 "$helper/receipt"
    "$helper/receipt" --verify-selected-source-v1 "$@"
    status=0
    /usr/bin/make check || status=$?
    "$helper/receipt" --verify-selected-source-v1 "$@" .build
    exit "$status"
  ' source-check '{workspace}' COMMIT CONTENT_SHA256 SELECTION_SHA256 67108864
```

The byte limit applies to selected source files and link targets. The verifier
checks the guest's source metadata, selected bytes, executable bits and link
targets without Git or network access. It rejects unexpected paths by default.
Each optional directory argument allows one exact, source-relative generated
directory. The verifier skips its contents and still checks all selected files.
These checks attest the tree at each invocation. A matching check exits zero and
prints a JSON summary. A mismatch exits 2 with a diagnostic on standard error.
This command applies to Tart source snapshots. Windows transport can omit
framework links and has a different filesystem contract.

## Prepare private source inputs

Create a JSON file inside the workspace that maps each Git repository's HTTPS
clone URL to a full lowercase commit SHA. Use the same URLs as the project's
dependencies. For example, `ci/git-pins.json` could contain these two entries.
Replace the sample URLs and SHAs with the addresses and commits you use.

```json
{
  "https://git.example.org/platform/build-tools.git": "0123456789abcdef0123456789abcdef01234567",
  "https://forge.example.net/widgets/core.git": "89abcdef0123456789abcdef0123456789abcdef"
}
```

Supply an existing local checkout or bare mirror for each URL. Each checkout
must contain its pinned commit, which can be unpublished. VM Runner exports
the pinned commit and its tree offline, including when the working tree has edits.

```sh
vm-runner-receipt prepare-local-sources /absolute/path/to/sdk \
  --source-manifest ci/git-pins.json \
  --repository https://git.example.org/platform/build-tools.git=/absolute/path/to/build-tools \
  --repository https://forge.example.net/widgets/core.git=/absolute/path/to/core \
  --output /absolute/path/to/sources.zip
```

The command captures the pin file, validates the repository mapping, verifies Git
packs in bounded batches, and writes them to the ZIP in URL order. It verifies the
staged checksum and rechecks the pin file's identity before publishing to a new
path outside the workspace and dependency repositories. It prints the published
path. Keep archives containing private source in private storage.

Add `--receipt` to `prepare-local-sources` to obtain the archive's byte count,
SHA-256 and Git source manifest alongside its publication receipt. Use this
metadata to submit an archive in a [local execution plan](#local-execution-api-and-cli).

Pass the archive and the same pin file together before `--`. Direct execution uses
local mirrors without injecting credentials or fetching private dependencies.
It retains the host-verified ZIP through transfer. The guest checks its length
and checksum before creating any mirrors.

```sh
vm-runner --config /absolute/path/to/local.toml verify-workspace macos-26 \
  --workspace /absolute/path/to/sdk --results /absolute/path/to/results \
  --sources /absolute/path/to/sources.zip --source-manifest ci/git-pins.json \
  -- /usr/bin/make check
```

Like controller preparation, the ZIP contains `manifest.json` and numbered Git
packs. Offline archives use Stored or Deflated ZIP members, and the manifest can
be up to 16 KiB. Before VM work, the host freezes the ZIP and checks size, hashes and exact
pins from the captured pin file, including dirty edits. The runner extracts one
verified pack at a time, and Git checks its commit and tree in a temporary bare
repository. The workspace and ZIP must each fit `--maximum-bytes`. Regenerate older
bundle archives from their original pins and local repositories using the command above.

Under the lease, each provider installs the archive before execution. The local
mirrors resolve canonical URLs using job-private `GIT_CONFIG_GLOBAL`,
`GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0` and `VM_RUNNER_SOURCE_MANIFEST`.
The receipt records the archive digest and resolved sources. Temporary inputs are
retired after execution.

Callers with their own archive format can use the host Git pack functions in the
[local execution API](#local-execution-api-and-cli).

## Run Tart without guest networking

Use `--guest-offline` before `--` when a direct Tart check must run without guest
network access. Tart must support `tart run --net-fd`; the command checks before
cloning and fails if the option is unavailable. The guest's Ethernet has one
private local endpoint that discards frames. The Tart guest agent still carries
commands, source archives and artifacts. Supply tools and dependencies ahead
of time using a prepared base and, when needed, a [Git source archive](#prepare-private-source-inputs).

This option affects the guest Ethernet only; host image retrieval is unchanged.
The lease receipt records `guestNetwork` after the guest agent is ready, including
whether the endpoint closed during cleanup. Windows does not accept this flag.
Normal Tart jobs and Actions keep their usual networking.

## Prepared guest environments

Use [candidate base creation and adoption](OPERATIONS.md#macos-profile-adoption-and-storage-migration)
to record the identity and tool manifest of a prepared macOS base. The profile
checks the stopped base's disk identity before cloning and its
`tools_root/manifest.json` before project code. A missing or changed base or
manifest fails the job. The guest is always a separate clone.

For Windows, follow the [baseline setup](OPERATIONS.md#windows-arm64) and
[baseline publication procedure](#publish-a-windows-baseline). Source-only caches
and public tool bases have separate provenance and must not be interchanged.

On macOS and Windows, set profile `path` and `environment` to select project
tools and any caches prepared by the operator. Cleanup discards job changes.

## Local execution API and CLI

Use [`vm-runner verify-workspace`](../README.md#run-an-independent-project) to
run a command from a Git workspace. It captures the workspace automatically.
For an archive prepared and validated by the caller, submit a version 1 JSON
plan to `vm-runner run-local-plan`:

```sh
vm-runner --config /absolute/path/to/local.toml run-local-plan macos-26 \
  --results /absolute/path/to/results <plan.json
```

For example, a Tart plan for a source TAR containing the project files at its
root can have the following structure. Supply the actual archive path, byte
count and lowercase SHA-256.

```json
{
  "schema": 1,
  "context": { "project": "tooling-check" },
  "source": {
    "kind": "tar",
    "path": "/absolute/path/to/source.tar",
    "bytes": 10240,
    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  },
  "steps": [
    {
      "argv": [
        "/bin/sh",
        "-c",
        "mkdir -m 700 \"$1\"; exec /usr/bin/make check",
        "check",
        "{artifacts}"
      ],
      "cwd": "{workspace}",
      "env": { "VM_RUNNER_ARTIFACTS_DIR": "{artifacts}" },
      "timeout": 900
    }
  ],
  "collect": { "kind": "tart", "root": "artifacts", "timeout": 300, "maximumBytes": 67108864 }
}
```

The runner verifies the archive's size and digest, captures private inputs and
acquires the same execution lease used by Actions. It records the owner,
creates or restores the selected VM, transfers the source, executes each step in
order, collects diagnostics and cleans up the owned VM. The same state directory
must be used by any Actions controller sharing a worker. An idle polling daemon
leaves the execution lease available for local jobs. Keep exported results outside
controller state. The runner stages results privately and publishes them after
cleanup with an atomic rename. Export failure leaves the canonical receipt and log
in controller state.

Each step requires explicit `argv` and a positive `timeout` in seconds. `cwd`
selects a guest directory and `env` applies string values or removes variables
with null values. Profile `path` prepends guest tool directories. Placeholders
`{workspace}`, `{work}`, `{artifacts}`, `{lease}` and `{tools_root}` expand to
job paths, lease identity and the configured tool root. Use absolute `.exe` or
`.com` commands on Windows. The transport preserves literal argv, including empty
and quoted arguments, and forwards no host management credentials. Host and guest
commands run under the selected provider's isolation policy.

Optional plan fields include:

- `prefix` for the job's name prefix and `announceJobDirectory` to print the
  active job state directory before VM creation.
- `profileOverrides` with copied `path` and `environment` settings for this job.
- `guestOffline` for Tart Ethernet isolation. `commandInput` specifies a captured
  regular input file with `path`, `bytes` and `sha256`, delivered to a Tart step
  with `stdin: true`. Its owner process identity is recorded by digest.
- `receiptChecks` for top-level receipt fields with an expected `equals` value;
  `probes` for explicit guest commands before source transfer. A probe has the
  same argv, cwd, env and timeout fields as a step and a `stdout` expectation
  using exactly one of `equals`, `trimmedEquals`, `containsLine` or `versionMajor`.
  A successful receipt check or probe can set an entry in `context` using a
  `record` array of field names. A probe can set `recordValue` explicitly.
- `gitSources` for a prepared offline source ZIP with `path`, `bytes`, `sha256`
  and `manifestSha256`. Each provider verifies and installs that ZIP before the
  first step. Set the canonical `VM_RUNNER_SOURCE_MANIFEST` to
  `{work}/sources/manifest.json`, `GIT_CONFIG_GLOBAL` to `{work}/gitconfig`,
  `GIT_CONFIG_NOSYSTEM` to `1` and `GIT_TERMINAL_PROMPT` to `0` for steps that
  resolve dependencies through the installed mirrors.
- `collect` for one Tart root directory with optional `exclude` patterns,
  `timeout` and `maximumBytes`, or the Windows `artifacts` directory with
  `kind: "windows"` and `timeout`. Collection uses an independent deadline.
- `retainedFiles` for caller-selected host input files with `name`, `path`,
  `bytes` and `sha256`. They are captured into the private results directory.
- `postprocess` with an absolute host executable in `argv` and a bounded
  `timeout`. The executable receives a JSON request on stdin with the result
  directory, receipt, profile and guest paths. It may return a JSON object
  containing `context`, `artifactsCollected`, `exitCode` or `error`.
  This is suitable for project-owned checks of collected evidence.
- `publishBase` for [Tart candidate base creation](OPERATIONS.md#create-a-candidate-base).
  Add `--candidate-config OUTPUT` after `--results DIRECTORY` to create a private,
  new configuration from this job's finished successful publication receipt.
  Specify a new VM `name`, an optional expected `manifestSha256`, and an optional
  stopped local `seed` with `name` and exact `identity`. A provisioning plan can
  omit `source` when it publishes a Tart base using commands and command input.

Each local job has a UUID, private result directory, `vm.log` and durable
`lease.json`. The caller's selections and test evidence stay in `context`;
ownership, VM identity, execution and cleanup outcomes and artifact hashes
are recorded separately in the execution receipt. The project's native
acceptance determines whether its result meets the project contract.

For an uploaded operation, the runner attempts collection after failure or
interruption before cleanup. Tart collection verifies the raw and expanded
sizes and accepts ordinary files and directories beneath the selected root.
It refuses links, traversal, duplicate members and existing destinations.
Extracted files use private permissions and retain the owner's executable bit.
Partial captures are discarded. VM Runner retains complete checksummed
archives and extracted diagnostics. Collection and checkpoint failures still
lead to ownership-checked cleanup. An uncertain VM identity or incomplete
cleanup requires the retained recovery receipt and log.

### Prepare an explicit Tart source archive

For a caller-supplied TAR, capture a private read-only copy and require its
expected digest using:

```sh
vm-runner-receipt --stage-tart-source-v1 SOURCE_TAR /private/staging/source.tar SHA256
```

For a larger upload, set `source.readOnly` to `true` and use a single ordinary
`0400` file in a caller-owned `0700` directory. The runner exposes that sealed file
through a read-only Tart directory share and the guest verifies its length and
SHA-256 before extracting it. Leave `lease.json` at the guest's workspace root
available for VM Runner. Source transfer records its own timing and failures.

To construct a source TAR from selected local files and directories, submit a
JSON inventory to `vm-runner-receipt --write-tart-trees-v1 MAXIMUM_BYTES` or
`vm-runner-receipt --write-tart-source-v1 OUTPUT MAXIMUM_BYTES`. The former
writes the TAR on stdout and its receipt on stderr. The latter writes the sealed
TAR to a fresh absolute path in a private directory and prints the receipt.

The inventory has a `trees` array. Each tree contains an absolute resolved
`root`, archive-relative `prefix` and relative `members` array. Optional `files`
are single ordinary files with a resolved `source`, an archive `name`, an
expected `sha256` and optional numeric `mode`. The receipt contains the archive
byte count and hash, emitted file hashes and literal symbolic links. Set
`include_members` to `true` to obtain the exact member inventory. File entries
include their byte `offset`, `size` and `mode`; symbolic links report literal
`target` and fully resolved archive-relative `destination`.

Before transfer, inspect an existing sealed TAR using:

```sh
vm-runner-receipt --read-tart-source-members-v1 </private/staging/source.tar
```

The verifier checks headers, paths, links, padding and the end marker while
skipping ordinary file contents by seeking. It accepts uncompressed USTAR and
GNU TAR with regular files, directories, symbolic links, GNU long names and
local PAX path, linkpath and basic metadata.

To export a single Git pack at a pinned SHA-1 commit, use
`vm-runner-receipt --export-source-git-pack-v1 local REPOSITORY DESTINATION REVISION`.
It publishes the verified pack to a fresh file in the private destination
and returns pack evidence. Restore it into a new private bare mirror with
`vm-runner-receipt --restore-source-git-pack-v1 MIRROR REVISION SHA256 SIZE < PACK`.
For a member of a sealed TAR, use
`vm-runner-receipt --restore-tart-source-git-pack-v1 MIRROR REVISION SHA256 OFFSET SIZE POLICY_JSON < SOURCE_TAR`.
The verifier reads the declared range, validates the pack and committed tree,
and publishes the new mirror.

### Capture a standalone gzip file

Use `vm-runner-receipt capture-gzip INPUT OUTPUT MAXIMUM_BYTES IDENTITY_JSON`
for a nonempty regular file at an absolute path. Supply the identity of the
opened source file as a JSON array containing its device, inode, size,
modification seconds and nanoseconds, and change seconds and nanoseconds.
The command verifies the original identity, reads exactly the declared bytes,
and rechecks the file and path before publishing a deterministic `0600` gzip
file at a fresh absolute path in a private directory. It writes a receipt
containing `bytes`, `sha256` and `gzipSha256` to stdout.

Use `vm-runner-receipt restore-gzip INPUT OUTPUT SIZE SHA256` to restore the
executable offline with the original size and digest.

### Read one local receipt

Install the standalone Rust verifier on macOS or Linux from the reviewed VM
Runner checkout. For workspace packaging or live Tart collection, install it
into the host environment as described in the [installation guide](../README.md#install).

```sh
mise exec -- cargo install --locked --path .
```

Use the exact job directory printed by the local runner or its recorded
`lease.json` path to produce a small JSON record for a handoff or checkpoint:

```sh
vm-runner-receipt /absolute/path/to/job-directory
vm-runner-receipt /absolute/path/to/job-directory/lease.json
vm-runner-receipt --result-root /absolute/path/to/results
vm-runner-receipt /absolute/path/to/tart-workspace-job \
  --expect-commit FULL_COMMIT_SHA --expect-source-sha256 WORKSPACE_CONTENT_SHA256 \
  --require-success
```

`--result-root` looks only at direct children named like local jobs. It requires
exactly one job entry and checks the receipt's identity against its directory.
Unfinished job entries seen in that scan also count. Use the exact directory
or receipt path when the result root contains several jobs or is in concurrent use.

The command reads one `lease.json` snapshot and reports its path, SHA-256, lease,
state and exit code. Direct workspace runs report the
captured workspace's Git commit, content digest and dirty flag. A workspace may
be a staging checkout, such as a website transport repository; its commit
identifies that checkout.
Local Windows uploads report the transport's `sourceArchive` byte count,
SHA-256 and completion state. Completion records that the guest verified and
extracted the transferred ZIP. The project supplies its own build and test evidence.
`--expect-commit` checks only the recorded revision and fails if none is recorded.
On Tart, `--expect-source-sha256` compares `contentSha256` for a direct workspace.
Use the workspace content digest used with `verify-workspace --expect-content-sha256`.
On Parallels, the option requires a completed upload and compares
`sourceArchive.sha256` from the transferred ZIP. The workspace provenance fingerprint
also includes Git metadata and differs from the workspace content digest.
Caller-provided context stays in `lease.json` for the caller to interpret.

Failed or unfinished runs can be inspected without `--require-success`. That
option requires a recorded finished state and zero exit code. The command needs
no controller configuration and does not query a VM. Use project-owned evidence
for test assertions and check actual VM state separately when required.

For failure triage, add `--diagnostics`. The JSON includes recorded phase states
and durations, which failure fields were set, and the path to the ordinary
`vm.log` file when present. This helps distinguish a failed guest command from
artifact collection or cleanup. It does not read the log or include raw error
text, which can contain inline guest commands in older receipts.
Successful recovery clears the active cleanup error. The phase list keeps
failed cleanup attempts, and the recovered job retains its failing exit code.

To check a retained archive, add `--verify-artifact-archive`. It streams the
job directory's `guest-results.tar` (Tart) or `artifacts.zip` (Parallels), checks
its recorded size and SHA-256, and includes the verified `artifactArchive`
descriptor in the JSON. A missing archive or mismatch fails the command.
It works on failed jobs that retained an archive.

Repeat `--verify-artifact-member PATH` to compare existing files with members of
the retained Tart TAR or Windows ZIP. Use exact archive-relative paths with
forward slashes. In Tart these start with the archive root, such as
`artifacts/tooling-check.json`. In Windows acceptance they can start with a
project output directory, such as `native/summary.json`, or name a root file.
The command checks the raw archive against the receipt and compares each selected
member with the ordinary existing file at the same relative path beside the
receipt. Windows member verification also checks the ZIP paths and the total
expanded size before reading selected members. JSON includes `artifactArchive`
and the verified member names, sizes and SHA-256 digests in `artifactMembers`.
The command only reads existing files.

Archived runs can retain the receipt and raw TAR after retiring duplicate
extracted results. Verify the retained archive first with
`--verify-artifact-archive`. To inspect an old `.xcresult`, use the checked TAR collector in an empty private
scratch directory: `vm-runner-receipt --collect-tart-v3 STAGING ROOT MAXIMUM_BYTES < guest-results.tar`.
To check selected files from either archive in scratch, put copies of the
original `lease.json` and retained archive beside them at their original relative
paths. Pass the copied receipt explicitly with `--verify-artifact-member`.

### Publish a Windows baseline

Provision a dedicated VM with Packer or the operator-driven
[Windows ARM64 setup](OPERATIONS.md#windows-arm64). After installing and
checking tools, disconnect setup media, remove setup inputs, recheck the
isolation settings and shut down the guest cleanly. Register the candidate in
Parallels for the controller user and create a powered-off snapshot. Keep the
previous baseline until native acceptance passes. Set `vm_id`, `vm_name`,
`home`, `baseline` and `os_build` in a private candidate profile to the
registered VM UUID, exact name and path, snapshot UUID and observed Windows
build. Run `vm-runner probe` and a local acceptance command, and retain the
finished `lease.json` alongside those results.

```sh
vm-runner-receipt /path/to/finished-job/lease.json --require-success
```

`windowsBaseline` reports the VM and baseline UUIDs. Verify the intended tools
and test targets on that candidate before enrolling it.

### Local Windows ARM64 acceptance

Select the exact [Windows ARM64 profile](OPERATIONS.md#windows-arm64) and keep
work, workspace and tools roots separate. For a Git checkout, use `verify-workspace`.
For a project-selected source archive, validate its file and dependency revisions
and supply a plan as described above. Configure the matching
[reviewed Windows ARM64 helper](OPERATIONS.md#windows-arm64) before the local job.

The companion command `vm-runner-receipt --write-source-zip-v1 MAXIMUM_BYTES`
accepts a JSON inventory on stdin. Supply an absolute, resolved `root` and a
`members` array of objects with an exact relative POSIX `name` and lowercase
`sha256`. An optional `aliases` array accepts up to two objects with the same
fields and an absolute, resolved `source` file path. Selected inputs must be
user-owned regular files with a single link. The writer checks each digest and
emits files in name order with mode `0600`. Both the expanded content and the
streamed ZIP must fit `MAXIMUM_BYTES`, a positive byte count up to 64 MiB.
The ZIP goes to stdout and a compact JSON object with `bytes` and `sha256` goes
to stderr on success. Write stdout to a private staging file and use the
result only after the command succeeds.

Submit a plan with `source.kind` set to `zip`, the captured archive's absolute
path, byte count and digest, and `collect.kind` set to `windows`. For example,
use these fields for a project-native acceptance executable:

```json
{
  "steps": [
    {
      "argv": ["{tools_root}\\acceptance.exe", "--results", "{artifacts}"],
      "cwd": "{workspace}",
      "env": { "CARGO_HOME": "{work}\\cargo-cache" },
      "timeout": 900
    }
  ],
  "collect": { "kind": "windows", "timeout": 300 }
}
```

The pinned guest helper verifies the captured ZIP under the lease, extracts it
within the upload deadline, and executes native commands using explicit argv
and a private working directory. Each command is attempted once. The guest
command deadline allows 15 seconds of host transport response grace. See the
[Windows source transfer](WINDOWS-TRANSPORT.md#source-transfer) and
[local command](WINDOWS-TRANSPORT.md#local-native-commands) contracts for bounded
recovery and uncertain responses.

The job's work and workspace directories have exclusive lease ownership; links
and reparse points at those paths are refused. The artifact collector reads
`{work}\artifacts` under a shared deadline. The host verifies the ZIP's paths,
size and SHA-256 before retaining `artifacts.zip`; an empty output tree needs
no archive. The configured baseline restoration removes job changes.

Collection still runs after command failure or interruption once the private
workspace exists; collection/checkpoint failures cannot bypass baseline cleanup.
Interactive readiness probes allow up to 10 seconds each inside the configured
boot deadline, including VM identity verification. Read-only guest inspection
allows up to three attempts within a shared 180-second budget, with up to 90
seconds per attempt including VM identity verification. Failed probes add
`windowsGuestReadinessTransport` or `windowsGuestInspectionTransport` to the
receipt. `exit255Count` and `timeoutCount` count those outcomes, and `recovered`
records receipt of a later response. `failureStages` counts the last
complete guest marker for each failed probe, covering desktop, workspace,
OS CIM, license CIM and result construction. An `unobserved` attempt
returned no recognized marker within the first 4 KiB of stderr. The
transport may buffer guest output, so missing markers cannot establish
where the guest stopped. Probe diagnostics retain fixed stage names and counts.
If a guest responds with a profile mismatch,
`windowsGuestInspectionProfileMismatch` records the first failing field name
in the receipt. The diagnostic contains no observed guest values.
`windowsNativeExecutionFailure`
records the most recent subprocess error while invoking a local native command.
It contains a fixed `kind` (`exit` or `timeout`) and the numeric `exitStatus` for
an exit. Use the [local Windows observation contract](WINDOWS-TRANSPORT.md#local-native-commands)
when a response is lost.

The runner saves `windowsStopAttempt` before submitting the Parallels stop and
records its outcome in the lease receipt. It observes the same VM for up to
180 seconds to confirm it is stopped and the recorded process has exited
before restoring the pinned baseline. Read-only probes are individually
bounded and may be repeated within that deadline. Recovery after a recorded
attempt or an observed stop in progress checks those same conditions without
submitting another stop. If the original cleanup restores the baseline after
a stop timeout, it records `windowsStopTimeoutRecovered`. Cancellation or
unconfirmed stop leaves cleanup required and preserves the original job result
and collected artifacts.

After a successful snapshot switch, the runner saves the restored baseline
before continuing cleanup. Recovery checks the VM's ownership, stopped state,
and selected snapshot before skipping a recorded restore. When a host
interruption prevents the restore result from being saved, recovery can still
need to restore the owned VM again.

A changed VM/process identity prevents execution or destructive cleanup and leaves
`cleanup-required` explicit. Host `context` is opaque caller metadata; no product
DTO, manifest/revision validation, migration assertion or release policy lives in this API.
Native Windows acceptance runs separately in an owned worker. The deterministic
tests exercise framing, source extraction,
argv, ownership, deadlines, interruption and artifact failures without a VM.
