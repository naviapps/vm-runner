# Local verification

[Install VM Runner](../README.md#install), activate its environment and
[configure a profile](OPERATIONS.md#configuration-and-first-probe). Both `vm-runner`
and the Python module examples work outside a checkout. Maintainer commands under
`tools/` use a reviewed source checkout.

## Direct development feedback

Run the workspace's command with its required guest tools. The
[independent example](../examples/minimal/README.md) uses each platform's Python.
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
input. For example, send a Python check kept outside the source workspace:

```sh
python3 -m vm_runner --config local.toml verify-workspace macos-26 \
  --workspace /absolute/path/to/sdk --results /absolute/path/to/results \
  --guest-stdin /absolute/path/to/guest-check.py \
  -- /usr/bin/python3 -I -B - '{workspace}'
```

The Rust host companion copies a regular file's exact bytes before acquiring the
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
The Rust host companion reads and rechecks the local Git selection, index, and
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
python3 -m vm_runner --config local.toml verify-workspace macos-26 \
  --workspace /absolute/path/to/sdk --results /absolute/path/to/results \
  --expect-snapshot-sha256 SNAPSHOT_SHA256 \
  -- /usr/bin/make check
```

The runner compares that digest with its fresh capture before packaging or
acquiring the lease. The preview's byte limit applies to captured source files.
The run also checks the archive and VM profile.
Before acquiring the lease, the Rust companion captures and validates the
selection, creates its manifest and writes one checksummed archive, a TAR for
Tart or a ZIP for Parallels. Packaging rechecks bytes, permissions, links and
missing tracked files against the capture. The companion checks Git and index
state again before returning the archive and its provenance to the runner.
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

Python callers that prepare sources locally can call
`vm_runner.prepare_local_sources.prepare(workspace, repositories, output, source_manifest=...)`.
It accepts the repository mapping as clone URLs to checkout paths and returns
the verified archive's `sha256`, `bytes`, and `manifest` after publication. Both
entry points use the same Rust writer and publication checks. Python keeps the
verified staging file open and checks the companion before authorizing publication.
For a Parallels session, `prepare_windows` accepts the same inputs and yields the
receipt and a verified archive in a context. Use a private output directory and
keep the context open through `install_sources(..., verified_archive=archive)`
to send the verified file directly. The saved ZIP remains available afterward.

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
pins from the captured pin file, including dirty edits. The companion extracts one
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

Use [profile adoption](OPERATIONS.md#macos-profile-adoption-and-storage-migration)
to record the identity and tool manifest of a prepared macOS base. The profile
checks the stopped base's disk identity before cloning and its
`tools_root/manifest.json` before project code. A missing or changed base or
manifest fails the job. The guest is always a separate clone.

For a custom vendor-derived base, install and verify the project's tools in
the owned guest, remove setup inputs and call `session.vm.publish_clone` while
it is still running. Publication syncs guest writes and observes a clean guest
shutdown before cloning. Enroll the returned name and identity in a candidate
profile with the manifest digest, then verify the native tools on a fresh clone
before adopting that profile. Keep project outputs in their developer workspace.

If a Python caller supplied `clone_source`, enroll the stopped clone with its
published name and identity, `tools_root` and the manifest digest as above.
Pass that prepared profile to `execute_job`.

For Windows, follow the [baseline setup](OPERATIONS.md#windows-arm64) and
[baseline publication procedure](#publish-a-windows-baseline). Source-only caches
and public tool bases have separate provenance and must not be interchanged.

On macOS and Windows, set profile `path` and `environment` to select project
tools and any caches prepared by the operator. Cleanup discards job changes.

## Local execution API and CLI

Use [`vm-runner verify-workspace`](../README.md#run-an-independent-project) to
run a command from a Git workspace. Select the host settings with `--config PATH`.
A downstream wrapper may use `VM_RUNNER_PATH` to select a source checkout to
import and `VM_RUNNER_CONFIG` to select a settings file. Both variables belong to
the wrapper.

`vm_runner.local.execute_job` runs caller-defined local work with the same
`state.Lease` and existing Tart or designated Parallels lifecycle used by Actions.
Supply the host's exact absolute state directory and explicit provider resources.
When an Actions controller is present, use its same state directory. An active
native execution prevents local execution before result creation or VM operations;
an idle polling daemon does not occupy that lease. The local API
never stops or restarts the controller and does not read `local.toml` or use GitHub
authentication.

Keep the results directory outside controller state. The executor stages result
files privately beside the requested export. After cleanup, the [Rust host
companion](../README.md#install) copies the completed log and receipt, checks the
staged result tree and publishes it with an atomic rename that preserves any
existing destination. An export failure leaves the canonical receipt and log
available under controller state.

For a caller-validated archive, pass an `operation(session)` and optional
`collect(session)` to `execute_job`. Pass literal guest argv to `session.execute`,
using `session.guest` for the workspace and `session.lease` for the lease. The
transport starts no login shell and forwards no host management or release
credentials. Clipboard, audio, USB and host directory shares are off by default.

For Tart, `collect_tart_directory(session, root, exclude=())` collects one
top-level guest directory. Use `session.collect_tar` when the caller supplies
an uncompressed TAR command. Install the matching Rust host companion before
calling `execute_job` with either provider.
`VM_RUNNER_RECEIPT_BIN` selects an absolute executable path for wrappers that
import VM Runner from a checkout. Set `profile["provider"] = "parallels"` for
the Windows session methods described below.
Tart's `session.upload_archive(path, timeout=120)` creates the private guest
directory, streams the tar to the guest extractor, and writes the lease marker in
one command. Leave the guest workspace's top-level `lease.json` available for
VM Runner. Pass a `timeout` of 1 to 86400 seconds to bound the entire upload.
For larger Tart payloads, use `vm_runner.local.stage_tart_source_archive(path)`
as a context manager. Validate the returned `archive.path` and pass the archive
as `tart_source_archive=archive` to `execute_job`, then use that path in
`session.upload_archive`. Pass `expect_sha256=` to require the SHA-256 before
caller validation. The Rust companion seals a private copy before publishing
it, and the context removes the copy on exit. To use a caller-sealed archive,
construct `TartSourceArchive(path, sha256)` with an ordinary `0400` file in its
own caller-owned `0700` directory. The upload exposes only the sealed file through a
read-only mount and the guest verifies size and SHA-256 before extraction.
Use `vm_runner.local.write_tart_trees(output, trees)` to capture selected files
and directories directly. Each tree supplies an absolute resolved `root`, an
archive-relative `prefix` and its relative `members`. Pass an empty ordinary
output file. The Rust companion returns the byte count, SHA-256 and each tree's
emitted file digests and literal links. Check this inventory against the caller's
input contract before publishing the archive.
Use `files=` for individual regular files with a resolved `source`, archive
`name`, expected `sha256`, and optional permission `mode`. The writer matches
each emitted digest and includes it in the receipt's `files` map.
Pass `include_members=True` to receive the archive's `members` map keyed by
exact relative path. Each entry has a `kind` of `directory`, `file`, or `symlink`.
File entries include the payload's byte `offset` and `size` and the TAR header's
numeric `mode`.
Symbolic link entries include their literal `target` and fully resolved
archive-relative `destination`. This option requires all link destinations to
resolve to an emitted file or directory and includes only explicitly emitted
members.
When capturing trees and running Tart in the same process, use
`with vm_runner.local.write_tart_source_archive(trees, files=files) as (archive, receipt):`.
The companion writes a sealed TAR directly into a private directory, and the
context owns its cleanup. Check the receipt's `trees` and `files` against the
caller contract. Before uploading, call `read_tart_source_members(archive)` to
obtain the writer's inventory after verifying the sealed file's identity.
For caller-supplied TARs, call `read_tart_source_members(archive)` after staging.
The companion validates member headers, paths, links, padding and the end
marker while seeking over ordinary file contents.
It accepts uncompressed USTAR and GNU TAR with ordinary files, directories,
symbolic links, GNU long names and local PAX path, linkpath and basic metadata.
The file header and PAX size must agree. `archive.open_verified()` opens the
sealed file for bounded reads of the recorded file ranges.

Use `vm_runner.local.export_source_git_pack(repository, destination, revision)`
to export one pinned SHA-1 commit from a local repository. The companion returns
the verified pack's SHA-256 and publishes it to a new file in the caller's
private directory. Use
`vm_runner.local.restore_source_git_pack(pack, mirror, revision, sha256, size)`
to restore a selected Git pack locally. Supply a seekable ordinary file at
offset zero and a new mirror path inside a private directory owned by the
caller. The Rust companion verifies the declared byte count and SHA-256 and
publishes a shallow bare mirror of the exact commit after Git validation.
For a sealed TAR, pass the descriptor held by `archive.open_verified()` and an
ordinary file record from its member inventory to
`vm_runner.local.restore_tart_source_git_pack(stream, member, mirror, revision, sha256, policy=policy)`.
The companion reads only that byte range, verifies the installed pack and
checks the committed tree against the supplied policy before publishing the
private mirror. The result maps exact paths to their directory markers.

An optional `prepare(session)` executes under the host lease before VM creation;
returning `False` permits reuse of a caller-validated cache without booting a VM.
Pass `guest_offline=True` to `execute_job` to apply the same Tart Ethernet isolation
to a fresh local boot. Reusing a result does not create a new offline boot record.
Dependency graphs, source manifests, test commands, assertions, linkage and
release acceptance belong to the caller. Actions retains its GitHub
registration/conclusion/cancellation policy above the same generic Tart lifecycle.

Each local job has a UUID, private result directory, `vm.log` and durable
`lease.json`. Caller-specific selections and source records live in `context`;
ownership, VM identity, execution/cleanup outcomes and artifact hashes live in the
execution record. Successful Tart collection records the host executable digest
as `artifactExtractorSHA256`. It checks the digest at preflight and around
extraction and publication. After the guest stream exits successfully, the
companion confirms the staged TAR and extracted directory still match its
receipt. If either destination already exists, it preserves that destination
and discards the staged pair. A zero execution exit code means the caller's operation and
collection completed; callers must assert their own result contract. Source/test
acceptance is never inferred from cleanup success.

Subprocess failures in a local receipt identify the stage and exit status,
signal, or timeout. The failure message does not repeat the generated transport
arguments or embedded guest code. Explicit caller context is still recorded;
use `vm.log` and collected diagnostics for command output.
Tart's `source-transfer` timing covers the entire workspace setup. Failure
diagnostics identify directory, transfer and extraction, or marker errors.
A failed upload stops before the guest check and reaches the usual VM cleanup.

After an uploaded operation fails or receives SIGINT/SIGTERM, collection is
attempted before cleanup. Tart collection has a separate 300-second deadline, checks raw
and expanded sizes before extraction (16 GiB by default), and accepts only regular
files/directories below the selected root. It refuses links, traversal, duplicate
members and existing destinations. Extracted files use private permissions and
retain the owner's executable bit. Guest ownership and timestamps are discarded.
Failed/partial transfers and staging trees are
removed; complete checksummed archives and extracted diagnostics remain private.
Collection and checkpoint failures cannot bypass VM cleanup. Unknown clone outcomes,
changed disk/process identities and failed cleanup remain explicit in the receipt
for owner inspection. No automatic wildcard recovery or cache pruning is performed.

### Capture a standalone gzip file

Use `vm_runner.local.capture_gzip(path, destination, before)` for a nonempty
file at an absolute path. Keep the descriptor used for `before = os.fstat(fd)`
open until capture returns. The companion checks the original identity, reads
exactly the declared bytes, and checks the file and path again before
publishing a deterministic `0600` gzip file to a new absolute destination in a
private directory without symbolic link components. The receipt contains the
original `bytes` and `sha256` and the compressed `gzipSha256`.

The `capture-gzip INPUT OUTPUT MAXIMUM_BYTES IDENTITY_JSON` command accepts
the identity as a JSON array of device, inode, size, modification seconds and
nanoseconds, and change seconds and nanoseconds. It writes the receipt to
standard output.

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
`--verify-artifact-archive`. To inspect an old `.xcresult`, extract the needed
members into an empty scratch directory using Python's TAR `data` filter.
To check selected files from either archive in scratch, put copies of the
original `lease.json` and retained archive beside them at their original relative
paths. Pass the copied receipt explicitly with `--verify-artifact-member`.

### Publish a Windows baseline

After preparing and checking the owned guest, disconnect setup media. Include
`--auto-share-gamepad off` in Parallels media edits and recheck all isolation settings
after each edit. Publication checks the provider policy before and after stopping
the guest and returns a powered-off snapshot UUID for review before adoption.
Keep the provider guard in place and retain the prior baseline until native acceptance passes.

```python
baseline = session.vm.publish_baseline("prepared-worker", "Public tools only")
```

Keep the VM UUID, returned snapshot UUID and finished `lease.json`. Read the
receipt without starting the VM to verify which snapshot was published.

```sh
vm-runner-receipt /path/to/finished-job/lease.json --require-success
```

`windowsBaseline` reports the exact VM and snapshot UUIDs. The project's
native acceptance should verify required tools and build targets on the new
snapshot before enrolling it. Keep any provisioning receipt with those results.

### Local Windows ARM64 acceptance

Load `local.toml` and select the exact [Windows ARM64 profile](OPERATIONS.md#windows-arm64).
Pass the loaded host and profile dictionaries to `execute_job`. Keep work, workspace
and tools roots separate and non-nested. Validate the source manifest and dependency
revisions before calling the API. The project's `checks.py` returns nonzero when
its acceptance criteria fail.

Install the [matching host companion](../README.md#install), configure the
[reviewed Windows ARM64 helper](OPERATIONS.md#windows-arm64) for artifact
collection or source ZIP upload, and prepare the job's source ZIP in a private
directory. Open the prepared archive before acquiring a VM lease.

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

```sh
python3 - /absolute/path/to/local.toml windows-11 \
  /absolute/path/to/validated-source.zip /absolute/path/to/results <<'PY'
import sys
from pathlib import Path, PureWindowsPath
from vm_runner.config import load
from vm_runner.local import execute_job
from vm_runner.local_windows import prepare_owned_source_archive

config_path, profile_name, archive, output = sys.argv[1:]
configuration = load(config_path)
profile = configuration["profiles"][profile_name]
if profile["provider"] != "parallels":
    raise SystemExit("Select a Parallels profile")
payload, results = Path(archive), Path(output)

def operation(session):
    session.upload_archive(source, timeout=300)
    python = profile["python"]
    session.execute(
        [python, str(PureWindowsPath(session.guest) / "checks.py"), "--results", session.artifacts],
        cwd=session.guest,
        timeout=900,
        env={"CARGO_HOME": str(PureWindowsPath(session.work) / "cargo-cache")},
    )

def collect(session):
    session.collect_artifacts()
    # Add source-owned artifact/summary assertions here when required.

with prepare_owned_source_archive(payload) as (_, source):
    directory, receipt = execute_job(
        configuration["host"], profile, results, operation, collect=collect,
        context={"description": "caller-owned local native acceptance"},
    )
print(directory)
raise SystemExit(receipt["exitCode"])
PY
```

Windows session methods:

- `upload_archive(path, timeout=300)` uses the Rust host companion to capture
  the caller's ZIP into a private file and validate it before transfer. When
  the caller created a fresh ZIP in a private directory for the job,
  `vm_runner.local_windows.prepare_owned_source_archive(path)` opens and
  validates it in place. Pass `read_members=` with the exact archive-relative
  file names needed for preflight. The context yields a dictionary of those
  names to bytes and the prepared source. With no selections the dictionary is
  empty. Pass the prepared source to `upload_archive` inside the context. It provides
  `size` and `sha256` for provenance and `verify()` to check file identity before
  reusing the retained path. The pinned Windows helper extracts the admitted
  ZIP inside the upload deadline. See [Windows source transfer](WINDOWS-TRANSPORT.md#source-transfer)
  for archive limits, ownership checks and bounded recovery.
- `execute(argv, cwd=..., env=..., input=..., timeout=...)` requires an absolute
  native `.exe`/`.com` path. JSON transports argv, including empty, quoted and Unicode
  arguments, to the pinned Rust Windows helper without a shell. Direct sessions
  admit the configured helper on first native execution if it is not installed.
  The command's own stdin may contain at most 1 MiB of bytes. `environment` and
  `path` in the profile
  supply guest tool setup; call-specific `env` values override it, and null values
  remove variables. Native execution is attempted once. Captured output is bytes;
  the default streams stdout/stderr to `vm.log`. A guest deadline bounds the child,
  with 15 seconds of host transport grace.
- `powershell(script, timeout=...)` sends an explicit caller script through the
  existing PowerShell transport once. The caller sets its script's working
  directory, environment and exit policy; use `exit $LASTEXITCODE` when propagating
  a native command's status. No login profile or host credential is forwarded.
- `guest`, `work` and `artifacts` identify the source workspace, private transport
  work directory and retained-output directory respectively. The source verifier
  writes only the diagnostics/packages it wants collected below `artifacts`.
  VM Runner uses the [configured work roots](OPERATIONS.md#windows-arm64),
  creating the workspace root if needed. Each job gets exclusive directories
  with lease markers. Ancestors above the configured roots must already exist.
  Links and Windows reparse points are refused. Baseline restoration removes job
  changes, including newly created roots.
- `collect_artifacts(timeout=300)` starts one deadline after the VM ownership
  check. Use `execute_job(..., collect=...)` to validate and install the Rust
  helper before the local command. For a caller that already captured the helper
  with `prepare_windows_source_helper(host)`, pass it as `windows_source_helper`
  to reuse it for both source setup and artifact collection. ZIP creation,
  transport retries and 1 MiB chunk reads share one deadline. Pass an integer
  from 1 to 86400 seconds to override the default.
  The host companion verifies the ZIP against a 64 MiB limit and its SHA-256.
  The controller approves publication before the deadline, and the same
  companion rechecks the staged file before retaining `artifacts.zip` at a
  fresh path. The collector returns retained metadata, or null for an empty
  output tree. Failed or late staging files are discarded.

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
