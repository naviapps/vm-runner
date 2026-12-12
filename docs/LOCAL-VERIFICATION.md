# Local verification

Install [VM Runner](../README.md#install), activate its environment, and configure the
host and its profiles using the [operations guide](OPERATIONS.md) first. The
installed `vm-runner` command and `python3 -m vm_runner` work outside a source checkout.
The Python module examples below use that same environment. Only maintainer
commands under `tools/` require a VM Runner checkout.

## Direct development feedback

Select the workspace's own command and its required guest tools. See the
[macOS quickstart](../README.md#run-an-independent-project) for `make check` and
the [independent example](../examples/minimal/README.md) for running `check.py`
with each platform's Python. Set a profile's optional `path` list to prepend
directories to the guest command's search path. On Windows, use absolute
local-drive directories such as `C:\Tools\bin`. For private dependencies,
[prepare a source ZIP](#prepare-private-source-inputs) first. Select a focused
check while fixing a failure, then run the project's complete acceptance gate.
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
Collection diagnostics remain in `vm.log`. macOS source archives normalize
ownership and use a fixed ZIP-compatible timestamp without changing originals'
modification times, file modes or ownership.

### Observe a run

For long runs, add `--announce-job-directory` before `--`. After recording the
lease and before creating the VM, the runner prints `Job directory: PATH` to
standard error. Use that directory to follow `vm.log` from another terminal.
Standard output still prints the final job directory when the run ends.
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

The runner copies a regular file's exact bytes before acquiring the VM lease and
applies `--maximum-bytes` to this input separately. `workspace.commandInput` in
`lease.json` and `commandInput` in `workspace.json` record only the byte count
and SHA-256. The source fingerprint and source expectations still cover only
captured workspace files; `--expect-receipt` does not reuse previous stdin.
For these runs, local recovery records a digest of the owner process identity
instead of its command line. Use this version of the runner to recover an
interrupted `--guest-stdin` run.

## Verify the captured source

To require previously recorded source content, pass `--expect-content-sha256 SHA256`
before `--`. Use `workspace.source.contentSha256` from `lease.json`, the same digest
provided to the guest as `VM_RUNNER_SOURCE_FINGERPRINT`. The receipt also records a
broader `workspace.source.fingerprint` that includes Git and index metadata.
The comparison uses the fresh capture before packaging or acquiring the VM lease.
A match binds the captured file map, including dirty files. The receipt preserves
the dirty and index state and each captured file's hash. The guest receives the
observed Git `HEAD` as `VM_RUNNER_SOURCE_COMMIT`. Producer reports can use that
commit and `VM_RUNNER_SOURCE_FINGERPRINT` together without copying Git metadata.

For a new snapshot, obtain the digest and source selection metadata before
running Tart:

```sh
python3 -B -m vm_runner.workspace_snapshot /absolute/path/to/sdk \
  >/absolute/path/outside/sdk/snapshot.json
python3 -m vm_runner --config local.toml verify-workspace macos-26 \
  --workspace /absolute/path/to/sdk --results /absolute/path/to/results \
  --expect-snapshot /absolute/path/outside/sdk/snapshot.json \
  --sources /absolute/path/to/sources.zip -- /usr/bin/make check
```

This read-only command prints the commit, dirty flag, `contentSha256`, captured
file and byte counts, and the `sourceFiles` descriptor used by a Tart run.
It needs no controller configuration and does not create an archive or acquire
a lease. Keep the JSON outside the workspace so it does not become a captured
file. `--expect-snapshot` compares the whole report with a fresh capture before
packaging or acquiring the lease, including the commit even when content is
unchanged. Use it in place of `--expect-content-sha256` for Tart; Windows may
omit macOS framework links from its selection.
The preview's byte limit applies to captured source files; archive and profile
checks still run when verification starts.
The run uses one private archive for the transfer and its receipt. Tart hashes the
TAR while writing it, and creating the guest artifacts directory shares the guest
command's timeout.

To verify exactly the source used by a previous direct Tart run, pass
`--expect-receipt /absolute/path/to/previous-job/lease.json` in place of
`--expect-snapshot`. This uses the captured source in a finished receipt,
including one whose guest command failed, and compares it with a fresh capture.
The new run still takes its own explicit command and offline source ZIP when
needed. App, Windows and incomplete receipts cannot supply this expectation.

The guest also receives `VM_RUNNER_SOURCE_FILES`, the absolute path to the reserved
root file `.navi-ci-source-files.json`, and `VM_RUNNER_SOURCE_FILES_SHA256`, the digest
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
to its separate [Git bundle manifest](#prepare-private-source-inputs).

Source selection, bounded sizes, secret filenames, links and result collisions
are checked before boot. A source change during capture requires a fresh attempt.
macOS preserves validated internal framework links. Windows explicitly omits those
macOS framework links and records each omission; it cannot validate the macOS
framework receipt. Other Windows source links, submodules and unresolved Git index
entries are rejected. Direct execution does not fetch private Git dependencies or
inject credentials. Pass `--sources /absolute/path/to/sources.zip` before `--` to
supply an existing offline source archive. The archive uses the same `manifest.json`
and numbered Git bundles as controller source preparation. Before any VM operation,
the host freezes the ZIP, checks its bounded contents and bundle hashes, and imports
each bundle into temporary bare Git metadata to verify its actual pinned commit.
No dependency checkout or project code runs on the host. Pins come from the captured
workspace's `Cargo.lock`, `tools/swift-packages.json` and `tools/tooling-sources.json`,
including dirty edits. Every supplied source must match a captured pin, and every
tooling pin must be supplied. Both the workspace payload and dependency ZIP must
fit `--maximum-bytes` independently.
Repositories that need no private dependency or tooling bundle may omit `--sources`.

An owned Tart acceptance recipe that checks source integrity before and after a
command can use `workspace_source.verify_selected_source`. Supply the exact
commit and content and selection SHA-256 values from the frozen host plan.
The standard-library module can be supplied with the recipe's trusted Python
code; it needs no installed tooling or Git metadata in the guest. It checks the
selected bytes, executable bits and link targets with the same code as host
capture. By default it rejects extra entries; after the command, allow only
explicit generated directory roots such as `.build`. The helper still checks
every selected file, and neither checks inside generated directories nor proves
that a file was never changed between checks. Use it for Tart source snapshots;
Windows transport can omit framework links and has a different filesystem contract.

## Prepare private source inputs

Reuse a matching ZIP when you already have one. With the installed VM Runner
environment and a source workspace, prepare it on the host without sibling
checkouts. Use `--fetch` to retrieve the exact revisions in the source pin files
over GitHub HTTPS. For
private pins, sign in with `gh auth login` and use an account with read access
to those repositories:

```sh
python3 -B -m vm_runner.prepare_local_sources /absolute/path/to/sdk \
  --fetch --output /absolute/path/to/sources.zip
```

This uses the host's GitHub CLI credential helper and temporary bare Git
repositories. The archive contains only source and its manifest, so no token
enters the guest. The guest does not fetch these pinned sources. Keep an archive
that contains private source in private storage.

For offline preparation, use existing local Git checkouts or bare mirrors:

```sh
python3 -B -m vm_runner.prepare_local_sources /absolute/path/to/sdk \
  --repository example/build-tools=/absolute/path/to/build-tools \
  --output /absolute/path/to/sources.zip
```

Repeat `--repository OWNER/REPO=LOCAL_PATH` for every tooling pin and each
private Cargo or Swift pin needed. Those repositories must contain the exact
pinned commits and the objects needed to export them. Offline export reads the
workspace's current pins and uses only those repositories without credentials or
fetches, regardless of their checkout HEAD or edits. The command checks the ZIP as
`verify-workspace` does and prints its path for `--sources`. Keep it outside
the workspace and dependency repositories. An existing file is never replaced.

For a caller that accepts only the Cargo dependency graph, pass `--cargo-only`.
This reads the workspace's `Cargo.lock` and produces the exact source archive
for a downstream Windows wrapper that takes Cargo sources. When preparing offline,
map every pinned GitHub source in that graph to a local repository. Local
mappings can include unpublished commits.

```sh
python3 -B -m vm_runner.prepare_local_sources /absolute/path/to/app \
  --cargo-only --output /absolute/path/to/cargo-sources.zip \
  --repository example/first-sdk=/absolute/path/to/first-sdk \
  --repository example/second-sdk=/absolute/path/to/second-sdk
```

Use the resulting ZIP with that caller's `--sources` option. General
`verify-workspace` for apps with tooling pins uses the complete source archive
described above.

Inside the existing execution lease, each provider installs the verified archive
with its existing `install_sources` protocol before executing the local command.
The command receives job-private `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_NOSYSTEM=1`,
`GIT_TERMINAL_PROMPT=0`, `CARGO_NET_GIT_FETCH_WITH_CLI=true` and `VM_RUNNER_SOURCE_MANIFEST`.
Canonical dependency URLs resolve through the local mirrors on macOS and Windows;
no sibling checkout, guest management credential or network source lookup is needed.
The receipt records the archive digest and resolved sources. Temporary inputs are
retired after execution.

## Run Tart without guest networking

Use `--guest-offline` before `--` when a direct Tart check must run without guest
network access. Tart must support `tart run --net-fd`; the command checks before
cloning and fails if the option is unavailable. The guest's Ethernet has one
private local endpoint that discards frames. The Tart guest agent still carries
commands, source archives and artifacts. Supply tools and dependencies ahead
of time using a prepared base and, when needed, `--sources`.

This option affects the guest Ethernet only; host image retrieval is unchanged.
The lease receipt records `guestNetwork` after the guest agent is ready, including
whether the endpoint closed during cleanup. Windows does not accept this flag.
Normal Tart jobs and Actions keep their usual networking.

## Prepared neutral environments

Use the [Apple restore recipes](../provisioning/README.md#build-or-recover-macos-bases)
to rebuild the macOS profiles. [Profile adoption](OPERATIONS.md#macos-profile-adoption-and-storage-migration)
describes how to configure the verified receipt and switch storage. A prepared
profile checks the stopped base's exact disk identity before cloning and its
`tools_root/manifest.json` before project code. A missing or changed base or
manifest fails the job. The guest is always a separate clone.

For a custom vendor-derived base, install and check the
[locked inputs](../provisioning/README.md#check-locked-inputs-and-a-vendor-derived-base)
in the owned guest, remove setup inputs and call `session.vm.publish_clone`
while it is still running. Publication syncs guest writes and observes a clean
guest shutdown before cloning. Boot a new clone to verify native tools and
the manifest before adopting the returned name and identity. Public registry
archives may be prewarmed only after checking the selected lockfile checksums.
Project outputs belong in their source/toolchain-bound developer workspace.

For Windows, follow the [baseline setup and acceptance requirements](OPERATIONS.md#windows-arm64).
Before sealing a UTM base, remove setup media and shut down the dedicated VM.
Inspect the stopped bundle and record its digest with the
[Windows build evidence procedure](#seal-a-windows-baseline-with-build-evidence).
Keep the prior verified base until native acceptance passes. Keep source-only
caches separate from public tool bases.

`tools_root/cargo-home` holds the worker-local public Cargo cache; cleanup discards
all job changes. macOS additionally exposes its prepared Python, Rust, Node and
.NET tools. Missing tools remain an explicit provisioning failure, not a test pass.

## Local execution API and CLI

Select the host settings for `vm-runner` with `--config PATH`. A downstream
wrapper may use `VM_RUNNER_PATH` to select a source checkout to import and
`VM_RUNNER_CONFIG` to select a settings file. Both variables belong to the wrapper.

`vm_runner.local.execute_job` runs caller-defined local work with the same
`state.Lease` and provider lifecycle used by Actions.
Supply the host's exact absolute state directory and explicit provider resources.
When an Actions controller is present, use its same state directory. An active
native execution prevents local execution before result creation or VM operations;
an idle polling daemon does not occupy that lease. The local API
never stops or restarts the controller and does not read `local.toml` or use GitHub
authentication.

The Python module command below selects Tart. Use `profile["provider"] = "utm"`
with the Python API for the [Windows configuration](#local-windows-arm64-acceptance).

```sh
python3 -m vm_runner.local \
  --state /absolute/path/to/controller-state \
  --tart-home /absolute/path/to/tart-storage \
  --tart /absolute/path/to/tart \
  --image ghcr.io/vendor/image@sha256:REPLACE_WITH_IMMUTABLE_DIGEST \
  --results /absolute/path/to/results \
  --payload /absolute/path/to/validated-payload.tar \
  --collect results --exclude results/build \
  -- /usr/bin/python3 '{workspace}/checks.py' --lease '{lease}'
```

Guest arguments are literal argv, with `{workspace}` and `{lease}` substitutions.
No login shell or inherited host management/release credentials are used. The
caller validates its source payload before invoking this transport. No host folder,
clipboard, audio or USB sharing is enabled.

API callers provide an `operation(session)` and optional `collect(session)`.
For Tart, `session.upload_archive`, `session.execute` and `session.collect_tar` own
transport; `session.vm.publish_clone` can retain a stopped, identified source-only
cache. Windows uses the session methods described below.
Tart's `session.upload_archive(path, timeout=120)` creates the private guest
directory, streams the tar to the guest extractor, and writes the lease marker in
one command. Leave the guest workspace's top-level `lease.json` available for
VM Runner. For a large archive, pass a timeout of 1 to 86400 seconds for the
entire command or pass `--upload-timeout SECONDS` with `--payload` to
`python3 -m vm_runner.local`.
An optional `prepare(session)` executes under the host lease before VM creation;
returning `False` permits reuse of a caller-validated cache without booting a VM.
Pass `guest_offline=True` to `execute_job` to apply the same Tart Ethernet isolation
to a fresh local boot. Reusing a result does not create a new offline boot record.
Prepared clone sources carry only a VM name and disk identity. Dependency graphs,
source manifests, test commands, assertions, linkage and release acceptance belong
to the caller. Actions retains its GitHub registration/conclusion/cancellation
policy above the same generic Tart lifecycle.

Each local job has a UUID, private result directory, `vm.log` and durable
`lease.json`. Caller-specific selections and source records live in `context`;
ownership, VM identity, execution/cleanup outcomes and artifact hashes live in the
execution record. A zero execution exit code means the caller's operation and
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
members and existing destinations. Failed/partial transfers and staging trees are
removed; complete checksummed archives and extracted diagnostics remain private.
Collection and checkpoint failures cannot bypass VM cleanup. Unknown clone outcomes,
changed disk/process identities and failed cleanup remain explicit in the receipt
for owner inspection. No automatic wildcard recovery or cache pruning is performed.

### Read one local receipt

Use the exact job directory printed by the local runner or its recorded
`lease.json` path to produce a small JSON record for a handoff or checkpoint:

```sh
python3 -B -m vm_runner.local_receipt /absolute/path/to/job-directory
python3 -B -m vm_runner.local_receipt /absolute/path/to/job-directory/lease.json
python3 -B -m vm_runner.local_receipt --result-root /absolute/path/to/results
python3 -B -m vm_runner.local_receipt /absolute/path/to/tart-workspace-job \
  --expect-commit FULL_COMMIT_SHA --expect-source-sha256 WORKSPACE_CONTENT_SHA256 \
  --require-success
```

`--result-root` looks only at direct children named like local jobs. It requires
exactly one job entry and checks the receipt's identity against its directory.
Unfinished job entries seen in that scan also count. Use the exact directory
or receipt path when the result root contains several jobs or is in concurrent use.

The command reads one `lease.json` snapshot and reports its path, SHA-256, lease,
state and exit code. App payload runs include the captured App commit, archive
digest, suite and recorded test selection. Direct workspace runs report the
captured workspace's Git commit, content digest and dirty flag. A workspace may
be a staging checkout, such as a website transport repository; its commit
identifies that checkout.
Local Windows uploads report the transport's `sourceArchive` byte count,
SHA-256 and completion state. Completion records that the guest verified and
extracted the transferred ZIP. The project supplies its own build and test evidence.
`--expect-commit` checks only the recorded revision and fails if none is recorded.
On Tart, `--expect-source-sha256` compares `payloadSHA256` for an App run or
`contentSha256` for a direct workspace. Use the prepared App archive digest or
the workspace content digest used with `verify-workspace --expect-content-sha256`.
On Windows, the option requires a completed upload and compares
`sourceArchive.sha256` from the transferred ZIP, including when the receipt
contains App or workspace source context. The workspace provenance fingerprint
also includes Git metadata and differs from the workspace content digest.
Callers that record App payload context can also require the exact suite with
`--expect-suite`, ordered test selection with repeatable `--expect-ui-test`, and
unit filter with `--expect-unit-filter`. A different or missing recorded selection
fails even when the commit and archive match. These options check the request;
use the guest logs to verify which tests executed and what they asserted.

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
job directory's `guest-results.tar` (Tart) or `artifacts.zip` (Windows), checks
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

### Seal a Windows baseline with build evidence

The Windows bootstrap records its verified native ARM64 MSVC host and the
ARM64 and x64 build targets in `ToolsRoot\windows-provisioning.json`.
Record the file's lowercase SHA-256 during the trusted provisioning session.

#### UTM bundle

Follow the [UTM setup](OPERATIONS.md#utm-worker) to shut down the base and obtain
its exact UUID and bundle SHA-256. Set that digest as `baseline` and the file
digest as `provisioning_sha256` in the UTM profile. Run a representative local
job with the profile and retain its `lease.json`. VM Runner checks the provisioning
receipt in the clone, records the evidence and rechecks the stopped base after
removing the clone. Verify the retained lease against its expected build target:

```sh
python3 -B -m vm_runner.local_receipt /path/to/finished-job/lease.json \
  --expect-executed-windows-build "$vm_id" "$baseline_sha256" x86_64-pc-windows-msvc
```

Keep the base stopped when it is enrolled. If you change its tools or settings,
inspect the updated bundle and record new evidence before using it for Actions.

#### Existing Parallels snapshot

Pass the recorded provisioning digest to the publication operation for the
owned Parallels guest. Before publication, disconnect setup media and verify
isolation settings. When using `prlctl` to change media, include
`--auto-share-gamepad off` because device edits can reset omitted settings.

```python
baseline = session.vm.publish_baseline(
    "prepared-toolchain", "Public tools only", provisioning_sha256=trusted_receipt_digest
)
```

The operation reads and checks the corresponding file in the owned guest before
stopping it. Keep the finished job's `lease.json` alongside the VM UUID and newly
published snapshot UUID. To check the retained evidence on the host, supply
the exact IDs and build target without starting the VM.

```sh
python3 -B -m vm_runner.local_receipt /path/to/finished-job/lease.json \
  --expect-windows-build "$vm_id" "$snapshot_id" x86_64-pc-windows-msvc
```

The snapshot UUID includes its braces, as returned by publication. The summary
reports the provisioning and bundle digests and the verified targets for that
snapshot. When present, `executedBuildTargets` records the targets for which the
bootstrap linked and ran its Rust probe. Use `--expect-executed-windows-build`
with the same arguments to require that execution evidence. Older baselines
sealed without target checks have unknown capabilities. Run the product gate
for the app and package results.

#### Require build evidence

For a baseline staged with `--include-dotnet-x64`, the summary reports the
checked SDK version as `dotnetX64`. Add `--expect-dotnet-x64` to either Windows
build expectation to require that exact SDK version on the selected baseline.
The check fails if the version differs or the retained evidence has no x64 SDK.
Use the UTM bundle digest or Parallels snapshot UUID as `baseline_id`. Set
`dotnet_version` to the SDK version required by the caller.

```sh
python3 -B -m vm_runner.local_receipt /path/to/finished-job/lease.json \
  --expect-executed-windows-build "$vm_id" "$baseline_id" x86_64-pc-windows-msvc \
  --expect-dotnet-x64 "$dotnet_version"
```

To require a verified Rust build target when admitting local and Actions jobs,
add an optional `build_evidence` table to the Windows profile. Use the top-level
`receiptSHA256` from the command output and the exact path to its private,
retained `lease.json`.

```toml
[profiles.windows-11.build_evidence]
receipt = "/absolute/path/to/finished-job/lease.json"
sha256 = "<SHA-256 of the finished lease.json>"
target = "x86_64-pc-windows-msvc"
```

For `execute_job`, pass the same `build_evidence` mapping in the profile.
Admission checks the finished lease, VM identity, baseline identifier,
guest OS build and tool/work paths before starting a worker. The new
job receipt records the checked target and lease, provisioning and bundle digests
under `windowsBuildEvidence`. An unavailable or mismatched lease blocks new
jobs using that profile. Recovery of a previously claimed VM uses the original
job receipt.

### Local Windows ARM64 acceptance

Pass explicit host and profile dictionaries to `execute_job` for a
[prepared Windows ARM64 worker](OPERATIONS.md#windows-arm64). The host dictionary
requires `state` and `utmctl`. Local jobs use the same UTM clone checks and
cleanup as Actions jobs.

The host owner fills in the following JSON descriptor with the designated VM's
identity and paths. Use separate, non-nested work, workspace and tools roots.
`path` and `environment` select the installed tools for the caller's command.

```json
{
  "host": {
    "state": "/absolute/path/to/controller-state",
    "utmctl": "/Applications/UTM.app/Contents/MacOS/utmctl"
  },
  "profile": {
    "provider": "utm",
    "vm_id": "00000000-0000-0000-0000-000000000000",
    "vm_name": "vm-runner-windows-11-arm64",
    "home": "/absolute/path/to/designated.utm",
    "dedicated": true,
    "baseline": "REPLACE_WITH_STOPPED_BUNDLE_SHA256",
    "os_build": 26300,
    "tools_root": "C:\\vm-runner\\tools",
    "work_root": "C:\\vm-runner\\work",
    "workspace_root": "C:\\w",
    "boot_timeout": 300,
    "job_timeout": 900,
    "path": ["C:\\vm-runner\\tools\\cargo\\bin", "C:\\vm-runner\\tools\\dotnet"],
    "environment": {
      "RUSTUP_HOME": "C:\\vm-runner\\tools\\rustup",
      "DOTNET_ROOT": "C:\\vm-runner\\tools\\dotnet",
      "PYTHONUTF8": "1"
    }
  }
}
```

Invoke the API from the host with that explicitly selected file. The example
`checks.py` is supplied and owned by the source repository; it must assert its own
source/result contract and return nonzero on acceptance failure. This transport
does not select Cargo/.NET tests, install dependencies or interpret migration data.
The source owner validates its manifest and dependency revisions before this call.

```sh
python3 - /absolute/path/to/windows-local.json \
  /absolute/path/to/validated-source.zip /absolute/path/to/results <<'PY'
import json
from pathlib import Path, PureWindowsPath
import sys
from vm_runner.local import execute_job

configuration = json.loads(Path(sys.argv[1]).read_text())
payload, results = Path(sys.argv[2]), Path(sys.argv[3])

def operation(session):
    session.upload_archive(payload, timeout=300)
    python = str(PureWindowsPath(configuration["profile"]["tools_root"]) / "python/python.exe")
    session.execute([python, str(PureWindowsPath(session.guest) / "checks.py"),
                     "--results", session.artifacts],
                    cwd=session.guest, timeout=900,
                    env={"CARGO_HOME": str(PureWindowsPath(session.work) / "cargo-cache")})

def collect(session):
    session.collect_artifacts()
    # Add source-owned artifact/summary assertions here when required.

directory, receipt = execute_job(configuration["host"], configuration["profile"], results,
    operation, collect=collect, context={"description": "caller-owned local native acceptance"})
print(directory)
raise SystemExit(receipt["exitCode"])
PY
```

Windows session methods:

- `upload_archive(path, timeout=300)` accepts a caller-validated ZIP of regular files
  and directories. See [Windows source transfer](WINDOWS-TRANSPORT.md#source-transfer)
  for the common archive limits, ownership checks and bounded recovery.
- `execute(argv, cwd=..., env=..., input=..., timeout=...)` requires an absolute
  native `.exe`/`.com` path. JSON transports argv, including empty, quoted and Unicode
  arguments, to guest Python's subprocess API without a shell. The command's own
  stdin may contain at most 1 MiB of bytes. `environment` and `path` in the profile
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
  check. ZIP creation, transport retries and 1 MiB chunk reads share that
  deadline. Pass an integer from 1 to 86400 seconds to override the default.
  The collector verifies the ZIP against a 64 MiB limit and its SHA-256 before
  publishing `artifacts.zip` on the host. It returns retained metadata, or null
  for an empty output tree. Failed or late staging files are discarded and
  existing retained output is never replaced.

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

UTM records `baseIdentity` before starting its clone attempt, then records the
owned clone as `vmIdentity` before starting it. When cleanup succeeds,
`discardedWindowsClone` identifies the removed clone and `cleanBaseline`
contains the verified digest of the original stopped base. An ambiguous clone
attempt or unconfirmed stop or removal leaves a recovery receipt. Use the
original recorded identities when inspecting the outcome.

For existing Parallels leases, the runner saves `windowsStopAttempt` before submitting the Parallels stop and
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

### Use x64 .NET in a Windows ARM64 job

An owned Windows job can call `vm_runner.windows_job_dotnet.resolve_x64_dotnet`
before running an x64-only build. On the host, load the Microsoft SDK pin with
`read_x64_dotnet_pin(repo / "provisioning/runtime-inputs.toml")` from the VM Runner
checkout. Send the result as JSON to the native guest Python process. A caller
can prepend the module source to the guest Python `-c` script using
`importlib.resources.files("vm_runner").joinpath("windows_job_dotnet.py")`.

Pass the configured Windows `tools_root`, current job's `artifacts` path,
lease ID, and decoded pin to the resolver. The direct workspace verifier
expands `{tools_root}`, `{artifacts}`, and `{lease}` in command arguments.
Pass the returned absolute executable to the build and use its parent for
`DOTNET_ROOT_X64` and `DOTNET_ROOT`. The resolver checks the x64 PE header,
reported process architecture, and SDK version for installed and staged copies.
If `dotnet.exe --info` times out, the resolver tries it once more with the
same executable and environment. Each attempt has a 60-second timeout.

Set `allow_download=True` to stage a job-private SDK when no installed x64 SDK
is available. The resolver uses the exact pinned version for both installed and
downloaded SDKs. It verifies the Microsoft archive and bounds extraction under
the leased work directory.
Worker cleanup discards the staged SDK after artifact collection, including
when a resident helper still holds files open. Save the returned receipt in the
job's `artifacts` directory to retain the selected executable hash, SDK version,
and source. A staged download also records the verified archive hash. These
fields describe the job invocation. Sealed baseline evidence follows the
[Windows build evidence procedure](#seal-a-windows-baseline-with-build-evidence).
