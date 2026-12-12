# Controller releases

Use a verified Git commit and a separate, versioned directory for the running
controller. A passing check of a repository commit does not show that launchd
uses that commit. Check the launch agent's working directory and the
`controllerSHA256` in a receipt from that process.

## Prepare a host

Use the operations guide to provision [host tools](OPERATIONS.md#host-tools),
runner archives and [private configuration and profiles](OPERATIONS.md#configuration-and-first-probe).
Check the enrolled repository IDs, ARM64 profiles and runner archive digests.
On the destination host, verify each prepared macOS base and tool manifest and
the designated Windows baseline. VM names, paths, disk identity and snapshot
IDs are host-specific. Set up the host's own [GitHub CLI access](OPERATIONS.md#github-access).
Keep host configuration, credentials, VM images and retained job data outside
the release archive.

## Stage and identify the release

Set `repo` to an absolute path to the controller Git repository, `commit` to
the reviewed full commit ID, `python` to the absolute pinned host interpreter,
and `config` to the absolute path of the reviewed host configuration. A new host
can obtain the reviewed commit using the [source checkout steps](../README.md#develop-vm-runner)
or a verified Git bundle. The interpreter must remain available independently of
the checkout and release directories, for example in the retained virtual environment
used to install VM Runner.
Do not stage a dirty checkout, an abbreviated SHA, or a moving branch name.

Prepare the pinned Rust toolchain and fetch the verifier's locked dependencies
once from the reviewed checkout before running the offline commands.

```sh
mise run prepare-release-tree
```

```sh
set -eu
umask 077
releases="$HOME/Library/Application Support/vm-runner/controller-releases"
release="$releases/$commit"
launch_dir="$HOME/Library/LaunchAgents"
mkdir -p "$releases" "$launch_dir" "$HOME/Library/Logs/vm-runner"
archive="$releases/$commit.tar"
digests=$(cd "$repo" && mise run release-tree stage-with-fingerprint "$repo" "$commit" "$releases")
archive_sha256=${digests%% *}
controller_fingerprint=${digests#* }
printf '%s  %s\n' "$archive_sha256" "$archive"
printf '%s\n' "$controller_fingerprint"
```

Review the tree for tracked host data before staging. The offline Rust command
requires a full Git commit ID, creates a new private directory and archive, and
checks every staged Git blob and executable bit without importing the candidate.
Existing paths and partial outputs from a failed staging attempt require inspection.
Record both digests with the source commit. The second digest matches the module
fingerprint the running controller records in receipts. To recheck an existing
release, use `mise run release-tree fingerprint "$repo" "$commit" "$release"`
from the reviewed checkout. The maintainer check `mise run check-release-tree` covers
local Git fixtures and stages the checkout's committed controller. It compares
the archived controller's fingerprint and launch arguments using the selected
Python interpreter without starting the service. It also checks that the archived
idle-switch command refuses nonterminal input before creating host state.

```sh
staged_plist=$(mktemp "$launch_dir/.vm-runner-stage.XXXXXX")
(cd "$release" && "$python" -B -m vm_runner --config "$config" launch-agent) >"$staged_plist"
plutil -lint "$staged_plist"
launch_label=$(/usr/libexec/PlistBuddy -c 'Print :Label' "$staged_plist")
live_plist="$launch_dir/$launch_label.plist"
/usr/libexec/PlistBuddy -c 'Print :WorkingDirectory' "$staged_plist"
printf 'Launch label: %s\nStaged plist: %s\nLive plist: %s\n' "$launch_label" "$staged_plist" "$live_plist"
```

The generated service preserves the selected virtual-environment interpreter and
disables bytecode writes, keeping the verified release tree unchanged.

On an existing host, compare both parsed plists. A code-only switch changes only
`WorkingDirectory`; the interpreter, absolute configuration path, environment,
and label must agree. Keep the configuration and its recorded SHA-256 unchanged.
For a [Tart storage migration](OPERATIONS.md#macos-profile-adoption-and-storage-migration),
stage a separate private configuration and generate the plist with that path.
Review its storage and macOS profile changes before switching. The execution
state and Windows profile must be unchanged. Keep the previous configuration
and its hash with the old plist; the prior service still needs both.
Before a switch, verify the old code against its receipt fingerprint and keep a
private, exact copy of the old plist. If its working directory is mutable, also
stage an exact archive of the previous code and a fallback plist pointing to it.

## Switch an idle host

Keep an operator terminal holding the execution lease for the entire stop,
replace, and bootstrap sequence. Keep the daemon lease free for launchd's new
process. The following guard must run as the same user as the launch agent, from
the verified release directory. It fails if another process owns execution or
if GitHub cannot establish an idle configured branch queue for enabled
repositories. It takes only the execution lease, refuses unfinished local or
Actions recovery, and performs read-only GitHub checks. It does not change the
service or the configuration. Use an interactive terminal and leave it open.
Set `release`, `python`, and `config` explicitly in the guard terminal. For a
storage migration, use the live configuration for the guard and confirm the
candidate shares its state directory. In the second terminal, set `staged_plist`
and `live_plist` to the exact paths from staging. Use the same `launch_label`.

```sh
set -eu
cd "$release"
"$python" -B -m tools.controller_release hold-idle --config "$config"
```

While the guard holds the lease, use a second terminal:

1. Verify each configured Windows worker and any owned Tart guests are stopped.
   Check the old process identity, the live and candidate configuration hashes,
   the plist hashes and the staged release fingerprint. Stop if any have changed.
2. Save the current plist to a new private backup file; keep the prior runtime.
   `launchctl bootout "gui/$(id -u)" "$live_plist"` unloads the idle service.
   Confirm it is gone before changing the file. Install the checked plist with a
   rename from the same `LaunchAgents` directory (`mv "$staged_plist" "$live_plist"`).
3. Run `launchctl bootstrap "gui/$(id -u)" "$live_plist"`. Confirm a new PID in
   `launchctl print "gui/$(id -u)/$launch_label"`, the candidate working
   directory, and ownership of the state directory's `daemon.lock`. The new
   process waits for the execution lease. Verify the configuration bytes again.
4. Release the guard only after the new process is verified or the old service
   is restored. Do not dispatch verification jobs until after releasing it.

For a first installation there is no old process or plist. Bootstrap only the
verified plist after checking the destination profiles and existing leases; never
launch a second controller against the same state directory.

## Verify and roll back

Run representative self-hosted success checks for every enabled provider/profile.
Include private source installation and artifact retention when enrolled consumers
use them. Confirm each GitHub conclusion and its matching controller receipt.
The receipt must identify the exact run, attempt,
repository SHA, profile, new process owner, and expected `controllerSHA256`.
Check source installation, VM cleanup, runner deregistration, and restoration of
the Windows baseline where applicable. A successful fault-injection fixture is
separate evidence; do not inject failures into ordinary live jobs.

Record the repository check SHA, deployed commit and fingerprint, runtime path,
configuration and plist hashes, old runtime and backup plist, and verification run
links. For a storage migration, record both configurations, the stopped base
receipts and the cleanup evidence before removing old storage. Keep this record
and rollback material in private maintenance storage.

If startup fails, keep the execution lease while restoring the prior service.
If a later job exposes a deployment regression, wait for an idle window and
reacquire the same lease. Verify the previous runtime's fingerprint and the
backup plist; if the old checkout changed, use the archived fallback instead.
Unload the candidate if it is still loaded, copy the saved plist into a new
private temporary file in `LaunchAgents`, lint it, rename it to the canonical
path, and bootstrap. For a storage migration the old plist must point to the
retained configuration, and the old base identities must still be valid;
matching mount paths alone are not enough. Check the restored daemon's PID,
working directory and lease ownership before releasing execution. A code-only
rollback does not change the host configuration or restore a different VM
baseline.
