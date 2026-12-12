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

Build a wheel from a [reviewed full commit](../README.md#build-distributions).
Keep its SHA-256 with the commit. On the execution host, set `wheel` to its
absolute path, `wheel_sha256` to the reviewed digest, `commit` to the full
commit ID, and `config` to the absolute path of the private host configuration.
Use the same Python version as the verified runtime.

```sh
set -eu
umask 077
releases="$HOME/Library/Application Support/vm-runner/controller-releases"
release="$releases/$commit"
launch_dir="$HOME/Library/LaunchAgents"
mkdir -p "$releases" "$launch_dir" "$HOME/Library/Logs/vm-runner"
printf '%s  %s\n' "$wheel_sha256" "$wheel" | shasum -a 256 -c -
mkdir "$release"
python3 -m venv "$release"
"$release/bin/python" -m pip install --no-index --no-deps "$wheel"
"$release/bin/vm-runner" --config "$config" preflight --config-only
controller_fingerprint=$("$release/bin/python" -I -B -c \
  'from vm_runner.state import controller_fingerprint; print(controller_fingerprint())')
printf 'Installed fingerprint %s\n' "$controller_fingerprint"
staged_plist=$(mktemp "$launch_dir/.vm-runner-stage.XXXXXX")
"$release/bin/vm-runner" --config "$config" launch-agent >"$staged_plist"
plutil -lint "$staged_plist"
launch_label=$(/usr/libexec/PlistBuddy -c 'Print :Label' "$staged_plist")
live_plist="$launch_dir/$launch_label.plist"
```

Keep each installed environment at the path used to generate its launch agent.
Record the wheel digest and installed fingerprint. The service runs with the
selected interpreter, disables bytecode writes, and records the same fingerprint
with each job.

On an existing host, compare both parsed plists. A code-only switch points
`WorkingDirectory` and the interpreter to the new installation. The absolute
configuration path, environment, and label must agree. Keep the configuration
and its recorded SHA-256 unchanged.
For a [Tart storage migration](OPERATIONS.md#macos-profile-adoption-and-storage-migration),
stage a separate private configuration and generate the plist with that path.
Review its storage and macOS profile changes before switching. The execution
state and Windows profile must be unchanged. Keep the previous configuration
and its hash with the old plist; the prior service still needs both.
Before a switch, verify the old code against its receipt fingerprint and keep a
private, exact copy of the old plist. Keep its versioned environment to
support rollback.

## Switch an idle host

Keep an operator terminal holding the execution lease for the entire stop,
replace, and bootstrap sequence. Keep the daemon lease free for launchd's new
process. Run the guard as the launch agent's user from a verified source
checkout matching the live controller. It fails if another process owns execution or
if GitHub cannot establish an idle configured branch queue for enabled
repositories. It takes only the execution lease, refuses unfinished local or
Actions recovery, and performs read-only GitHub checks. It does not change the
service or the configuration. Use an interactive terminal and leave it open.
Set `live_source` to that checkout, `live_python` to the live interpreter
and `config` to the live configuration in the guard terminal. For a
storage migration, use the live configuration for the guard and confirm the
candidate shares its state directory. In the second terminal, set `staged_plist`
and `live_plist` to the exact paths from staging. Use the same `launch_label`.

```sh
set -eu
cd "$live_source"
"$live_python" -B -m tools.controller_release hold-idle --config "$config"
```

While the guard holds the lease, use a second terminal:

1. Verify each configured Windows worker and any owned Tart guests are stopped.
   Check the old process identity, the live and candidate configuration hashes,
   the plist hashes and the installed runtime fingerprint. Stop if any have changed.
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
