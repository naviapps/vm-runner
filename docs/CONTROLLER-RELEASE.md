# Controller releases

Use a verified Git commit and a separate, versioned directory for the running
controller. A passing check of a repository commit does not show that launchd
uses that commit. Check the launch agent's working directory and the
`controllerSHA256` in a receipt from that process.

## Prepare a host

Provision [host tools](OPERATIONS.md#host-tools),
[private profiles](OPERATIONS.md#configuration-and-first-probe) and
[GitHub access](OPERATIONS.md#github-access) on the destination. Verify enrolled
repository IDs, runner archive digests, the host-specific macOS bases and tool manifests,
and the designated Windows baseline. Keep configuration, credentials, VM images
and job data outside the release archive.

## Stage and identify the release

Build both host executables from a [reviewed full commit](../README.md#build-distributions).
Keep their SHA-256 digests with the commit. On the execution host, set
`host_runner` and `host_companion` to the absolute paths of `vm-runner` and
`vm-runner-receipt`, their reviewed digests in `host_runner_sha256` and
`host_companion_sha256`, the full commit ID in `commit`, and the absolute path
of the private host configuration in `config`.

```sh
set -eu
umask 077
releases="$HOME/Library/Application Support/vm-runner/controller-releases"
release="$releases/$commit"
launch_dir="$HOME/Library/LaunchAgents"
mkdir -p "$releases" "$launch_dir" "$HOME/Library/Logs/vm-runner"
printf '%s  %s\n' "$host_runner_sha256" "$host_runner" | shasum -a 256 -c -
printf '%s  %s\n' "$host_companion_sha256" "$host_companion" | shasum -a 256 -c -
mkdir "$release"
mkdir "$release/bin"
install -m 755 "$host_runner" "$release/bin/vm-runner"
install -m 755 "$host_companion" "$release/bin/vm-runner-receipt"
printf '%s  %s\n' "$host_runner_sha256" "$release/bin/vm-runner" | shasum -a 256 -c -
printf '%s  %s\n' "$host_companion_sha256" "$release/bin/vm-runner-receipt" | shasum -a 256 -c -
"$release/bin/vm-runner" --config "$config" preflight --config-only
staged_plist=$(mktemp "$launch_dir/.vm-runner-stage.XXXXXX")
"$release/bin/vm-runner" --config "$config" launch-agent >"$staged_plist"
plutil -lint "$staged_plist"
launch_label=$(/usr/libexec/PlistBuddy -c 'Print :Label' "$staged_plist")
live_plist="$launch_dir/$launch_label.plist"
```

Keep each installed release at the path used to generate its launch agent.
Record both executable digests. Each new Actions receipt records the SHA-256
of the running `vm-runner` executable in `controllerSHA256`.

On an existing host, compare both parsed plists. A code-only switch points
`WorkingDirectory` and the native executable to the new installation. The absolute
configuration path, environment, and label must agree. Keep the configuration
and its recorded SHA-256 unchanged.
For [prepared base adoption or Tart storage migration](OPERATIONS.md#macos-profile-adoption-and-storage-migration),
stage a separate private configuration and generate the plist with that path.
Review its storage and macOS profile changes before switching. The execution
state and Windows profile must be unchanged. Keep the previous configuration
and its hash with the old plist; the prior service still needs both.
Before a switch, verify the old code against its receipt fingerprint and keep a
private, exact copy of the old plist. Keep its versioned release to support
rollback. For an earlier receipt fingerprint format, follow that release's
verification instructions.

## Switch an idle host

Keep an operator terminal holding the execution lease for the entire stop,
replace, and bootstrap sequence. Keep the daemon lease free for launchd's new
process. Run the guard as the launch agent's user with the reviewed VM Runner
release. It fails if another process owns execution or if GitHub cannot
establish an idle configured branch queue for enabled
repositories. It takes only the execution lease, refuses unfinished local or
Actions recovery, and performs read-only GitHub checks. It does not change the
service or the configuration. Use an interactive terminal and leave it open.
Set `guard_runner` to the absolute path of the approved `vm-runner` executable
and `config` to the live configuration in the guard terminal. For a storage
or configuration migration, confirm the candidate shares the live state
directory and repository enrollment. If necessary, use a compatible copy of
the live configuration with the guard. In the second terminal, set `staged_plist`
and `live_plist` to the exact paths from staging. Use the same `launch_label`.

```sh
set -eu
"$guard_runner" --config "$config" hold-idle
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
links. For a base adoption or storage migration, record both configurations,
the stopped base receipts and cleanup evidence before retiring the previous
base or storage. Keep this record and rollback material in private maintenance
storage.

If startup fails, keep the execution lease while restoring the prior service.
If a later job exposes a deployment regression, wait for an idle window and
reacquire the same lease. Verify the previous runtime's fingerprint and the
backup plist against the retained versioned release.
Unload the candidate if it is still loaded, copy the saved plist into a new
private temporary file in `LaunchAgents`, lint it, rename it to the canonical
path, and bootstrap. For a base adoption or storage migration, the old plist
must point to the retained configuration, and the old base identities must
still be valid. Check the restored daemon's PID,
working directory and lease ownership before releasing execution. A code-only
rollback does not change the host configuration or restore a different VM
baseline.
