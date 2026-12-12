# Rebuild guest bases

## Build or recover macOS bases

The Apple recipes build a stopped base from pinned public inputs and verify a
fresh offline clone. Obtain a [reviewed source checkout and its pinned Python](../README.md#develop-vm-runner)
first; builders and their recipe files are maintainer tools outside the installed
runtime package. They need an Apple Silicon Mac, the [pinned host tools](../docs/OPERATIONS.md#host-tools),
and enough disk space for the restore image, Xcode, the base and its clone. No
external disk, previous VM, registry image, GitHub runner or `local.toml` is
needed.

Use the original [Xcode 27.2 (27B52) `.xip`](https://developer.apple.com/news/releases/?id=10292026a)
or an installed, Apple-signed `.app` of the same build. The guest verifies the
signature, selects Xcode and completes first launch without downloading mobile
simulators. For an installed `.app`, the builder can reuse the same agreement
already recorded on the host. Otherwise review that agreement and add
`--accept-xcode-license` to the appropriate command.

From the repository root, use one private directory on internal storage for the
macOS profiles of a controller. A controller has a single `host.tart_home`.
Without `--work-dir`, the recipes use separate directories under
`~/Library/Application Support/vm-runner/`: `base-build` for macOS 26 and
`base-build-27` for macOS 27.
Use an idle or separate inventory while building; a builder lock does not replace
the controller's execution lease. Review the [macOS 26](#macos-26-apple-restore-recipe)
or [macOS 27](#macos-27-apple-restore-recipe) setup requirements below, then run only
the builds you need:

```sh
work="$HOME/Library/Application Support/vm-runner/macos-bases"
xcode=/Applications/Xcode.app

# macOS 26: Packer is needed only for this restore.
mise exec packer@1.16.2 -- python3 -B -m tools.build_macos_base \
  --work-dir "$work" --xcode "$xcode"

# macOS 27: Apple's first boot API through Tart; no Packer.
mise exec -- python3 -B -m tools.build_macos_27_base \
  --work-dir "$work" --xcode "$xcode" --allow-ephemeral-password-argv
```

If Tart on `PATH` is a launcher, `--tart` takes
the absolute path of its native binary. The builders use distinct default VM
names; `--name` can select a new name and never overwrites an existing VM.

Both recipes verify the locked restore, guest agent and runtime inputs before
installing tools. They use a temporary read-only share and a per-build guest
credential. The stopped base has automatic console login and a non-root Tart
Guest Agent, with Remote Login disabled after setup. Automatic guest login is
why the guest leaves FileVault off; protect the private host storage instead.
The recipes verify unattended XCTest authentication in the guest without
changing the host's setting. Bases contain no project source, build products,
release credentials, runner registration or prewarmed project dependency cache.

A successful build produces:

- `tart/vms/<name>/`: stopped, private base, never used as a worker directly.
- `<name>.json`: name, exact disk identity, generated tools-manifest SHA-256 and
  the verification receipt path. The receipt comes from a fresh offline clone
  that checks the OS, Xcode, native tools and guest setup. A stopped VM left by
  an interrupted build is not a verified base.
- `downloads/`: checksummed inputs that can be fetched again. Removing this
  cache after a build does not remove the stopped base or its receipt.

Both recipes use the [same Xcode and guest-agent pins](macos-tools.toml).
For the installed `tools_root` and how to apply the receipt, follow
[macOS profile adoption and storage migration](../docs/OPERATIONS.md#macos-profile-adoption-and-storage-migration).
An Apple build does not replace a CI profile or attest to a vendor image. Its
manifest records what was installed. Rebuild into a new private work directory
or under a new name to keep an old base available during verification.

### macOS 26 Apple restore recipe

The [restore lock](macos-26/base-inputs.toml) pins the 19.8 GB Apple image.
The [Packer recipe](macos-26/macos-26.pkr.hcl) pins Packer 1.16.2 and Tart
plugin 1.21.0; these are used only to build the macOS 26 base.

Packer uses Tart's temporary password-protected VNC listener for Setup Assistant.
Start from a logged-in macOS session on a trusted network. macOS may ask for
Local Network access during provisioning. The build disables Remote Login and
screen sharing after setup; normal test clones have no VNC listener.

### macOS 27 Apple restore recipe

The [restore lock](macos-27/base-inputs.toml) pins the 25.6 GB Apple image.
The native builder needs a macOS 27 or newer host and signed Tart with
host-only networking. It does not use Packer.

[Apple's first boot API](https://developer.apple.com/documentation/virtualization/vzmacguestprovisioningoptions)
creates the guest user and opens its desktop without typing into Setup Assistant.
Tart 2.41.1 accepts the initial guest password as a command argument, so
`--allow-ephemeral-password-argv` permits the random, guest-only password to be
visible to local process inspection during that boot. Use a trusted host.
SSH is enabled on a host-only network during setup and disabled after it.
Start from a logged-in macOS session in case the host requests Local Network
permission. Tart does not open a guest window or share guest audio, clipboard
or USB with the host during the build.

## Check locked inputs and a vendor-derived base

The [runtime input lock](runtime-inputs.toml) records public archive URLs,
versions and checksums. The [vendor reference manifest](macos-26/tool-manifest.json)
describes the previously accepted macOS 26 vendor-derived installation. It is
not the generated manifest for an Apple restore. Never copy that reference
over a different installation to make an attestation pass.

Run these checks from the repository root:

```sh
mise exec -- python3 -B -m tools.prepared_base
mise exec -- python3 -B -m tools.prepared_base --installed-manifest /path/to/manifest.json
mise exec -- python3 -B -m tools.prepared_base --asset macos-26.python /path/to/python.tar.gz
```

If you intentionally prepare a custom vendor-derived base, start from the
immutable vendor image in [`vm_runner/config.example.toml`](../vm_runner/config.example.toml) and
use the locked runtime archives. See [prepared environments](../docs/LOCAL-VERIFICATION.md#prepared-neutral-environments)
for sealing. The pinned mise bottle can be fetched with an anonymous GHCR read
token for `repository:homebrew/core/mise:pull`; `--asset macos-26.mise` also
verifies the installed launcher bytes. Use the locked bottle, not the latest
formula. The vendor manifest's aggregate Swift, Cargo and Playwright cache
digests are historical provenance. Refill any needed public caches from the
owning projects' lockfiles, and test cold or verified-cache jobs before adoption.

## Windows 11

Use the [Windows recipe](windows/README.md) to install and verify the locked tools
on a dedicated Windows 11 ARM64 guest after activation. Keep the accepted VM
and powered-off snapshot until a separately prepared baseline passes local and
Actions acceptance.
