# VM Runner

Run a project's explicit commands in a Tart macOS VM or a dedicated Parallels
Windows VM on Apple Silicon. VM Runner handles source transport, isolation,
artifact collection and cleanup. GitHub Actions can use one-job workers for
enrolled workflows, with GitHub owning the queue and conclusions. Each project
owns its build, test and dependency policy. The host controller, source and
artifact tools, and Windows guest helper are native Rust executables.

## Install

Build the two host executables from a reviewed full commit SHA and install them
in a dedicated directory.

```sh
vm_runner_installation="/absolute/path/to/vm-runner-installation"
mise exec -- cargo install --locked --path . --root "$vm_runner_installation"
"$vm_runner_installation/bin/vm-runner" --help
```

On an offline execution host, place the verified `vm-runner` and
`vm-runner-receipt` executables in the installation's `bin` directory.
Use `vm-runner` for local verification, the Actions controller and maintainer
operations. Use `vm-runner-receipt` for standalone source and artifact
preparation, validation and offline receipt verification.
Follow [host and worker setup](docs/OPERATIONS.md#host-setup) for provider tools.

An owned Tart command can also use a guest-compatible copy of
`vm-runner-receipt` for [offline source verification](docs/LOCAL-VERIFICATION.md#verify-source-inside-tart).

Use `vm-runner-receipt restore-gzip INPUT OUTPUT SIZE SHA256` to restore an
executable offline. Pass absolute paths without symbolic link components, an
existing private output directory, and the expected expanded size and lowercase
SHA-256. The command publishes a new file with mode `0700` after verification.

## Run an independent project

[Configure and probe a profile](docs/OPERATIONS.md#configuration-and-first-probe)
with the tools required by the guest command.

```sh
vm-runner --config /absolute/path/to/local.toml verify-workspace macos-26 \
  --workspace /absolute/path/to/project --results /absolute/path/to/results \
  -- /usr/bin/make check
```

Local execution needs no GitHub API call, push or runner registration. For a complete
example with no private dependencies, use the [independent project check](examples/minimal/README.md).

- [Local verification](docs/LOCAL-VERIFICATION.md) covers source capture and results.
- [Operations](docs/OPERATIONS.md) covers [macOS](docs/OPERATIONS.md#macos-arm64),
  [Windows](docs/OPERATIONS.md#windows-arm64) and [Actions enrollment](docs/OPERATIONS.md#workflow-eligibility).
- [Prepared macOS bases](docs/OPERATIONS.md#macos-profile-adoption-and-storage-migration)
  covers creation, verification and adoption of custom tool environments.
- [Controller releases](docs/CONTROLLER-RELEASE.md) covers idle switches and rollback.

## Develop VM Runner

Clone the repository to run the source, lifecycle and installed CLI checks on
macOS or Linux:

```sh
git clone https://github.com/naviapps/vm-runner.git
cd vm-runner
# Review mise.toml before trusting it.
mise trust mise.toml
mise run check
```

The checks use pinned public tools and run independently of controller settings,
private checkouts and VMs. Keep host configuration and VM data outside the checkout.
`mise run check-package` exercises both native executables in a temporary
installation outside the checkout. [CI](.github/workflows/check.yml) runs
`mise run check` with the tools pinned in [`mise.toml`](mise.toml).
Use `mise run lint` for source checks and `mise run format` to format owned files.
For a base build or controller deployment, use `git switch --detach FULL_COMMIT_SHA`
with the reviewed revision.

### Build distributions

Set `vm_runner_revision` to the full commit SHA of the reviewed source and
build the host executables from a clean export.

```sh
vm_runner_source=$(mktemp -d)
git archive "$vm_runner_revision" | tar -xf - -C "$vm_runner_source"
mise exec -- cargo build --locked --release --bins --manifest-path "$vm_runner_source/Cargo.toml"
```

Use both executables from the build in a
[versioned controller installation](docs/CONTROLLER-RELEASE.md#stage-and-identify-the-release).
Retain their SHA-256 digests with the source revision.
For Windows jobs, build the ARM64 source pack executable from that revision
and configure its SHA-256 before starting the controller or running local
workspace checks.
See [Windows ARM64](docs/OPERATIONS.md#windows-arm64).
The [manual lifecycle check](docs/OPERATIONS.md#native-lifecycle-check) exercises a dedicated worker.

`src/` contains the controller, verification tools and guest helpers.
Use the [configuration template](config.example.toml) for provisioned profiles.
`tests/` exercises ownership and recovery, and `examples/` contains independent consumers.
See [local verification](docs/LOCAL-VERIFICATION.md#verify-the-captured-source)
for the `VM_RUNNER_*` variables passed to guest commands.

## License

VM Runner is available under the [MIT License](LICENSE).
