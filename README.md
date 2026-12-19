# VM Runner

Run a project's explicit commands in a Tart macOS VM or a dedicated Parallels
Windows VM on Apple Silicon. VM Runner handles source transport, isolation,
artifact collection and cleanup. GitHub Actions can use one-job workers for
enrolled workflows, with GitHub owning the queue and conclusions. Each project
owns its build, test and dependency policy. The runtime requires Python 3.15
or later and uses the standard library.

## Install

Create a virtual environment with Python 3.15 or later.

```sh
vm_runner_environment="/absolute/path/to/vm-runner-environment"
python3 -m venv "$vm_runner_environment"
```

Install a reviewed wheel offline. Maintainers can [build a wheel from a reviewed
commit](#build-distributions).

```sh
"$vm_runner_environment/bin/python" -m pip install --no-index --no-deps \
  "/absolute/path/to/vm_runner-0.1.0-py3-none-any.whl"
```

If you have Git and read access to the repository, you can install directly
from a reviewed full commit SHA.

```sh
vm_runner_revision="<FULL_COMMIT_SHA>"
"$vm_runner_environment/bin/python" -m pip install \
  "vm-runner @ git+https://github.com/naviapps/vm-runner.git@$vm_runner_revision"
```

Build both Rust host executables from the same reviewed VM Runner revision as
the Python installation and install them beside that interpreter:

```sh
mise exec -- cargo install --locked --force --path . --root "$vm_runner_environment"
"$vm_runner_environment/bin/vm-runner" --help
```

On an offline execution host, place the verified `vm-runner` and
`vm-runner-receipt` executables in the Python environment's `bin` directory.
The native `vm-runner` serves configuration examples, config-only preflight,
LaunchAgent generation, workspace snapshots and local source preparation
directly. It replaces itself with the installed Python interpreter for commands
that perform VM and controller operations. The existing `python -m vm_runner`
entry point remains available for source development and installed runtime use.
Follow [host and worker setup](docs/OPERATIONS.md#host-setup) for provider tools.

Host GitHub CLI requests and queue discovery, job receipt discovery and queue
diagnosis, Windows host ownership and baseline policy, local workspace capture and
packaging, artifact collection, local result publication, host source ZIP creation
and intake, and offline receipt verification use the Rust companion `vm-runner-receipt`. The Python runtime verifies its
protocol before use. Set `VM_RUNNER_RECEIPT_BIN` to an absolute path when using a
helper outside that environment. An owned Tart command can also use a guest-compatible
copy for [offline source verification](docs/LOCAL-VERIFICATION.md#verify-source-inside-tart).

Use `vm-runner-receipt restore-gzip INPUT OUTPUT SIZE SHA256` to restore an
executable offline. Pass absolute paths without symbolic link components, an
existing private output directory, and the expected expanded size and lowercase
SHA-256. The command publishes a new file with mode `0700` after verification.
Use [`vm_runner.local.capture_gzip`](docs/LOCAL-VERIFICATION.md#capture-a-standalone-gzip-file)
to create a deterministic gzip file with a verified size and digests.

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
- [Controller releases](docs/CONTROLLER-RELEASE.md) covers idle switches and rollback.

## Develop VM Runner

Clone the repository to run the source, Rust receipt and installed package
checks on macOS or Linux:

```sh
git clone https://github.com/naviapps/vm-runner.git
cd vm-runner
# Review mise.toml before trusting it.
mise trust mise.toml
mise run check
```

The checks use pinned public tools and run independently of controller settings,
private checkouts and VMs. Keep host configuration and VM data outside the checkout.
`mise run check-package` builds an sdist and its wheel, then tests the installed CLI
outside the checkout. [CI](.github/workflows/check.yml) runs `mise run check` with
the Python version pinned in [`mise.toml`](mise.toml). Use `mise run lint` for
source checks and `mise run format` to format owned files. In a captured Tart workspace, set
`VM_RUNNER_RECEIPT_BIN` to the absolute path of the guest-compatible helper built
from the same reviewed revision so it can check the captured file list.
For a base build or controller deployment, use `git switch --detach FULL_COMMIT_SHA`
with the reviewed revision.

### Build distributions

Set `vm_runner_revision` to the full commit SHA of the reviewed source and
build distributions from a clean export.

```sh
vm_runner_source=$(mktemp -d)
git archive "$vm_runner_revision" | tar -xf - -C "$vm_runner_source"
mise exec -- uv build --out-dir "$vm_runner_source/dist" "$vm_runner_source"
```

Use a checked wheel in a [versioned controller environment](docs/CONTROLLER-RELEASE.md#stage-and-identify-the-release).
Use `cargo build --locked --release` from the same reviewed source for both
host executables. Retain their SHA-256 digests with the wheel and source revision.
For Windows native local commands, artifact collection or offline Git source
delivery, build the ARM64 source pack executable from that revision and configure its SHA-256 before
starting the controller or running local workspace checks.
See [Windows ARM64](docs/OPERATIONS.md#windows-arm64).
The [manual lifecycle check](docs/OPERATIONS.md#native-lifecycle-check) exercises a dedicated worker.

`vm_runner/` contains the runtime, guest helpers and [configuration template](vm_runner/config.example.toml).
`tests/` exercises ownership and recovery, `examples/` contains independent consumers,
and `tools/` contains source checks and maintainer operations.
See [local verification](docs/LOCAL-VERIFICATION.md#verify-the-captured-source)
for the `VM_RUNNER_*` variables passed to guest commands.

## License

VM Runner is available under the [MIT License](LICENSE).
