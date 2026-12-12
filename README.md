# VM Runner

Run a project's commands inside an isolated macOS or Windows VM, then collect its
results and clean up the worker. VM Runner runs on an Apple Silicon Mac, using
Tart for macOS and UTM for Windows ARM64. Existing Parallels profiles can continue
running while a UTM replacement is verified. VM Runner needs Python 3.11.4 or
later and has no Python runtime dependencies.

Local verification takes any Git workspace and explicit command. GitHub Actions
integration registers a one-job worker for an enrolled repository and workflow;
GitHub owns the queue, logs and conclusions. Each project owns its build commands,
tests and dependency policy. VM Runner owns source transport, execution ownership,
isolation, artifact collection and cleanup.

## Install

Create a virtual environment with Python 3.11.4 or later.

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

Verify the installation.

```sh
"$vm_runner_environment/bin/vm-runner" --help
```

The examples below use `vm-runner` from that environment's `bin/` directory. You
can use its absolute path or activate the environment for an interactive shell.
Installation does not create a VM, register a runner or install a background
service. The selected integrations use Tart, `utmctl` and GitHub CLI. Existing
Parallels profiles require `prlctl`.

## Run an independent project

[Configure and probe a profile](docs/OPERATIONS.md#configuration-and-first-probe),
then run the project's command in that profile. The guest needs the tools
required by the command, and ordinary verification uses the installed CLI:

```sh
vm-runner --config /absolute/path/to/local.toml verify-workspace macos-26 \
  --workspace /absolute/path/to/project --results /absolute/path/to/results \
  -- /usr/bin/make check
```

Local execution needs no GitHub API call, push or runner registration. For a complete
example with no private dependencies, use the [independent project check](examples/minimal/README.md).

- [Local verification](docs/LOCAL-VERIFICATION.md): source capture, explicit commands and results.
- [Host and controller operation](docs/OPERATIONS.md): VM profiles, shared execution state and enrolled Actions workers.
- [Controller releases](docs/CONTROLLER-RELEASE.md): switch an idle host and roll back.
- Prepare a guest base for [macOS](provisioning/README.md#build-or-recover-macos-bases) or [Windows ARM64](provisioning/windows/README.md).

For GitHub Actions integration, see [workflow eligibility](docs/OPERATIONS.md#workflow-eligibility).

## Develop VM Runner

With read access to the repository, Git and Python 3.11.4 or later, run the
standard-library test suite on macOS or Linux:

```sh
git clone https://github.com/naviapps/vm-runner.git
cd vm-runner
python3 -B -m vm_runner --help
python3 -B -m unittest discover -s tests
```

Run the full source and package checks before submitting a change. Review
[`mise.toml`](mise.toml), then run:

```sh
mise trust mise.toml
mise run check
```

These tasks use pinned public tools. Neither test path requires a controller
configuration, private tooling checkout or VM. The package gate builds an
sdist and its wheel, installs the wheel in a temporary environment and invokes
the installed CLI outside the checkout. Keep host configuration and VM data
outside a development checkout. For base builds or controller deployment, check
out the reviewed revision with `git switch --detach FULL_COMMIT_SHA`.

`mise run lint` runs source checks, `mise run format` formats owned files, and
`mise run check-package` repeats the installed-CLI check. Use
`mise run check-minimum-python` to exercise Python 3.11. CI uses
`mise run check-supported-python` to run the suite on both interpreters and
installs the same wheel in two fresh environments. The separate
`mise run check-release-tree` task verifies the Rust checker used to stage
controller releases. See [release dependency preparation](docs/CONTROLLER-RELEASE.md#stage-and-identify-the-release)
before running it offline.

### Build distributions

Set `vm_runner_revision` to the full commit SHA of the reviewed source and
build distributions from a clean export.

```sh
vm_runner_source=$(mktemp -d)
git archive "$vm_runner_revision" | tar -xf - -C "$vm_runner_source"
mise exec -- uv build --out-dir "$vm_runner_source/dist" "$vm_runner_source"
```

This builds the source distribution and then the wheel from it. Run the
standard-library tests above from the extracted source distribution.

[GitHub-hosted CI](.github/workflows/check.yml) runs source and clean-install
checks without starting a user-managed VM. The
[manual lifecycle workflow](docs/OPERATIONS.md#native-lifecycle-check)
uses a dedicated worker to observe guest execution and cleanup.

The source layout keeps the boundaries explicit:

- `vm_runner/`: standard-library runtime and bundled guest helpers.
- `vm_runner/config.example.toml`: the canonical bundled host, repository and guest-profile example.
- `provisioning/`: prepared-base recipes and locked runtime inputs.
- `tests/`: ownership, transport, failure and recovery behavior.
- `examples/`: independent consumer projects.
- `tools/`: source checks and maintainer operations.

Guest commands use the `VM_RUNNER_*` environment variables described in
[local verification](docs/LOCAL-VERIFICATION.md#verify-the-captured-source) and
[controller operation](docs/OPERATIONS.md).

## License

VM Runner is available under the [MIT License](LICENSE).
