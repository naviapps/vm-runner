# Independent project check

This example checks the same test cases with the system shell on macOS and
PowerShell on Windows. It needs no additional packages or private dependencies.
Its JSON result records the guest platform, process architecture and input digest.

Install [VM Runner](../../README.md#install) and configure a VM using the
[operations guide](../../docs/OPERATIONS.md). Obtain this example with a
[reviewed source checkout](../../README.md#develop-vm-runner); copying the example
does not require running the development checks. From that checkout's root,
choose a destination outside the checkout that does not yet exist.

```sh
example_project=/absolute/path/to/example-project
(
  set -e
  mkdir "$example_project"
  cp -R examples/minimal/source/. "$example_project/"
  git -C "$example_project" init --initial-branch=main
  git -C "$example_project" add .
  git -C "$example_project" -c user.name="VM Runner Example" \
    -c user.email="example@example.invalid" -c commit.gpgSign=false \
    commit -m "Add independent verification sample"
)
```

Run it on a configured macOS profile.

```sh
vm-runner --config /absolute/path/to/local.toml verify-workspace macos-26 \
  --workspace "$example_project" \
  --results /absolute/path/to/results \
  -- /bin/sh check.sh '{artifacts}/sample.json'
```

Run it on a configured Windows profile with PowerShell.

```sh
vm-runner --config /absolute/path/to/local.toml verify-workspace windows-11 \
  --workspace "$example_project" \
  --results /absolute/path/to/results \
  -- 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
  -NoProfile -NonInteractive -ExecutionPolicy Bypass -File check.ps1 \
  -Result '{artifacts}\sample.json'
```

No GitHub Actions registration or repository enrollment is needed for local execution.
The command prints the job directory created under `--results`. Open
`artifacts/sample.json` there on macOS, or read `sample.json` from `artifacts.zip`
on Windows. Check its guest platform and `result: passed`, then use `lease.json`
in the same job directory to confirm the source, command exit code and cleanup state.
Each run creates a fresh VM job and repeats the check.
