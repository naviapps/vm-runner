# Independent project check

This example contains an ordinary Python check and JSON inputs. It imports no
VM Runner code, needs no package installation in the guest and has no private dependency.
Its result records the actual guest OS, architecture, Python version and input digest.

Install [VM Runner](../../README.md#install) and configure a VM with Python using the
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

Run it on a configured macOS profile. Use the absolute path to the working
guest Python if it differs from `/usr/bin/python3`.

```sh
vm-runner --config /absolute/path/to/local.toml verify-workspace macos-26 \
  --workspace "$example_project" \
  --results /absolute/path/to/results \
  -- /usr/bin/python3 check.py --result '{artifacts}/sample.json'
```

On a configured Windows profile with a prepared Python, use:

```sh
vm-runner --config /absolute/path/to/local.toml verify-workspace windows-11 \
  --workspace "$example_project" \
  --results /absolute/path/to/results \
  -- '{tools_root}\python\python.exe' check.py --result '{artifacts}\sample.json'
```

No GitHub Actions registration or repository enrollment is needed for local execution.
The command prints the job directory created under `--results`. Open
`artifacts/sample.json` there on macOS, or read `sample.json` from `artifacts.zip`
on Windows. Check its guest platform and `result: passed`, then use `lease.json`
in the same job directory to confirm the source, command exit code and cleanup state.
Each run creates a fresh VM job and repeats the check.
