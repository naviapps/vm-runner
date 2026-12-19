"""Build and accept the installed CLI away from its source checkout."""

import argparse
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LICENSE = ROOT / "LICENSE"


def check_distribution(run, work, runtime_files):
    distributions = work / "dist"
    build = ("uv", "build", "--python", sys.executable, "--no-python-downloads")
    # uv builds the wheel from the sdist when neither artifact flag is set.
    run(*build, "--out-dir", distributions, ROOT, cwd=work)
    source = next(distributions.glob("*.tar.gz"))
    with tarfile.open(source) as archive:
        directory = source.name.removesuffix(".tar.gz")
        member = f"{directory}/LICENSE"
        with archive.extractfile(member) as license_file:
            assert license_file.read() == LICENSE.read_bytes()
        prefix = f"{directory}/vm_runner/"
        assert {
            name.removeprefix(prefix) for name in archive.getnames() if name.startswith(prefix)
        } == runtime_files, "Unexpected runtime inventory in the source distribution"
        archive.extractall(work, filter="data")

    # A source checkout may contain operator settings and private artifacts.
    # Test the same package selection with local files beside the runtime.
    local_files = {"local.toml", "vm_runner/local-fixture.toml", "results/local-fixture.json"}
    source_tree = work / directory
    for name in local_files:
        path = source_tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(exist_ok=False)
    fixture_dist = work / "fixture-dist"
    run(*build, "--sdist", "--offline", "--out-dir", fixture_dist, source_tree, cwd=work)
    with tarfile.open(next(fixture_dist.glob("*.tar.gz"))) as archive:
        packaged = {name.removeprefix(directory + "/") for name in archive.getnames()}
        assert packaged.isdisjoint(local_files), "Source distribution included local files"
    return next(distributions.glob("*.whl"))


def build_host_binaries(run):
    messages = run(
        "cargo",
        "build",
        "--locked",
        "--bin",
        "vm-runner-receipt",
        "--bin",
        "vm-runner",
        "--message-format=json",
        cwd=ROOT,
        capture=True,
    )
    binaries = {
        message["target"]["name"]: Path(message["executable"])
        for line in messages.splitlines()
        if (message := json.loads(line)).get("reason") == "compiler-artifact"
        and message.get("executable")
        and message["target"]["name"] in {"vm-runner", "vm-runner-receipt"}
    }
    assert set(binaries) == {"vm-runner", "vm-runner-receipt"}
    return binaries


def check_installation(run, work, environment, package, binaries, runtime_files):
    work.mkdir()
    installation = work / "environment"
    run(
        sys.executable,
        "-I",
        "-B",
        "-m",
        "venv",
        "--without-pip",
        "--symlinks",
        installation,
        cwd=work,
    )
    python = installation / "bin/python"
    command = installation / "bin/vm-runner"
    run("uv", "pip", "install", "--python", python, "--offline", "--no-deps", package, cwd=work)
    for name, executable in binaries.items():
        shutil.copy2(executable, installation / "bin" / name)
    first_use = work / "first-use"
    first_use.mkdir()
    first_use_environment = environment | {
        "PATH": str(work / "missing-host-tools"),
        "HOME": str(first_use),
    }
    example = run(
        command,
        "config-example",
        cwd=first_use,
        capture=True,
        run_environment=first_use_environment,
    )
    assert example == (ROOT / "vm_runner/config.example.toml").read_bytes()
    assert not list(first_use.iterdir()), "Printing the example wrote host state"
    probe = r"""
import base64, hashlib, importlib.metadata, json, sys, tempfile, zipfile
from pathlib import Path
import vm_runner
from vm_runner.artifacts import store_windows_batches
from vm_runner.archive_tool import _archive_tool
from vm_runner.local_windows import prepare_owned_source_archive

helper = Path(sys.executable).with_name("vm-runner-receipt").resolve(strict=True)
assert _archive_tool().path == helper
data = b"opaque guest artifact"
digest = hashlib.sha256(data).hexdigest()
artifact = Path("artifacts.zip")
batch = base64.b64encode(data) + b"\n"
assert store_windows_batches(artifact, [batch], size=len(data), digest=digest) == {
    "path": str(artifact), "bytes": len(data), "sha256": digest,
}
assert artifact.read_bytes() == data
artifact.unlink()
with tempfile.TemporaryDirectory(dir=".") as temporary:
    source = Path(temporary) / "workspace.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("src/entry.txt", b"local source")
    source.chmod(0o600)
    with prepare_owned_source_archive(source, read_members=("src/entry.txt",)) as (members, prepared):
        assert members == {"src/entry.txt": b"local source"}
        assert prepared.size == source.stat().st_size
        assert prepared.sha256 == hashlib.sha256(source.read_bytes()).hexdigest()
        prepared.verify()
root = Path(vm_runner.__file__).parent
for resource in (
    "windows_guest_files.py",
    "windows_runner_guest.py", "windows_local_guest.py",
):
    assert (root / resource).is_file(), resource
distribution = importlib.metadata.distribution("vm-runner")
assert not distribution.requires, distribution.requires
assert distribution.metadata["License-Expression"] == "MIT"
assert distribution.metadata.get_all("License-File") == ["LICENSE"]
license_file, = (path for path in distribution.files if path.match("*.dist-info/licenses/LICENSE"))
assert distribution.locate_file(license_file).read_bytes() == Path(sys.argv[1]).read_bytes()
print(json.dumps(str(root)))
"""
    package_root = Path(
        json.loads(run(python, "-I", "-B", "-c", probe, LICENSE, cwd=work, capture=True))
    )
    assert package_root.resolve().is_relative_to(installation.resolve())
    config = work / "local.toml"
    config.write_text(
        "[host]\n"
        f"state = {json.dumps(str(work / 'state'))}\n"
        f"tart_home = {json.dumps(str(work / 'tart'))}\n"
        'tart = "/usr/bin/false"\n'
        'launch_agent_label = "com.example.vm-runner"\n'
        "[repositories]\n[runner]\n[profiles]\n",
        encoding="utf-8",
    )
    checked = run(
        command,
        "--config",
        config,
        "preflight",
        "--config-only",
        cwd=first_use,
        capture=True,
        run_environment=first_use_environment,
    )
    assert json.loads(checked) == {"repositories": [], "profiles": []}
    assert not (work / "state").exists(), "Config-only preflight wrote host state"
    job = work / "state/jobs/fixture-job"
    job.mkdir(mode=0o700, parents=True)
    finished = job / "receipt.json"
    finished.write_text('{"name":"fixture-job","state":"finished"}\n', encoding="utf-8")
    finished.chmod(0o600)
    run(
        command, "--config", config, "recover", cwd=first_use, run_environment=first_use_environment
    )
    assert json.loads(finished.read_bytes())["state"] == "finished"
    agent = plistlib.loads(run(command, "--config", config, "launch-agent", cwd=work, capture=True))
    assert agent["Label"] == "com.example.vm-runner"
    assert agent["ProgramArguments"] == [
        str(command.resolve()),
        "--config",
        str(config.resolve()),
        "serve",
    ]
    assert Path(agent["WorkingDirectory"]).resolve() == command.parent.resolve()
    for cache in package_root.rglob("__pycache__"):
        shutil.rmtree(cache)
    before = {
        path.relative_to(package_root): path.read_bytes()
        for path in package_root.rglob("*")
        if path.is_file()
    }
    assert {path.as_posix() for path in before} == runtime_files, (
        "Unexpected installed runtime inventory"
    )
    run(*agent["ProgramArguments"], "--help", cwd=agent["WorkingDirectory"], capture=True)
    after = {
        path.relative_to(package_root): path.read_bytes()
        for path in package_root.rglob("*")
        if path.is_file()
    }
    assert after == before, "Generated service invocation changed its installed package"
    assert not list(package_root.rglob("__pycache__")), "Generated service wrote bytecode"
    version = run(python, "-I", "-B", "--version", cwd=work, capture=True).decode().strip()
    print(
        f"{version}: installed CLI, config, helpers and bytecode-free service interpreter passed."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-source", action="store_true", help="Run the source tests first")
    args = parser.parse_args()
    environment = {
        key: value
        for key, value in os.environ.items()
        if key
        not in (
            "PYTHONPATH",
            "PYTHONHOME",
            "PYTHONDONTWRITEBYTECODE",
            "PYTHONPYCACHEPREFIX",
            "VM_RUNNER_RECEIPT_BIN",
        )
    }

    def run(*command, cwd, capture=False, run_environment=None):
        return subprocess.run(
            [str(value) for value in command],
            cwd=cwd,
            env=environment if run_environment is None else run_environment,
            stdout=subprocess.PIPE if capture else None,
            check=True,
        ).stdout

    runtime_files = {
        "config.example.toml",
        *(path.name for path in (ROOT / "vm_runner").glob("*.py")),
    }
    binaries = build_host_binaries(run)
    if args.test_source:
        source_environment = os.environ | {
            "VM_RUNNER_RECEIPT_BIN": str(binaries["vm-runner-receipt"])
        }
        run(
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            cwd=ROOT,
            run_environment=source_environment,
        )

    with tempfile.TemporaryDirectory(prefix="vm-runner-package-") as directory:
        work = Path(directory)
        package = check_distribution(run, work, runtime_files)
        check_installation(run, work / "check", environment, package, binaries, runtime_files)


if __name__ == "__main__":
    main()
