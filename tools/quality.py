"""Check owned sources with the public tools pinned in mise.toml."""

import argparse
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath

from vm_runner.workspace_source import read_source_selection

ROOT = Path(__file__).resolve().parents[1]
ENVIRONMENT = os.environ | {"MISE_AUTO_INSTALL": "0"}


def source_files():
    if (ROOT / ".git").exists():
        names = (
            subprocess.check_output(
                ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
                cwd=ROOT,
                env=ENVIRONMENT,
            )
            .decode("utf-8")
            .split("\0")
        )
        names = set(filter(None, names))
    else:
        selection_hash = os.environ.get("VM_RUNNER_SOURCE_FILES_SHA256")
        if not selection_hash:
            raise RuntimeError("Run from a Git checkout or a captured VM Runner workspace")
        root_fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            names = read_source_selection(ROOT, root_fd, selection_hash)
        finally:
            os.close(root_fd)
    result = []
    for name in sorted(names):
        path = PurePosixPath(name)
        if path.is_absolute() or str(path) != name or any(p in (".", "..") for p in path.parts):
            raise ValueError("Source selection contains a non-relative path")
        source = ROOT / name
        if any(
            ROOT.joinpath(*path.parts[:index]).is_symlink()
            for index in range(1, len(path.parts) + 1)
        ):
            raise ValueError("Owned quality inputs must be regular files")
        if source.exists():
            if not source.resolve().is_relative_to(ROOT) or not stat.S_ISREG(source.stat().st_mode):
                raise ValueError("Owned quality inputs must be regular files inside the checkout")
            result.append(name)
    return result


def tools(*, writing):
    pins = tomllib.loads((ROOT / "mise.toml").read_text())["tools"]
    expected_python = pins["python"]
    if tools_root := os.environ.get("VM_RUNNER_TOOLS_ROOT"):
        prepared_python = Path(tools_root) / "python/bin/python3"
        if prepared_python.resolve() == Path(sys.executable).resolve():
            lock = tomllib.loads((ROOT / "provisioning/runtime-inputs.toml").read_text())
            expected_python = lock["macos-26"]["python"]["version"]
    if platform.python_version() != expected_python:
        raise RuntimeError(f"Run quality checks with the pinned Python {expected_python}")
    options = {"ruff": "--version", "dprint": "--version"}
    if not writing:
        options.update(actionlint="-version", shellcheck="--version", pyflakes="--version")
    result = {}
    for name, option in options.items():
        executable = shutil.which(name)
        if not executable:
            raise RuntimeError(f"Missing {name}; install the tools in mise.toml")
        output = subprocess.check_output([executable, option], text=True, env=ENVIRONMENT)
        actual = re.search(r"(?<![\d.])\d+\.\d+\.\d+(?![\d.])", output)
        pin = pins["pypi:pyflakes" if name == "pyflakes" else name]
        expected = pin["version"] if isinstance(pin, dict) else pin
        if actual is None or actual[0] != expected:
            raise RuntimeError(f"Expected {name} {expected}; use mise exec")
        result[name] = executable
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("check", "format"))
    args = parser.parse_args()
    writing = args.operation == "format"
    selected = source_files()
    installed = tools(writing=writing)

    def run(name, *arguments):
        subprocess.run(
            [installed.get(name, name), *arguments], cwd=ROOT, env=ENVIRONMENT, check=True
        )

    python = [name for name in selected if name.endswith(".py")]
    if python:
        if not writing:
            run("ruff", "check", "--", *python)
        run("ruff", "format", *([] if writing else ["--check"]), "--", *python)
    text = [
        name
        for name in selected
        if Path(name).suffix in (".json", ".md", ".sh", ".toml", ".yaml", ".yml")
    ]
    if text:
        run("dprint", "fmt" if writing else "check", "--config", ".dprint.json", "--", *text)
    if writing:
        return
    shell = [name for name in selected if name.endswith(".sh")]
    if shell:
        for name in shell:
            run("bash", "-n", name)
        run("shellcheck", "--", *shell)
    workflows = [
        name
        for name in selected
        if name.startswith(".github/workflows/") and name.endswith((".yml", ".yaml"))
    ]
    if workflows:
        run(
            "actionlint",
            "-shellcheck=" + installed["shellcheck"],
            "-pyflakes=" + installed["pyflakes"],
            *workflows,
        )


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode) from None
    except (OSError, ValueError, RuntimeError) as error:
        raise SystemExit(str(error)) from None
