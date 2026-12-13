import os
import subprocess

from vm_runner.git_pack import export_git_pack


def git(root, *arguments, executable="/usr/bin/git", text=False):
    environment = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR") if key in os.environ}
    environment.update(
        GIT_ALLOW_PROTOCOL="file",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_NO_REPLACE_OBJECTS="1",
    )
    return subprocess.check_output(
        [
            executable,
            "-c",
            f"core.hooksPath={os.devnull}",
            "-c",
            "user.name=CI fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-C",
            root,
            *arguments,
        ],
        env=environment,
        stderr=subprocess.PIPE,
        text=text,
        timeout=30,
    )


def git_line(root, *arguments, executable="/usr/bin/git"):
    return git(root, *arguments, executable=executable, text=True).strip()


def export_pack(root, destination, revision, *, executable="/usr/bin/git"):
    export_git_pack(
        lambda *args: git_line(root, *args, executable=executable),
        root.resolve().as_uri(),
        destination,
        revision,
    )
