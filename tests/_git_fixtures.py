import hashlib
import os
import subprocess

from tests._receipt_fixture import receipt_binary


def git(root, *arguments, executable="/usr/bin/git", text=False, input=None, stdin=None):
    environment = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR") if key in os.environ}
    environment.update(
        GIT_ALLOW_PROTOCOL="file",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_NO_REPLACE_OBJECTS="1",
    )
    stream = {"input": input} if stdin is None else {"stdin": stdin}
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
        **stream,
    )


def git_line(root, *arguments, executable="/usr/bin/git"):
    return git(root, *arguments, executable=executable, text=True).strip()


def export_pack(root, destination, revision, *, executable="/usr/bin/git"):
    objects = git(
        root,
        "rev-list",
        "--objects",
        "--no-object-names",
        "--max-count=1",
        revision,
        executable=executable,
    )
    with destination.open("xb") as output:
        output.write(git(root, "pack-objects", "--stdout", executable=executable, input=objects))


def restore_pack(stream, mirror, revision):
    size = stream.seek(0, os.SEEK_END)
    stream.seek(0)
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    stream.seek(0)
    subprocess.run(
        [
            str(receipt_binary()),
            "--restore-source-git-pack-v1",
            mirror,
            revision,
            digest,
            str(size),
        ],
        stdin=stream,
        capture_output=True,
        timeout=30,
        check=True,
    )
