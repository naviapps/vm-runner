"""Build or select the Rust host companion for VM-free integration fixtures."""

import json
import os
import subprocess
from functools import cache
from pathlib import Path


@cache
def receipt_binary():
    installed = os.environ.get("VM_RUNNER_RECEIPT_BIN")
    if installed:
        return Path(installed).resolve(strict=True)
    messages = subprocess.check_output(
        ["cargo", "build", "--locked", "--bin", "vm-runner-receipt", "--message-format=json"],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
    )
    [binary] = [
        message["executable"]
        for line in messages.splitlines()
        if (message := json.loads(line)).get("reason") == "compiler-artifact"
        and message.get("executable")
        and message["target"]["name"] == "vm-runner-receipt"
    ]
    return Path(binary)
