"""Read-only evidence of local controller execution; never reserve the host."""

import json
import subprocess

from vm_runner.archive_tool import _ARCHIVE_PROTOCOL, _archive_tool_candidate
from vm_runner.state import MAX_RECEIPT_BYTES

MAX_JOB_DIRECTORIES = 4096


def observe_host(config, repository, run_id, attempt):
    """Summarize observed receipts without opening a lease or declaring the host idle."""
    try:
        host = config["host"]
        request = {
            "host": {
                key: str(host[key])
                for key in ("state", "prlctl", "tart_home", "tart", "tart_volume_uuid")
                if key in host
            },
            "repository": repository,
            "run_id": run_id,
            "attempt": attempt,
            "maximum_jobs": MAX_JOB_DIRECTORIES,
            "maximum_bytes": MAX_RECEIPT_BYTES,
        }
        response = json.loads(
            _archive_tool_candidate()
            .run(
                ["--observe-host-v1"],
                failure="Could not observe host state",
                input=json.dumps(request).encode(),
            )
            .stdout
        )
        if response["protocol"].encode() == _ARCHIVE_PROTOCOL:
            return response["report"]
    except OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError:
        pass
    return {"status": "unknown", "target_receipts": [], "active": []}
