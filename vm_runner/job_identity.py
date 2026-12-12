"""Names used to bind a local job directory to its lease."""

import re
import uuid


def valid_vm_name(name):
    return (
        isinstance(name, str)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name) is not None
        and ".." not in name
    )


def local_job_lease(name):
    if not valid_vm_name(name):
        return None
    suffix = name[-36:]
    try:
        return suffix if str(uuid.UUID(suffix)) == suffix else None
    except ValueError:
        return None
