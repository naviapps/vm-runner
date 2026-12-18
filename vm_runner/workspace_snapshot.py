"""Forward the Python module invocation to the native workspace preview."""

import sys

from .archive_tool import _archive_tool


def main(argv=None):
    try:
        result = _archive_tool().run(
            ["snapshot-workspace", *(sys.argv[1:] if argv is None else argv)],
            failure="Workspace source capture failed",
        )
    except (OSError, ValueError) as error:
        print(f"vm_runner.workspace_snapshot: error: {error}", file=sys.stderr)
        return 2
    sys.stdout.write(result.stdout.decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
