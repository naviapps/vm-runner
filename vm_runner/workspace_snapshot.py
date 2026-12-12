"""Read the current source identity for a direct Tart verification."""

import argparse
import json
from pathlib import Path

from .artifacts import MAXIMUM_BYTES
from .workspace import snapshot_workspace


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path, help="Git workspace root")
    parser.add_argument("--maximum-bytes", type=int, default=MAXIMUM_BYTES)
    args = parser.parse_args(argv)
    try:
        result = snapshot_workspace(args.workspace, maximum_bytes=args.maximum_bytes)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
