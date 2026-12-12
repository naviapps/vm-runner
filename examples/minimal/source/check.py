"""An independent standard-library project check with one collected JSON result."""

import argparse
import hashlib
import json
import platform
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args()
    source = Path("cases.json").read_bytes()
    cases = json.loads(source)
    for number, case in enumerate(cases, start=1):
        if sum(value * value for value in case["input"]) != case["expected"]:
            raise SystemExit(f"Case {number} failed")
    report = {
        "result": "passed",
        "cases": len(cases),
        "sourceSha256": hashlib.sha256(source).hexdigest(),
        "platform": platform.system(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
    }
    args.result.parent.mkdir(parents=True, exist_ok=True)
    args.result.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
