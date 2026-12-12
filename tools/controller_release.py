"""Guard a manual, idle controller switch."""

import argparse
import sys
from pathlib import Path
from urllib.parse import urlencode

from vm_runner.config import enabled_repositories, load, repository_policy
from vm_runner.github import QUEUE_DISCOVERY_STATUSES, GitHub
from vm_runner.state import Lease, require_finished_actions

ACTIVE_RUN_STATES = (*QUEUE_DISCOVERY_STATUSES, "waiting", "requested")


def hold_idle(config, github, wait):
    state = Path(config["host"]["state"])
    with Lease(state):
        pointer = state / "local-job.json"
        if pointer.exists() or pointer.is_symlink():
            raise RuntimeError("A local job still owns recovery")
        require_finished_actions(state)
        for repository, options in enabled_repositories(config):
            branch, _, _ = repository_policy(options)
            github.verify_repository(repository, options)
            for status in ACTIVE_RUN_STATES:
                query = urlencode({"branch": branch, "status": status, "per_page": 1})
                response = github.request(f"repos/{repository}/actions/runs?{query}")
                count = response.get("total_count") if isinstance(response, dict) else None
                if type(count) is not int or count < 0:
                    raise RuntimeError(f"Cannot establish the idle configured queue: {repository}")
                if count:
                    raise RuntimeError(f"An enabled repository has an active run: {repository}")
        print("Execution lease held. Use a second terminal for the switch.", flush=True)
        wait("Press Return only after verifying the new or restored daemon: ")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    hold = commands.add_parser("hold-idle")
    hold.add_argument("--config", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if not sys.stdin.isatty():
            raise ValueError("The idle-switch guard needs an interactive terminal")
        config = load(args.config)
        hold_idle(config, GitHub(config["host"].get("gh", "gh")), input)
    except (EOFError, KeyboardInterrupt):
        parser.exit(1, "Idle-switch guard interrupted; execution lease released.\n")
    except (KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
