"""Load explicit configuration through the shared native policy."""

import json
import math
from pathlib import Path

from .archive_tool import _archive_tool

DEFAULT_RUNNER_LABEL = "vm-runner"
DEFAULT_RUN_LABEL_PREFIX = "vm-runner-run"
DEFAULT_LAUNCH_AGENT_LABEL = "com.naviapps.vm-runner"
DEFAULT_POLL_SECONDS = 30


def enabled_repositories(config):
    for repository, identity in config["repositories"].items():
        if identity.get("enabled", False):
            yield repository, identity


def _policy_values(value):
    """Preserve scalar types at the JSON policy boundary for Python callers."""
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("Configuration fields require string names")
        return {key: _policy_values(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_policy_values(item) for item in value]
    if type(value) is int:
        # Static checks use only sign and finite bounds; keep Python integers
        # within the JSON representation accepted by the native policy.
        return max(-(1 << 63), min(value, (1 << 64) - 1))
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    return {"unsupportedTOMLValue": True}


def _policy(action, value, *, protocol_cache=None):
    companion = _archive_tool(protocol_cache=protocol_cache)
    response = companion.run(
        ["--config-policy-v1"],
        input=json.dumps([action, _policy_values(value)], ensure_ascii=True).encode(),
        failure="Configuration policy validation failed",
        timeout=30,
    )
    return json.loads(response.stdout)


def repository_policy(identity, *, protocol_cache=None):
    branch, private, events = _policy("repository", identity, protocol_cache=protocol_cache)
    return branch, private, tuple(events)


def _load(path, *, cli=None):
    # Read the explicit file once, retaining filesystem errors with their path.
    request = {"toml": Path(path).read_text(encoding="utf-8"), "cli": cli}
    companion = _archive_tool()
    return json.loads(
        companion.run(
            ["--load-config-v1"],
            input=json.dumps(request).encode(),
            failure="Configuration validation failed",
            timeout=30,
        ).stdout
    )


def load(path, *, path_environment=None):
    result = _load(path)
    if path_environment is not None:
        path_environment.update(result["pathEnvironment"])
    return result["config"]


def run_label(run_id, attempt, profile, prefix=DEFAULT_RUN_LABEL_PREFIX):
    return f"{prefix}-{int(run_id)}-{int(attempt)}-{profile}"


def match_profile(config, repository, run, job):
    from .github import match_profiles

    return match_profiles(config, [(repository, run, job)])[0]
