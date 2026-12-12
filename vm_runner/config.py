"""Explicit host resources and repository identities; no ambient discovery."""

import os
import re
import tomllib
from pathlib import Path

from .local_windows import validate as validate_windows
from .providers import WINDOWS_HOST_PATHS, WINDOWS_PROVIDERS
from .vm import (
    DEFAULT_BOOT_TIMEOUT,
    DEFAULT_JOB_TIMEOUT,
    validate_tart_resources,
    validate_tart_source,
)
from .windows_provisioning import GUEST_ROOT_FIELDS

DEFAULT_RUNNER_LABEL = "vm-runner"
DEFAULT_RUN_LABEL_PREFIX = "vm-runner-run"
DEFAULT_LAUNCH_AGENT_LABEL = "com.naviapps.vm-runner"
DEFAULT_POLL_SECONDS = 30

HOST_PATHS = {
    "state": None,
    "tart_home": "TART_HOME",
    "tart": None,
    "prlctl": None,
    "utmctl": None,
    "gh": None,
}
HOST_LABELS = {
    "runner_label": DEFAULT_RUNNER_LABEL,
    "run_label_prefix": DEFAULT_RUN_LABEL_PREFIX,
    "launch_agent_label": DEFAULT_LAUNCH_AGENT_LABEL,
}
SOURCE_KINDS = ("cargo_sources", "swift_sources", "tooling_sources")
REPOSITORY_IDENTITY_FIELDS = {"id", "default_branch", "visibility", "events"}
PROFILE_FIELDS = {"provider", "enabled", "environment", "path", "boot_timeout", "job_timeout"}
WINDOWS_PROFILE_FIELDS = {
    "home",
    "vm_id",
    "vm_name",
    "dedicated",
    "baseline",
    "os_build",
    "build_evidence",
    *GUEST_ROOT_FIELDS,
}
PROVIDER_FIELDS = {
    "tart": {"image", "prepared_base", "os_major", "cpu", "memory", "tools_root", "clone_timeout"},
    "parallels": WINDOWS_PROFILE_FIELDS,
    "utm": WINDOWS_PROFILE_FIELDS | {"clone_timeout", "provisioning_sha256"},
}


def enabled_repositories(config):
    for repository, identity in config["repositories"].items():
        if identity.get("enabled", False):
            yield repository, identity


def repository_policy(identity):
    """Return the explicitly trusted repository branch, visibility and events."""
    branch = identity.get("default_branch", "main")
    if (
        not isinstance(branch, str)
        or not branch
        or len(branch) > 1024
        or branch in ("@",)
        or branch.startswith(("-", "/"))
        or branch.endswith(("/", "."))
        or any(character.isspace() for character in branch)
        or re.search(r"[\x00-\x20\x7f~^:?*\[\\]", branch)
        or any(part in branch for part in ("..", "//", "@{"))
        or any(part.startswith(".") or part.endswith(".lock") for part in branch.split("/"))
    ):
        raise ValueError("Repository default_branch must be a valid branch name")
    visibility = identity.get("visibility", "private")
    if visibility not in ("private", "public"):
        raise ValueError("Repository visibility must be private or public")
    events = identity.get("events", ["push", "workflow_dispatch"])
    if (
        not isinstance(events, list)
        or not events
        or any(event not in ("push", "workflow_dispatch", "schedule") for event in events)
        or len(set(events)) != len(events)
    ):
        raise ValueError("Repository events must select push, workflow_dispatch or schedule")
    return branch, visibility == "private", tuple(events)


def _host_path(value, field, variable=None, path_environment=None):
    from_environment = variable is not None and value == "${" + variable + "}"
    if from_environment:
        value = os.environ.get(variable)
        if not value:
            raise ValueError(f"{field} requires the {variable} environment variable")
    if not isinstance(value, str) or "\0" in value:
        raise ValueError(f"{field} must be an absolute path")
    try:
        path = Path(value).expanduser()
    except RuntimeError as error:
        raise ValueError(f"{field} could not resolve the home directory") from error
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{field} must be an absolute path without '..'")
    result = str(path)
    if from_environment and path_environment is not None:
        path_environment[variable] = result
    return result


def _table(value, field, *, fields=None):
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be a TOML table")
    if fields is not None and (unknown := value.keys() - fields):
        settings = ", ".join(map(repr, sorted(unknown)))
        raise ValueError(f"{field}: unknown settings {settings}")
    return value


def _seconds(value, field, minimum, maximum):
    if type(value) not in (int, float) or not minimum <= value <= maximum:
        raise ValueError(f"{field} must be between {minimum} and {maximum} seconds")


def load(path, *, path_environment=None):
    config = _table(
        tomllib.loads(Path(path).read_text(encoding="utf-8")),
        "configuration",
        fields={"host", "profiles", "repositories", "runner"},
    )
    host = _table(
        config.get("host"),
        "host",
        fields=HOST_PATHS.keys() | HOST_LABELS.keys() | {"tart_volume_uuid", "poll_seconds"},
    )
    profiles = _table(config.get("profiles"), "profiles")
    repositories = _table(config.setdefault("repositories", {}), "repositories")
    runner = _table(config.setdefault("runner", {}), "runner", fields={"macos", "windows"})
    required_paths = {"state"}
    for name, profile in profiles.items():
        provider = _table(profile, f"profiles.{name}").get("provider")
        if provider == "tart":
            required_paths.update(("tart_home", "tart"))
        elif provider in WINDOWS_PROVIDERS:
            required_paths.add(WINDOWS_HOST_PATHS[provider])
        else:
            raise ValueError(f"profiles.{name}.provider must be tart, utm or parallels")
    for name, variable in HOST_PATHS.items():
        if name not in host:
            if name in required_paths:
                raise ValueError(f"host.{name} is required for the configured VM providers")
            continue
        host[name] = _host_path(
            host[name],
            f"host.{name}",
            variable,
            path_environment,
        )
    if "tart_volume_uuid" in host:
        if "tart_home" not in host:
            raise ValueError("host.tart_volume_uuid requires an explicit host.tart_home")
        volume = host["tart_volume_uuid"]
        if not isinstance(volume, str) or not re.fullmatch(
            r"[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}", volume
        ):
            raise ValueError("host.tart_volume_uuid must be an APFS volume UUID")
        host["tart_volume_uuid"] = volume.upper()
    for field, default in HOST_LABELS.items():
        value = host.get(field, default)
        if not isinstance(value, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value
        ):
            raise ValueError(f"host.{field} must be a label of at most 64 ASCII characters")
    for repository, identity in repositories.items():
        field = f"repositories.{repository}"
        _table(
            identity,
            field,
            fields=REPOSITORY_IDENTITY_FIELDS
            | {"enabled", "workflows", "profiles", "collect_artifacts", "windows_x64_sdk_tooling"}
            | set(SOURCE_KINDS),
        )
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repository) or ".." in repository:
            raise ValueError("Invalid repository")
        if type(identity.get("enabled", False)) is not bool:
            raise ValueError(f"{field}.enabled must be true or false")
        repository_id = identity.get("id")
        if type(repository_id) is not int or repository_id <= 0:
            raise ValueError(f"{field}.id must be a positive integer")
        repository_policy(identity)
        workflows = identity.get("workflows")
        if (
            not isinstance(workflows, list)
            or not workflows
            or any(
                not isinstance(workflow, str)
                or not re.fullmatch(r"\.github/workflows/[\w.-]+\.ya?ml", workflow)
                for workflow in workflows
            )
        ):
            raise ValueError(f"{field}.workflows must list explicit workflow paths")
        selected_profiles = identity.get("profiles")
        if (
            not isinstance(selected_profiles, list)
            or any(not isinstance(name, str) or name not in profiles for name in selected_profiles)
            or identity.get("enabled", False)
            and not selected_profiles
        ):
            raise ValueError(f"{field}.profiles must list provisioned profiles")
        sources = {}
        for kind in SOURCE_KINDS:
            selection = identity.get(kind, {})
            if not isinstance(selection, dict):
                raise ValueError("Dependency source allowlists must be mappings")
            for source, expected in selection.items():
                if (
                    not isinstance(source, str)
                    or not re.fullmatch(r"[\w.-]+/[\w.-]+", source)
                    or ".." in source
                    or not isinstance(expected, dict)
                    or type(expected.get("id")) is not int
                    or expected["id"] <= 0
                ):
                    raise ValueError(
                        "Dependency sources require explicit repository names and positive IDs"
                    )
                if source in sources and sources[source] != expected:
                    raise ValueError("Dependency repository identity conflicts")
                _table(expected, f"{field}.{kind}.{source}", fields=REPOSITORY_IDENTITY_FIELDS)
                repository_policy(expected)
                sources[source] = expected
        if "windows_x64_sdk_tooling" in identity:
            candidate = identity["windows_x64_sdk_tooling"]
            if (
                not isinstance(candidate, dict)
                or candidate.keys() != {"repository", "revision"}
                or not isinstance(candidate["repository"], str)
                or candidate["repository"] not in identity.get("tooling_sources", {})
                or not isinstance(candidate["revision"], str)
                or not re.fullmatch(r"[a-f0-9]{40}", candidate["revision"])
            ):
                raise ValueError(
                    "Windows x64 SDK tooling requires an enrolled tooling repository and a full SHA"
                )
        if type(identity.get("collect_artifacts", False)) is not bool:
            raise ValueError("Artifact collection must be explicitly true or false")
    _seconds(host.get("poll_seconds", DEFAULT_POLL_SECONDS), "host.poll_seconds", 5, 3600)
    for name in ("macos", "windows"):
        if name not in runner:
            continue
        field = f"runner.{name}"
        asset = _table(runner[name], field, fields={"url", "sha256"})
        url, digest = asset.get("url"), asset.get("sha256")
        if (
            not isinstance(url, str)
            or not url.startswith("https://github.com/actions/runner/releases/download/")
            or not isinstance(digest, str)
            or not re.fullmatch(r"[a-f0-9]{64}", digest)
        ):
            raise ValueError(f"{field} requires an official runner URL and SHA-256 digest")
    for name, profile in profiles.items():
        field = f"profiles.{name}"
        provider = profile["provider"]
        _table(profile, field, fields=PROFILE_FIELDS | PROVIDER_FIELDS[provider])
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
            raise ValueError("Invalid profile name")
        if type(profile.get("enabled", False)) is not bool:
            raise ValueError(f"{field}.enabled must be true or false")
        if "environment" in profile:
            _table(profile["environment"], field + ".environment")
        if "prepared_base" in profile:
            _table(
                profile["prepared_base"],
                field + ".prepared_base",
                fields={"name", "image", "identity", "manifest_sha256"},
            )
        if provider in WINDOWS_PROVIDERS:
            profile["home"] = _host_path(
                profile.get("home"),
                field + ".home",
                "VM_RUNNER_WINDOWS_VM_HOME",
                path_environment,
            )
            try:
                profile.update(validate_windows(host, profile))
            except ValueError as error:
                raise ValueError(f"{field}: {error}") from error
            continue
        try:
            paths = profile.get("path", [])
            validate_tart_source(profile)
            validate_tart_resources(profile)
            if not isinstance(paths, list) or any(
                not isinstance(path, str) or "\0" in path for path in paths
            ):
                raise ValueError("Guest path must be an explicit list of strings without NUL")
        except ValueError as error:
            raise ValueError(f"{field}: {error}") from error
        for key, default in (
            ("boot_timeout", DEFAULT_BOOT_TIMEOUT),
            ("job_timeout", DEFAULT_JOB_TIMEOUT),
        ):
            _seconds(profile.get(key, default), f"{field}.{key}", 1, 86400)
    for _, identity in enabled_repositories(config):
        for name in identity["profiles"]:
            platform = "windows" if profiles[name]["provider"] in WINDOWS_PROVIDERS else "macos"
            if platform not in runner:
                raise ValueError(
                    f"Enabled Actions profiles require a pinned {platform} runner archive"
                )
    return config


def run_label(run_id, attempt, profile, prefix=DEFAULT_RUN_LABEL_PREFIX):
    return f"{prefix}-{int(run_id)}-{int(attempt)}-{profile}"


def match_profile(config, repository, run, job):
    identity = config["repositories"][repository]
    branch, _, events = repository_policy(identity)
    if run["event"] not in events or run["head_branch"] != branch:
        return None
    host = config.get("host", {})
    labels = set(job["labels"])
    for name, profile in config["profiles"].items():
        allowed = {
            "self-hosted",
            "ARM64",
            "Windows" if profile["provider"] in WINDOWS_PROVIDERS else "macOS",
            host.get("runner_label", DEFAULT_RUNNER_LABEL),
            name,
            run_label(
                run["id"],
                run["run_attempt"],
                name,
                host.get("run_label_prefix", DEFAULT_RUN_LABEL_PREFIX),
            ),
        }
        if name in identity["profiles"] and profile.get("enabled", False) and labels == allowed:
            return name
    return None
