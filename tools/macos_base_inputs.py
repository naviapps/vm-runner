"""Fetch and stage pinned public inputs for the macOS image builders."""

import json
import os
import re
import subprocess
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from tools.prepared_base import archive_digest, read_contract, verify_archive

PROFILE = "macos-26"
AGENT_NAME = "tart-guest-agent-darwin-all.tar.gz"
AGENT_RELEASES = "https://github.com/openai/tart-guest-agent/releases/download"
MISE_TOKEN = "https://ghcr.io/token?service=ghcr.io&scope=repository:homebrew/core/mise:pull"


def load_inputs(root, major=26):
    """Return the selected and verified inputs with their complete guest lock."""
    if major not in (26, 27):
        raise ValueError("Unsupported macOS base major")
    provisioning = root / "provisioning"
    base = (provisioning / f"macos-{major}/base-inputs.toml").read_bytes()
    tools = (provisioning / "macos-tools.toml").read_bytes()
    lock = base + b"\n" + tools
    inputs = tomllib.loads(lock.decode("utf-8"))
    macos, xcode, agent = (inputs[k] for k in ("macos", "xcode", "guest_agent"))
    ipsw = urlsplit(macos["ipsw_url"])
    if (
        not re.fullmatch(rf"{major}\.\d+(?:\.\d+)?", macos["version"])
        or not re.fullmatch(rf"{major - 1}[A-Z][0-9]+[a-z]?", macos["build"])
        or ipsw.scheme != "https"
        or ipsw.netloc != "updates.cdn-apple.com"
        or ipsw.query
        or ipsw.fragment
        or Path(ipsw.path).name != f"UniversalMac_{macos['version']}_{macos['build']}_Restore.ipsw"
        or not re.fullmatch(r"[a-f0-9]{64}", macos["ipsw_sha256"])
    ):
        raise ValueError("Invalid pinned Apple restoration image")
    if not re.fullmatch(r"\d+\.\d+(?:\.\d+)?", xcode["version"]) or not re.fullmatch(
        r"\d+[A-Z]\d+[a-z]?", xcode["build"]
    ):
        raise ValueError("Invalid pinned Xcode version")
    if (
        not re.fullmatch(r"\d+\.\d+\.\d+", agent["version"])
        or agent["url"]
        != f"{AGENT_RELEASES}/v{agent['version']}/tart-guest-agent-darwin-all.tar.gz"
        or not re.fullmatch(r"[a-f0-9]{64}", agent["sha256"])
    ):
        raise ValueError("Invalid pinned Tart guest agent")
    return inputs, lock


def _curl(name, url, path=None, token=None, max_time=1800):
    # Ignore ~/.curlrc and do not pass authorization through the process arguments.
    command = [
        "/usr/bin/curl",
        "-q",
        "--fail",
        "--location",
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--retry",
        "2",
        "--connect-timeout",
        "20",
        "--max-time",
        str(max_time),
    ]
    if path is not None:
        command += ["--output", str(path)]
    if token is not None:
        command += ["--header", "@-"]
    result = subprocess.run(
        [*command, "--", url],
        input=f"Authorization: Bearer {token}\n" if token is not None else "",
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        # Error output can contain full redirect URLs; report only a useful local label.
        raise ValueError(f"Download failed for {name} (curl exit {result.returncode})")
    return result.stdout


@contextmanager
def _verified_snapshot(name, pin, path, destination):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular archive for {name}: {path}")
    if destination is None:
        verify_archive(name, pin, path)
        yield path
    else:
        # The guest payload needs its own verified bytes, independent of the cache.
        with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".pending-") as pending:
            snapshot = Path(pending) / "archive"
            verify_archive(name, pin, path, copy_to=snapshot)
            snapshot.chmod(0o444)
            yield snapshot


def _accept_archive(name, pin, path, destination):
    with _verified_snapshot(name, pin, path, destination) as snapshot:
        if destination is None:
            return path
        os.link(snapshot, destination)
        return destination


def _cached_archive(cache, name, pin, filename, *, max_time=1800, destination=None):
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    if cache.is_symlink() or not cache.is_dir():
        raise ValueError(f"Expected an ordinary archive cache directory: {cache}")
    target = cache / filename
    if target.exists() or target.is_symlink():
        return _accept_archive(name, pin, target, destination)
    token = None
    if name == f"{PROFILE}.mise":
        try:
            token = json.loads(_curl("anonymous mise token", MISE_TOKEN))["token"]
            if not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", token):
                raise ValueError
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(
                "Could not get anonymous authorization for the pinned mise bottle"
            ) from error
    with tempfile.TemporaryDirectory(dir=cache, prefix=".pending-") as pending:
        archive = Path(pending) / "download"
        _curl(name, pin["url"], archive, token, max_time)
        with _verified_snapshot(name, pin, archive, destination) as snapshot:
            archive.chmod(0o400)
            try:
                os.link(archive, target)
            except FileExistsError:
                # Verify the winning cache entry before staging it.
                pass
            else:
                if destination is None:
                    return target
                os.link(snapshot, destination)
                return destination
    return _accept_archive(name, pin, target, destination)


def _stage_one(cache, name, pin, destination):
    algorithm, digest = archive_digest(name, pin)
    _cached_archive(cache, name, pin, f"{algorithm}-{digest}", destination=destination)


def stage_assets(root, cache, payload, inputs):
    """Stage nine runtime archives and the guest agent into a private new payload."""
    if payload.is_symlink() or not payload.is_dir():
        raise ValueError(f"Expected an ordinary payload directory: {payload}")
    _, runtime = read_contract(root)
    assets = payload / "assets"
    assets.mkdir(mode=0o755)
    entries = [
        (key, pin, assets / key.removeprefix(f"{PROFILE}."))
        for key, pin in runtime.items()
        if key.startswith(f"{PROFILE}.")
    ]
    entries.append(("Tart guest agent", inputs["guest_agent"], assets / AGENT_NAME))
    with ThreadPoolExecutor(max_workers=4) as executor:
        downloads = [executor.submit(_stage_one, cache, *entry) for entry in entries]
        for download in downloads:
            download.result()


def stage_ipsw(cache, inputs):
    """Get the Apple restoration archive with the recorded SHA-256 digest."""
    macos = inputs["macos"]
    pin = {"url": macos["ipsw_url"], "sha256": macos["ipsw_sha256"]}
    filename = Path(urlsplit(pin["url"]).path).name
    return _cached_archive(cache, "Apple restoration image", pin, filename, max_time=7200)
