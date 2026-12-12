"""Explicit job-private Windows x64 .NET staging.

This source can be prepended to a guest Python command without installing VM Runner.
"""

import ctypes
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
import unicodedata
import urllib.request
import uuid
import zipfile
from ctypes import wintypes
from pathlib import Path

_MICROSOFT = "https://builds.dotnet.microsoft.com/dotnet/Sdk"
_ARCHIVE_LIMIT = 512 * 1024 * 1024
_EXTRACT_LIMIT = 1536 * 1024 * 1024
_FILE_LIMIT = 128 * 1024 * 1024
_MEMBER_LIMIT = 100_000
_CHUNK = 1024 * 1024
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])", re.I)


def _dotnet_pin(pin, *, architecture="x64"):
    if not isinstance(pin, dict):
        raise ValueError(f"Expected the pinned Windows {architecture} .NET archive")
    version, url, checksum = (pin.get(key) for key in ("version", "url", "sha512"))
    if (
        not isinstance(version, str)
        or not re.fullmatch(r"[1-9][0-9]*(?:\.(?:0|[1-9][0-9]*)){2}", version)
        or url != f"{_MICROSOFT}/{version}/dotnet-sdk-{version}-win-{architecture}.zip"
        or not isinstance(checksum, str)
        or not re.fullmatch(r"[0-9a-f]{128}", checksum)
    ):
        raise ValueError(
            f"Expected the exact Microsoft Windows {architecture} .NET URL and SHA-512"
        )
    return {"version": version, "url": url, "sha512": checksum}


def read_x64_dotnet_pin(runtime_lock):
    """Read the checkout's provisioning/runtime-inputs.toml before acquiring a lease."""
    with Path(runtime_lock).open("rb") as stream:
        profiles = tomllib.load(stream)
    windows = profiles.get("windows-11", {})
    pin = windows.get("dotnet-x64", {})
    if pin.get("runtime") != "dotnet" or pin.get("version") != windows.get("dotnet", {}).get(
        "version"
    ):
        raise ValueError("Windows x64 .NET must use the pinned Windows SDK release")
    return _dotnet_pin(pin)


class _NoDotnetRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("The pinned Microsoft SDK URL redirected")


def _download_dotnet(pin, destination):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoDotnetRedirect())
    digest, deadline, size = hashlib.sha512(), time.monotonic() + 600, 0
    with opener.open(pin["url"], timeout=20) as response, destination.open("xb") as output:
        if response.status != 200:
            raise ValueError("The pinned SDK download did not return HTTP 200")
        header = response.headers.get("Content-Length")
        length = int(header) if header is not None else None
        if length is not None and not 0 < length <= _ARCHIVE_LIMIT:
            raise ValueError("The pinned SDK download exceeds the archive limit")
        while chunk := response.read(_CHUNK):
            size += len(chunk)
            if size > _ARCHIVE_LIMIT or time.monotonic() > deadline:
                raise ValueError("The pinned SDK download exceeded its size or time limit")
            digest.update(chunk)
            output.write(chunk)
    if length is not None and size != length:
        raise ValueError("The pinned SDK download was incomplete")
    if digest.hexdigest() != pin["sha512"]:
        raise ValueError("The Microsoft SDK archive differs from the pinned SHA-512")


def _dotnet_zip_members(archive):
    entries = archive.infolist()
    if (
        not 0 < len(entries) <= _MEMBER_LIMIT
        or sum(entry.file_size for entry in entries) > _EXTRACT_LIMIT
    ):
        raise ValueError("The SDK archive exceeds its expanded size or entry limit")
    declared, paths, members = set(), {}, []
    for entry in entries:
        directory = entry.is_dir()
        mode = stat.S_IFMT(entry.external_attr >> 16)
        name = entry.orig_filename.removesuffix("/") if directory else entry.orig_filename
        parts = tuple(name.split("/"))
        if (
            len(name) > 1024
            or len(parts) > 32
            or any(
                not part
                or part in (".", "..")
                or part.endswith((".", " "))
                or len(part.encode("utf-16-le")) > 510
                or _DEVICE.fullmatch(part.split(".", 1)[0].rstrip(" "))
                or any(ord(char) < 32 or char in '\\:<>"|?*' for char in part)
                for part in parts
            )
            or entry.filename != entry.orig_filename
            or entry.flag_bits & 1
            or entry.external_attr & 0x400
            or mode not in (0, stat.S_IFDIR if directory else stat.S_IFREG)
            or not 0 <= entry.file_size <= (0 if directory else _FILE_LIMIT)
        ):
            raise ValueError("The SDK archive contains an unsupported Windows filesystem entry")
        normalized = tuple(unicodedata.normalize("NFC", part).casefold() for part in parts)
        if normalized in declared:
            raise ValueError("The SDK archive contains duplicate Windows paths")
        declared.add(normalized)
        for length in range(1, len(parts) + 1):
            value = (parts[:length], length < len(parts) or directory)
            if paths.setdefault(normalized[:length], value) != value:
                raise ValueError("The SDK archive paths collide on Windows")
        members.append((entry, parts))
    return members


def _stage_dotnet(pin, work):
    cached = work / "download.zip"
    _download_dotnet(pin, cached)
    root = work / "dotnet-x64"
    with zipfile.ZipFile(cached) as archive:
        members = _dotnet_zip_members(archive)
        root.mkdir()
        for entry, parts in members:
            path = root.joinpath(*parts)
            if entry.is_dir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(entry) as source, path.open("xb") as output:
                    shutil.copyfileobj(source, output, length=_CHUNK)
    cached.unlink()
    _dotnet_path_is_plain(root / "sdk" / pin["version"] / "dotnet.dll")
    return root / "dotnet.exe"


def _require_windows_arm64():
    if sys.platform != "win32" or struct.calcsize("P") != 8:
        raise ValueError("Use native Windows ARM64 Python")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.IsWow64Process2.argtypes = (
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.USHORT),
        ctypes.POINTER(wintypes.USHORT),
    )
    kernel.IsWow64Process2.restype = wintypes.BOOL
    process, machine = wintypes.USHORT(), wintypes.USHORT()
    if not kernel.IsWow64Process2(
        kernel.GetCurrentProcess(), ctypes.byref(process), ctypes.byref(machine)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    if (process.value, machine.value) != (0, 0xAA64):
        raise ValueError("Use native Windows ARM64 Python")


def _dotnet_path_is_plain(path, directory=False):
    if (
        not path.is_absolute()
        or ".." in path.parts
        or os.name == "nt"
        and not re.fullmatch(r"[a-zA-Z]:", path.drive)
        or any(":" in part for part in path.parts[1:])
    ):
        raise ValueError("Expected an absolute local job path")
    for ancestor in (*reversed(path.parents), path):
        metadata = ancestor.lstat()
        expected = stat.S_ISDIR if directory or ancestor != path else stat.S_ISREG
        if not expected(metadata.st_mode) or getattr(metadata, "st_file_attributes", 0) & 0x400:
            raise ValueError("Job paths must not traverse links or Windows reparse points")


def _dotnet_job_work(artifacts, lease):
    try:
        owned = str(uuid.UUID(lease)) == lease
    except (ValueError, AttributeError, TypeError):
        owned = False
    work = artifacts.parent
    if not owned or artifacts.name != "artifacts" or not work.name.endswith(lease):
        raise ValueError("Use the current Windows VM Runner job and lease")
    _dotnet_path_is_plain(artifacts, directory=True)
    marker = work / "lease.json"
    _dotnet_path_is_plain(marker)
    with marker.open("rb") as stream:
        data = stream.read(4097)
    if len(data) > 4096 or json.loads(data) != {"lease": lease}:
        raise ValueError("Windows job ownership marker differs from the requested lease")
    return work


def _verify_x64_dotnet(dotnet, version, env):
    _dotnet_path_is_plain(dotnet)
    with dotnet.open("rb") as stream:
        dos = stream.read(64)
        position = struct.unpack_from("<I", dos, 60)[0] if len(dos) == 64 else 0
        if dos[:2] != b"MZ" or not 64 <= position <= 1024 * 1024:
            raise ValueError("Expected an AMD64 .NET PE32+ executable")
        stream.seek(position)
        pe = stream.read(26)
        if pe[:6] != b"PE\0\0\x64\x86" or pe[24:26] != b"\x0b\x02":
            raise ValueError("Expected an AMD64 .NET PE32+ executable")
    probe_env = {
        key: value
        for key, value in env.items()
        if key.upper()
        not in ("DOTNET_HOST_PATH", "DOTNET_ROOT", "DOTNET_ROOT_X64", "DOTNET_CLI_UI_LANGUAGE")
    }
    probe_env.update(
        DOTNET_ROOT=str(dotnet.parent),
        DOTNET_ROOT_X64=str(dotnet.parent),
        DOTNET_CLI_UI_LANGUAGE="en",
        DOTNET_CLI_TELEMETRY_OPTOUT="1",
        DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE="true",
    )
    info_command = [str(dotnet), "--info"]
    try:
        info = subprocess.check_output(info_command, env=probe_env, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        info = subprocess.check_output(info_command, env=probe_env, text=True, timeout=60)
    actual = subprocess.check_output(
        [str(dotnet), "--version"], env=probe_env, text=True, timeout=60
    ).strip()
    if not re.search(r"^\s*Architecture:\s*x64\s*$", info, re.MULTILINE) or actual != version:
        raise ValueError("Executed .NET did not report x64 and the pinned SDK version")
    return actual


def resolve_x64_dotnet(tools_root, artifacts, lease, pin, *, allow_download=False, env=None):
    """Return the verified executable and its job evidence without changing tool paths."""
    if type(allow_download) is not bool:
        raise ValueError("Windows job .NET download requires an explicit boolean")
    pin = _dotnet_pin(pin)
    _require_windows_arm64()
    work = _dotnet_job_work(Path(artifacts), lease)
    environment = os.environ if env is None else env
    tools_root = Path(tools_root)
    _dotnet_path_is_plain(tools_root, directory=True)
    candidates = {"runner": tools_root / "dotnet-x64" / "dotnet.exe"}
    program_files = next(
        (value for key, value in environment.items() if key.upper() == "PROGRAMFILES"), None
    )
    if program_files:
        candidates["system"] = Path(program_files) / "dotnet" / "x64" / "dotnet.exe"
    for location, dotnet in candidates.items():
        try:
            _dotnet_path_is_plain(dotnet)
        except FileNotFoundError:
            continue
        break
    else:
        if not allow_download:
            raise ValueError(
                "No installed Windows x64 .NET SDK. Explicitly allow job-private staging to download it."
            )
        location = "job-private"
        # A resident .NET helper can still hold DLLs open. The existing owned VM
        # snapshot restoration discards this runtime after artifact collection.
        dotnet = _stage_dotnet(pin, Path(tempfile.mkdtemp(prefix="dotnet-x64-", dir=work)))
    actual = _verify_x64_dotnet(dotnet, pin["version"], environment)
    with dotnet.open("rb") as executable:
        sha256 = hashlib.file_digest(executable, "sha256").hexdigest()
    evidence = {
        "host": "arm64",
        "dotnetVersion": actual,
        "dotnetLocation": location,
        "dotnetSha256": sha256,
    }
    if location == "job-private":
        evidence["downloadedSdkSha512"] = pin["sha512"]
    return dotnet, evidence
