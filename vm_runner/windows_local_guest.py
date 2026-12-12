"""Guest-only local transport operations; no product manifests or acceptance logic."""

import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import zipfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

MAXIMUM_BYTES = 64 * 1024 * 1024
SOURCE_CHUNK_BYTES = 8 * 1024 * 1024
SOURCE_UPLOAD_RECORD = ".source-upload.json"
SOURCE_UPLOAD_PENDING = SOURCE_UPLOAD_RECORD + ".pending"
SOURCE_RECORDS = {"lease.json", SOURCE_UPLOAD_RECORD, SOURCE_UPLOAD_PENDING}
EXTRACTION_CLAIM = ".source-extract.json"
EXTRACT_NOT_STARTED = 75
EXTRACT_INCOMPLETE = 76


def _ordinary(metadata, *, directory=False):
    if getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    if directory:
        return stat.S_ISDIR(metadata.st_mode)
    return stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1


def source_members(archive, limit=MAXIMUM_BYTES, *, reserve_ownership=False):
    members, paths, total = archive.infolist(), {}, 0
    directories = {}
    if len(members) > 100000:
        raise ValueError("Source archive has too many entries")
    for member in members:
        path = PurePosixPath(member.filename)
        mode = stat.S_IFMT(member.external_attr >> 16)
        if (
            not path.parts
            or path.is_absolute()
            or "\\" in member.filename
            or ".." in path.parts
            or member.flag_bits & 1
            or mode not in (0, stat.S_IFREG, stat.S_IFDIR)
            or member.external_attr & 0x400
            or any(
                part.endswith((".", " "))
                or re.search(r'[<>:"|?*\x00-\x1f]', part)
                or re.fullmatch(r"(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", part)
                for part in path.parts
            )
        ):
            raise ValueError("Unsafe Windows source archive member: " + member.filename)
        key = path.as_posix().casefold()
        if key in paths:
            raise ValueError("Duplicate Windows source archive path")
        paths[key] = member
        # Implicit parents and explicit directories must use the same spelling.
        children = directories
        for part in path.parts if member.is_dir() else path.parts[:-1]:
            spelling, children = children.setdefault(part.casefold(), (part, {}))
            if spelling != part:
                raise ValueError("Source archive has ambiguous Windows directory names")
        total += member.file_size
        if member.file_size < 0 or total > limit:
            raise ValueError("Expanded source archive exceeds size limit")
    for key in paths:
        if any(
            parent.as_posix() in paths and not paths[parent.as_posix()].is_dir()
            for parent in PurePosixPath(key).parents
            if str(parent) != "."
        ):
            raise ValueError("Source archive has a file as a parent")
    if reserve_ownership and any(key.partition("/")[0] in SOURCE_RECORDS for key in paths):
        raise ValueError("Source archive collides with a workspace ownership record")
    return members


def initialize(spec):
    work, source = Path(spec["work"]), Path(spec["workspace"])
    # Baseline inspection permits absent configured roots. Create only those
    # parents inside the lease, without following links or creating ancestors.
    for root in (work.parent, source.parent):
        for ancestor in (*reversed(root.parents), root):
            try:
                metadata = ancestor.lstat()
            except FileNotFoundError:
                if ancestor != root:
                    raise
                continue
            if not _ordinary(metadata, directory=True):
                raise ValueError("Local job root must not traverse links or reparse points")
    for root in (work.parent, source.parent):
        root.mkdir(mode=0o700, exist_ok=True)
    work.mkdir(mode=0o700)
    source.mkdir(mode=0o700)
    marker = json.dumps({"lease": spec["lease"]}).encode()
    for root in (work, source):
        with (root / "lease.json").open("xb") as stream:
            stream.write(marker)
    (work / "artifacts").mkdir(mode=0o700)
    (work / "chunks").mkdir(mode=0o700)
    with (work / "payload.zip").open("xb"):
        pass


def confirm_initialized(spec):
    """Read-only acknowledgment recovery; never complete or repair partial work."""
    work, source = Path(spec["work"]), Path(spec["workspace"])
    absent = 0
    for root in (work, source):
        try:
            root.lstat()
        except FileNotFoundError:
            absent += 1
    if absent == 2:
        # No per-job creation occurred. A fresh atomic initialize is safe;
        # partial trees and foreign leases still fail the checks below.
        return 75

    _require_leases(spec["lease"], work, source, message="Initialization lease changed")
    if {p.name for p in source.iterdir()} != {"lease.json"} or {p.name for p in work.iterdir()} != {
        "lease.json",
        "artifacts",
        "chunks",
        "payload.zip",
    }:
        raise ValueError("Initialization is incomplete or contains unexpected data")
    for name in ("artifacts", "chunks"):
        _plain_source(work / name, directory=True)
        if any((work / name).iterdir()):
            raise ValueError("Initialization is no longer empty")
    if _plain_source(work / "payload.zip").st_size != 0:
        raise ValueError("Initialization archive is no longer empty")


def store_chunk(spec):
    work = Path(spec["work"])
    _require_leases(spec["lease"], work, message="Source transfer lease changed")
    offset = spec["offset"]
    data = base64.b64decode(spec["data"], validate=True)
    if (
        type(offset) is not int
        or not 0 <= offset < MAXIMUM_BYTES
        or offset % SOURCE_CHUNK_BYTES
        or not 0 < len(data) <= SOURCE_CHUNK_BYTES
        or offset + len(data) > MAXIMUM_BYTES
        or hashlib.sha256(data).hexdigest() != spec["sha256"]
    ):
        raise ValueError("Invalid source chunk identity or bounds")
    directory = work / "chunks"
    if not _ordinary(directory.lstat(), directory=True):
        raise ValueError("Source chunk directory changed")
    complete = directory / str(offset)
    archive = work / "payload.zip"
    claim = work / EXTRACTION_CLAIM

    def confirmed():
        if not _present(complete):
            return False
        try:
            if _source_record(complete) == len(data):
                with _open_payload(archive, "rb") as payload:
                    payload.seek(offset)
                    if payload.read(len(data)) == data:
                        return True
        except ValueError:
            pass
        raise ValueError("Previously transferred chunk changed")

    if confirmed():
        return 0
    if _present(claim):
        raise ValueError("Source extraction already claimed")
    pending = directory / (str(offset) + ".pending")
    try:
        stream = pending.open("xb")
    except FileExistsError:
        return 75  # Another copy of this identical request may still publish.
    with stream:
        # Publication can race the initial lookup and the exclusive claim.
        already_complete = confirmed()
        if not already_complete:
            # Extraction requires all range markers and no pending writers.
            if _present(claim):
                raise ValueError("Source extraction already claimed")
            with _open_payload(archive, "r+b") as payload:
                payload.seek(offset)
                if payload.write(data) != len(data):
                    raise OSError("Incomplete source chunk write")
                payload.flush()
                os.fsync(payload.fileno())
            stream.write(str(len(data)).encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
    if already_complete:
        pending.unlink()
        return 0
    # A durable marker certifies that this range has no writer left.
    pending.replace(complete)
    return 0


def _plain_source(path, directory=False):
    for parent in reversed(path.parents):
        if not _ordinary(parent.lstat(), directory=True):
            raise ValueError("Unsafe source transfer parent")
    metadata = path.lstat()
    if not _ordinary(metadata, directory=directory):
        raise ValueError("Unsafe source transfer path")
    return metadata


def _present(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _source_record(path):
    if _plain_source(path).st_size > 16384:
        raise ValueError("Source transfer record exceeds limit")
    return json.loads(path.read_text(encoding="utf-8"))


def _require_leases(lease, *directories, message):
    expected = {"lease": lease}
    for directory in directories:
        if _source_record(directory / "lease.json") != expected:
            raise ValueError(message)


def source_owned(spec):
    _require_leases(
        spec["lease"],
        Path(spec["work"]),
        Path(spec["workspace"]),
        message="Source directory ownership changed",
    )


def _upload_record(spec):
    return {key: spec[key] for key in ("lease", "bytes", "sha256")}


@contextmanager
def _open_payload(path, mode):
    before = _plain_source(path)
    with path.open(mode) as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError("Source archive changed while opening")
        yield stream


@contextmanager
def _verified_archive(source, spec):
    with _open_payload(source, "rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size != spec["bytes"] or not 0 < size <= MAXIMUM_BYTES:
            raise ValueError("Source archive byte count changed")
        if hashlib.file_digest(stream, "sha256").hexdigest() != spec["sha256"]:
            raise ValueError("Source archive checksum changed")
        yield stream


def source_extraction_state(spec):
    """Read only: completed, provably not started, or claimed/partial."""
    source, destination = Path(spec["archive"]), Path(spec["workspace"])
    if not spec.get("chunks") or source.name != "payload.zip":
        raise ValueError("Recovery requires the leased chunked source upload")
    _require_leases(
        spec["lease"], source.parent, destination, message="Source extraction lease changed"
    )
    _plain_source(source)
    claim = source.parent / EXTRACTION_CLAIM
    completed = destination / SOURCE_UPLOAD_RECORD
    if _present(completed):
        expected = _upload_record(spec)
        if _source_record(claim) != expected or _source_record(completed) != expected:
            raise ValueError("Source extraction completion identity changed")
        with _verified_archive(source, spec):
            pass
        return 0
    if _present(claim):
        _plain_source(claim)
        return EXTRACT_INCOMPLETE
    if {entry.name for entry in destination.iterdir()} != {"lease.json"}:
        raise ValueError("Source extraction already changed the leased paths")
    return EXTRACT_NOT_STARTED


def extract(spec):
    source, destination = Path(spec["archive"]), Path(spec["workspace"])
    if type(spec["bytes"]) is not int or not 0 < spec["bytes"] <= MAXIMUM_BYTES:
        raise ValueError("Source assembly requires a bounded archive")
    state = source_extraction_state(spec)
    if state != EXTRACT_NOT_STARTED:
        return state
    # The original request may arrive after an inspection saw pristine paths.
    try:
        claim = (source.parent / EXTRACTION_CLAIM).open("x", encoding="utf-8")
    except FileExistsError:
        return EXTRACT_INCOMPLETE
    with claim:
        json.dump(_upload_record(spec), claim)
        claim.flush()
        os.fsync(claim.fileno())
    directory = source.parent / "chunks"
    _plain_source(directory, directory=True)
    ranges = {
        str(offset): min(SOURCE_CHUNK_BYTES, spec["bytes"] - offset)
        for offset in range(0, spec["bytes"], SOURCE_CHUNK_BYTES)
    }
    if {path.name for path in directory.iterdir()} - ranges.keys() or any(
        _source_record(directory / name) != size for name, size in ranges.items()
    ):
        raise ValueError("Source assembly chunk changed")
    with _verified_archive(source, spec) as stream, zipfile.ZipFile(stream) as archive:
        members = source_members(archive, reserve_ownership=True)
        for member in members:
            target = destination.joinpath(*PurePosixPath(member.filename).parts)
            if target.exists() or target.is_symlink():
                raise FileExistsError("Source archive would replace workspace data")
        for member in members:
            target = destination.joinpath(*PurePosixPath(member.filename).parts)
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source_file, target.open("xb") as output:
                count = 0
                while chunk := source_file.read(1024 * 1024):
                    count += len(chunk)
                    if count > member.file_size:
                        raise ValueError("Source archive member exceeds declared size")
                    output.write(chunk)
                if count != member.file_size:
                    raise ValueError("Source archive member is truncated")
    completed = destination / SOURCE_UPLOAD_RECORD
    pending = destination / SOURCE_UPLOAD_PENDING
    with pending.open("x", encoding="utf-8") as output:
        json.dump(_upload_record(spec), output)
        output.flush()
        os.fsync(output.fileno())
    if _present(completed):
        raise FileExistsError("Source upload record already exists")
    pending.rename(completed)


def execute(spec):
    environment = os.environ.copy()
    for key, value in spec["environment"].items():
        if value is None:
            environment.pop(key, None)
        else:
            environment[key] = value
    if spec["path"]:
        environment["PATH"] = ";".join([*spec["path"], environment.get("PATH", "")])
    options = {"cwd": spec["cwd"], "env": environment, "timeout": spec["timeout"], "check": False}
    if spec.get("input") is not None:
        options["input"] = base64.b64decode(spec["input"], validate=True)
    return subprocess.run(spec["argv"], **options).returncode


def main():
    spec = json.load(sys.stdin)
    action = spec["action"]
    if action == "source-owned":
        try:
            source_owned(spec)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            print("Source directory ownership changed", file=sys.stderr)
            return 1
        return 0
    operation = {
        "initialize": initialize,
        "initialized": confirm_initialized,
        "chunk": store_chunk,
        "extract": extract,
        "extracted": source_extraction_state,
        "execute": execute,
    }[action]
    return operation(spec) or 0


if __name__ == "__main__":
    sys.exit(main())
