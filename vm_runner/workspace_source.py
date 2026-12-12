"""Bounded byte transfer and canonical POSIX source records shared by host and guest."""

import hashlib
import json
import os
import re
import stat
import tempfile
from contextlib import nullcontext
from pathlib import Path, PurePosixPath

SOURCE_FILES_NAME = ".vm-runner-source-files.json"
MAXIMUM_SOURCE_FILES_BYTES = 16 * 1024 * 1024
TRANSFER_BYTES = 1024 * 1024


def copy_with_digest(
    source,
    output,
    *,
    algorithm="sha256",
    maximum_bytes=None,
    overflow_message="Source archive exceeds size limit",
    overflow_error=ValueError,
    after_chunk=None,
    secondary_digest=None,
):
    """Hash a bounded stream or chunks, optionally writing and updating a second digest."""
    read = getattr(source, "read", None)
    if read is None:
        # An empty yielded chunk does not mean the transfer has finished.
        chunks = filter(None, source)
        read = lambda _: next(chunks, b"")
    checksum, size = hashlib.new(algorithm), 0
    while True:
        read_size = TRANSFER_BYTES
        if maximum_bytes is not None:
            read_size = min(read_size, maximum_bytes - size + 1)
        chunk = read(read_size)
        if not chunk:
            break
        size += len(chunk)
        if maximum_bytes is not None and size > maximum_bytes:
            raise overflow_error(overflow_message)
        if output is not None and output.write(chunk) != len(chunk):
            raise OSError("Incomplete write while staging transfer")
        checksum.update(chunk)
        if secondary_digest is not None:
            secondary_digest.update(chunk)
        if after_chunk is not None:
            after_chunk()
    return size, checksum.hexdigest()


def _digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _safe_name(name):
    path = PurePosixPath(name)
    if (
        not name
        or path.is_absolute()
        or path.as_posix() != name
        or ".." in path.parts
        or "\\" in name
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        raise ValueError("Unsafe source path")
    for part in path.parts:
        lower = part.casefold()
        if (
            lower
            in {
                ".git",
                ".jj",
                ".hg",
                ".svn",
                ".ssh",
                ".aws",
                ".gnupg",
                ".azure",
                ".kube",
                ".netrc",
                ".npmrc",
                ".pypirc",
                ".git-credentials",
                ".gitconfig",
                "release.env",
                "sparkle_private_key",
            }
            or lower == ".env"
            or lower.startswith(".env.")
            or re.fullmatch(
                r"(?:credentials?|secrets?|tokens?)(?:\.(?:json|toml|ya?ml|ini|txt|env))?", lower
            )
            or re.fullmatch(r"id_(?:rsa|dsa|ecdsa|ed25519)(?:\..*)?", lower)
            or lower.endswith(
                (".pem", ".key", ".p8", ".p12", ".pfx", ".keystore", ".local.xcconfig")
            )
        ):
            raise ValueError("Secret or repository metadata filename is not exportable")
    if path.parts[0].casefold() in {"lease.json", ".source-upload.json", SOURCE_FILES_NAME}:
        raise ValueError("Source collides with a workspace ownership record")
    return path


def _link_target(name, target):
    if (
        not target
        or len(os.fsencode(target)) > 4096
        or PurePosixPath(target).is_absolute()
        or "\\" in target
        or re.match(r"^[A-Za-z]:", target)
    ):
        raise ValueError("Source link must have a bounded internal relative target")
    parts = list(PurePosixPath(name).parent.parts)
    descended = False
    for part in PurePosixPath(target).parts:
        if part == "..":
            # Parent traversal after a component can have different semantics
            # when that component is itself a link. Permit only leading ../.
            if descended or not parts:
                raise ValueError("Source link escapes the workspace")
            parts.pop()
        else:
            descended = True
            _safe_name(part)
            parts.append(part)
    if not parts:
        raise ValueError("Source link targets the workspace root")
    return _safe_name("/".join(parts)).as_posix()


def _check_links(files):
    """Validate the complete selected topology, including framework link chains."""
    paths = {PurePosixPath(name) for name in files}
    for path in list(paths):
        for parent in path.parents:
            if parent.as_posix() in files:
                raise ValueError("Source entry has a file or symlink parent")
            paths.add(parent)
    if len(paths) > 100000:
        raise ValueError("Source has too many entries")
    links = {name: info["link"] for name, info in files.items() if "link" in info}
    for name, target in links.items():
        destination = PurePosixPath(_link_target(name, target))
        seen = {name}
        for _ in range(40):
            for length in range(1, len(destination.parts) + 1):
                prefix = PurePosixPath(*destination.parts[:length]).as_posix()
                if prefix in links:
                    if prefix in seen:
                        raise ValueError("Cyclic source link")
                    seen.add(prefix)
                    destination = PurePosixPath(
                        _link_target(prefix, links[prefix]), *destination.parts[length:]
                    )
                    break
            else:
                if destination not in paths:
                    raise ValueError("Dangling or unselected source link target")
                if PurePosixPath(name).is_relative_to(destination):
                    raise ValueError("Cyclic source directory link")
                break
        else:
            raise ValueError("Source link chain exceeds limit")


def _staging_path(destination, parts):
    parent = destination
    for index, part in enumerate(parts[:-1], 1):
        parent /= part
        try:
            metadata = parent.lstat()
        except FileNotFoundError:
            # Match mkdir(parents=True): only the requested leaf directory
            # gets 0700; its newly created ancestors use the default mode.
            parent.mkdir(mode=0o700 if index == len(parts) - 1 else 0o777)
        else:
            if not stat.S_ISDIR(metadata.st_mode):
                raise ValueError("Source archive member has a file or symlink parent")
    return parent / parts[-1]


def _identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _read(root_fd, name, destination, remaining, object_format):
    """Read bounded source bytes without following links; optionally derive a Git ID."""
    parts = _safe_name(name).parts
    parent = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        try:
            metadata = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            if stat.S_ISLNK(metadata.st_mode):
                target = os.readlink(parts[-1], dir_fd=parent)
                _link_target(name, target)
                after = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                if _identity(metadata) != _identity(after):
                    raise ValueError("Source link changed while being captured")
                data = os.fsencode(target)
                if len(data) > remaining:
                    raise ValueError("Expanded source exceeds size limit")
                blob = (
                    hashlib.new(object_format, b"blob " + str(len(data)).encode() + b"\0" + data)
                    if object_format is not None
                    else None
                )
                if destination is not None:
                    _staging_path(destination, parts).symlink_to(target)
                return {
                    "bytes": len(data),
                    "sha256": hashlib.sha256(b"symlink:" + data).hexdigest(),
                    "gitBlob": blob.hexdigest() if blob is not None else None,
                    "mode": "120000",
                    "link": target,
                }
            descriptor = os.open(
                parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
            )
        except FileNotFoundError:
            return None
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise ValueError(
                    "Source requires regular files or bounded relative symlinks; hard links are not supported"
                )
            if before.st_size > remaining:
                raise ValueError("Expanded source exceeds size limit")
            blob = (
                hashlib.new(object_format, b"blob " + str(before.st_size).encode() + b"\0")
                if object_format is not None
                else None
            )
            # Keep incomplete files outside the snapshot tree. A source that
            # disappears can be omitted without leaving an archive member behind.
            staging = (
                tempfile.NamedTemporaryFile(mode="wb", dir=destination.parent)
                if destination is not None
                else nullcontext()
            )
            with staging as output:
                size, digest = copy_with_digest(
                    stream,
                    output,
                    maximum_bytes=remaining,
                    overflow_message="Expanded source exceeds size limit",
                    secondary_digest=blob,
                )
                if output is not None:
                    output.flush()
                after = os.fstat(stream.fileno())
                current = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                if (
                    size != before.st_size
                    or _identity(before) != _identity(after)
                    or _identity(after) != _identity(current)
                ):
                    raise ValueError("Source changed while being captured")
                executable = bool(before.st_mode & 0o111)
                if output is not None:
                    os.fchmod(output.fileno(), 0o755 if executable else 0o644)
                    # Both paths are on the same private staging filesystem.
                    # Link exclusively; closing the temp file removes its first name.
                    os.link(output.name, _staging_path(destination, parts), follow_symlinks=False)
            return {
                "bytes": size,
                "sha256": digest,
                "gitBlob": blob.hexdigest() if blob is not None else None,
                "mode": "100755" if executable else "100644",
            }
    finally:
        os.close(parent)


def _load_unique_json(data, *, duplicate_message):
    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError(duplicate_message)
        return fields

    return json.loads(data, object_pairs_hook=unique_fields)


def read_source_selection(root, root_fd, digest):
    """Read the exact selection named by the environment at the workspace root."""
    selection = Path(os.environ.get("VM_RUNNER_SOURCE_FILES", ""))
    if (
        not selection.is_absolute()
        or selection.name != SOURCE_FILES_NAME
        or selection.parent.resolve(strict=True) != root
    ):
        raise ValueError("Source selection must be at the guest workspace root")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(SOURCE_FILES_NAME, flags, dir_fd=root_fd), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("Source selection must be an ordinary file")
        data = stream.read(MAXIMUM_SOURCE_FILES_BYTES + 1)
        after = os.fstat(stream.fileno())
    current = os.stat(SOURCE_FILES_NAME, dir_fd=root_fd, follow_symlinks=False)
    if (
        len(data) > MAXIMUM_SOURCE_FILES_BYTES
        or len(data) != before.st_size
        or _identity(before) != _identity(after)
        or _identity(after) != _identity(current)
        or hashlib.sha256(data).hexdigest() != digest
    ):
        raise ValueError("Source selection SHA-256 or file identity differs")
    selection = _load_unique_json(
        data.decode("utf-8"), duplicate_message="Duplicate key in source selection"
    )
    if (
        not isinstance(selection, dict)
        or selection.keys() != {"version", "files"}
        or type(selection["version"]) is not int
        or selection["version"] != 1
        or not isinstance(selection["files"], list)
        or len(selection["files"]) > 100000
        or not all(isinstance(name, str) for name in selection["files"])
    ):
        raise ValueError("Invalid source selection manifest")
    names = selection["files"]
    if names != sorted(set(names)):
        raise ValueError("Source selection names must be sorted and unique")
    return names


def _check_tree(root_fd, files, generated_roots):
    leaves = {PurePosixPath(name) for name in files} | {PurePosixPath(SOURCE_FILES_NAME)}
    parents = {parent for leaf in leaves for parent in leaf.parents}
    if not isinstance(generated_roots, (tuple, list)) or not all(
        isinstance(name, str) for name in generated_roots
    ):
        raise ValueError("Generated roots must be explicit source-relative directory names")
    generated = {_safe_name(name) for name in generated_roots}
    if any(
        directory in parents
        or directory in leaves
        or any(parent in leaves or parent in generated for parent in directory.parents)
        for directory in generated
    ):
        raise ValueError("Generated roots overlap selected source or one another")
    parents.update(parent for directory in generated for parent in directory.parents)
    remaining = leaves.copy()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def walk(directory, prefix):
        with os.scandir(directory) as entries:
            for entry in entries:
                path = prefix / entry.name
                if path in leaves:
                    is_link = "link" in files.get(path.as_posix(), {})
                    if not (
                        entry.is_symlink() if is_link else entry.is_file(follow_symlinks=False)
                    ):
                        raise ValueError("Selected source entry type differs: " + str(path))
                    remaining.remove(path)
                elif path in parents or path in generated:
                    if not entry.is_dir(follow_symlinks=False):
                        raise ValueError("Expected an ordinary source directory: " + str(path))
                    child = os.open(entry.name, flags, dir_fd=directory)
                    try:
                        if path not in generated:
                            walk(child, path)
                    finally:
                        os.close(child)
                else:
                    raise ValueError("Unexpected source entry: " + str(path))

    walk(root_fd, PurePosixPath())
    if remaining:
        raise ValueError("Selected source paths differ from the manifest")


def verify_selected_source(
    root, *, commit, content_sha256, selection_sha256, maximum_bytes, generated_roots=()
):
    """Check exact selected bytes and explicitly allowed output directories in an owned guest."""
    if os.name != "posix":
        raise ValueError("Selected source verification requires a POSIX workspace")
    if (
        not isinstance(commit, str)
        or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit)
        or any(
            not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
            for value in (content_sha256, selection_sha256)
        )
        or type(maximum_bytes) is not int
        or maximum_bytes < 1
    ):
        raise ValueError(
            "Selected source verification requires exact expected hashes and a byte limit"
        )
    for name, expected in (
        ("VM_RUNNER_SOURCE_COMMIT", commit),
        ("VM_RUNNER_SOURCE_FINGERPRINT", content_sha256),
        ("VM_RUNNER_SOURCE_FILES_SHA256", selection_sha256),
    ):
        if os.environ.get(name) != expected:
            raise ValueError("Workspace source environment differs: " + name)
    root = Path(root)
    if not root.is_absolute() or not root.name:
        raise ValueError("Select an absolute guest workspace root")
    root = root.parent.resolve(strict=True) / root.name
    object_format = "sha1" if len(commit) == 40 else "sha256"
    files, size = {}, 0
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in read_source_selection(root, root_fd, selection_sha256):
            record = _read(root_fd, name, None, maximum_bytes - size, object_format)
            if record is None:
                raise ValueError("Selected source file is missing: " + name)
            files[name] = record
            size += record["bytes"]
        _check_links(files)
        if _digest(files) != content_sha256:
            raise ValueError("Selected source digest differs")
        _check_tree(root_fd, files, generated_roots)
    finally:
        os.close(root_fd)
    return {
        "commit": commit,
        "contentSha256": content_sha256,
        "selectionSHA256": selection_sha256,
        "files": len(files),
        "bytes": size,
    }
