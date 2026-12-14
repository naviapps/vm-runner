"""Validate exact archive paths and directory structure without opening an archive."""

import re
import stat
import unicodedata
from pathlib import PurePosixPath

MAXIMUM_BYTES = 64 * 1024 * 1024


def posix_parts(name):
    path = PurePosixPath(name)
    if (
        path.is_absolute()
        or not path.parts
        or ".." in path.parts
        or "\\" in name
        or "\0" in name
        or path.as_posix() != name
    ):
        raise ValueError("Artifact members require exact relative POSIX paths")
    return path.parts


def _require_unambiguous_member_name(parts, aliases, *, label):
    """Record a member and its directory prefixes under the same spelling policy."""
    for part in parts:
        folded = unicodedata.normalize("NFD", unicodedata.normalize("NFD", part).casefold())
        spelling, aliases = aliases.setdefault(folded, (part, {}))
        if spelling != part:
            raise ValueError(f"{label} has ambiguous member names")


class TarPathTree:
    """Validate streamed TAR paths using macOS spelling and directory rules."""

    def __init__(self, *, label):
        self._label = label
        self._paths = {}
        self._aliases = {}

    def add(self, name, *, directory):
        """Record the entry and return its components, treating links as non-directories."""
        parts = posix_parts(name)
        self._add_parts(parts, directory)
        return parts

    def _add_parts(self, parts, directory):
        # None marks an implied directory whose explicit entry may arrive later.
        if self._paths.get(parts) is not None:
            raise ValueError(f"{self._label} has an unsafe or duplicate member")
        _require_unambiguous_member_name(parts, self._aliases, label=self._label)
        if not directory and parts in self._paths:
            raise ValueError(f"{self._label} has a file as a parent")
        for length in range(1, len(parts)):
            if self._paths.setdefault(parts[:length], None) is False:
                raise ValueError(f"{self._label} has a file as a parent")
        self._paths[parts] = directory


def windows_zip_members(archive, limit=MAXIMUM_BYTES, *, reserved_roots=()):
    """Validate Windows ZIP entries, including implicit parents and expanded size."""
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
    if reserved_roots and any(key.partition("/")[0] in reserved_roots for key in paths):
        raise ValueError("Source archive collides with a workspace ownership record")
    return members


def tart_artifact_members(archive, *, root):
    """Validate Tart artifact entries before host extraction."""
    label = "Guest artifact archive"
    paths = TarPathTree(label=label)
    for member in archive:
        parts = posix_parts(member.name)
        directory = member.isdir()
        if not (directory or member.isfile() and not member.issparse()):
            raise ValueError(
                "Tart artifact members require ordinary non-sparse files or directories"
            )
        if parts[0] != root:
            raise ValueError(f"{label} has an unsafe or duplicate member")
        if not directory and len(parts) == 1:
            raise ValueError(f"{label} root must be a directory")
        paths._add_parts(parts, directory)
        yield member, parts
