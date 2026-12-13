"""Validate exact archive paths and directory structure without opening an archive."""

import unicodedata
from pathlib import PurePosixPath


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
