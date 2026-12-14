"""The window of a repo: its two newest stable release lines."""

from __future__ import annotations

import re
from collections.abc import Iterable

SIZE = 2
BRANCH = re.compile(r"release-([0-9]+\.[0-9]+)")
STABLE_TAG = re.compile(r"([0-9]+\.[0-9]+)\.[0-9]+")  # a suffix (``-rc.1``) makes a candidate tag, not a stable one


def stable_lines(branches: Iterable[str], tags: Iterable[str]) -> list[str]:
    """Every line ``X.Y`` named by a ``release-X.Y`` branch or an ``X.Y.Z`` tag, newest first."""
    found = {m[1] for name in branches if (m := BRANCH.fullmatch(name))}
    found |= {m[1] for name in tags if (m := STABLE_TAG.fullmatch(name))}
    return sorted(found, key=lambda line: tuple(map(int, line.split("."))), reverse=True)


def line_tags(tags: Iterable[str], line: str) -> list[str]:
    """The stable tags ``line.Z`` of ``line``, oldest first."""
    found = [t for t in tags if (m := STABLE_TAG.fullmatch(t)) and m[1] == line]
    return sorted(found, key=lambda tag: tuple(map(int, tag.split("."))))


def window(lines: list[str]) -> list[str]:
    """The newest ``SIZE`` of ``lines`` (newest first); the policy only narrows it further."""
    return lines[:SIZE]
