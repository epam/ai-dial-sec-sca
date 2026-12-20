"""Dev commits that may be picked: the first-parent chain of Dev above the merge-base
with Base, read from git (commits and trees; the same chain for the evaluation and for ``backport``)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .files import is_dep

if TYPE_CHECKING:
    from .gitrepo import Git

TRAILER = re.compile(r"\((?:cherry picked from commit|dependency part of commit) ([0-9a-f]{40})\)")


@dataclass(frozen=True)
class Candidates:
    merge_base: str
    eligible: tuple[str, ...]  # sorted shas of the candidates that touch a dependency file


def chain(g: Git, merge_base: str, dev: str) -> list[tuple[str, list[str]]]:
    """The first-parent commits of Dev above ``merge_base``, oldest first, each with the paths it changes against its first parent (a rename is
    a delete and an add; a commit that changes no path, and a root commit, are left out)."""
    log = g.raw("log", "--first-parent", "--reverse", "--no-renames", "--name-only", "--diff-merges=first-parent", "-z", "--format=%x01%H %P", f"{merge_base}..{dev}").stdout.decode("utf-8", "replace")
    rows = [row.split("\0", 1) for row in log.split("\x01")[1:]]
    return [(head.split()[0], rest.removeprefix("\n").split("\0")[:-1]) for head, rest in rows if rest and len(head.split()) > 1]


def find(g: Git, base: str, dev: str) -> Candidates:
    merge_base = g("merge-base", base, dev)
    return Candidates(merge_base, tuple(sorted(sha for sha, paths in chain(g, merge_base, dev) if any(is_dep(p, g.protected) for p in paths))))


def named(messages: list[str]) -> set[str]:
    """The dev shas that commit messages name in a pick trailer."""
    return {sha for message in messages for sha in TRAILER.findall(message)}
