"""A change of a direct dependency between two trees, and the major rule applied to it (5.3)."""

from __future__ import annotations

from dataclasses import dataclass, field

from sca.rules import VersionError, major


def major_of(version: str) -> tuple[int, ...] | None:
    """The engine major, or None for a version that cannot be compared."""
    try:
        return major(version)
    except VersionError:
        return None


@dataclass(frozen=True)
class Change:
    pkg: str
    old: tuple[str, ...]
    new: tuple[str, ...]
    major: bool = False  # hold: major, a new major or a version that cannot be compared (note ``unparsable``)
    note: str = ""


def changed(pkg: str, old: set[str], new: set[str], note: str = "") -> Change:
    majors_old, majors_new = {major_of(v) for v in old}, {major_of(v) for v in new}
    unparsable = None in majors_old | majors_new
    return Change(pkg, tuple(sorted(old)), tuple(sorted(new)), unparsable or majors_old != majors_new, "unparsable" if unparsable else note)


@dataclass
class Diff:
    changes: list[Change] = field(default_factory=list)
    added: list[str] = field(default_factory=list)  # new direct packages
    removed: list[str] = field(default_factory=list)  # direct packages declared at Base that the commit leaves undeclared in that manifest (5.5 rule 7)

    def held(self) -> list[Change]:
        return [c for c in self.changes if c.major]
