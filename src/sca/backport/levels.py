"""The level of a lane's PR (8): ``full`` or ``stopped``. A red counted check (``ci-red``, after ``grace_hours``) or a failed solver check of the
deps lane stops a ``full`` PR (``on_red = "stop"``, the only value until RO3); a ``level_key`` change restarts at ``full`` and wins over a red
on the old head; ``on-demand`` and ``restart-after`` restart a ``stopped`` PR. Pure functions: the CI state itself is not read here."""

from __future__ import annotations

from collections.abc import Collection

from .state import Marker

FULL, STOPPED = "full", "stopped"


def start(marker: Marker | None, triggers: Collection[str], *, key_changed: bool, blocked: bool) -> tuple[str, str | None]:
    """The level a run starts a lane at and the ``cause`` of the move (None: no move): the marker's level, kept until the ``level_key`` changes;
    a new PR starts at ``full``; a ``blocked`` branch (10.2) makes no move of any cause."""
    if marker is None:
        return FULL, None
    if blocked:
        return marker.level, None
    if key_changed:
        return FULL, "key-changed"
    if marker.level == STOPPED:
        cause = next((t for t in ("on-demand", "restart-after") if t in triggers), None)
        return (FULL, cause) if cause else (STOPPED, None)
    return (STOPPED, "ci-red") if "ci-red" in triggers else (FULL, None)


def transition(lane: str, marker: Marker | None, level: str, cause: str | None, ci: str | None, parts: list[str]) -> list[dict]:
    """The ``level_transitions[]`` entry of a move (RK3): ``from``, ``to``, the ``cause``, the CI state and the parts of ``level_key`` that changed.
    A ``level_key`` change is a move also when the level stays; ``from`` is the marker's level."""
    return [{"lane": lane, "from": marker.level, "to": level, "cause": cause, "ci": ci, "key_parts": parts}] if marker and cause else []


def changed_parts(marker: Marker, parts: dict[str, str]) -> list[str]:
    """The parts of ``level_key`` that differ from the hashes the marker keeps."""
    return [p for p in parts if marker.key_parts.get(p) != parts[p]]
