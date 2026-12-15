"""The tier ladder (8): 0 full, 2 deps lane only, 3 image lane only, 4 stop (``ci: red-final``). A red required check or a solver
failure goes one step down (a tier with no content is skipped); a ``tier_key`` change restarts at 0, and wins over a red on the old head;
``on-demand`` restarts tier 4 at 0. Pure functions: the CI state itself (and its polling) is not read here."""

from __future__ import annotations

from .picks import Stack

LADDER = {0: 2, 2: 3, 3: 4}  # the tier a red check or a failed solver goes to
LANES = {0: ("deps", "image"), 2: ("deps",), 3: ("image",), 4: ()}
CODES = {2: "demoted: T2", 3: "demoted: T3", 4: "ci: red-final"}


def demote(level: int, deps: bool, image: bool) -> int:
    """One step down from ``level``; a tier whose lane has no content (``deps``, ``image``: whether the lane has any) is skipped."""
    if level == 4:
        return 4
    nxt = LADDER[level]
    while nxt in (2, 3) and not (deps if nxt == 2 else image):
        nxt = LADDER[nxt]
    return nxt


def start(stored: int | None, deps: bool, image: bool, *, key_changed: bool = False, on_demand: bool = False, red: bool = False) -> int:
    """The tier a run starts its build at: the marker's tier (``stored``, None without a marker) kept until ``tier_key`` changes, then 0;
    tier 4 is kept (the red is not a trigger there) unless ``on-demand``; a red check on the head of the marker's tier demotes one step."""
    if stored is None or key_changed or (stored == 4 and on_demand):
        return 0
    return demote(stored, deps, image) if red and stored != 4 else stored


def settle(level: int, stack: Stack, deps: bool, image: bool) -> int:
    """The tier after a build at ``level`` with the deps lane: a failed solver check that left no lock-only pick to revert (``Stack.demote``)
    demotes at once (5.4 rule 3)."""
    return demote(level, deps, image) if stack.demote and "deps" in LANES[level] else level


def codes(level: int) -> tuple[str, ...]:
    return (CODES[level],) if level in CODES else ()


def dropped(level: int) -> tuple[str, ...]:
    """The lanes a tier leaves out: the ids of these lanes are leftovers ``dropped-by-demotion``."""
    return tuple(lane for lane in ("deps", "image") if lane not in LANES[level]) if level else ()
