"""Reconcile the computed stack with the branch and the PR (10.2, 10.3): what ``publish`` has to write, as ``branch.action`` and ``pr.action``."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .state import Pr, is_own, stack_ids

STALE, NOOP = "pr: stale", "noop"


@dataclass(frozen=True)
class Plan:
    branch: str  # created, updated, rebuilt, noop, blocked
    pr: str  # created, updated, closed, none
    code: str | None = None  # ``pr: stale`` (an open PR, nothing new to deliver) or ``noop`` (no PR)


def stack_of(messages: Iterable[str]) -> list[str]:
    """The stack ids the commit messages (oldest first) name in their trailers; an id that two ``FROM`` lines share counts once."""
    ids: list[str] = []
    for i in (i for message in messages for i in stack_ids(message)):
        if i not in ids:
            ids.append(i)
    return ids


def on_branch(commits: Sequence[dict]) -> list[str]:
    """The stack ids of the branch commits above Base."""
    return stack_of(c["commit"]["message"] for c in commits)


def decide(stack: Sequence[str], pr: Pr | None, tip: str | None, commits: Sequence[dict], base_sha: str, app_slug: str | None) -> Plan:
    """``stack``: the computed stack ids; ``pr``: the newest PR of the line (open, closed or merged); ``tip``: the backport branch head (None:
    absent); ``commits``: the commits above Base on it. A closed or merged PR has a disposable branch: authors are ignored and a new PR is
    due (the evaluation already decided that a trigger fired)."""
    if not stack:
        return Plan("noop", "none", STALE if pr and pr.state == "open" else NOOP)
    if pr is None and any(not is_own(c, app_slug) for c in commits):  # a branch nobody's PR owns, with a commit of another author
        return Plan("blocked", "none")
    if not (pr and pr.state == "open"):
        return Plan("created" if tip is None else "rebuilt", "created")
    if any(not is_own(c, app_slug) for c in commits):
        return Plan("blocked", "updated")
    have = on_branch(commits)
    moved = (pr.marker is not None and pr.marker.base_sha != base_sha) or bool(commits and commits[0]["parents"][0]["sha"] != base_sha)
    if tip is None or moved:
        return Plan("created" if tip is None else "rebuilt", "updated")
    return Plan("noop" if have == list(stack) else "updated" if list(stack[: len(have)]) == have else "rebuilt", "updated")
