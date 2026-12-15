"""The accounting (9): every in-scope id is closed (deps lane), expected (image lane) or a leftover with exactly one reason of section 11,
and the closed and expected ids are linked to their picks, bumps or image commits. CVE ids come first, then the engine's other ids."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass

from .bumps import Bumps, target
from .findings import Record
from .picks import NOT_APPLIED, Pick


@dataclass(frozen=True)
class Accounting:
    closed: dict[str, tuple[str, ...]]  # deps lane: id -> the stack ids of the picks and bumps that carry it
    expected: dict[str, tuple[str, ...]]  # image lane: id -> the stack ids of its image commits
    leftovers: dict[str, str]  # id -> its one reason code


def ordered(ids) -> list[str]:
    """CVE ids first, then the other identifiers."""
    return sorted(ids, key=lambda i: (not i.startswith("CVE-"), i))


def pick_reason(pick: Pick) -> str:
    return "not-applied" if pick.code in NOT_APPLIED else "major-only" if pick.code == "hold: major" else pick.code


def account(records: Collection[Record], closed: Collection[str] = (), picks: Collection[Pick] = (), bumps: Bumps | None = None,
            expected: Mapping[str, tuple[str, ...]] | None = None, image: Mapping[str, str] | None = None, dropped: Collection[str] = (),
            blocked: Collection[str] = ()) -> Accounting:
    """``records``: the in-scope records of the line; ``closed``: the predicted closed ids; ``picks``, ``bumps``: the deps lane (their holds and
    codes explain the leftovers); ``expected``, ``image``: the image lane's expected ids and its reasons per id (``image-unfixed``,
    ``image: ...``); ``dropped``: the lanes a demotion dropped; ``blocked``: ids new since a ``blocked`` branch."""
    bumps = bumps or Bumps()
    by_id: dict[str, list[Record]] = {}
    for r in records:
        by_id.setdefault(r.id, []).append(r)
    landed = [p for p in picks if p.new_sha]
    lock_only = tuple(p.stack_id for p in landed if p.lock_only)
    explained: dict[str, str] = {}
    for p in picks:  # the first pick in stack order wins
        for i in p.held_ids + p.not_applied:
            if p.code.startswith("hold:") or p.code in NOT_APPLIED:
                explained.setdefault(i, pick_reason(p))
    out = Accounting({}, {}, {})
    for vid, recs in by_id.items():
        lang = recs[0].cls == "lang"
        if vid in closed and lang and any(r.fixable for r in recs):
            out.closed[vid] = tuple(p.stack_id for p in landed if vid in p.closes) + tuple(b.stack_id for b in bumps.bumps if b.new_sha and vid in b.ids) or lock_only
        elif expected and vid in expected and not lang:
            out.expected[vid] = tuple(expected[vid])
        elif all(r.accepted for r in recs):
            out.leftovers[vid] = "accepted"
        elif vid in blocked:
            out.leftovers[vid] = "blocked"
        elif not any(r.fixable for r in recs):
            out.leftovers[vid] = target([r for r in recs if r.cls == "lang"])[1] or "no-fix" if lang else "no-fix"
        elif ("deps" if lang else "image") in dropped:
            out.leftovers[vid] = "dropped-by-demotion"
        elif lang:
            out.leftovers[vid] = bumps.leftovers.get(vid) or explained.get(vid) or "no-direct-path"
        else:
            out.leftovers[vid] = (image or {}).get(vid, "image-unfixed")
    return out
