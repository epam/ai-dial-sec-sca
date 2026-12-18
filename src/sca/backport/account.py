"""The accounting (9): every in-scope id is closed (deps lane, by resolved versions: ``resolve.closure``), expected (image lane) or a leftover with
exactly one reason of section 11 (an ``unpredicted: ...`` reason when the versions could not be resolved), and the closed and expected ids are
linked to their picks, bumps or image commits. CVE ids come first, then the engine's other ids."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field

from .bumps import Bumps, target
from .findings import Record
from .picks import NOT_APPLIED, Pick


@dataclass(frozen=True)
class Accounting:
    closed: dict[str, tuple[str, ...]]  # deps lane: id -> the stack ids of the steps credited with it
    expected: dict[str, tuple[str, ...]]  # image lane: id -> the stack ids of its image commits
    leftovers: dict[str, str]  # id -> its one reason code
    until: dict[str, str] = field(default_factory=dict)  # id -> the day a ``hold: min-age`` ends (when known)
    details: dict[str, str] = field(default_factory=dict)  # id -> why: the text of a bump, else the steps its reason names (``<sha12> <code>``, ``<package> <from> -> <to> <code>``)
    where: dict[str, list[dict]] = field(default_factory=dict)  # id -> the places that still resolve an unsafe version (``partial: still-resolved``)
    credit: dict[str, str] = field(default_factory=dict)  # deps lane: id -> how it is credited: ``versions``, ``coordinate`` (the steps that change its package) or ``stack`` (the whole deps stack)


def ordered(ids) -> list[str]:
    """CVE ids first, then the other identifiers."""
    return sorted(ids, key=lambda i: (not i.startswith("CVE-"), i))


def pick_reason(pick: Pick) -> str:
    return "not-applied" if pick.code in NOT_APPLIED else "major-only" if pick.code == "hold: major" else pick.code


def account(lane: str, records: Collection[Record], closed: Collection[str] = (), picks: Collection[Pick] = (), bumps: Bumps | None = None,
            expected: Mapping[str, tuple[str, ...]] | None = None, image: Mapping[str, str] | None = None, blocked: Collection[str] = (),
            details: Mapping[str, str] | None = None, unpredicted: Mapping[str, str] | None = None, remaining: Mapping[str, list[dict]] | None = None,
            credited: Mapping[str, tuple[str, ...]] | None = None) -> Accounting:
    """The accounting of one lane (9). ``records``: the in-scope records of the line; the deps lane answers for the language ids found in a manifest, the image lane for the
    OS ids and the library ids found in images only. ``closed``: the ids closed by resolved versions;
    ``unpredicted``: id -> its ``unpredicted: ...`` reason, for the deps ids whose versions could not be resolved (instead of a reason guessed from the
    picks); ``remaining``: id -> where an unsafe version is still resolved, for the open deps ids; ``picks``, ``bumps``: the deps lane (their holds and
    codes explain the leftovers); ``expected``, ``image``: the image lane's expected ids and its reasons per id (``image-unfixed``, ``image: ...``);
    ``blocked``: ids new since a ``blocked`` branch; ``credited``: id -> the steps after whose commit the resolved versions are safe (``resolve.credit``), the first
    credit of a closed id; without it the steps that change its package, else the whole deps stack."""
    bumps = bumps or Bumps()
    by_id: dict[str, list[Record]] = {}
    for r in records:
        by_id.setdefault(r.id, []).append(r)
    landed = [p for p in picks if p.new_sha]
    every = tuple(p.stack_id for p in landed) + tuple(b.stack_id for b in bumps.bumps if b.new_sha)  # the deps commits of the stack
    explained: dict[str, Pick] = {}
    for p in picks:  # the first pick in stack order wins
        for i in p.held_ids + p.not_applied:
            if p.code.startswith("hold:") or p.code in NOT_APPLIED:
                explained.setdefault(i, p)
    touched = {i for p in landed for i in p.closes} | {i for b in bumps.bumps if b.new_sha for i in b.ids}  # the ids of a package a landed commit changed
    attempted = {i: b for b in bumps.bumps for i in b.ids}  # the ids of a package a bump was tried for
    out = Accounting({}, {}, {})
    for vid, recs in by_id.items():
        lang = any(r.cls == "lang" for r in recs)  # an id with both classes is a language id
        recs = [r for r in recs if (r.cls == "lang") == lang]
        if (lane == "image") != (not lang or not any(r.in_source for r in recs)):  # the image lane answers for the OS ids and the library ids found in images only
            continue
        lang = lang and lane == "deps"  # an image lane id takes the image branches below
        if vid in closed and lang and any(r.fixable for r in recs):
            linked = tuple(p.stack_id for p in landed if vid in p.closes) + tuple(b.stack_id for b in bumps.bumps if b.new_sha and vid in b.ids)
            out.closed[vid], out.credit[vid] = ((credited[vid], "versions") if vid in (credited or {}) else (linked, "coordinate") if linked else (every, "stack"))
        elif expected and vid in expected and any(r.fixable for r in recs):
            out.expected[vid] = tuple(expected[vid])
        elif all(r.accepted for r in recs):
            out.leftovers[vid] = "accepted"
        elif vid in blocked:
            out.leftovers[vid] = "blocked"
        elif not any(r.fixable for r in recs):
            out.leftovers[vid] = target([r for r in recs if r.cls == "lang"])[1] or "no-fix" if lang else "no-fix"
        elif lang:
            held = explained.get(vid)
            if vid in attempted or held is None:  # a bump was tried: its result is the last word; else the held pick's code with its day
                out.leftovers[vid] = bumps.leftovers.get(vid) or (pick_reason(held) if held else "no-direct-path")
                if vid in bumps.details:
                    out.details[vid] = bumps.details[vid]
                if vid in attempted and attempted[vid].until:
                    out.until[vid] = attempted[vid].until
            else:
                out.leftovers[vid] = pick_reason(held)
                if held.until:
                    out.until[vid] = held.until
            if vid in (unpredicted or {}) and (out.leftovers[vid] == "no-direct-path" or vid in touched):
                out.leftovers[vid] = unpredicted[vid]  # only the default guess and a package the stack changed give way: a hold or a skip stays the reason
                out.details.pop(vid, None)
                out.until.pop(vid, None)
            elif vid in (remaining or {}) and vid in touched and out.leftovers[vid] == "no-direct-path":
                out.leftovers[vid], out.where[vid] = "partial: still-resolved", remaining[vid]  # the package moved, another path still resolves an unsafe version
            reason = out.leftovers[vid]
            if vid not in out.details and (reason in ("no-direct-path", "major-only", "not-applied") or reason.startswith(("hold:", "skip:", "revert:"))):
                steps = [f"{p.sha[:12]} {p.code}" for p in picks if (vid in p.held_ids or vid in p.not_applied) and (p.code.startswith("hold:") or p.code in NOT_APPLIED)]
                if vid in attempted and attempted[vid].code:
                    steps.append(f"{attempted[vid].pkg} {attempted[vid].old} -> {attempted[vid].new} {attempted[vid].code}")
                if steps:  # a step named by the reason; a text of the bump (parent range, ...) is kept as it is
                    out.details[vid] = "; ".join(steps)
        else:
            out.leftovers[vid] = (image or {}).get(vid, "image-unfixed")
            if vid in (details or {}):
                out.details[vid] = details[vid]
    return out
