"""The need hash, the level key, the triggers and the priority of a lane (N.3)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import date
from typing import Any

from .findings import Record, in_lane
from .policy import WEEKDAYS
from .state import KEY_PARTS, Marker

TRIGGERS = {"deps": ("fixable", "dev-commit", "hold-expired", "base-moved", "ci-red", "restart-after", "on-demand"),
            "image": ("fixable", "digest", "base-moved", "ci-red", "restart-after", "on-demand")}
IMMEDIATE = ("ci-red", "on-demand", "base-moved")
SKIP_BLOCKING = ("ci-red", "on-demand", "hold-expired", "base-moved", "restart-after")  # a trigger that no equal hash overrides (step 8)


def digest(value: Any) -> str:
    """sha256 of the canonical JSON (sorted keys, no whitespace)."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def need(lane: str, base_sha: str, base_digests: Mapping[str, str], fixable_ids: Sequence[str], candidates: Sequence[str], policy: Mapping) -> dict:
    """The need of a lane (RK3): deps ``{base_sha, fixable_ids, candidates, policy}``, image ``{base_sha, base_digests, fixable_ids, policy}``, with its hash."""
    parts = {"base_sha": base_sha, "fixable_ids": sorted(fixable_ids), "policy": policy}
    parts |= {"candidates": sorted(candidates)} if lane == "deps" else {"base_digests": dict(base_digests)}
    return {**parts, "hash": digest(parts)}


def key_values(lane: str, base_sha: str, base_digests: Mapping[str, str], fixable_ids: Sequence[str]) -> dict[str, Any]:
    """The parts of ``level_key``: the need without ``candidates`` and ``policy`` (spec 01, section 3): a new dev commit alone does not restart a level."""
    values = {"base_sha": base_sha, "base_digests": dict(base_digests), "fixable_ids": sorted(fixable_ids)}
    return {k: values[k] for k in KEY_PARTS[lane]}


def key_parts(values: Mapping[str, Any]) -> dict[str, str]:
    """The sha256 of each part (the marker keeps them, so that a changed key says which part changed)."""
    return {k: digest(v) for k, v in values.items()}


def level_key(parts: Mapping[str, str]) -> str:
    """The digest of the hashes of the parts, so that the marker's ``level_key`` is always the digest of its own ``key_parts``."""
    return digest(parts)


def priority(records: Sequence[Record], lane: str) -> str:
    """``critical`` when a fixable id of the lane's class is Critical (the own scan knows lang-class ids only, so the image lane is then ``routine``)."""
    critical = any(r.fixable and r.severity == "CRITICAL" and in_lane(r, lane) for r in records)
    return "critical" if critical else "routine"


def triggers(
    lane: str, fixable_ids: Sequence[str], marker: Marker | None, base_sha: str, today: date, *,
    new_candidate: bool, force: bool, ci_red: bool, restart_after_days: int | None, baseline: Sequence[str] = (), digest_stale: bool = False,
    blocked: bool = False,
) -> list[str]:
    """The triggers of a lane, in the order of ``TRIGGERS``. ``marker`` is the open PR's (None: no PR);
    ``baseline`` are the ids a merged, not yet released PR already delivered (used when there is no open PR).
    ``blocked``: the branch has a commit of another author, no move of any kind is reported for it. ``new_candidate`` (deps) and ``digest_stale`` (image: a digest-pinned ``FROM`` of a release image differs from the registry, ``image.stale``)."""
    found = {
        "fixable": bool(set(fixable_ids) - set(marker.fixable_ids if marker else baseline)),
        "dev-commit": lane == "deps" and new_candidate,
        "digest": lane == "image" and digest_stale,
        "hold-expired": bool(marker) and any(date.fromisoformat(h["until"]) <= today for h in marker.held),
        "base-moved": bool(marker) and not blocked and marker.base_sha != base_sha,
        "ci-red": ci_red,
        "restart-after": bool(marker) and not blocked and marker.level == "stopped" and restart_after_days is not None
                         and (today - date.fromisoformat(marker.level_since)).days >= restart_after_days,
        "on-demand": force,
    }
    return [t for t in TRIGGERS[lane] if found.get(t)]


def is_scheduled(schedule: str, today: date) -> bool:
    return WEEKDAYS[today.weekday()] == schedule
