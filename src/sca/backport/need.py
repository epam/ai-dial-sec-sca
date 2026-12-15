"""The need hash, the tier key, the triggers and the priority (N.3)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import date
from typing import Any

from .findings import Record
from .policy import WEEKDAYS
from .state import Marker

TRIGGERS = ("fixable", "dev-commit", "digest", "hold-expired", "base-moved", "ci-red", "on-demand")
IMMEDIATE = ("ci-red", "on-demand", "base-moved")
SKIP_BLOCKING = ("ci-red", "on-demand", "hold-expired", "base-moved")  # a trigger that no equal hash overrides (step 8)


def digest(value: Any) -> str:
    """sha256 of the canonical JSON (sorted keys, no whitespace)."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def need(base_sha: str, base_digests: Mapping[str, str], fixable_ids: Sequence[str], candidates: Sequence[str], policy: Mapping) -> dict:
    parts = {"base_sha": base_sha, "base_digests": dict(base_digests), "fixable_ids": sorted(fixable_ids),
             "candidates": sorted(candidates), "policy": policy}
    return {**parts, "hash": digest(parts)}


def tier_key(base_sha: str, base_digests: Mapping[str, str], lang_ids: Sequence[str], candidates: Sequence[str]) -> str:
    return digest({"base_sha": base_sha, "base_digests": dict(base_digests), "fixable_ids": sorted(lang_ids), "candidates": sorted(candidates)})


def priority(records: Sequence[Record], own_scan: bool = False) -> str:
    """``critical`` when a fixable id is Critical (only lang-class ids count under own scan)."""
    critical = any(r.fixable and r.severity == "CRITICAL" and (r.cls == "lang" or not own_scan) for r in records)
    return "critical" if critical else "routine"


def triggers(
    fixable_ids: Sequence[str], marker: Marker | None, base_sha: str, today: date, *,
    new_candidate: bool, force: bool, ci_red: bool, baseline: Sequence[str] = (), digest_stale: bool = False,
) -> list[str]:
    """The triggers of a line, in the order of ``TRIGGERS``. ``marker`` is the open PR's (None: no PR);
    ``baseline`` are the ids a merged, not yet released PR already delivered (used when there is no open PR).
    ``digest_stale``: a digest-pinned ``FROM`` of a release image differs from the registry (``image.stale``)."""
    found = {
        "fixable": bool(set(fixable_ids) - set(marker.fixable_ids if marker else baseline)),
        "dev-commit": new_candidate,
        "digest": digest_stale,
        "hold-expired": bool(marker) and any(date.fromisoformat(h["until"]) <= today for h in marker.held),
        "base-moved": bool(marker) and marker.base_sha != base_sha,
        "ci-red": ci_red,
        "on-demand": force,
    }
    return [t for t in TRIGGERS if found.get(t)]


def is_scheduled(schedule: str, today: date) -> bool:
    return WEEKDAYS[today.weekday()] == schedule
