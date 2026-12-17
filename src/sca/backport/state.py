"""The state a run reads from GitHub: the marker of the PR body (parse and validate only),
the newest PR of a line, and the commits on the backport branch."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date
from typing import Any

from .ghapi import GitHub
from .policy import LANES, LINE

BRANCH = "sca-backport/{lane}/release-{line}"
PREFIX = "sca-backport/"
HEAD = re.compile(r"sca-backport/(deps|image)/release-([0-9]+\.[0-9]+)")
HOLD = "sca-backport:hold"
LEVELS = ("full", "stopped")  # ``closing-only`` (RO3) is not produced; a marker that carries it is invalid
MARKER = re.compile(r"<!-- sca-backport: (\{.*\}) -->")
STACK_TRAILER = re.compile(r"^(?:\((?:cherry picked from commit|dependency part of commit) [0-9a-f]{40}\)|Backport-(?:Bump|Image): \S.*)$", re.MULTILINE)
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX40 = re.compile(r"[0-9a-f]{40}")
KEY_PARTS = {"deps": ("base_sha", "fixable_ids"), "image": ("base_sha", "base_digests", "fixable_ids")}  # the parts of ``level_key`` per lane
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
HELD = re.compile(r"[0-9a-f]{40}|[\w@./+-]{1,150}@[\w.+-]{1,60}>[\w.+-]{1,60}")  # a held pick (sha) or bump (its stack id)
SOURCE = re.compile(r"artifact(:[0-9]+)?|own-scan")
MARKER_LIMIT = 30000  # characters of the marker JSON
# the reason codes of an id and the codes of a line (section 11, as they are shown)
REASONS = (
    "hold: major", "hold: wrapper", "hold: min-age", "hold: new-id", "hold: new-direct-dep", "hold: build-logic", "hold: new-source", "hold: unsupported-lock",
    "hold: pm-config", "skip: lock", "skip: conflict", "revert: solver", "not-applied", "image-unfixed", "pending-release", "blocked", "no-fix", "major-only",
    "version-unparsable", "accepted", "no-direct-path", "bump: unsupported-ecosystem", "image: unsupported-build", "image: no-dockerfile",
    "image: private-registry", "image: not-predicted", "partial: still-resolved", "unpredicted: gradle-resolution", "unpredicted: lock-unparsable",
    "unpredicted: no-version", "unpredicted: rate-limit", "unpredicted: no-lock", "unpredicted: version-unparsable", "unpredicted: time-budget")
CODES = (*REASONS, "picked: full", "picked: part", "skip: already-present", "skip: empty", "ci: stale", "ci: red-grace", "ci: red-final",
         "line: base-red", "line: base-moved", "line: no-branch", "line: outside-window", "line: eol", "line: excluded", "line: human-commit", "line: held",
         "line: write-conflict", "line: unsupported-lock", "line: verify-failed", "pr: closed", "pr: marker-lost", "pr: stale", "pr: sibling-refresh-failed", "skip: no-trigger",
         "skip: not-scheduled", "skip: unchanged", "noop", "dry-run", "failed", "findings: gradle-unresolved")
LOCK_CODE = re.compile(r"line: unsupported-lock \((npm|python|java)\)")


def known_code(code: Any) -> bool:
    return isinstance(code, str) and (code in CODES or bool(LOCK_CODE.fullmatch(code)))


@dataclass(frozen=True)
class Marker:
    lane: str
    hash: str
    level_key: str
    key_parts: dict[str, str]  # the sha256 of each part of ``level_key``, so that a changed key says which part changed
    base_sha: str
    findings_source: str
    level: str
    level_since: str  # the UTC day the level was set
    codes: list[str]
    leftovers: list[dict]
    leftovers_more: int
    fixable_ids: list[str]
    held: list[dict]  # deps only: {"sha", "until"}, a pick or bump held for min-age and the day it is old enough


def strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def iso_date(value: Any) -> bool:
    try:
        return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", value)) and bool(date.fromisoformat(value))
    except (TypeError, ValueError):
        return False


def parse_marker(body: str | None) -> Marker | None:
    """The marker of the last line of a PR body; None when missing or invalid, a ``v`` below 3 included (``pr: marker-lost``)."""
    lines = (body or "").rstrip().splitlines()
    if not lines or not (found := MARKER.fullmatch(lines[-1])):
        return None
    if len(found[1]) > MARKER_LIMIT:
        return None
    try:
        m = json.loads(found[1])
    except ValueError:
        return None
    lane = m.get("lane") if isinstance(m, dict) else None
    ok = (
        lane in LANES and set(m) == {"v", *Marker.__dataclass_fields__} - ({"held"} if lane == "image" else set()) and m.get("v") == 3 and integer(m["v"])
        and isinstance(m["key_parts"], dict) and set(m["key_parts"]) == set(KEY_PARTS[lane]) and all(isinstance(v, str) and HEX64.fullmatch(v) for v in m["key_parts"].values())
        and all(isinstance(m.get(k), str) and HEX64.fullmatch(m[k]) for k in ("hash", "level_key"))
        and isinstance(m.get("base_sha"), str) and HEX40.fullmatch(m["base_sha"])
        and isinstance(m.get("findings_source"), str) and SOURCE.fullmatch(m["findings_source"])
        and m.get("level") in LEVELS and iso_date(m.get("level_since"))
        and isinstance(m.get("codes"), list) and len(m["codes"]) <= 200 and all(known_code(c) for c in m["codes"])
        and isinstance(m.get("fixable_ids"), list) and all(isinstance(i, str) and ID.fullmatch(i) for i in m["fixable_ids"])
        and isinstance(m.get("leftovers"), list) and len(m["leftovers"]) <= 20
        and all(isinstance(x, dict) and set(x) == {"id", "reason"} and isinstance(x["id"], str) and ID.fullmatch(x["id"]) and x["reason"] in REASONS for x in m["leftovers"])
        and integer(m.get("leftovers_more")) and m["leftovers_more"] >= 0
        and (lane == "image" or isinstance(m.get("held"), list) and len(m["held"]) <= 200
             and all(isinstance(x, dict) and set(x) == {"sha", "until"} and isinstance(x["sha"], str) and HELD.fullmatch(x["sha"]) and iso_date(x["until"]) for x in m["held"]))
    )
    return Marker(**{k: m.get(k, []) if k == "held" else m.get(k) for k in Marker.__dataclass_fields__}) if ok else None


@dataclass(frozen=True)
class Pr:
    number: int
    state: str  # open or closed
    merged: bool
    labels: frozenset[str]
    marker: Marker | None
    head_sha: str | None
    merge_sha: str | None = None
    url: str = ""
    body: str = ""


def pr_of(raw: dict) -> Pr:
    return Pr(raw["number"], raw["state"], bool(raw.get("merged_at")), frozenset(l["name"] for l in raw.get("labels", ())),
              parse_marker(raw.get("body")), raw["head"].get("sha"), raw.get("merge_commit_sha"),
              raw.get("html_url", ""), raw.get("body") or "")


def newest_pr(gh: GitHub, repo: str, line: str, lane: str) -> Pr | None:
    """The newest PR on the backport branch of ``lane`` of ``line``, open or closed (10.3)."""
    head = f"{repo.split('/')[0]}:{BRANCH.format(lane=lane, line=line)}"
    found = list(gh.pages(f"repos/{repo}/pulls?state=all&head={head}&per_page=100"))
    return pr_of(max(found, key=lambda raw: raw["number"])) if found else None


def open_lines(gh: GitHub, repo: str) -> list[str]:
    """The lines that have an open backport PR of either lane (a head ``sca-backport/<lane>/release-X.Y``; others are ignored)."""
    found = (HEAD.fullmatch(raw["head"]["ref"]) for raw in gh.pages(f"repos/{repo}/pulls?state=open&per_page=100"))
    return sorted({m[2] for m in found if m})


def released(gh: GitHub, repo: str, merge_sha: str | None, line_tags: list[str]) -> bool:
    """The merge commit is reachable from the newest ``X.Y.Z`` tag of the line (10.3, Merged)."""
    if not merge_sha or not line_tags:
        return False
    return gh.get(f"repos/{repo}/compare/{line_tags[-1]}...{merge_sha}?per_page=1")["status"] in ("behind", "identical")


def branch_commits(gh: GitHub, repo: str, base: str, head: str) -> list[dict]:
    """The commits of the backport branch above Base."""
    return list(gh.pages(f"repos/{repo}/compare/{base}...{head}?per_page=100", "commits"))


def is_own(commit: dict, app_slug: str | None) -> bool:
    """A backport commit: authored by the App bot ``<app-slug>[bot]`` and carrying a stack trailer (10.2).
    Any other author, another bot included, is a human commit."""
    login = (commit.get("author") or {}).get("login")
    return app_slug is not None and login == f"{app_slug}[bot]" and bool(STACK_TRAILER.search(commit["commit"]["message"]))


def trailers(message: str) -> list[str]:
    """The lines of the trailer block of a commit message: its last paragraph. The backport appends that paragraph after the dev message, so a
    trailer line the dev message itself carries (forged, or from a cherry-pick of its own) is not in it."""
    return re.split(r"\n[ \t]*\r?\n", message.strip())[-1].splitlines()


def stack_ids(message: str) -> list[str]:
    """The stack ids a commit message names in its trailers, in order (RK4)."""
    ids = []
    for line in trailers(message):
        if m := re.fullmatch(r"\((cherry picked from|dependency part of) commit ([0-9a-f]{40})\)", line):
            ids.append(f"{m[2]}:{'full' if m[1].startswith('cherry') else 'part'}")
        elif m := re.fullmatch(r"Backport-(?:Bump|Image): (\S.*)", line):
            ids.append(m[1])
    return ids
