"""The state a run reads from GitHub: the marker of the PR body (parse and validate only),
the newest PR of a line, and the commits on the backport branch."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date
from typing import Any

from .ghapi import GitHub
from .policy import LINE

BRANCH = "sca-backport/release-{line}"
PREFIX = "sca-backport/release-"
HOLD = "sca-backport:hold"
LEVELS = (0, 2, 3, 4)
MARKER = re.compile(r"<!-- sca-backport: (\{.*\}) -->")
STACK_TRAILER = re.compile(r"^(?:\((?:cherry picked from commit|dependency part of commit) [0-9a-f]{40}\)|Backport-(?:Bump|Image): \S.*)$", re.MULTILINE)
HEX64 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Marker:
    hash: str
    tier_key: str
    base_sha: str
    findings_source: str
    level: int
    codes: list[str]
    leftovers: list[dict]
    leftovers_more: int
    fixable_ids: list[str]
    held: list[dict]  # {"sha", "until"}: a pick held for min-age and the day it is old enough


def strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def iso_date(value: Any) -> bool:
    try:
        date.fromisoformat(value)
    except (TypeError, ValueError):
        return False
    return True


def parse_marker(body: str | None) -> Marker | None:
    """The marker of the last line of a PR body; None when missing or invalid (``pr: marker-lost``)."""
    lines = (body or "").rstrip().splitlines()
    if not lines or not (found := MARKER.fullmatch(lines[-1])):
        return None
    try:
        m = json.loads(found[1])
    except ValueError:
        return None
    ok = (
        isinstance(m, dict) and m.get("v") == 2
        and all(isinstance(m.get(k), str) and HEX64.fullmatch(m[k]) for k in ("hash", "tier_key"))
        and isinstance(m.get("base_sha"), str) and isinstance(m.get("findings_source"), str)
        and m.get("level") in LEVELS and integer(m.get("level"))
        and strings(m.get("codes")) and strings(m.get("fixable_ids"))
        and isinstance(m.get("leftovers"), list) and len(m["leftovers"]) <= 20
        and all(isinstance(x, dict) and isinstance(x.get("id"), str) and isinstance(x.get("reason"), str) for x in m["leftovers"])
        and integer(m.get("leftovers_more")) and m["leftovers_more"] >= 0
        and isinstance(m.get("held"), list)
        and all(isinstance(x, dict) and isinstance(x.get("sha"), str) and iso_date(x.get("until")) for x in m["held"])
    )
    return Marker(**{k: m[k] for k in Marker.__dataclass_fields__}) if ok else None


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


def newest_pr(gh: GitHub, repo: str, line: str) -> Pr | None:
    """The newest PR on the backport branch of ``line``, open or closed (10.3)."""
    head = f"{repo.split('/')[0]}:{BRANCH.format(line=line)}"
    found = list(gh.pages(f"repos/{repo}/pulls?state=all&head={head}&per_page=100"))
    return pr_of(max(found, key=lambda raw: raw["number"])) if found else None


def open_lines(gh: GitHub, repo: str) -> list[str]:
    """The lines that have an open backport PR (a head ``sca-backport/release-X.Y``; others are ignored)."""
    found = (raw["head"]["ref"].removeprefix(PREFIX) for raw in gh.pages(f"repos/{repo}/pulls?state=open&per_page=100")
             if raw["head"]["ref"].startswith(PREFIX))
    return [line for line in found if LINE.fullmatch(line)]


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


def stack_ids(message: str) -> list[str]:
    """The stack ids a commit message names in its trailers, in order (RK4)."""
    ids = []
    for line in message.splitlines():
        if m := re.fullmatch(r"\((cherry picked from|dependency part of) commit ([0-9a-f]{40})\)", line):
            ids.append(f"{m[2]}:{'full' if m[1].startswith('cherry') else 'part'}")
        elif m := re.fullmatch(r"Backport-(?:Bump|Image): (\S.*)", line):
            ids.append(m[1])
    return ids
