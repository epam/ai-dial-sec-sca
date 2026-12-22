"""``sca snyk plan``: which repos and versions the central Snyk scan covers, as ``plan.json``. The versions are the counted versions of the
latest engine report of each repo of the list (``snyk-repos.json``), each at the commit of its ``fs`` target."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sca.lib import dump_json, format_time
from sca.lib.context import UsageError

from .hosts import GITHUB, Hosts

SLOTS = ("dev", "rel", "rel-1", "rc")  # the versions a repo can be scanned at; the report calls them roles
KEYS = {"repo", "host", "ref", "job", "versions"}
REPO = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+")
HOST = re.compile(r"[A-Za-z0-9.-]+")
COMMIT = re.compile(r"[0-9a-f]{40}")
NO_VERSION = "no version to scan in the latest engine report"
NO_COMMIT = "no fs target with a commit in the latest engine report"


def display_name(repo: str) -> str:
    """The folder of a repo in the output: the last segment of its id."""
    return repo.rpartition("/")[2]


def safe_ref(ref: str) -> str:
    """A ref as a file or folder name: what is not ``[A-Za-z0-9._-]`` becomes ``-``."""
    return re.sub(r"[^A-Za-z0-9._-]", "-", ref)


def read_list(path: Path) -> list[dict[str, Any]]:
    """The entries of ``snyk-repos.json`` with the defaults applied; a bad file is a usage error."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise UsageError(f"cannot read the list {path}: {error}") from error
    if not isinstance(data, dict) or not isinstance(data.get("repos"), list):
        raise UsageError(f'{path}: expected {{"repos": [...]}}')
    entries: list[dict[str, Any]] = []
    for item in data["repos"]:
        if not isinstance(item, dict) or not isinstance(item.get("repo"), str) or not REPO.fullmatch(item["repo"]) or set(item) - KEYS:
            raise UsageError(f"{path}: bad entry {item!r}: needs repo (owner/name) and may have only {', '.join(sorted(KEYS - {'repo'}))}")
        entry = {"host": GITHUB, "ref": None, "job": "sca-scan", "versions": None} | item
        versions = entry["versions"]
        if not isinstance(entry["host"], str) or not HOST.fullmatch(entry["host"]):
            raise UsageError(f"{path}: {item['repo']}: bad host {entry['host']!r}")
        if not isinstance(entry["ref"], str | None) or not isinstance(entry["job"], str):
            raise UsageError(f"{path}: {item['repo']}: ref and job must be strings")
        if versions is not None and (not isinstance(versions, list) or not versions or not set(versions) <= set(SLOTS)):
            raise UsageError(f"{path}: {item['repo']}: versions must be a non-empty subset of {', '.join(SLOTS)}")
        if any(e["repo"] == entry["repo"] for e in entries):
            raise UsageError(f"{path}: {item['repo']} is listed twice")
        if any(display_name(e["repo"]) == display_name(entry["repo"]) for e in entries):
            raise UsageError(f"{path}: {item['repo']} has the same name as another repo (the output folder)")
        entries.append(entry)
    return entries


def version_slots(versions: Sequence[Mapping[str, Any]]) -> list[int | None]:
    """The slot (index into ``SLOTS``) of each version of a schema 4 report, None = not counted: the ``role`` the engine gives, else from
    the kind (releases: the newest two)."""
    out: list[int | None] = []
    releases = 0
    for v in versions:
        kind = v.get("kind")
        slot: int | None = {"development": 0, "candidate": 3}.get(str(kind))
        if kind == "release":
            releases += 1
            slot = releases if releases <= 2 else None
        if "role" in v:
            slot = SLOTS.index(v["role"]) if v["role"] in SLOTS else None
        out.append(slot)
    return out


def engine_packages(report: Mapping[str, Any], ref: str) -> int | None:
    """``packages_scanned`` of the engine ``fs`` target of ``ref`` (None: none)."""
    targets = [t for t in report.get("targets") or () if isinstance(t, dict)]
    return next((t["packages_scanned"] for t in targets if t.get("kind") == "fs" and t.get("ref") == ref and t.get("packages_scanned")), None)


def base_versions(report: Mapping[str, Any], wanted: Sequence[str] | None) -> list[dict[str, Any]]:
    """The versions to scan: per counted version of the engine ``report`` in the ``wanted`` slots (None: all) its ref and the ``commit_sha`` of its ``fs``
    target (a version without one is ``no_base``). A wanted slot the report does not have is noted on stderr."""
    targets = {str(t.get("id")): t for t in report.get("targets") or () if isinstance(t, dict)}
    versions = [v for v in report.get("versions") or () if isinstance(v, dict)]
    out: list[dict[str, Any]] = []
    for v, slot in zip(versions, version_slots(versions), strict=True):
        if slot is None:
            print(f"warning: version {v.get('ref')} of the report is not counted, not scanned", file=sys.stderr)
        elif wanted is None or SLOTS[slot] in wanted:
            own = [targets[i] for i in v.get("targets") or () if i in targets] or [t for t in targets.values() if t.get("ref") == v.get("ref")]
            sha = next((t["commit_sha"] for t in own if t.get("kind") == "fs" and COMMIT.fullmatch(str(t.get("commit_sha")))), None)
            out.append({"ref": str(v.get("ref")), "commit": sha, "slot": SLOTS[slot], "engine_packages": engine_packages(report, str(v.get("ref"))) if sha else None,
                        "status": "planned" if sha else "no_base", "reason": "" if sha else NO_COMMIT})
    for slot in [s for s in wanted or () if s not in {v["slot"] for v in out}]:
        print(f"warning: the report has no version {slot}, skipped", file=sys.stderr)
    return out


def plan_repo(entry: Mapping[str, Any], hosts: Hosts, daily: bool) -> dict[str, Any]:
    """The plan of one repo; a failed host read is recorded in it, never raised."""
    repo = {"repo": entry["repo"], "host": entry["host"], "status": "planned", "reason": "", "versions": []}
    try:
        report = hosts.report(entry, daily)
        repo["versions"] = base_versions(report, entry["versions"]) if report else []
        if not repo["versions"]:
            repo["status"], repo["reason"] = "no_base", NO_VERSION
    except Exception as error:  # one repo never stops the others
        repo["status"], repo["reason"] = "failed", f"{type(error).__name__}: {error}"[:200]
    return repo


def make(entries: Sequence[Mapping[str, Any]], mode: str, only: str | None, strict: bool, hosts: Hosts) -> dict[str, Any]:
    """The plan of the list ``entries``; ``only`` (comma separated ids, None or ``all``: every entry) selects, an id that is not listed is
    skipped (``strict``: a usage error)."""
    ids = None if only is None or only.strip() == "all" else [i.strip() for i in only.split(",") if i.strip()]
    listed = {e["repo"] for e in entries}
    skipped = [i for i in dict.fromkeys(ids or ()) if i not in listed]
    if skipped and strict:
        raise UsageError(f"not in the list: {', '.join(skipped)}")
    for i in skipped:
        print(f"warning: {i} is not in the list, skipped", file=sys.stderr)
    chosen = [e for e in entries if ids is None or e["repo"] in ids]
    if not chosen:
        print("no repo to scan", file=sys.stderr)
    hosts.require({e["host"] for e in chosen})
    return {"mode": mode, "created_utc": format_time(datetime.now(UTC)), "skipped": skipped, "repos": [plan_repo(e, hosts, mode == "daily") for e in chosen]}


def run(args: Any, hosts: Hosts) -> int:
    plan = make(read_list(args.repos), args.mode, args.only, args.strict, hosts)
    dump_json(args.out, plan)
    counts = {status: sum(r["status"] == status for r in plan["repos"]) for status in ("planned", "no_base", "failed")}
    print(f"plan: {len(plan['repos'])} repo(s): {counts['planned']} planned, {counts['no_base']} no_base, {counts['failed']} failed, {len(plan['skipped'])} skipped")
    return 0
