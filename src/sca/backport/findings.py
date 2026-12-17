"""The findings source: the report.json (schema 4) artifact of the latest successful run of
the repo's scan workflow. A stale, missing or unusable artifact is only reported here
(the own scan that replaces it is a later milestone)."""

from __future__ import annotations

import io
import json
import zipfile
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import cmp_to_key

from sca.rules import compare, line_of, norm

from .ghapi import GitHub, GitHubError

SCHEMA = 4
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM")  # the severities with SLA days (the default SLA has none for LOW)
MISSING, STALE, OK = "missing", "stale", "ok"
MAX_REPORT = 64 * 1024 * 1024  # the bytes of ``report.json`` read (the cap of the lockfiles and of the registry answers)


@dataclass(frozen=True)
class Record:
    id: str
    pkg: str
    cls: str  # "lang" or "os"
    severity: str
    accepted: bool
    fixable: bool
    fixed: str = ""  # the fixed versions as the report lists them (comma separated)
    installed: tuple[str, ...] = ()  # the installed versions of the record
    upgrades: tuple[tuple[str, str | None, str | None], ...] = ()  # the engine's (installed, target, reason code) of the record
    images: tuple[str, ...] = ()  # the images the record was found in (empty: unknown, any image of the line)
    in_source: bool = True  # found in a source target (or unknown): a library id found only in images is an image-lane id


@dataclass(frozen=True)
class LineFindings:
    version: str  # the ref of the released version the records come from
    records: tuple[Record, ...]
    images: Mapping[str, str] = field(default_factory=dict)  # image -> digest of the released image

    def fixable_for(self, lane: str) -> list[str]:
        """Sorted fixable ids of a lane: deps = language ids found in source, image = OS ids and the library ids found in images only (spec 01, section 1)."""
        return sorted({r.id for r in self.records if r.fixable and in_lane(r, lane)})

    def fixable(self, cls: str | None = None) -> list[str]:
        """Sorted fixable ids (of one class, or all)."""
        return sorted({r.id for r in self.records if r.fixable and cls in (None, r.cls)})


def in_lane(record: "Record", lane: str) -> bool:
    """The lane a record belongs to: the same rule as the accounting."""
    return record.cls == "lang" and record.in_source if lane == "deps" else record.cls == "os" or not record.in_source


@dataclass(frozen=True)
class Findings:
    state: str  # ok, stale, missing
    run_id: int | None = None
    report: Mapping | None = None

    def line(self, line: str) -> LineFindings | None:
        """The records of the newest released version of ``line``; None when the artifact
        has no usable version for it (the own scan is then due)."""
        if self.state != OK:
            return None
        key = tuple(map(int, line.split(".")))
        found = [v for v in self.report["versions"] if v["kind"] == "release" and v["status"] == "ok" and line_of(v["ref"]) == key]
        newest = max(found, key=cmp_to_key(lambda a, b: compare(a["ref"], b["ref"])), default=None)
        return line_findings(self.report, newest) if newest else None


def is_fixable(vuln: Mapping) -> bool:
    """A fix exists (an ``upgrades`` target or a fixed version) and the id is not accepted."""
    if vuln.get("accepted"):
        return False
    return bool(vuln["fixed"]) or any(u["target"] for u in vuln.get("upgrades", ()))


def line_findings(report: Mapping, version: Mapping) -> LineFindings:
    ids = set(version["targets"])
    where = {t["id"]: t["image"] for t in report["targets"] if t["id"] in ids and t["kind"] == "image"}
    pictures = {t["id"] for t in report["targets"] if t["kind"] == "image"}
    records = tuple(
        Record(v["id"], v.get("pkg_key") or norm(v["pkg"]), v["class"], v["severity"], bool(v.get("accepted")), is_fixable(v), v.get("fixed") or "",
               tuple(v.get("installed") or ()), tuple((u["installed"], u["target"], u.get("reason")) for u in v.get("upgrades") or ()),
               tuple(sorted({where[t] for t in v.get("where") or () if t in where})), not v.get("where") or any(t not in pictures for t in v["where"]))
        for v in version["vulns"]
        if v["severity"] in SEVERITIES
    )
    images = {t["image"]: t["image_digest"] for t in report["targets"] if t["id"] in ids and t["kind"] == "image" and t["image_digest"]}
    return LineFindings(version["ref"], records, images)


def fetch(gh: GitHub, repo: str, workflow: str, artifact: str, branch: str, max_age: timedelta, now: datetime) -> Findings:
    """The latest successful run on ``branch`` that is not a pull request run. A repo without the workflow (404 there) is ``missing``
    (own scan); any other error raises."""
    try:
        answer = gh.get(f"repos/{repo}/actions/workflows/{workflow}/runs?status=success&branch={branch}&per_page=20")
    except GitHubError as error:
        if error.status != 404:
            raise
        return Findings(MISSING)
    runs = [r for r in answer["workflow_runs"] if not r.get("event", "").startswith("pull_request")]
    if not runs:
        return Findings(MISSING)
    run = runs[0]
    if now - datetime.fromisoformat(run["updated_at"]) > max_age:
        return Findings(STALE, run["id"])
    found = [a for a in gh.get(f"repos/{repo}/actions/runs/{run['id']}/artifacts?name={artifact}")["artifacts"] if not a["expired"]]
    if not found:
        return Findings(MISSING, run["id"])
    try:
        with zipfile.ZipFile(io.BytesIO(gh.send("GET", found[0]["archive_download_url"]).body)) as archive:
            if archive.getinfo("report.json").file_size > MAX_REPORT:
                return Findings(MISSING, run["id"])
            report = json.loads(archive.read("report.json"))
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, KeyError, ValueError, RecursionError):  # a damaged archive or report
        return Findings(MISSING, run["id"])
    return Findings(OK if readable(report) else MISSING, run["id"], report)


def typed(record: Record) -> bool:
    """The fields the later steps read as text are text (a number or a list there would fail them far from the report)."""
    return all(isinstance(x, str) for x in (record.id, record.pkg, record.cls, record.severity, record.fixed, *record.installed, *record.images))


def readable(report: object) -> bool:
    """A report of schema 4 whose released versions can all be read: a damaged or hostile one is ``missing``, never an error later."""
    try:
        if report.get("schema_version") != SCHEMA:
            return False
        for version in report["versions"]:
            if version["kind"] == "release" and version["status"] == "ok" and line_of(version["ref"]):
                compare(version["ref"], version["ref"])
                lists = all(isinstance(v.get(k) or [], list) for v in version["vulns"] for k in ("installed", "upgrades", "where"))
                if not lists or not all(typed(r) for r in line_findings(report, version).records):
                    return False
    except (KeyError, TypeError, AttributeError, ValueError, RecursionError):
        return False
    return True
