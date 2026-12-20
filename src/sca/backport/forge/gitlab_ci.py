"""The CI record and the scan findings of a GitLab project: the pipelines of a merge request and of a commit, and the artifact of the scan job."""

from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import quote

from .. import findings
from .glapi import GitLab, GitLabError
from .port import GREEN, PENDING, RED, Ci

PASSING = ("success", "skipped")  # a pipeline that ended without a failure; failed is red; every other status (created, pending, running, canceled, manual, ...) is pending


def read(gl: GitLab, path: str, pipeline: dict | None, sha: str) -> Ci:
    """The record of a pipeline: ``red`` when a job that may not fail failed (the retried ones do not count), else ``pending`` while it has not ended, else
    ``green``. ``canceled`` and ``manual`` are ``pending``. A pipeline that failed with no failed job of its own (a failed child pipeline, a broken
    configuration) is ``red`` with an empty ``failed`` list. No pipeline (``None``) is ``pending``: nothing has reported."""
    if pipeline is None:
        return Ci(PENDING, sha)
    failed = () if pipeline["status"] == "success" else tuple({"name": n} for n in sorted(
        {j["name"] for j in gl.pages(f"{path}/pipelines/{pipeline['id']}/jobs") if j["status"] == "failed" and not j.get("allow_failure")}))
    return Ci(RED if failed or pipeline["status"] == "failed" else GREEN if pipeline["status"] in PASSING else PENDING, sha, failed)


def head_of(merge_request: dict, sha: str) -> dict | None:
    """The head pipeline of a merge request if it is the pipeline of ``sha``: one of an older head (the push is not yet answered by a new pipeline) is not;
    a merged results pipeline carries the sha of the merge ref (``refs/merge-requests/<iid>/merge`` or ``/train``) and counts."""
    head = merge_request.get("head_pipeline")
    merged = re.fullmatch(rf"refs/merge-requests/{merge_request['iid']}/(merge|train)", (head or {}).get("ref") or "")
    return head if head and (head.get("sha") == sha or merged) else None


def of_commit(gl: GitLab, path: str, sha: str) -> dict | None:
    """The latest pipeline of a commit."""
    found = gl.get(f"{path}/pipelines?sha={sha}&order_by=id&sort=desc&per_page=1")
    return found[0] if found else None


def scan(gl: GitLab, path: str, ref: str, job: str, max_age, now: datetime) -> findings.Findings:
    """The report of the job ``job`` of the newest successful pipeline of ``ref`` that has it (of the first page, newest first: one without the job does not hide
    an older good scan). No pipeline, none with the job, or no artifact is ``missing`` (the own scan); an old one is ``stale``. Any other error raises."""
    runs = gl.get(f"{path}/pipelines?ref={quote(ref, safe='')}&status=success&order_by=id&sort=desc&per_page=20")
    old = lambda run: now - datetime.fromisoformat(run["updated_at"]) > max_age  # noqa: E731
    if not runs:
        return findings.Findings(findings.MISSING)
    if old(runs[0]):
        return findings.Findings(findings.STALE, runs[0]["id"])  # the newest is old, so every other is
    for run in runs:
        if done := [j for j in gl.pages(f"{path}/pipelines/{run['id']}/jobs") if j["name"] == job and j["status"] == "success"]:
            break
    else:
        return findings.Findings(findings.MISSING, runs[0]["id"])
    if old(run):
        return findings.Findings(findings.STALE, run["id"])
    try:
        return findings.from_json(gl.raw(f"{path}/jobs/{done[0]['id']}/artifacts/report.json"), run["id"])
    except GitLabError as error:
        if error.status != 404:  # an expired artifact or a job without the file
            raise
        return findings.Findings(findings.MISSING, run["id"])
