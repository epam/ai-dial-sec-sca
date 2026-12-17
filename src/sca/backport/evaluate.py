"""Evaluation of a line (N.3, steps 1-9 in fixed order): the code, or ``run`` when the lanes are due.
Reads GitHub only; nothing is written."""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote

from . import candidates, ci, image, need, state, window
from .files import NPM_LOCKS, matches
from .findings import Findings, LineFindings
from .ghapi import GitHub, GitHubError
from .hygiene import LOCKS
from .locks.parse import LockError, parse
from .locks.solver import npm_major
from .policy import LinePolicy, Policy
from .registry import RegistryError

# effects: nothing to do, close the open PR, refresh the PR body only, run the lanes, or the findings
# source is unusable (the own scan is a later milestone)
NONE, CLOSE_PR, REFRESH_BODY, RUN, OWN_SCAN = "none", "close-pr", "refresh-body", "run", "own-scan"


@dataclass(frozen=True)
class Run:
    gh: GitHub
    repo: str
    policy: Policy
    findings: Findings
    dev_branch: str
    dev_sha: str
    now: datetime
    ci_stale: timedelta
    requested: tuple[str, ...] | None = None  # the ``lines`` input
    force: bool = False
    app_slug: str | None = None  # the App bot identity ``<app-slug>[bot]`` of the fixer's own commits
    base_digests: Mapping[str, Mapping[str, str]] = field(default_factory=dict)  # per line: registry digests of the FROM tags (image lane)
    pinned: Mapping[str, Mapping[str, str]] = field(default_factory=dict)  # per line: the digest pins of the FROM lines at Base (``image.pinned``)
    base_images: Callable[[str, Mapping[str, str], bool], tuple[dict[str, str], dict[str, str]]] | None = None  # (base sha, released images, own scan) -> (pins, digests), from the Base tree
    own: Mapping[str, LineFindings] = field(default_factory=dict)  # per line: the own scan, for a line the artifact lacks


@dataclass
class Result:
    line: str
    code: str | None = None  # the code of the step that ended the evaluation; None: the lanes are due
    effect: str = NONE
    codes: list[str] = field(default_factory=list)  # the code and the line codes set on the way (``ci: stale``)
    triggers: list[str] = field(default_factory=list)
    priority: str | None = None
    findings_source: str | None = None
    need: dict[str, Any] | None = None
    tier_key: str | None = None
    tier_parts: dict[str, str] | None = None  # the short hashes of the parts of ``tier_key`` (the marker keeps them)
    ci: dict[str, Any] | None = None
    pr: int | None = None
    base_sha: str | None = None  # the tip of ``release-X.Y`` the evaluation used
    error: str | None = None  # why the line is ``failed``

    def end(self, code: str, effect: str = NONE) -> Result:
        self.code, self.effect = code, effect
        self.codes.append(code)
        return self


def gate(run: Run, result: Result, immediate: bool) -> Result:
    """No findings: the own scan (a later milestone) runs only when the line would run anyway (step 7)."""
    if not (immediate or need.is_scheduled(run.policy.schedule, run.now.date())):
        return result.end("skip: not-scheduled")
    result.effect = OWN_SCAN
    return result


def evaluate_line(run: Run, line: str, in_window: bool, base_sha: str | None, line_tags: list[str]) -> Result:
    result = Result(line)
    policy, today = run.policy, run.now.date()
    pr = state.newest_pr(run.gh, run.repo, line)
    open_pr = pr if pr and pr.state == "open" else None
    result.pr = pr.number if pr else None
    # 1 window: only a line that left it closes its PR; a line the ``lines`` input leaves out is not evaluated
    if code := None if in_window else "line: outside-window":
        return result.end(code, CLOSE_PR if open_pr else NONE)
    if code := policy.line_code(line, today):
        return result.end(code, CLOSE_PR if open_pr else NONE)
    if policy.line_code(line, today, run.requested):
        return result.end("line: excluded")
    # 2 branch
    if base_sha is None:
        return result.end("line: no-branch")
    result.base_sha = base_sha
    # 3 hold, 4 marker
    if open_pr and state.HOLD in open_pr.labels:
        return result.end("line: held", REFRESH_BODY)
    if open_pr and open_pr.marker is None:
        return result.end("pr: marker-lost")
    found = run.findings.line(line)
    result.findings_source = "artifact" if found else "own-scan"
    found = found or run.own.get(line)
    # 5 a closed or merged newest PR (10.3)
    baseline: list[str] = []
    if pr and not open_pr:
        if pr.merged:  # until the release that contains it, its ids are delivered
            if pr.marker and not state.released(run.gh, run.repo, pr.merge_sha, line_tags):
                baseline = pr.marker.fixable_ids
        elif pr.marker is None:
            if not run.force:
                return result.end("pr: closed")
        elif found is None:
            return gate(run, result, run.force)
        elif not set(found.fixable()) - set(pr.marker.fixable_ids):
            return result.end("pr: closed")
    # 6 triggers
    marker = open_pr.marker if open_pr else None
    fixable = found.fixable() if found else []
    pins, digests = run.pinned.get(line, {}), run.base_digests.get(line, {})
    if run.base_images and found and (found.images or result.findings_source == "own-scan") and not (pins or digests):
        pins, digests = run.base_images(base_sha, found.images, result.findings_source == "own-scan")
    cands = candidates.find(run.gh, run.repo, base_sha, run.dev_sha) if found else None
    if found:
        result.priority = need.priority(found.records, own_scan=result.findings_source == "own-scan")
        result.need = need.need(base_sha, digests, fixable, cands.eligible, policy.hashed(line))
        result.tier_key = need.tier_key(base_sha, digests, found.fixable("lang"))
        result.tier_parts = need.tier_parts(base_sha, digests, found.fixable("lang"))
    on_branch: set[str] = set()
    ci_red = False
    if open_pr:
        branch = state.branch_commits(run.gh, run.repo, base_sha, state.BRANCH.format(line=line))
        on_branch = candidates.named([c["commit"]["message"] for c in branch])
        names = ci.required(run.gh, run.repo, f"release-{line}")
        head = ci.read(run.gh, run.repo, names, open_pr.head_sha, run.now, run.ci_stale)
        base = ci.read(run.gh, run.repo, names, base_sha, run.now, run.ci_stale)
        result.ci = {"state": head.state, "head_sha": head.sha, "base_state": base.state}
        if head.state == ci.STALE:
            result.codes.append("ci: stale")
        if base.state == ci.RED:
            result.codes.append("line: base-red")
        human = not all(state.is_own(c, run.app_slug) for c in branch)
        if human:
            result.codes.append("line: human-commit")
        ci_red = (head.state == ci.RED and base.state != ci.RED and marker.level != 4
                  and not human and result.tier_key == marker.tier_key)
    # a closing candidate needs package data (clone): by paths, any eligible one not on the branch; a cap leaves it open
    new_candidate = bool(fixable) and (cands.capped or bool(set(cands.eligible) - on_branch)) if found else False
    result.triggers = need.triggers(fixable, marker, base_sha, today, new_candidate=new_candidate, force=run.force, ci_red=ci_red, baseline=baseline,
                                 digest_stale=image.stale(pins, digests))
    # 7 schedule
    immediate = set(result.triggers) & set(need.IMMEDIATE)
    if found is None:
        return gate(run, result, bool(immediate))
    if not result.triggers:
        return result.end("skip: no-trigger")
    if not immediate and result.priority != "critical" and not need.is_scheduled(policy.schedule, today):
        return result.end("skip: not-scheduled")
    # 8 unchanged
    if not cands.capped and marker and result.need["hash"] == marker.hash and not set(result.triggers) & set(need.SKIP_BLOCKING):
        return result.end("skip: unchanged")
    # 9 the lanes decide (``pr: stale`` or ``noop`` when there is nothing to deliver)
    result.effect = RUN
    return result


def survey(gh: GitHub, repo: str) -> tuple[dict[str, str], list[str], list[str]]:
    """The release branch heads, the tags and the window of the repo (``publish`` re-derives a window exit with it)."""
    heads = {r["ref"].removeprefix("refs/heads/"): r["object"]["sha"] for r in gh.pages(f"repos/{repo}/git/matching-refs/heads/release-")}
    tags = [r["ref"].removeprefix("refs/tags/") for r in gh.pages(f"repos/{repo}/git/matching-refs/tags/")]
    return heads, tags, window.window(window.stable_lines(heads, tags))


def evaluate_one(run: Run, line: str) -> Result:
    """The evaluation of one line (a failure is ``failed``)."""
    heads, tags, in_window = survey(run.gh, run.repo)
    try:
        return evaluate_line(run, line, line in in_window, heads.get(f"release-{line}"), window.line_tags(tags, line))
    except (GitHubError, RegistryError, ValueError) as error:
        return Result(line, error=str(error)).end("failed")


def evaluate(run: Run) -> list[Result]:
    """One result per line: the window, then the lines outside it that still have an open backport PR.
    A failure of one line (``failed``) does not stop the others (N.2)."""
    heads, tags, in_window = survey(run.gh, run.repo)
    outside = sorted(set(state.open_lines(run.gh, run.repo)) - set(in_window), key=lambda l: tuple(map(int, l.split("."))), reverse=True)
    results = []
    for line in in_window + outside:
        try:
            results.append(evaluate_line(run, line, line in in_window, heads.get(f"release-{line}"), window.line_tags(tags, line)))
        except (GitHubError, RegistryError, ValueError) as error:
            results.append(Result(line, error=str(error)).end("failed"))
    return results


def toolchain(gh: GitHub, repo: str, base: str | None, entry: LinePolicy | None) -> dict[str, str]:
    """The tools a run of the line installs: the policy's ``toolchain`` (``node``, ``python``, ``java``) over what the Base tree shows, the
    ``npm`` and ``poetry`` major (as ``Locks.tool`` reads it), ``uv`` for a uv.lock and ``gradle`` for a Gradle build in the root (the JDKs and Gradle of the version resolution, RD16). The format comes from the file name, only a
    poetry.lock is read (its blob). One major per tool: of several lockfiles the first by path decides, one that needs another major
    gets the ``ToolError`` leftover of the run. A tree or a read that GitHub cannot give leaves the detected part empty: the run decides."""
    found: dict[str, str] = {}

    def read(path: str) -> str:
        try:
            return base64.b64decode(gh.get(f"repos/{repo}/contents/{quote(path)}?ref={base}")["content"]).decode("utf-8", "replace")
        except GitHubError as error:
            if error.status != 404:
                raise
            return ""

    try:
        tree = gh.get(f"repos/{repo}/git/trees/{base}?recursive=1") if base else {"tree": []}
        locks = {} if tree.get("truncated") else {e["path"]: e.get("sha") for e in tree["tree"] if e["type"] == "blob" and matches(e["path"], LOCKS)}
        roots = {e["path"] for e in tree["tree"] if e["type"] == "blob" and "/" not in e["path"]}
        if not tree.get("truncated") and "gradlew" in roots and roots & {"build.gradle", "build.gradle.kts"}:  # the daily scan's test; RD16 resolves it
            found["gradle"] = "true"
        for path in sorted(locks):
            if matches(path, NPM_LOCKS):
                major = npm_major(read, path)
            elif matches(path, ("poetry.lock",)):
                try:
                    major = parse(path, base64.b64decode(gh.get(f"repos/{repo}/git/blobs/{locks[path]}")["content"]).decode("utf-8", "replace")).tool_major
                except LockError:
                    continue  # the run leaves it as a leftover
            else:
                major = "latest"
            if major:
                found.setdefault("npm" if matches(path, NPM_LOCKS) else "poetry" if matches(path, ("poetry.lock",)) else "uv", str(major))
    except GitHubError:
        found = {}
    return {**found, **(entry.toolchain if entry else {})}
