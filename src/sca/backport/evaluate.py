"""Evaluation of a line (N.3, steps 1-9 in fixed order): the code, or ``run`` when the lanes are due.
Reads GitHub only; nothing is written."""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote

from . import candidates, ci, image, levels, need, state, window
from .files import NPM_LOCKS, matches
from .findings import Findings, LineFindings
from .ghapi import GitHub, GitHubError
from .hygiene import LOCKS
from .locks.parse import LockError, parse
from .locks.solver import npm_major
from .policy import LANES, LinePolicy, Policy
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
    """The evaluation of one lane of a line."""
    line: str
    lane: str
    code: str | None = None  # the code of the step that ended the evaluation; None: the lane is due
    effect: str = NONE
    codes: list[str] = field(default_factory=list)  # the code and the line codes set on the way (``ci: stale``, ``ci: red-grace``)
    triggers: list[str] = field(default_factory=list)
    priority: str | None = None
    findings_source: str | None = None
    need: dict[str, Any] | None = None
    level_key: str | None = None
    key_parts: dict[str, str] | None = None  # the sha256 of each part of ``level_key`` (the marker keeps them)
    ci: dict[str, Any] | None = None
    pr: int | None = None
    base_sha: str | None = None  # the tip of ``release-X.Y`` the evaluation used
    error: str | None = None  # why the line is ``failed``

    def end(self, code: str, effect: str = NONE) -> Result:
        self.code, self.effect = code, effect
        self.codes.append(code)
        return self


def gate(run: Run, result: Result, immediate: bool) -> Result:
    """No findings: the own scan (a later milestone) runs only when the lane would run anyway (step 7)."""
    if not (immediate or need.is_scheduled(run.policy.schedule, run.now.date())):
        return result.end("skip: not-scheduled")
    result.effect = OWN_SCAN
    return result


@dataclass
class Shared:
    """What both lanes of a line read once: the findings, the release images and the dev candidates."""
    run: Run
    line: str
    base_sha: str
    found: LineFindings | None
    source: str
    pins: Mapping[str, str]
    digests: Mapping[str, str]
    _cands: candidates.Candidates | None = None

    @property
    def cands(self) -> candidates.Candidates:
        if self._cands is None:
            self._cands = candidates.find(self.run.gh, self.run.repo, self.base_sha, self.run.dev_sha)
        return self._cands


def evaluate_line(run: Run, line: str, in_window: bool, base_sha: str | None, line_tags: list[str]) -> list[Result]:
    """The two lanes of a line, deps then image (N.3). Steps 1 and 2 are the line's and end both lanes."""
    policy, today = run.policy, run.now.date()
    prs = {lane: state.newest_pr(run.gh, run.repo, line, lane) for lane in LANES}
    results = {lane: Result(line, lane, pr=pr.number if pr else None) for lane, pr in prs.items()}
    opened = {lane: pr for lane, pr in prs.items() if pr and pr.state == "open"}
    # 1 window: only a line that left it closes its PRs; a line the ``lines`` input leaves out is not evaluated
    if code := None if in_window else "line: outside-window":
        return [r.end(code, CLOSE_PR if lane in opened else NONE) for lane, r in results.items()]
    if code := policy.line_code(line, today):
        return [r.end(code, CLOSE_PR if lane in opened else NONE) for lane, r in results.items()]
    if policy.line_code(line, today, run.requested):
        return [r.end("line: excluded") for r in results.values()]
    # 2 branch
    if base_sha is None:
        return [r.end("line: no-branch") for r in results.values()]
    found = run.findings.line(line)
    source = "artifact" if found else "own-scan"
    found = found or run.own.get(line)
    pins, digests = run.pinned.get(line, {}), run.base_digests.get(line, {})
    if run.base_images and found and (found.images or source == "own-scan") and not (pins or digests):
        pins, digests = run.base_images(base_sha, found.images, source == "own-scan")
    shared = Shared(run, line, base_sha, found, source, pins, digests)
    out = []
    for lane in LANES:
        try:
            out.append(evaluate_lane(shared, lane, prs[lane], results[lane], line_tags))
        except (GitHubError, RegistryError, ValueError) as error:  # one lane failed: the other is evaluated (N.2)
            out.append(Result(line, lane, error=str(error)).end("failed"))
    return out


def evaluate_lane(sh: Shared, lane: str, pr: state.Pr | None, result: Result, line_tags: list[str]) -> Result:
    """Steps 3 to 9 of one lane, which read its PR (``pr``: the newest of its branch) and its marker."""
    run, line, base_sha, found = sh.run, sh.line, sh.base_sha, sh.found
    policy, today, demotion = run.policy, run.now.date(), run.policy.demotion[lane]
    open_pr = pr if pr and pr.state == "open" else None
    result.base_sha, result.findings_source = base_sha, sh.source
    # 3 hold, 4 marker
    if open_pr and state.HOLD in open_pr.labels:
        return result.end("line: held", REFRESH_BODY)
    if open_pr and open_pr.marker is None:
        return result.end("pr: marker-lost")
    marker = open_pr.marker if open_pr else None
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
        elif not set(found.fixable_for(lane)) - set(pr.marker.fixable_ids):
            return result.end("pr: closed")
    # 6 triggers
    fixable = found.fixable_for(lane) if found else []
    if found:
        result.priority = need.priority(found.records, lane)
        cands = sh.cands if lane == "deps" else None
        result.need = need.need(lane, base_sha, sh.digests, fixable, cands.eligible if cands else (), policy.hashed(line, lane))
        result.key_parts = need.key_parts(need.key_values(lane, base_sha, sh.digests, fixable))
        if sh.source == "own-scan" and marker:  # an own-scan id set is no evidence of a change: the ids part stays the marker's
            result.key_parts["fixable_ids"] = marker.key_parts["fixable_ids"]
        result.level_key = need.level_key(result.key_parts)
    on_branch: set[str] = set()
    ci_red, human = False, False
    if open_pr:
        name = state.BRANCH.format(lane=lane, line=line)
        branch = state.branch_commits(run.gh, run.repo, base_sha, name)
        on_branch = candidates.named([c["commit"]["message"] for c in branch])
        names = ci.counted(run.gh, run.repo, f"release-{line}", demotion.checks)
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
        if head.state == ci.RED and base.state != ci.RED and marker.level != levels.STOPPED and not human and result.level_key == marker.level_key:
            ci_red = head.red_for(run.now, timedelta(hours=demotion.grace_hours))
            if not ci_red:
                result.codes.append("ci: red-grace")
    # a closing candidate needs package data (clone): by paths, any eligible one not on the branch; a cap leaves it open
    new_candidate = bool(fixable) and (cands.capped or bool(set(cands.eligible) - on_branch)) if found and lane == "deps" else False
    result.triggers = need.triggers(lane, fixable, marker, base_sha, today, new_candidate=new_candidate, force=run.force, ci_red=ci_red,
                                    restart_after_days=demotion.restart_after_days, baseline=baseline, digest_stale=image.stale(sh.pins, sh.digests), blocked=human)
    # 7 schedule
    immediate = set(result.triggers) & set(need.IMMEDIATE)
    if found is None:
        return gate(run, result, bool(immediate))
    if not result.triggers:
        return result.end("skip: no-trigger")
    if not immediate and result.priority != "critical" and not need.is_scheduled(policy.schedule, today):
        return result.end("skip: not-scheduled")
    # 8 unchanged
    if not (lane == "deps" and cands.capped) and marker and result.need["hash"] == marker.hash and not set(result.triggers) & set(need.SKIP_BLOCKING):
        return result.end("skip: unchanged")
    # 9 the lane decides (``pr: stale`` or ``noop`` when there is nothing to deliver)
    result.effect = RUN
    return result


def survey(gh: GitHub, repo: str) -> tuple[dict[str, str], list[str], list[str]]:
    """The release branch heads, the tags and the window of the repo (``publish`` re-derives a window exit with it)."""
    heads = {r["ref"].removeprefix("refs/heads/"): r["object"]["sha"] for r in gh.pages(f"repos/{repo}/git/matching-refs/heads/release-")}
    tags = [r["ref"].removeprefix("refs/tags/") for r in gh.pages(f"repos/{repo}/git/matching-refs/tags/")]
    return heads, tags, window.window(window.stable_lines(heads, tags))


def failed(line: str, error: Exception) -> list[Result]:
    return [Result(line, lane, error=str(error)).end("failed") for lane in LANES]


def evaluate_one(run: Run, line: str) -> list[Result]:
    """The evaluation of one line (a failure is ``failed``)."""
    heads, tags, in_window = survey(run.gh, run.repo)
    try:
        return evaluate_line(run, line, line in in_window, heads.get(f"release-{line}"), window.line_tags(tags, line))
    except (GitHubError, RegistryError, ValueError) as error:
        return failed(line, error)


def evaluate(run: Run) -> list[Result]:
    """One result per line and lane: the window, then the lines outside it that still have an open backport PR.
    A failure of one line (``failed``) does not stop the others (N.2)."""
    heads, tags, in_window = survey(run.gh, run.repo)
    outside = sorted(set(state.open_lines(run.gh, run.repo)) - set(in_window), key=lambda l: tuple(map(int, l.split("."))), reverse=True)
    results: list[Result] = []
    for line in in_window + outside:
        try:
            results += evaluate_line(run, line, line in in_window, heads.get(f"release-{line}"), window.line_tags(tags, line))
        except (GitHubError, RegistryError, ValueError) as error:
            results += failed(line, error)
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
