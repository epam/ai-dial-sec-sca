"""Evaluation of a line (N.3, steps 1-9 in fixed order): the code, or ``run`` when the lanes are due.
Reads GitHub only; nothing is written."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from . import candidates, ci, need, state, window
from .findings import Findings
from .ghapi import GitHub
from .policy import Policy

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
    base_digests: Mapping[str, str] = field(default_factory=dict)  # registry digests of the FROM tags (image lane)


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
    ci: dict[str, Any] | None = None
    pr: int | None = None

    def end(self, code: str, effect: str = NONE) -> Result:
        self.code, self.effect = code, effect
        self.codes.append(code)
        return self


def evaluate_line(run: Run, line: str, in_window: bool, base_sha: str | None) -> Result:
    result = Result(line)
    policy, today = run.policy, run.now.date()
    pr = state.newest_pr(run.gh, run.repo, line)
    open_pr = pr if pr and pr.state == "open" else None
    result.pr = pr.number if pr else None
    # 1 window
    code = None if in_window else "line: outside-window"
    code = code or policy.line_code(line, today, run.requested)
    if code:
        return result.end(code, CLOSE_PR if open_pr else NONE)
    # 2 branch
    if base_sha is None:
        return result.end("line: no-branch")
    # 3 hold, 4 marker
    if open_pr and state.HOLD in open_pr.labels:
        return result.end("line: held", REFRESH_BODY)
    if open_pr and open_pr.marker is None:
        return result.end("pr: marker-lost")
    found = run.findings.line(line)
    result.findings_source = "artifact" if found else "own-scan"
    # 5 a closed or merged newest PR (10.3)
    if pr and not open_pr:
        if not pr.merged and pr.marker is None and not run.force:
            return result.end("pr: closed")
        if not pr.merged and pr.marker is not None:
            if found is None:
                result.effect = OWN_SCAN
                return result
            if not set(found.fixable()) - set(pr.marker.fixable_ids):
                return result.end("pr: closed")
    # 6 triggers
    if found is None:
        result.effect = OWN_SCAN
        return result
    marker = open_pr.marker if open_pr else None
    fixable, lang = found.fixable(), found.fixable("lang")
    cands = candidates.find(run.gh, run.repo, base_sha, run.dev_sha)
    result.priority = need.priority(found.records)
    result.need = need.need(base_sha, run.base_digests, fixable, cands.eligible, policy.hashed(line))
    result.tier_key = need.tier_key(base_sha, run.base_digests, lang, cands.eligible)
    new_candidate, ci_red = False, False
    if open_pr:
        branch = state.branch_commits(run.gh, run.repo, base_sha, state.BRANCH.format(line=line))
        new_candidate = bool(fixable) and bool(set(cands.eligible) - candidates.named([c["commit"]["message"] for c in branch]))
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
    else:
        new_candidate = bool(fixable) and bool(cands.eligible)
    result.triggers = need.triggers(fixable, marker, base_sha, today, new_candidate=new_candidate, force=run.force, ci_red=ci_red)
    if not result.triggers:
        return result.end("skip: no-trigger")
    # 7 schedule
    immediate = set(result.triggers) & set(need.IMMEDIATE)
    if not immediate and result.priority != "critical" and not need.is_scheduled(policy.schedule, today):
        return result.end("skip: not-scheduled")
    # 8 unchanged
    if not cands.capped and marker and result.need["hash"] == marker.hash and not set(result.triggers) & set(need.SKIP_BLOCKING):
        return result.end("skip: unchanged")
    # 9 the lanes decide (``pr: stale`` or ``noop`` when there is nothing to deliver)
    result.effect = RUN
    return result


def evaluate(run: Run) -> list[Result]:
    """One result per line: the window, then the lines outside it that still have an open backport PR."""
    heads = {r["ref"].removeprefix("refs/heads/"): r["object"]["sha"] for r in run.gh.pages(f"repos/{run.repo}/git/matching-refs/heads/release-")}
    tags = [r["ref"].removeprefix("refs/tags/") for r in run.gh.pages(f"repos/{run.repo}/git/matching-refs/tags/")]
    in_window = window.window(window.stable_lines(heads, tags))
    outside = sorted(set(state.open_lines(run.gh, run.repo)) - set(in_window), key=lambda l: tuple(map(int, l.split("."))), reverse=True)
    return [evaluate_line(run, line, line in in_window, heads.get(f"release-{line}")) for line in in_window + outside]
