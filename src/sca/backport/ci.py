"""The CI record of a commit (N.8, RD18): the required checks of a branch, from rulesets and classic branch protection, read as check runs and
commit statuses. Recorded only: nothing in the backport reacts to it."""

from __future__ import annotations

from dataclasses import dataclass

from .ghapi import GitHub, GitHubError

GREEN, RED, PENDING = "green", "red", "pending"
RED_RUN = ("failure", "timed_out", "startup_failure")  # cancelled, skipped and neutral are not red
PASSING_RUN = ("success", "neutral", "skipped", "cancelled")  # anything else completed (action_required, stale) is pending
RED_STATUS = ("failure", "error")


@dataclass(frozen=True)
class Ci:
    state: str  # green, red, pending
    sha: str
    failed: tuple[dict, ...] = ()  # per failed counted check ``{"name", "step"}``; ``step`` (the first failed step of a GitHub Actions job) only when the jobs API gave it


def required(gh: GitHub, repo: str, branch: str) -> set[str]:
    """Names of the required checks of ``branch``: the union of the ruleset rules and the classic protection."""
    names = {
        check["context"]
        for rule in gh.pages(f"repos/{repo}/rules/branches/{branch}?per_page=100")
        if rule["type"] == "required_status_checks"
        for check in rule["parameters"]["required_status_checks"]
    }
    classic = (gh.get(f"repos/{repo}/branches/{branch}").get("protection") or {}).get("required_status_checks") or {}
    return names | set(classic.get("contexts", ())) | {c["context"] for c in classic.get("checks", ())}


def check(run: dict | None, status: dict | None) -> str:
    if run:
        if run["status"] != "completed":
            return PENDING
        return RED if run["conclusion"] in RED_RUN else GREEN if run["conclusion"] in PASSING_RUN else PENDING
    if status:
        return RED if status["state"] in RED_STATUS else GREEN if status["state"] == "success" else PENDING
    return PENDING  # not reported yet


def first_failed_step(gh: GitHub, repo: str, run: dict) -> str | None:
    """The name of the first failed step of a GitHub Actions job (the check run id is the job id; jobs API, ``actions: read``); None for any other
    check or when the API does not give it (a missing permission, a deleted job): the record then names the check only."""
    if (run.get("app") or {}).get("slug") != "github-actions":
        return None
    try:
        steps = gh.get(f"repos/{repo}/actions/jobs/{run['id']}").get("steps", ())
    except GitHubError:
        return None
    return next((s["name"] for s in steps if s.get("conclusion") in RED_RUN), None)


def read(gh: GitHub, repo: str, names: set[str], sha: str) -> Ci:
    """``red`` when a counted check failed, else ``pending`` when one is not finished (or not reported), else ``green``. ``names`` empty (no required
    check): every check run and status on the commit counts (spec 00, 4)."""
    runs = {r["name"]: r for r in gh.pages(f"repos/{repo}/commits/{sha}/check-runs?filter=latest&per_page=100", "check_runs")}
    statuses: dict[str, dict] = {}
    for status in gh.pages(f"repos/{repo}/commits/{sha}/statuses?per_page=100"):  # newest first
        statuses.setdefault(status["context"], status)
    states = {name: check(runs.get(name), statuses.get(name)) for name in names or {*runs, *statuses}}
    red = tuple({"name": n, **({"step": s} if n in runs and (s := first_failed_step(gh, repo, runs[n])) else {})} for n, v in sorted(states.items()) if v == RED)
    return Ci(RED if red else PENDING if PENDING in states.values() else GREEN, sha, red)
