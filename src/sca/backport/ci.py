"""CI state of a commit (N.8): the required checks of a branch, from rulesets and classic
branch protection, read as check runs and commit statuses."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from .ghapi import GitHub

GREEN, RED, PENDING, STALE = "green", "red", "pending", "stale"
RED_RUN = ("failure", "timed_out", "startup_failure")  # cancelled, skipped and neutral are not red
PASSING_RUN = ("success", "neutral", "skipped", "cancelled")  # anything else completed (action_required, stale) is pending
RED_STATUS = ("failure", "error")


@dataclass(frozen=True)
class Ci:
    state: str  # green, red, pending, stale
    sha: str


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


def read(gh: GitHub, repo: str, names: set[str], sha: str, now: datetime, stale_after: timedelta) -> Ci:
    """``red`` when a required check failed, else ``pending`` (``stale`` when the head is older than
    ``stale_after``), else ``green``; no required check is ``green``."""
    if not names:
        return Ci(GREEN, sha)
    runs = {r["name"]: r for r in gh.pages(f"repos/{repo}/commits/{sha}/check-runs?filter=latest&per_page=100", "check_runs")}
    statuses: dict[str, dict] = {}
    for status in gh.pages(f"repos/{repo}/commits/{sha}/statuses?per_page=100"):  # newest first
        statuses.setdefault(status["context"], status)
    states = {check(runs.get(name), statuses.get(name)) for name in names}
    if RED in states:
        return Ci(RED, sha)
    if PENDING in states:
        pushed = datetime.fromisoformat(gh.get(f"repos/{repo}/commits/{sha}")["commit"]["committer"]["date"])
        return Ci(STALE if now - pushed > stale_after else PENDING, sha)
    return Ci(GREEN, sha)
