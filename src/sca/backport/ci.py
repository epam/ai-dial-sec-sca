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
    red_at: datetime | None = None  # red: the newest completion time of the red counted checks (``completed_at`` of a check run, ``updated_at`` of a status)

    def red_for(self, now: datetime, grace: timedelta) -> bool:
        """The red has stood for at least ``grace`` (normative 8); no grace needs no time, a grace needs the completion time GitHub reports."""
        return self.state == RED and (not grace or self.red_at is not None and now - self.red_at >= grace)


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


def counted(gh: GitHub, repo: str, branch: str, checks: str | tuple[str, ...]) -> set[str]:
    """The names that count (RK2 ``checks``): the required checks of ``branch``, or the listed names."""
    return required(gh, repo, branch) if checks == "required" else set(checks)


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
    ``stale_after``), else ``green``. ``names`` empty (no required check, none listed): every check run and status on the head counts (spec 00, 4)."""
    runs = {r["name"]: r for r in gh.pages(f"repos/{repo}/commits/{sha}/check-runs?filter=latest&per_page=100", "check_runs")}
    statuses: dict[str, dict] = {}
    for status in gh.pages(f"repos/{repo}/commits/{sha}/statuses?per_page=100"):  # newest first
        statuses.setdefault(status["context"], status)
    states = {name: check(runs.get(name), statuses.get(name)) for name in names or {*runs, *statuses}}
    if RED in states.values():
        stamps = [(runs[n].get("completed_at") if n in runs else statuses[n].get("updated_at")) for n, v in states.items() if v == RED]
        return Ci(RED, sha, max((datetime.fromisoformat(t.replace("Z", "+00:00")) for t in stamps if t), default=None))
    if PENDING in states.values():
        pushed = datetime.fromisoformat(gh.get(f"repos/{repo}/commits/{sha}")["commit"]["committer"]["date"])
        return Ci(STALE if now - pushed > stale_after else PENDING, sha)
    return Ci(GREEN, sha)
