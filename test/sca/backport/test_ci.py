"""CI state (N.8) and the CI-driven triggers of the evaluation."""

from datetime import timedelta

import pytest
from worlds import BOT, NOW, REPO, TODAY, World

from sca.backport import ci
from sca.backport.evaluate import RUN
from sca.backport.ghapi import GitHub

ON_DAY = f'schedule = "{TODAY}"'


def run(status="completed", conclusion="success", name="build"):
    return {"name": name, "status": status, "conclusion": conclusion}


def state(world, sha, names=("build",), hours=1):
    return ci.read(GitHub("t", world.fake), REPO, set(names), sha, NOW, timedelta(hours=hours)).state


@pytest.mark.parametrize(("runs", "expected"), [
    ([run()], "green"),
    ([run(conclusion="failure")], "red"),
    ([run(conclusion="timed_out")], "red"),
    ([run(conclusion="cancelled")], "green"),
    ([run(conclusion="skipped")], "green"),
    ([run(conclusion="neutral")], "green"),
    ([run(conclusion="action_required")], "pending"),
    ([run(status="in_progress", conclusion=None)], "pending"),
    ([], "pending"),  # not reported yet
])
def test_check_run_states(runs, expected):
    w = World()
    sha = w.fake.add_commit("head", [w.root], date=NOW.isoformat())
    w.fake.check_runs[sha] = runs
    assert state(w, sha, hours=48) == expected


def test_a_red_check_wins_over_a_pending_one():
    w = World()
    w.fake.check_runs["a" * 40] = [run(conclusion="failure")]
    assert state(w, "a" * 40, names=("build", "lint")) == "red"


@pytest.mark.parametrize(("status", "expected"), [("success", "green"), ("failure", "red"), ("error", "red"), ("pending", "pending")])
def test_commit_statuses_count_for_required_contexts(status, expected):
    w = World()
    sha = w.fake.add_commit("head", [w.root], date=NOW.isoformat())
    w.fake.statuses[sha] = [{"context": "ci/x", "state": status}, {"context": "ci/x", "state": "failure"}]  # newest first
    assert state(w, sha, names=("ci/x",), hours=48) == expected


def test_pending_longer_than_the_limit_is_stale():
    w = World()
    old = w.fake.add_commit("old", [w.root], date=(NOW - timedelta(hours=30)).isoformat())
    assert state(w, old, hours=24) == "stale" and state(w, old, hours=48) == "pending"


def test_with_no_required_check_every_check_run_and_status_on_the_head_counts():
    w = World()
    sha = w.fake.add_commit("head", [w.root])
    assert state(w, sha, names=()) == "green"  # nothing reported at all
    w.fake.check_runs[sha] = [run(name="build"), run(name="lint", conclusion="failure")]
    assert state(w, sha, names=()) == "red" and state(w, sha, names=("build",)) == "green"
    w.fake.check_runs[sha] = [run(name="build"), run(name="lint", status="in_progress", conclusion=None)]
    assert state(w, sha, names=(), hours=10**6) == "pending"
    w.fake.check_runs[sha] = [run(name="build"), run(name="lint")]
    assert state(w, sha, names=()) == "green"


def test_required_checks_are_the_union_of_rulesets_and_classic_protection():
    w = World()
    w.fake.branch_rules["release-1.2"] = [
        {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "build"}]}},
        {"type": "pull_request", "parameters": {}}]
    w.fake.protection["release-1.2"] = ["lint"]
    assert ci.required(GitHub("t", w.fake), REPO, "release-1.2") == {"build", "lint"}


def open_pr_world(head_runs, base_runs=(), **marker):
    w = World()
    w.fake.protection["release-1.2"] = ["build"]
    head = w.branch("1.2")
    w.fake.check_runs[head] = head_runs
    w.fake.check_runs[w.base["1.2"]] = list(base_runs)
    w.pr("1.2", body=w.marker("1.2", **marker))
    return w


def test_a_red_head_triggers_ci_red_even_off_schedule():
    w = open_pr_world([run(conclusion="failure")], [run()])
    result = w.run('schedule = "' + ("tue" if TODAY != "tue" else "wed") + '"')["1.2"]
    assert (result.effect, result.triggers, result.ci["state"], result.ci["base_state"]) == (RUN, ["ci-red"], "red", "green")


@pytest.mark.parametrize(("marker", "why"), [
    ({"level": 4}, "tier 4"),
    ({"tier_key": "e" * 64}, "the tier_key changed: the change wins over the red"),
])
def test_ci_red_is_ignored(marker, why):
    w = open_pr_world([run(conclusion="failure")], [run()], **marker)
    assert "ci-red" not in w.run(ON_DAY)["1.2"].triggers, why


def test_a_red_base_is_not_a_ci_red_trigger():
    w = open_pr_world([run(conclusion="failure")], [run(conclusion="failure")])
    result = w.run(ON_DAY)["1.2"]
    assert result.triggers == [] and result.codes == ["line: base-red", "skip: no-trigger"]


def test_a_human_commit_blocks_ci_red():
    w = open_pr_world([run(conclusion="failure")], [run()])
    human = w.fake.add_commit("fix by hand", [w.fake.refs["heads/sca-backport/deps/release-1.2"]], author="alice")
    w.fake.refs["heads/sca-backport/deps/release-1.2"] = human
    result = w.run(ON_DAY)["1.2"]
    assert result.triggers == [] and result.codes == ["line: human-commit", "skip: no-trigger"]


@pytest.mark.parametrize(("author", "message"), [
    (BOT, "update branch"),  # the App without a stack trailer
    ("dependabot[bot]", "bump x\n\n(cherry picked from commit " + "a" * 40 + ")"),  # another bot, even with a trailer
    ("other-app[bot]", "Backport-Bump: x@1>2"),
])
def test_only_the_apps_own_commits_with_a_trailer_are_the_fixers(author, message):
    w = open_pr_world([run(conclusion="failure")], [run()])
    other = w.fake.add_commit(message, [w.fake.refs["heads/sca-backport/deps/release-1.2"]], author=author)
    w.fake.refs["heads/sca-backport/deps/release-1.2"] = other
    result = w.run(ON_DAY)["1.2"]
    assert result.triggers == [] and "line: human-commit" in result.codes


def test_the_fixers_own_commits_are_not_a_human_commit_and_the_slug_is_required():
    w = open_pr_world([run(conclusion="failure")], [run()])
    result = w.run(ON_DAY)["1.2"]
    assert result.triggers == ["ci-red"] and "line: human-commit" not in result.codes
    assert w.run(ON_DAY, app_slug=None)["1.2"].triggers == []  # no App identity: nothing is the fixer's own


def test_pending_too_long_adds_ci_stale_without_a_trigger():
    w = open_pr_world([run(status="in_progress", conclusion=None)], [run()])
    result = w.run(ON_DAY, ci_stale=timedelta(minutes=30))["1.2"]
    assert result.codes == ["ci: stale", "skip: no-trigger"] and result.ci["state"] == "stale"
