"""The CI record (N.8, RD18): the state of the PR head and of Base with the failed checks, recorded and never acted on."""

import pytest
from worlds import BOT, NOW, REPO, TODAY, World

from sca.backport.forge import github_ci as ci
from sca.backport.forge.ghapi import GitHub

ON_DAY = f'schedule = "{TODAY}"'


def run(status="completed", conclusion="success", name="build"):
    return {"name": name, "status": status, "conclusion": conclusion}


def record(world, sha, names=("build",)):
    return ci.read(GitHub("t", world.fake), REPO, set(names), sha)


def state(world, sha, names=("build",)):
    return record(world, sha, names).state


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
    assert state(w, sha) == expected


def test_a_red_check_wins_over_a_pending_one():
    w = World()
    w.fake.check_runs["a" * 40] = [run(conclusion="failure")]
    assert state(w, "a" * 40, names=("build", "lint")) == "red"


@pytest.mark.parametrize(("status", "expected"), [("success", "green"), ("failure", "red"), ("error", "red"), ("pending", "pending")])
def test_commit_statuses_count_for_required_contexts(status, expected):
    w = World()
    sha = w.fake.add_commit("head", [w.root], date=NOW.isoformat())
    w.fake.statuses[sha] = [{"context": "ci/x", "state": status}, {"context": "ci/x", "state": "failure"}]  # newest first
    assert state(w, sha, names=("ci/x",)) == expected


def test_with_no_required_check_every_check_run_and_status_on_the_head_counts():
    w = World()
    sha = w.fake.add_commit("head", [w.root])
    assert state(w, sha, names=()) == "green"  # nothing reported at all
    w.fake.check_runs[sha] = [run(name="build"), run(name="lint", conclusion="failure")]
    assert state(w, sha, names=()) == "red" and state(w, sha, names=("build",)) == "green"
    w.fake.check_runs[sha] = [run(name="build"), run(name="lint", status="in_progress", conclusion=None)]
    assert state(w, sha, names=()) == "pending"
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


def test_a_red_head_is_recorded_and_triggers_nothing():
    w = open_pr_world([run(conclusion="failure")], [run()])
    result = w.run(ON_DAY)["1.2"]
    assert (result.triggers, result.codes) == ([], ["skip: no-trigger"])
    assert result.ci == {"state": "red", "head_sha": w.fake.refs["heads/sca-backport/deps/release-1.2"], "base_state": "green", "failed": [{"name": "build"}]}


def test_a_red_head_does_not_make_a_trigger_off_schedule_or_with_a_changed_key():
    w = open_pr_world([run(conclusion="failure")], [run()])
    off = "tue" if TODAY != "tue" else "wed"
    assert w.run(f'schedule = "{off}"')["1.2"].triggers == []
    w.dev_commit()  # a new candidate: the need changes, the red alone never did
    assert w.run(ON_DAY)["1.2"].triggers == ["dev-commit"]


def test_a_red_base_is_recorded_too():
    w = open_pr_world([run(conclusion="failure")], [run(conclusion="failure")])
    result = w.run(ON_DAY)["1.2"]
    assert result.triggers == [] and result.codes == ["skip: no-trigger"] and (result.ci["state"], result.ci["base_state"]) == ("red", "red")


def test_the_failed_checks_are_named_with_the_first_failed_step_of_a_github_actions_job():
    w = World()
    sha = w.fake.add_commit("head", [w.root])
    actions = {"slug": "github-actions"}
    w.fake.check_runs[sha] = [
        {**run(name="build", conclusion="failure"), "id": 7, "app": actions},
        {**run(name="gone", conclusion="failure"), "id": 8, "app": actions},  # the jobs API has no such job: no step, no error
        {**run(name="gate", conclusion="failure"), "id": 9, "app": {"slug": "other"}},  # not an Actions job: the API is not asked
        run(name="lint")]
    w.fake.jobs[7] = {"steps": [{"name": "Set up", "conclusion": "success"}, {"name": "Test", "conclusion": "failure"}, {"name": "Later", "conclusion": "failure"}]}
    w.fake.jobs[9] = {"steps": [{"name": "Not asked", "conclusion": "failure"}]}
    got = record(w, sha, names=("build", "gone", "gate", "lint"))
    assert got.state == "red" and got.failed == ({"name": "build", "step": "Test"}, {"name": "gate"}, {"name": "gone"})


def test_a_human_commit_is_recorded_as_a_code_and_the_trigger_list_stays_empty():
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
    assert "line: human-commit" in result.codes


def test_the_fixers_own_commits_are_not_a_human_commit_and_the_slug_is_required():
    w = open_pr_world([run(conclusion="failure")], [run()])
    assert "line: human-commit" not in w.run(ON_DAY)["1.2"].codes
    assert "line: human-commit" in w.run(ON_DAY, app_slug=None)["1.2"].codes  # no App identity: nothing is the fixer's own
