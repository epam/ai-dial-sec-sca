"""The pick loop with lockfiles (5.4): regeneration, the retry, the solver check and its revert loop, ``new-source``, unsupported lines."""

import json

import pytest
from fakes import FakeRegistry
from test_locks_solver import Runner
from test_picks import ANY, Line
from worlds import NOW

from sca.backport import picks
from sca.backport.findings import Record
from sca.backport.gitrepo import Git
from sca.backport.gradle import Poms
from sca.backport.locks.solver import Locks
from sca.backport.policy import DEFAULT_REGISTRIES

LOCK = "package-lock.json"
OTHERS = [Record(f"CVE-{n}", n, "lang", "HIGH", False, True, "0") for n in ("a", "b", "c", "d", "e", "p0", "p1", "p2")]  # every change of these packages closes an id
RECORDS = [Record("CVE-1", "lodash", "lang", "HIGH", False, True, "1.2.0"), Record("CVE-2", "lodash", "lang", "HIGH", False, True, "1.1.0"), *OTHERS]


def manifest(version="1.0.0", **extra):
    return json.dumps({"name": "app", "engines": {"npm": "10.x"}, "dependencies": {"lodash": f"^{version}", **extra}}, indent=2) + "\n"


def npm_lock(version="1.0.0", host="registry.npmjs.org", note="", **others):
    packages = {"": {"name": "app"}, "node_modules/lodash": {"version": version, "resolved": f"https://{host}/lodash-{version}.tgz", "integrity": f"sha512-{version}"}}
    packages.update({f"node_modules/{n}": {"version": v, "resolved": f"https://registry.npmjs.org/{n}-{v}.tgz", "integrity": f"sha512-{n}"} for n, v in others.items()})
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages, "note": note}, indent=2) + "\n"


@pytest.fixture
def line(git_repo):
    return Line(git_repo, {"package.json": manifest(), LOCK: npm_lock(), "src/a.js": "a\n"})


def run(line, runner, records=(*ANY, *OTHERS), **kw):
    return picks.run(Git(line.repo.path, protected=()), "release", "main", Poms(FakeRegistry(NOW)), list(records), locks=Locks(runner, env={}), **kw)


def lf(text):
    return text.replace("\r\n", "\n")


def runner(regen=None, ci=None):
    """npm 10; the regeneration writes ``regenerated`` into the lock's note; the ci dry run fails when ``ci(lock text)``."""
    def regenerate(cwd):
        if regen and regen(cwd):
            return 1
        data = json.loads((cwd / LOCK).read_text("utf-8"))
        data["note"] = "regenerated"
        (cwd / LOCK).write_text(json.dumps(data), "utf-8")

    def dry(cwd):
        return 1 if ci and ci((cwd / LOCK).read_text("utf-8")) else 0
    return Runner({"npm": "10.9.2"}, {"npm install": regenerate, "npm ci": dry})


def test_a_lock_conflict_keeps_the_base_side_and_regenerates_the_lock_into_the_pick(line):
    line.base("base lock", {LOCK: npm_lock("1.0.5")})
    dev = line.dev("bump lodash", {"package.json": manifest("1.1.0"), LOCK: npm_lock("1.1.0")})
    r = runner()
    stack = run(line, r)
    pick = stack.picks[0]
    assert (pick.code, pick.locks, pick.sha) == ("picked: full", [LOCK], dev)
    assert r.commands()[0] == "npm install --package-lock-only --ignore-scripts --no-audit --no-fund"
    assert r.calls[0][1] == line.repo.path
    g = Git(line.repo.path, protected=())
    assert json.loads(g.show(pick.new_sha, LOCK))["note"] == "regenerated" and lf(g.show(pick.new_sha, "package.json")) == manifest("1.1.0")
    assert g("status", "--porcelain") == ""
    assert [i["path"] for i in stack.lockfiles] == [LOCK] and stack.lockfiles[0]["entries_without_integrity"] == 0


def test_a_failed_regeneration_is_skip_lock_with_the_ids_not_applied_and_is_not_retried(line):
    line.base("base lock", {LOCK: npm_lock("1.0.5")})
    line.dev("bump lodash", {"package.json": manifest("1.2.0"), LOCK: npm_lock("1.2.0")})
    r = runner(regen=lambda cwd: cwd == line.repo.path)
    stack = run(line, r, RECORDS)
    pick = stack.picks[0]
    assert (pick.code, pick.detail[0], pick.new_sha, pick.not_applied) == ("skip: lock", LOCK, None, ["CVE-1", "CVE-2"])
    assert "npm install --package-lock-only" in pick.detail[1]  # the reason of the regeneration is kept
    assert len(r.commands()) == 1  # no retry of a regeneration: the only retry of a pick is the prerequisite one (5.2 rule 6)
    assert Git(line.repo.path, protected=())("rev-parse", "HEAD") == stack.base and stack.unsolved == {}


def test_a_failed_prerequisite_retry_on_the_skip_lock_path_restores_the_tree_the_lock_and_the_index(git_repo):
    line = Line(git_repo, {"package.json": manifest(m="1.0.0", q="1.0.0"), LOCK: npm_lock(q="1")})
    line.base("base lock", {LOCK: npm_lock("1.0.5", q="1")})
    line.dev("bump q", {"package.json": manifest(m="1.0.0", q="1.0.1"), LOCK: npm_lock(q="2")})  # closes nothing, shares the files of the closing pick
    line.dev("bump lodash", {"package.json": manifest("1.2.0", m="1.0.0", q="1.0.1"), LOCK: npm_lock("1.2.0", q="2")})
    r = runner(regen=lambda cwd: '"^1.2.0"' in (cwd / "package.json").read_text("utf-8"))  # the regeneration fails for the closing pick only
    stack = run(line, r, RECORDS)
    g = Git(line.repo.path, protected=())
    assert [p.code for p in stack.picks] == ["skip: no-closure", "skip: lock"] and stack.picks[1].not_applied == ["CVE-1", "CVE-2"]
    assert len(r.commands()) >= 2  # the closing pick and the prerequisite regenerated the lock before the stack was restored
    assert g("rev-parse", "HEAD") == stack.base and g("status", "--porcelain") == "" and g("diff", "--cached", "--name-only") == ""
    assert lf(g.show("HEAD", LOCK)) == npm_lock("1.0.5", q="1") and lf((line.repo.path / LOCK).read_text("utf-8")) == npm_lock("1.0.5", q="1")


def test_a_final_build_that_fails_under_the_lock_regeneration_restores_everything(git_repo):
    line = Line(git_repo, {"package.json": manifest(m="1.0.0", q="1.0.0"), LOCK: npm_lock(q="1")})
    line.base("base lock", {LOCK: npm_lock("1.0.5", q="1")})
    line.dev("bump q", {"package.json": manifest(m="1.0.0", q="1.0.1"), LOCK: npm_lock(q="2")})
    line.dev("bump lodash", {"package.json": manifest("1.2.0", m="1.0.0", q="1.0.1"), LOCK: npm_lock("1.2.0", q="2")})
    calls = []

    def regen(cwd):  # the regeneration of the closing pick fails on Base and again in the final build; the trial builds run none
        if cwd == line.repo.path:
            calls.append(cwd)
            return True
    r = runner(regen=regen)
    stack = run(line, r, RECORDS)
    g = Git(line.repo.path, protected=())
    assert len(calls) == 2 and [p.code for p in stack.picks] == ["skip: no-closure", "skip: lock"] and stack.picks[1].retry_trials == 1
    assert all(p.new_sha is None and p.locks == [] for p in stack.picks) and stack.picks[1].not_applied == ["CVE-1", "CVE-2"]
    assert g("rev-parse", "HEAD") == stack.base and g("status", "--porcelain") == "" and lf(g.show("HEAD", LOCK)) == npm_lock("1.0.5", q="1")


def test_the_solver_check_reverts_the_newest_lock_only_pick_and_repeats(line):
    good = line.dev("lock a", {LOCK: npm_lock("1.1.0", a="1")})
    bad1 = line.dev("lock b", {LOCK: npm_lock("1.1.0", a="1", b="1", note="bad")})
    bad2 = line.dev("lock c", {LOCK: npm_lock("1.1.0", a="1", b="1", c="1", note="bad")})
    stack = run(line, runner(ci=lambda text: '"bad"' in text), RECORDS)
    assert [(p.sha, p.code) for p in stack.picks] == [(good, "picked: full"), (bad1, "revert: solver"), (bad2, "revert: solver")]
    assert all("npm ci --dry-run" in p.detail[0] and "boom" in p.detail[0] for p in stack.picks[1:])  # a reverted pick says why
    assert stack.unsolved == {} and stack.lockfiles[0]["entries"] == 2
    assert json.loads(Git(line.repo.path, protected=()).show("HEAD", LOCK))["packages"].keys() == {"", "node_modules/lodash", "node_modules/a"}


def test_no_lock_only_pick_left_demotes_the_tier_and_keeps_the_stack(line):
    mixed = line.dev("bump lodash", {"package.json": manifest("1.1.0"), LOCK: npm_lock("1.1.0", note="bad")})
    stack = run(line, runner(ci=lambda text: '"bad"' in text))
    assert [(p.sha, p.code) for p in stack.picks] == [(mixed, "picked: full")]
    assert list(stack.unsolved) == [LOCK] and "npm ci --dry-run" in stack.unsolved[LOCK]


def test_a_stack_without_picks_runs_no_tool(line):
    line.dev("src only", {"src/a.js": "b\n"})
    r = runner()
    stack = run(line, r)
    assert stack.picks == [] and r.calls == [] and stack.lockfiles == [] and stack.unsolved == {}


@pytest.fixture
def two_locks(git_repo):
    """A root npm project and ``svc/`` whose lock at Base is drifted (its check fails)."""
    return Line(git_repo, {"package.json": manifest(), LOCK: npm_lock(), "svc/package.json": manifest(), "svc/" + LOCK: npm_lock(note="drift")})


def test_an_unrelated_drifted_lock_at_base_does_not_demote(two_locks):
    two_locks.dev("bump lodash", {"package.json": manifest("1.1.0"), LOCK: npm_lock("1.1.0")})
    r = runner(ci=lambda text: '"drift"' in text)
    stack = run(two_locks, r)
    assert [p.code for p in stack.picks] == ["picked: full"] and stack.unsolved == {}
    assert [i["path"] for i in stack.lockfiles] == [LOCK]  # only the changed lockfile is listed and counted


def test_a_lock_whose_directory_manifest_changed_is_checked_even_when_the_lock_is_not(two_locks):
    two_locks.dev("bump in svc", {"svc/package.json": manifest("1.1.0")})
    stack = run(two_locks, runner(ci=lambda text: '"drift"' in text))
    assert list(stack.unsolved) == ["svc/" + LOCK] and stack.lockfiles == []


BROKEN = json.dumps({"lockfileVersion": 3, "packages": []})  # version 3 but no packages table


def test_a_lock_only_commit_whose_lock_does_not_parse_closes_nothing(line):
    bad = line.dev("broken lock", {LOCK: BROKEN})
    stack = run(line, runner())
    assert [(p.sha, p.code) for p in stack.picks] == [(bad, "skip: no-closure")] and stack.unsolved == {}  # no version can be read from it


def test_a_changed_lock_that_does_not_parse_demotes_when_no_lock_only_pick_is_left_with_or_without_locks(line):
    line.dev("bump with a broken lock", {"package.json": manifest("1.1.0"), LOCK: BROKEN})
    for stack in (run(line, runner()), picks.run(Git(line.repo.path, protected=()), "release", "main", Poms(FakeRegistry(NOW)), list(ANY))):  # allowed is None, no locks
        assert [p.code for p in stack.picks] == ["picked: full"]
        assert list(stack.unsolved) == [LOCK] and "packages table" in stack.unsolved[LOCK]


def test_the_revert_loop_is_capped_and_demotes_with_solver_budget(line):
    for n in range(3):
        line.dev(f"lock {n}", {LOCK: npm_lock("1.1.0", note=f"bad{n}", **{f"p{n}": "1"})})
    stack = run(line, runner(ci=lambda text: "bad" in text), rounds=1)
    assert list(stack.unsolved) == [LOCK] and stack.unsolved[LOCK].startswith("solver-budget: npm ci --dry-run") and "boom" in stack.unsolved[LOCK]
    stack = run(line, runner(ci=lambda text: "bad" in text), seconds=-1)
    assert stack.unsolved[LOCK].startswith("solver-budget: ")


def test_entries_without_integrity_are_counted_for_changed_lockfiles(line):
    line.dev("lock a", {LOCK: npm_lock("1.1.0", a="1").replace('"integrity": "sha512-a"', '"integrity": null')})
    stack = run(line, runner())
    assert [(i["path"], i["entries_without_integrity"]) for i in stack.lockfiles] == [(LOCK, 1)]


def test_new_source_holds_an_entry_that_neither_base_nor_dev_has_from_an_unknown_host(line):
    evil = line.dev("evil", {LOCK: npm_lock("1.0.9", host="evil.example.com")})
    line.dev("drop it again", {LOCK: npm_lock("1.1.0", note="clean")})
    kept = line.dev("kept in dev", {"package.json": manifest("1.1.0"), LOCK: npm_lock("1.1.0", host="registry.npmjs.org", x="1")})
    stack = run(line, runner(), allowed=DEFAULT_REGISTRIES)
    assert [(p.sha, p.code) for p in stack.picks][0] == (evil, "hold: new-source") and stack.picks[0].detail == (LOCK,)
    assert stack.picks[2].sha == kept and stack.picks[2].code == "picked: full"


def test_an_entry_the_dev_lockfile_still_has_is_not_a_new_source(line):
    first = line.dev("custom host", {LOCK: npm_lock("1.0.9", host="evil.example.com")})
    stack = run(line, runner(), allowed=DEFAULT_REGISTRIES)
    assert [(p.sha, p.code) for p in stack.picks] == [(first, "picked: full")]
    assert [p.code for p in picks.run(Git(line.repo.path, protected=()), "release", "main", Poms(FakeRegistry(NOW)), list(ANY)).picks] == ["picked: full"]  # off without ``allowed``


def test_an_unparsable_lock_is_a_hold_unsupported_lock(line):
    line.dev("broken", {LOCK: "{not json", "package.json": manifest("1.1.0")})
    stack = run(line, runner(), allowed=DEFAULT_REGISTRIES)
    assert [p.code for p in stack.picks] == ["hold: unsupported-lock"]


def test_an_unsupported_own_lockfile_skips_that_lane_and_the_other_lanes_continue(git_repo):
    line = Line(git_repo, {"package.json": manifest(), "yarn.lock": "# yarn\n", "requirements.txt": "six==1.0\n", "src/a.js": "a\n"})
    line.dev("npm only", {"package.json": manifest("1.1.0"), "yarn.lock": "# yarn 2\n"})
    mixed = line.dev("both", {"package.json": manifest("1.2.0"), "requirements.txt": "six==1.1\n", "src/a.js": "b\n"})
    stack = run(line, runner())
    assert stack.line_codes == ["line: unsupported-lock (npm)"]
    assert [(p.sha, p.code) for p in stack.picks] == [(mixed, "picked: part")]
    g = Git(line.repo.path, protected=())
    assert lf(g.show("HEAD", "package.json")) == manifest() and lf(g.show("HEAD", "requirements.txt")) == "six==1.1\n"


def test_a_line_whose_npm_lock_is_not_version_3_skips_the_npm_lane(git_repo):
    line = Line(git_repo, {"package.json": manifest(), LOCK: npm_lock().replace('"lockfileVersion": 3', '"lockfileVersion": 2')})
    line.dev("bump", {"package.json": manifest("1.1.0")})
    stack = run(line, runner())
    assert stack.picks == [] and stack.line_codes == ["line: unsupported-lock (npm)"]
