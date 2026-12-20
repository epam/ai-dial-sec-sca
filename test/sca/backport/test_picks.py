import json

import pytest
from fakes import FakeRegistry
from worlds import NOW

from sca.backport import picks
from sca.backport.findings import Record
from sca.backport.gitrepo import Git, base_history, clone, patch_id
from sca.backport.gradle import Poms
from sca.rules import norm

PKG = {"name": "app", "dependencies": {"lodash": "^1.0.0"}}
# every change of these packages closes an id (fixed in version 0): the mechanics below are about what happens to a closing pick; closure is tested apart
ANY = [Record(f"CVE-{name}", norm(name), "lang", "HIGH", False, True, "0") for name in
       ("lodash", "six", "left", "requests", "django", "a", "b", "g:a", "org.example:lib", "plugin:org.springframework.boot", "foo", "y")]


def pkg(**deps):
    return json.dumps({"name": "app", "dependencies": {"lodash": "^1.0.0", **deps}}, indent=2) + "\n"


class Line:
    """A repo with a release branch (Base) and a development branch (Dev) that start at one root commit."""

    def __init__(self, repo, files=None):
        self.repo = repo
        self.root = repo.commit("root", files or {"package.json": pkg(), "poetry.lock": "lock 1\n", "src/a.js": "a\n", "requirements.txt": "six==1.0\n"})
        repo.branch("release")
        repo.git("checkout", "-q", "main")

    def base(self, message, files):
        self.repo.git("checkout", "-q", "release")
        sha = self.repo.commit(message, files)
        self.repo.git("checkout", "-q", "main")
        return sha

    def dev(self, message, files, author=None):
        return self.repo.commit(message, files, author=author)

    def run(self, records=ANY, registry=None, **kw):
        return picks.run(Git(self.repo.path, protected=(".github/",)), "release", "main", Poms(registry or FakeRegistry(NOW)), list(records), **kw)  # the protected paths of GitHub


@pytest.fixture
def line(git_repo):
    return Line(git_repo)


def codes(stack):
    return [p.code for p in stack.picks]


def test_full_pick_keeps_author_and_trailer_and_a_part_pick_drops_the_rest(line):
    full = line.dev("bump lodash", {"package.json": pkg(lodash="^1.1.0"), "poetry.lock": "lock 2\n"}, author="Alice")
    mixed = line.dev("feat: code and deps", {"src/a.js": "b\n", "poetry.lock": "lock 3\n", "src/new.js": "n\n", "Dockerfile": "FROM x\n", "requirements.txt": "six==1.1\n"})
    stack = line.run()
    assert codes(stack) == ["picked: full", "picked: part"]
    assert [p.stack_id for p in stack.picks] == [f"{full}:full", f"{mixed}:part"]
    g = Git(line.repo.path, protected=())
    first, second = (g("log", "-1", "--format=%B", p.new_sha) for p in stack.picks)
    assert first.endswith(f"(cherry picked from commit {full})\nBackport-lane: deps\nCo-authored-by: Alice <Alice@example.com>")
    assert g("log", "-1", "--format=%an", stack.picks[0].new_sha) == "Alice"
    assert second == f"feat: code and deps\n\n(dependency part of commit {mixed})\nBackport-lane: deps\nCo-authored-by: Dev <dev@example.com>"
    assert g("show", "HEAD:src/a.js") == "a" and g.show("HEAD", "src/new.js") == "" and g.show("HEAD", "Dockerfile") == ""
    assert g("show", "HEAD:poetry.lock") == "lock 3"
    assert stack.head == stack.picks[1].new_sha and stack.base == g("rev-parse", "release")


def test_commits_without_a_dependency_file_and_workflow_files_are_not_candidates(line):
    line.dev("code", {"src/a.js": "x\n", ".github/workflows/ci.yml": "on: push\n", ".github/package.json": "{}\n"})
    assert line.run().picks == []


def test_already_present_by_patch_id_by_trailer_and_by_content(line):
    same = line.dev("bump", {"package.json": pkg(lodash="^1.1.0")})
    line.repo.git("checkout", "-q", "release")
    line.repo.commit("bump again, same patch", {"package.json": pkg(lodash="^1.1.0")})  # patch-id in Base history
    line.repo.git("checkout", "-q", "main")
    other = line.dev("other", {"requirements.txt": "six==1.1\n"})
    line.repo.git("checkout", "-q", "release")
    line.repo.commit(f"cherry pick\n\n(dependency part of commit {other})", {"README.md": "x\n"})  # trailer in Base history
    line.repo.git("checkout", "-q", "main")
    stack = line.run()
    assert {p.sha: p.code for p in stack.picks} == {same: "skip: already-present", other: "skip: already-present"}


def test_patch_id_and_history(line):
    sha = line.dev("bump", {"package.json": pkg(lodash="^1.1.0")})
    g = Git(line.repo.path, protected=())
    assert patch_id(g, f"{sha}^1", sha) and patch_id(g, sha, sha) is None
    assert base_history(g, line.root, line.root) == (set(), set())


def test_empty_part_and_empty_full(line):
    line.dev("code only", {"src/a.js": "z\n", "package.json": pkg()})  # package.json unchanged by content
    line.base("same bump in Base", {"package.json": pkg(lodash="^1.1.0")})
    line.dev("bump like Base", {"package.json": pkg(lodash="^1.1.0"), "src/b.js": "b\n"})
    assert codes(line.run()) == ["skip: empty"]


def test_conflict_in_a_lockfile_only_keeps_the_base_side_and_marks_it(line):
    line.base("base lock", {"poetry.lock": "lock base\n"})
    sha = line.dev("bump", {"package.json": pkg(lodash="^1.1.0"), "poetry.lock": "lock dev\n"})
    stack = line.run()
    pick = stack.picks[0]
    assert pick.code == "picked: full" and pick.locks == ["poetry.lock"] and not pick.lock_only
    g = Git(line.repo.path, protected=())
    assert g("show", "HEAD:poetry.lock") == "lock base" and json.loads(g("show", "HEAD:package.json"))["dependencies"]["lodash"] == "^1.1.0"
    assert pick.stack_id == f"{sha}:full"


NPM_LOCK = '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "%s", "resolved": "https://registry.npmjs.org/lodash/-/lodash-%s.tgz", "integrity": "sha512-%s"}}}\n'


def test_lock_only_pick(git_repo):
    line = Line(git_repo, {"package.json": pkg(), "package-lock.json": NPM_LOCK % (("1.0.0",) * 3)})
    line.dev("refresh lock", {"package-lock.json": NPM_LOCK % (("1.2.0",) * 3)})  # it closes by the lock entry it introduces
    pick = line.run().picks[0]
    assert pick.lock_only and pick.locks == [] and pick.code == "picked: full"


def test_conflict_elsewhere_is_skipped_with_the_files_and_no_other_commit_is_a_prerequisite(line):
    line.base("base requirements", {"requirements.txt": "six==1.5\n"})
    line.dev("bump six", {"requirements.txt": "six==1.6\n"})
    stack = line.run()
    assert codes(stack) == ["skip: conflict"] and stack.picks[0].detail == ("requirements.txt",)
    assert Git(line.repo.path, protected=())("status", "--porcelain") == ""


AB = {"requirements.txt": "a==1.0\nb==1.0\n", "package.json": pkg()}


def watch(monkeypatch):
    attempts, real = [], picks.apply
    monkeypatch.setattr(picks, "apply", lambda g, pick, *rest: (attempts.append(pick.subject), real(g, pick, *rest))[1])
    return attempts


def test_a_conflicting_closing_pick_is_not_retried_without_an_earlier_commit_on_its_files(git_repo, monkeypatch):
    line = Line(git_repo, AB)
    line.base("base requirements", {"requirements.txt": "a==1.0\nb==1.5\n"})
    line.dev("bump b", {"requirements.txt": "a==1.0\nb==1.6\n"})
    line.dev("bump lodash", {"package.json": pkg(lodash="^1.1.0")})
    attempts = watch(monkeypatch)
    stack = line.run()
    assert attempts == ["bump b", "bump lodash"] and codes(stack) == ["skip: conflict", "picked: full"]  # the only retry of 5.2 rule 6 is the prerequisite one


def test_a_non_closing_commit_before_a_conflicting_closing_pick_is_its_prerequisite(git_repo, monkeypatch):
    line = Line(git_repo, AB)
    pre = line.dev("bump a", {"requirements.txt": "a==1.1\nb==1.0\n"})  # closes nothing (``a`` has no id here)
    closing = line.dev("bump b", {"requirements.txt": "a==1.1\nb==1.1\n"})  # next to the line ``bump a`` changed: conflicts on Base without it
    attempts = watch(monkeypatch)
    stack = line.run([r for r in ANY if r.pkg == "b"])
    assert attempts == ["bump b", "bump a", "bump b", "bump a", "bump b"] and codes(stack) == ["picked: prerequisite", "picked: full"]  # the last two: the final build of the kept set
    assert stack.picks[0].detail == (f"prerequisite of {closing}",) and stack.picks[0].stack_id == f"{pre}:full" and stack.picks[0].closes == []
    assert Git(line.repo.path, protected=())("show", "HEAD:requirements.txt") == "a==1.1\nb==1.1"


def test_the_stack_is_restored_when_the_closing_pick_still_conflicts_after_its_prerequisites(git_repo):
    line = Line(git_repo, AB)
    line.base("base requirements", {"requirements.txt": "a==1.0\nb==1.5\n"})
    line.dev("bump a", {"requirements.txt": "a==1.1\nb==1.0\n"})
    line.dev("bump b", {"requirements.txt": "a==1.1\nb==1.1\n"})
    stack = line.run([r for r in ANY if r.pkg == "b"])
    assert codes(stack) == ["skip: conflict", "skip: conflict"] and all(p.new_sha is None and p.detail in ((), ("requirements.txt",)) for p in stack.picks)
    assert stack.head == stack.base and Git(line.repo.path, protected=())("status", "--porcelain") == ""


def test_a_prerequisite_under_a_hold_is_not_applied_and_the_closing_pick_keeps_its_skip(git_repo):
    line = Line(git_repo, AB)
    line.dev("add c", {"requirements.txt": "a==1.0\nb==1.0\nc==1.0\n"})  # new-direct-dep: held as a prerequisite too
    line.dev("bump b", {"requirements.txt": "a==1.0\nb==1.1\nc==1.0\n"})
    stack = line.run([r for r in ANY if r.pkg == "b"])
    assert codes(stack) == ["hold: new-direct-dep", "skip: conflict"] and stack.head == stack.base  # the prerequisite keeps its own hold


def test_a_prerequisite_held_for_min_age_keeps_its_day_so_that_the_hold_expires(git_repo):
    from datetime import timedelta

    from sca.backport import hygiene, result
    from sca.backport.bumps import Bumps

    line = Line(git_repo, AB)
    pre = line.dev("bump a", {"requirements.txt": "a==1.1\nb==1.0\n"})
    line.dev("bump b", {"requirements.txt": "a==1.1\nb==1.1\n"})
    fake = FakeRegistry(NOW)
    fake.released.update({("pypi", "a", "1.1"): NOW - timedelta(days=1), ("pypi", "b", "1.1"): NOW - timedelta(days=30)})
    stack = line.run([r for r in ANY if r.pkg == "b"], fake, age=hygiene.Age(fake, 3, NOW))
    first = stack.picks[0]
    assert (first.sha, first.code, first.until) == (pre, "hold: min-age", "2026-12-17") and stack.head == stack.base
    assert result.held(stack, Bumps(), "2026-12-17") == [{"sha": pre, "until": "2026-12-17"}]


def test_a_prerequisite_that_brings_in_nothing_is_skipped_and_the_retry_goes_on(git_repo, monkeypatch):
    line = Line(git_repo, {"requirements.txt": "a==1.0\nb==1.0\n" + "f==1.0\n" * 8 + "m==1.0\n", "package.json": pkg()})
    line.dev("bump m", {"requirements.txt": "a==1.0\nb==1.0\n" + "f==1.0\n" * 8 + "m==1.1\n"})
    line.dev("bump a", {"requirements.txt": "a==1.1\nb==1.0\n" + "f==1.0\n" * 8 + "m==1.1\n"})
    line.dev("bump b", {"requirements.txt": "a==1.1\nb==1.1\n" + "f==1.0\n" * 8 + "m==1.1\n"})
    real = picks.apply

    def apply(g, pick, *rest):
        if pick.subject == "bump m":  # a prerequisite that brings in nothing on this tree (5.2 rule 4)
            pick.code = "skip: empty"
            return
        real(g, pick, *rest)
    monkeypatch.setattr(picks, "apply", apply)
    stack = line.run([r for r in ANY if r.pkg == "b"])
    assert codes(stack) == ["skip: empty", "picked: prerequisite", "picked: full"]  # the retry goes on past it


def test_two_closing_picks_with_one_prerequisite_apply_it_once(git_repo, monkeypatch):
    line = Line(git_repo, AB)
    line.dev("bump a", {"requirements.txt": "a==1.1\nb==1.0\n"})
    line.dev("bump b", {"requirements.txt": "a==1.1\nb==1.1\n"})
    line.dev("bump b again", {"requirements.txt": "a==1.1\nb==1.2\n"})
    attempts = watch(monkeypatch)
    stack = line.run([r for r in ANY if r.pkg == "b"])
    assert codes(stack) == ["picked: prerequisite", "picked: full", "picked: full"]
    assert Git(line.repo.path, protected=()).lines("log", "--format=%s", f"{stack.base}..HEAD").count("bump a") == 1  # one commit of it on the stack


def test_the_retry_skips_a_held_prerequisite_and_prunes_the_set_to_the_one_the_closing_pick_needs(git_repo):
    from datetime import timedelta

    from sca.backport import hygiene

    fill = "".join(f"f{i}==1.0\n" for i in range(6))
    text = lambda a, b, y, z: f"a=={a}\nb=={b}\n{fill}y=={y}\n{fill.replace('f', 'g')}z=={z}\n"  # noqa: E731
    line = Line(git_repo, {"requirements.txt": text("1.0", "1.0", "1.0", "1.0"), "package.json": pkg()})
    needed = line.dev("bump a", {"requirements.txt": text("1.1", "1.0", "1.0", "1.0")})  # on the line next to the closing pick: needed
    young = line.dev("bump z", {"requirements.txt": text("1.1", "1.0", "1.0", "1.1")})  # held for min-age: skipped, the retry goes on
    line.dev("bump y", {"requirements.txt": text("1.1", "1.0", "1.1", "1.1")})  # applies, but the closing pick does not need it: pruned
    line.dev("bump b", {"requirements.txt": text("1.1", "1.1", "1.1", "1.1")})
    fake = FakeRegistry(NOW)
    fake.released.update({("pypi", "z", "1.1"): NOW - timedelta(hours=1), ("pypi", "b", "1.1"): NOW - timedelta(days=30), ("pypi", "a", "1.1"): NOW - timedelta(days=30), ("pypi", "y", "1.1"): NOW - timedelta(days=30)})
    stack = line.run([r for r in ANY if r.pkg == "b"], fake, age=hygiene.Age(fake, 3, NOW))
    assert codes(stack) == ["picked: prerequisite", "hold: min-age", "skip: no-closure", "picked: full"] and stack.picks[0].sha == needed and stack.picks[1].sha == young
    assert Git(line.repo.path, protected=())("show", "HEAD:requirements.txt") == text("1.1", "1.1", "1.0", "1.0").rstrip("\n")


def test_the_rebuild_after_a_failed_prune_trial_leaves_exactly_the_delivered_stack(git_repo):
    line = Line(git_repo, {"requirements.txt": "p1==1.0\np2==1.0\nb==1.0\n", "package.json": pkg()})
    line.dev("bump p1", {"requirements.txt": "p1==1.1\np2==1.0\nb==1.0\n"})
    line.dev("bump p2", {"requirements.txt": "p1==1.1\np2==1.1\nb==1.0\n"})
    line.dev("bump b", {"requirements.txt": "p1==1.1\np2==1.1\nb==1.1\n"})  # needs both (the context lines): dropping the newest one fails the trial
    stack = line.run([r for r in ANY if r.pkg == "b"])
    g = Git(line.repo.path, protected=())
    assert codes(stack) == ["picked: prerequisite", "picked: prerequisite", "picked: full"] and stack.picks[2].retry_trials >= 2
    assert g.lines("rev-list", "--reverse", f"{stack.base}..HEAD") == [p.new_sha for p in stack.picks] and g("show", "HEAD:requirements.txt") == "p1==1.1\np2==1.1\nb==1.1"
    assert g("status", "--porcelain") == ""


def test_a_prerequisite_that_failed_an_earlier_retry_is_a_candidate_of_a_later_closing_pick(git_repo, monkeypatch):
    fill = "".join(f"f{i}==1.0\n" for i in range(6))
    text = lambda a, b, y, z: f"a=={a}\nb=={b}\n{fill}y=={y}\nz=={z}\n"  # noqa: E731
    line = Line(git_repo, {"requirements.txt": text("1.0", "1.0", "1.0", "1.0"), "package.json": pkg()})
    line.dev("bump a", {"requirements.txt": text("1.1", "1.0", "1.0", "1.0")})
    line.dev("bump b", {"requirements.txt": text("1.1", "1.1", "1.0", "1.0")})  # needs ``bump a``
    line.dev("bump y", {"requirements.txt": text("1.1", "1.1", "1.1", "1.0")})
    line.dev("bump z", {"requirements.txt": text("1.1", "1.1", "1.1", "1.1")})  # needs ``bump y``
    seen, real = [], picks.apply

    def apply(g, pick, *rest):
        seen.append(pick.subject)
        if pick.subject == "bump a" and seen.count("bump a") == 1:  # the first time the prerequisite does not apply
            pick.code = "skip: conflict"
            return
        real(g, pick, *rest)
    monkeypatch.setattr(picks, "apply", apply)
    stack = line.run([r for r in ANY if r.pkg == "b"] + [Record("CVE-z", "z", "lang", "HIGH", False, True, "0")])
    assert seen.count("bump a") >= 2 and codes(stack)[0] != "picked: prerequisite"  # the failed prerequisite is tried again for the second closing pick


def test_a_non_closing_commit_after_the_closing_pick_is_never_a_prerequisite(git_repo):
    line = Line(git_repo, AB)
    line.base("base requirements", {"requirements.txt": "a==1.0\nb==1.5\n"})
    line.dev("bump b", {"requirements.txt": "a==1.0\nb==1.6\n"})
    line.dev("bump a", {"requirements.txt": "a==1.1\nb==1.6\n"})
    assert codes(line.run([r for r in ANY if r.pkg == "b"])) == ["skip: conflict", "skip: no-closure"]


def test_part_pick_ignores_conflicts_in_files_it_drops(line):
    line.base("base code", {"src/a.js": "base\n"})
    line.dev("code and bump", {"src/a.js": "dev\n", "package.json": pkg(lodash="^1.1.0")})
    stack = line.run()
    assert codes(stack) == ["picked: part"] and Git(line.repo.path, protected=())("show", "HEAD:src/a.js") == "base"


def test_merge_commits_are_picked_against_the_first_parent(line):
    repo = line.repo
    repo.git("checkout", "-q", "-b", "side")
    repo.commit("side bump", {"package.json": pkg(lodash="^1.2.0")})
    repo.git("checkout", "-q", "main")
    repo.commit("main work", {"src/m.js": "m\n"})
    repo.git("merge", "-q", "--no-ff", "-m", "merge side", "side")
    stack = line.run()
    assert [(p.subject, p.code) for p in stack.picks] == [("merge side", "picked: full")]
    assert json.loads(Git(repo.path, protected=())("show", "HEAD:package.json"))["dependencies"]["lodash"] == "^1.2.0"


def test_renames_are_judged_per_path(line):
    line.repo.git("mv", "requirements.txt", "requirements-dev.txt")
    line.repo.git("commit", "-q", "-m", "rename a manifest")
    line.repo.git("mv", "src/a.js", "src/b.js")
    line.repo.git("commit", "-q", "-m", "rename code")
    stack = line.run()
    assert [(p.subject, p.code) for p in stack.picks] == [("rename a manifest", "skip: no-closure")]  # a moved declaration closes nothing either (``Diff.removed``)
    assert stack.head == stack.base


def test_holds_leave_the_tree_alone(line):
    line.dev("major", {"package.json": pkg(lodash="^2.0.0")})
    line.dev("new dep", {"package.json": pkg(lodash="^2.1.0", left="^1.0.0")})
    line.dev("pm config", {".npmrc": "registry=x\n", "requirements.txt": "six==1.1\n"})
    line.dev("version field", {"package.json": json.dumps({"name": "app", "version": "2.0.0", "dependencies": {"lodash": "^2.2.0", "left": "^1.0.0"}})})
    stack = line.run()
    assert codes(stack) == ["hold: major", "hold: new-direct-dep", "hold: pm-config", "hold: build-logic"]
    assert stack.picks[0].detail[0].pkg == "lodash" and stack.picks[1].detail == ("left",) and stack.picks[2].detail == (".npmrc",)
    assert stack.head == stack.base and Git(line.repo.path, protected=())("status", "--porcelain") == ""


def test_closes_links_the_fixable_ids_a_pick_fixes(line):
    line.dev("bump lodash", {"package.json": pkg(lodash="^1.2.0")})
    records = [Record("CVE-1", "lodash", "lang", "HIGH", False, True, "1.2.0"), Record("CVE-2", "lodash", "lang", "HIGH", False, True, "1.9.0"),
               Record("CVE-3", "lodash", "os", "HIGH", False, True, "1.2.0"), Record("CVE-4", "lodash", "lang", "HIGH", True, False, "1.2.0"),
               Record("CVE-5", "left-pad", "lang", "HIGH", False, True, "1.2.0")]
    assert line.run(records).picks[0].closes == ["CVE-1"]


def test_a_closing_pick_that_drops_a_declaration_of_base_is_held_whole(git_repo):
    line = Line(git_repo, {"package.json": pkg(left="^1.0.0")})
    line.dev("bump lodash, drop left", {"package.json": json.dumps({"name": "app", "dependencies": {"lodash": "^1.2.0"}}, indent=2) + "\n"})
    stack = line.run()
    assert codes(stack) == ["hold: removes-dependency"] and stack.picks[0].detail == ("left",) and stack.picks[0].held_ids == ["CVE-lodash"] and stack.head == stack.base


def test_a_declaration_moved_to_another_manifest_is_a_removal_where_the_commit_closes(git_repo):
    line = Line(git_repo, {"package.json": pkg(), "requirements.txt": "six==1.0\n"})
    line.repo.git("mv", "requirements.txt", "requirements-dev.txt")
    line.repo.commit("rename and bump", {"requirements-dev.txt": "six==1.0\n", "package.json": pkg(lodash="^1.1.0")})
    stack = line.run()
    assert codes(stack) == ["hold: removes-dependency"] and stack.picks[0].detail == ("six",)  # moved = removed (conservative: the pick is held whole)


def test_a_candidate_that_closes_nothing_is_not_delivered(line):
    line.dev("bump", {"package.json": pkg(lodash="^1.2.0")})
    stack = line.run([Record("CVE-1", "lodash", "lang", "HIGH", False, True, "1.9.0"), Record("CVE-9", "other", "lang", "HIGH", False, True, "1.0.0")])
    assert codes(stack) == ["skip: no-closure"] and stack.head == stack.base  # lodash 1.2.0 is not safe for 1.9.0
    assert codes(line.run([])) == ["skip: no-closure"]


def test_closure_is_decided_by_version_math_before_the_stack_exists(line):
    line.dev("bump", {"package.json": pkg(lodash="^1.2.0")})
    line.dev("up", {"package.json": pkg(lodash="^1.9.0")})
    stack = line.run([Record("CVE-1", "lodash", "lang", "HIGH", False, True, "1.9.0")])
    assert codes(stack) == ["picked: prerequisite", "picked: full"] and stack.picks[1].closes == ["CVE-1"] and stack.picks[0].closes == []  # the first conflicts-by-adjacency: ``up`` needs it


def test_clone_gives_a_working_checkout_source(line, tmp_path):
    g = clone(line.repo.path, tmp_path / "clone", protected=())
    assert g("rev-parse", "origin/main") == Git(line.repo.path, protected=())("rev-parse", "main")


POM = "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>%s</version></dependency></dependencies></project>\n"
BUILD = "plugins {\n    id 'org.springframework.boot' version '%s'\n}\ndependencies {\n    implementation 'org.flywaydb:flyway-core'\n    implementation 'org.example:lib:%s'\n}\n"
PYPROJECT = "[tool.poetry.dependencies]\npython = \"^3.12\"\ndjango = \"%s\"\n"


@pytest.mark.parametrize("name, old, new, pkg", [
    ("requirements.txt", "six==1.0\n", "six==2.0\n", "six"),
    ("pyproject.toml", PYPROJECT % "^4.2", PYPROJECT % "^5.0", "django"),
    ("build.gradle", BUILD % ("3.5.1", "1.0"), BUILD % ("3.5.1", "2.0"), "org.example:lib"),
    ("pom.xml", POM % "1.0", POM % "2.0", "g:a"),
])
def test_a_new_major_is_held_in_every_ecosystem(git_repo, name, old, new, pkg):
    line = Line(git_repo, {name: old})
    line.dev("bump", {name: new})
    stack = line.run()
    assert codes(stack) == ["hold: major"] and stack.picks[0].detail[0].pkg == pkg and stack.head == stack.base


def test_a_minor_boot_bump_is_held_when_its_bom_moves_a_declared_dependency_to_a_new_major(git_repo):
    registry = FakeRegistry(NOW)
    bom = lambda flyway: f"<project><dependencyManagement><dependencies><dependency><groupId>org.flywaydb</groupId><artifactId>flyway-core</artifactId><version>{flyway}</version></dependency></dependencies></dependencyManagement></project>"
    registry.poms["org.springframework.boot", "spring-boot-dependencies", "3.5.1"] = bom("11.1.0")
    registry.poms["org.springframework.boot", "spring-boot-dependencies", "3.5.2"] = bom("11.2.0")
    registry.poms["org.springframework.boot", "spring-boot-dependencies", "4.0.0"] = bom("12.0.0")
    line = Line(git_repo, {"build.gradle": BUILD % ("3.5.1", "1.0")})
    line.dev("patch boot", {"build.gradle": BUILD % ("3.5.2", "1.0")})
    line.dev("minor boot", {"build.gradle": BUILD % ("4.0.0", "1.0")})
    stack = line.run(registry=registry)
    assert codes(stack) == ["picked: full", "hold: major"]
    assert stack.picks[1].detail[0].pkg == "plugin:org.springframework.boot" and any(c.note.startswith("bom ") for c in stack.picks[1].detail)


def test_a_wrapper_change_without_a_checksum_is_held(git_repo):
    one, two = "gradle/wrapper/gradle-wrapper.properties", "tools/gradle/wrapper/gradle-wrapper.properties"
    url = "distributionUrl=https\\://services.gradle.org/distributions/gradle-%s-bin.zip\n"
    line = Line(git_repo, {one: url % "8.13", two: url % "8.13", "package.json": pkg(), "requirements.txt": "six==1.0\n"})
    line.dev("wrapper", {one: url % "8.14", "package.json": pkg(lodash="^1.1.0")})  # a closing commit that also moves the wrapper
    line.dev("wrapper with sum", {two: url % "8.15" + "distributionSha256Sum=abc\n", "requirements.txt": "six==1.1\n"})
    assert codes(line.run()) == ["hold: wrapper", "picked: full"]


def test_a_failing_cherry_pick_is_an_error_and_leaves_the_tree_clean(line):
    blob = Git(line.repo.path, protected=())("rev-parse", "HEAD:package.json")
    with pytest.raises(RuntimeError, match="cherry-pick"):
        picks.apply(Git(line.repo.path, protected=()), picks.Pick(blob, "x", ["package.json"]), [], [], lambda f: f == "package.json")
    assert Git(line.repo.path, protected=())("status", "--porcelain") == ""


def test_a_lockfile_deleted_in_base_is_not_restored_by_a_mixed_pick(line):
    line.base("base drops the lock", {"poetry.lock": None})
    line.dev("bump with lock", {"package.json": pkg(lodash="^1.1.0"), "poetry.lock": "lock dev\n"})
    stack = line.run()
    g = Git(line.repo.path, protected=())
    assert codes(stack) == ["picked: full"] and stack.picks[0].locks == ["poetry.lock"]
    assert g.show("HEAD", "poetry.lock") == "" and json.loads(g("show", "HEAD:package.json"))["dependencies"]["lodash"] == "^1.1.0"


def test_a_lock_only_commit_whose_lockfile_conflicts_is_a_conflict_not_empty(git_repo):
    line = Line(git_repo, {"package.json": pkg(), "package-lock.json": NPM_LOCK % (("1.0.0",) * 3)})
    line.base("base lock", {"package-lock.json": NPM_LOCK % (("1.1.0",) * 3)})
    line.dev("lock refresh", {"package-lock.json": NPM_LOCK % (("1.2.0",) * 3)})
    stack = line.run()
    assert codes(stack) == ["skip: conflict"] and stack.picks[0].detail == ("package-lock.json",)


@pytest.mark.parametrize("files", [{"yarn.lock": "a\n"}, {"pnpm-lock.yaml": "a\n"}, {"Pipfile.lock": "{}"}, {"gradle.lockfile": "a:b:1\n"},
                                   {"package-lock.json": json.dumps({"lockfileVersion": 2})}])
def test_unsupported_lockfiles_hold_the_whole_commit(line, files):
    line.dev("touch an unsupported lock", {**files, "src/a.js": "x\n", "package.json": pkg(lodash="^1.1.0")})
    stack = line.run()
    assert codes(stack) == ["hold: unsupported-lock"] and stack.picks[0].detail == tuple(files)
    assert stack.head == stack.base


def test_a_supported_npm_lockfile_version_is_picked(line):
    line.dev("lock v3", {"package-lock.json": json.dumps({"lockfileVersion": 3}), "package.json": pkg(lodash="^1.1.0")})
    assert codes(line.run()) == ["picked: full"]


@pytest.mark.parametrize("name, old, new, code, detail", [
    ("requirements.txt", "six==1.0\n", "six==1.1\n--extra-index-url https://evil/simple\n", "hold: new-source", ("requirements.txt",)),
    ("requirements.txt", "six==1.0\n", "six==1.1\nfoo @ https://x/foo.whl\n", "hold: new-source", ("requirements.txt",)),
    ("constraints.txt", "six==1.0\n", "six==1.1\ngit+https://x/y.git#egg=y\n", "hold: new-source", ("constraints.txt",)),
    ("requirements.txt", "six==1.0\n", "six==1.1\nhttps://x/y.tar.gz\n", "hold: new-source", ("requirements.txt",)),
    ("Pipfile", '[packages]\nsix = "==1.0"\n', '[[source]]\nurl = "https://evil"\n[packages]\nsix = "==1.1"\n', "hold: new-source", ("Pipfile",)),
    ("Pipfile", '[packages]\nsix = "==1.0"\n', '[packages]\nsix = {version = "==1.1", index = "x"}\n', "hold: new-source", ("Pipfile",)),
    ("requirements.txt", "six==1.0\n", "six==1.1\nrequests\n", "hold: new-direct-dep", ("requests",)),
    ("requirements.txt", "six==1.0\n--index-url https://a/simple\n", "six==1.1\n--index-url https://a/simple\n", "picked: full", ()),
])
def test_new_sources_and_bare_names_in_manifests(git_repo, name, old, new, code, detail):
    line = Line(git_repo, {name: old})
    line.dev("edit", {name: new})
    stack = line.run()
    assert codes(stack) == [code] and (not detail or stack.picks[0].detail == detail)


def test_picks_are_listed_in_the_order_of_their_commits_after_a_prerequisite_retry(git_repo):
    line = Line(git_repo, AB)
    line.dev("bump a", {"requirements.txt": "a==1.1\nb==1.0\n"})  # the prerequisite of ``bump b``, on Dev before ``bump lodash``
    line.dev("bump lodash", {"package.json": pkg(lodash="^1.1.0")})
    line.dev("bump b", {"requirements.txt": "a==1.1\nb==1.1\n"})
    stack = line.run([r for r in ANY if r.pkg in ("b", "lodash")])
    g = Git(line.repo.path, protected=())
    assert [p.subject for p in stack.picks] == ["bump lodash", "bump a", "bump b"] and codes(stack) == ["picked: full", "picked: prerequisite", "picked: full"]
    assert [p.new_sha for p in stack.picks] == g.lines("rev-list", "--reverse", f"{stack.base}..HEAD")


def test_patch_ids_do_not_depend_on_user_diff_config(line):
    sha = line.dev("bump", {"package.json": pkg(lodash="^1.1.0")})
    g = Git(line.repo.path, protected=())
    before = patch_id(g, f"{sha}^1", sha), base_history(g, line.root, sha)[0]
    for key, value in (("diff.noprefix", "true"), ("diff.mnemonicPrefix", "true"), ("color.ui", "always"), ("diff.renames", "copies"), ("diff.algorithm", "patience")):
        line.repo.git("config", key, value)
    assert (patch_id(g, f"{sha}^1", sha), base_history(g, line.root, sha)[0]) == before and before[1]
