"""The dependency paths of Base (5.2 rule 5): the graph per ecosystem, the closing candidates by path, the credit that waits for the closure."""

import json
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fakes import FakeRegistry
from sim import ID, Sim
from test_picks import Line
from test_picks_locks import manifest as manifest_of, npm_lock as lock_of, runner as lock_runner
from worlds import NOW, vuln

from sca.backport import bumps, graph, job, picks, resolve, result
from sca.backport.bumps import Bumps
from sca.backport.findings import Record
from sca.backport.gitrepo import Git
from sca.backport.gradle import Poms
from sca.backport.locks.solver import Locks

LOCK = "package-lock.json"
GRAPH = {"schema_version": 1, "project": ":", "project_dir": ".", "configurations": {
    "runtimeClasspath": {"direct": ["io.x:app-lib:1.0"], "modules": {"io.x:app-lib:1.0": ["io.x:mid:1.0"], "io.x:mid:1.0": ["io.x:leaf:1.0"], "io.x:leaf:1.0": []}},
    "testRuntimeClasspath": {"direct": [], "modules": {"io.x:other:1.0": ["io.x:leaf:1.0"]}}}}


def npm_lock(parent="1.0.0", child="1.0.0"):
    entry = lambda n, v, **extra: {f"node_modules/{n}": {"version": v, "resolved": f"https://registry.npmjs.org/{n}-{v}.tgz", "integrity": f"sha512-{n}{v}", **extra}}
    packages = {"": {"name": "app", "dependencies": {"parent": "^1.0.0"}}, **entry("parent", parent, dependencies={"child": "^1.0.0"}), **entry("child", child)}
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages}, indent=2) + "\n"


def manifest(parent="1.0.0"):
    return json.dumps({"name": "app", "engines": {"npm": "10.x"}, "dependencies": {"parent": f"^{parent}"}}, indent=2) + "\n"


def test_the_graph_of_every_format_and_the_ancestors_through_it():
    out = graph.parents([LOCK, "poetry.lock", "uv.lock", "pom.xml"], {LOCK: npm_lock(), "poetry.lock": '[[package]]\nname = "Req_uests"\nversion = "1"\n[package.dependencies]\nurllib3 = ">=1"\n',
                                                                    "uv.lock": '[[package]]\nname = "flask"\nversion = "1"\ndependencies = [{ name = "werkzeug" }, { name = "click" }]\n'}.get,
                        [json.dumps(GRAPH), "not json", json.dumps({"configurations": 5})])
    assert out["child"] == {"parent"} and out["urllib3"] == {"req-uests"} and out["werkzeug"] == {"flask"}
    assert out["io-x:leaf"] == {"io-x:mid", "io-x:other"} and graph.ancestors(out, "io-x:leaf") == {"io-x:mid", "io-x:other", "io-x:app-lib"}
    assert graph.ancestors({"a": {"b"}, "b": {"a"}}, "a") == {"a", "b"}  # a cycle ends
    assert graph.parents([LOCK], lambda path: "{", []) == {} and graph.parents(["poetry.lock"], lambda path: "[[package", []) == {}


def test_a_commit_that_changes_a_parent_of_the_vulnerable_package_is_a_closing_candidate_by_path(git_repo):
    line = Line(git_repo, {"package.json": manifest(), LOCK: npm_lock()})
    line.dev("bump parent", {"package.json": manifest("1.1.0"), LOCK: npm_lock("1.1.0")})
    records = [Record("CVE-C", "child", "lang", "HIGH", False, True, "1.0.5")]
    g = Git(line.repo.path, protected=())
    base = graph.parents([LOCK], lambda path: g.show("release", path))
    stack = line.run(records, parents=base)
    first = stack.picks[0]
    assert (first.code, first.closing, first.via_path, first.closes, first.closes_by) == ("picked: full", ["CVE-C"], ["CVE-C"], [], "path")
    plain = line.run(records)  # without the graph: the direct match only, as before
    assert [(p.code, p.closes_by) for p in plain.picks] == [("skip: no-closure", None)]
    assert line.run(records, parents=base, drop={first.sha}).picks[0].code == "skip: no-closure"  # the closure did not confirm it: a candidate by its own packages only


def test_a_pick_that_closes_by_its_own_package_is_direct_even_when_a_path_links_more(git_repo):
    line = Line(git_repo, {"package.json": manifest(), LOCK: npm_lock()})
    line.dev("bump parent", {"package.json": manifest("1.5.0"), LOCK: npm_lock("1.5.0", "1.0.0")})
    records = [Record("CVE-P", "parent", "lang", "HIGH", False, True, "1.2.0"), Record("CVE-C", "child", "lang", "HIGH", False, True, "1.0.5")]
    g = Git(line.repo.path, protected=())
    pick = line.run(records, parents=graph.parents([LOCK], lambda path: g.show("release", path))).picks[0]
    assert (pick.closing, pick.via_path, pick.closes, pick.closes_by) == (["CVE-C", "CVE-P"], ["CVE-C"], ["CVE-P"], "direct")


def test_the_document_names_how_a_pick_closes_and_the_lockfile_the_npm_source_and_the_solver_reason():
    pick = picks.Pick("a" * 40, "s", [LOCK], "picked: full", "full", "b" * 40, closing=["CVE-C"], via_path=["CVE-C"])
    stack = picks.Stack("b", "d", "m", "h", [pick], lockfiles=[{"path": LOCK, "format": "npm", "version": "3", "entries": 1, "entries_without_integrity": 0, "npm_major_source": "packageManager"},
                                                              {"path": "svc/poetry.lock", "format": "poetry", "version": "2", "entries": 1, "entries_without_integrity": 0}],
                        unsolved={"svc/poetry.lock": "poetry check --lock: Declared README file does not exist"})
    assert result.deps_lane(None, stack, Bumps(), SimpleNamespace(closed={}))["picks"][0]["closes_by"] == "path"
    npm, poetry = result.lockfiles(stack, Bumps())
    assert npm["npm_major_source"] == "packageManager" and npm["solver"]["ok"] and "detail" not in npm["solver"]
    assert "npm_major_source" not in poetry and poetry["solver"]["ok"] is False and "README" in poetry["solver"]["detail"]


# -- the Gradle graph of the same resolution run ---------------------------------------------------------------------------------------------
GRADLE = {"gradlew": "#!/bin/sh\n", "build.gradle": "plugins {}\n"}


class Generator:
    """The generator at its boundary: the lockfile and, as the init script does, the graph file of the same run (``graph`` False: an older generator)."""

    def __init__(self, graph=True):
        self.graph = graph

    def __call__(self, tree, seconds=60):
        (tree / "gradle.lockfile").write_text("io.x:mid:1.0=runtimeClasspath\n", "utf-8")
        return [json.dumps(GRAPH)] if self.graph else None


def test_the_gradle_edges_come_from_the_run_that_wrote_the_lockfiles_once_per_build(git_repo):
    git_repo.commit("base", GRADLE)
    g = Git(git_repo.path, protected=())
    gradle = resolve.Gradle(Generator())
    texts = gradle.edges(g, "HEAD")
    assert len(texts) == 1 and graph.ancestors(graph.parents([], None, texts), "io-x:leaf") == {"io-x:mid", "io-x:other", "io-x:app-lib"}
    gradle.edges(g, "HEAD")
    assert len(gradle.runs) == 1  # no second resolution
    assert resolve.Gradle(Generator(graph=False)).edges(g, "HEAD") == []  # an older generator: the direct match only
    assert resolve.Gradle(lambda tree, seconds: (_ for _ in ()).throw(resolve.Unresolved(resolve.GRADLE_FAILED, "x"))).edges(g, "HEAD") == []


def test_a_gradle_property_pick_that_moves_a_parent_closes_by_path(git_repo):
    files = {**GRADLE, "build.gradle": 'dependencies {\n    implementation "io.x:app-lib:$libVersion"\n}\n', "gradle.properties": "libVersion=1.0\n"}
    line = Line(git_repo, files)
    line.dev("bump the lib", {"gradle.properties": "libVersion=1.1\n"})
    records = [Record("CVE-L", "io-x:leaf", "lang", "HIGH", False, True, "1.0.5")]
    gradle = resolve.Gradle(Generator())
    g = Git(line.repo.path, protected=())
    parents = graph.parents([], None, gradle.edges(g, "release"))
    pick = picks.run(g, "release", "main", Poms(FakeRegistry(NOW)), records, parents=parents).picks[0]
    assert (pick.code, pick.closing, pick.closes_by) == ("picked: full", ["CVE-L"], "path")


# -- the job: the closure decides -----------------------------------------------------------------------------------------------------------
def gradle_world(sim, child_of):
    """A Gradle line: ``libVersion`` of ``gradle.properties`` moves a coordinate; ``child_of(version)`` is the version of its dependency in the resolution."""
    class Resolution:
        def __call__(self, tree, seconds=60):
            version = (tree / "gradle.properties").read_text("utf-8").split("=")[1].strip()
            (tree / "gradle.lockfile").write_text(f"io.x:app-lib:{version}=runtimeClasspath\nio.x:leaf:{child_of(version)}=runtimeClasspath\n", "utf-8")
            return [json.dumps({"configurations": {"runtimeClasspath": {"direct": [f"io.x:app-lib:{version}"], "modules": {
                f"io.x:app-lib:{version}": [f"io.x:leaf:{child_of(version)}"], f"io.x:leaf:{child_of(version)}": []}}}})]

    files = {**GRADLE, "build.gradle": 'dependencies {\n    implementation "io.x:app-lib:$libVersion"\n}\n', "gradle.properties": "libVersion=1.1\n"}
    for branch in ("release-1.2", "development"):
        sim.origin.git("checkout", "-q", branch)
        sim.origin.commit("gradle", files)
    sim.origin.commit("bump the lib", {"gradle.properties": "libVersion=1.2\n"})
    sim.registry.released["maven", "io.x:app-lib", "1.2"] = NOW - timedelta(days=30)
    sim.sync()
    sim.gradle = Resolution()
    sim.set_findings([vuln("CVE-L", pkg="io.x:leaf", fixed="1.1")])


def test_a_pick_linked_by_a_path_is_credited_when_the_closure_confirms_it(tmp_path):
    sim = Sim(tmp_path)
    gradle_world(sim, lambda version: "1.1" if version == "1.2" else "1.0")  # the new lib brings the safe leaf
    doc = sim.run()
    pick = doc["lanes"]["deps"]["picks"][0]
    assert (pick["code"], pick["closes_by"], pick["closes"]) == ("picked: full", "path", ["CVE-L"]) and [c["id"] for c in doc["lanes"]["deps"]["closed"]] == ["CVE-L"]
    assert doc["lanes"]["deps"]["closed"][0]["stack"] == [f"{pick['sha']}:full"] and doc["leftovers"] == []


def test_a_pick_linked_by_a_path_that_the_closure_does_not_confirm_is_dropped_with_one_rebuild_and_never_credited(tmp_path):
    sim = Sim(tmp_path)
    gradle_world(sim, lambda version: "1.0")  # the leaf stays unsafe
    scanned = []
    real = sim.trivy
    sim.trivy = lambda tree: (scanned.append((tree / "gradle.properties").read_text("utf-8").strip()), real(tree))[1]
    doc = sim.run()
    pick = doc["lanes"]["deps"]["picks"][0]
    assert (pick["code"], pick["closes_by"], pick["closes"], pick["commit"]) == ("skip: no-closure", None, [], None) and doc["lanes"]["deps"]["closed"] == []
    assert "libVersion=1.2" in scanned and doc["stack"] == [] and sim.origin.git("rev-parse", "release-1.2") == doc["base"]["sha"]  # the pick was built and judged first, then dropped
    assert [r["id"] for r in doc["leftovers"]] == ["CVE-L"]


# -- the review rules: claims, the leftovers of a held or failed pick, the retry, the removal after the rebuild ------------------------------------
def parent_line(git_repo, bumps):
    """A line whose ``parent`` depends on ``child``; ``bumps`` are the dev commits ``(version of parent, version of child)``."""
    line = Line(git_repo, {"package.json": manifest(), LOCK: npm_lock()})
    line.shas = [line.dev(f"bump parent {parent}", {"package.json": manifest(parent), LOCK: npm_lock(parent, child)}) for parent, child in bumps]
    return line


CHILD = [Record("CVE-C", "child", "lang", "HIGH", False, True, "1.0.5")]
PARENTS = {"child": {"parent"}}


def test_only_the_first_path_pick_keeps_a_claim_and_a_pick_without_one_is_no_closure_before_the_build(git_repo):
    line = parent_line(git_repo, [("1.1.0", "1.0.0"), ("1.1.1", "1.0.0")])
    first, second = line.run(CHILD, parents=PARENTS).picks
    assert (first.code, first.via_path, first.closes_by) == ("picked: full", ["CVE-C"], "path")
    assert (second.code, second.closing, second.via_path, second.closes_by, second.new_sha) == ("skip: no-closure", [], [], None, None)


def test_an_id_a_direct_pick_predicts_is_no_path_claim(git_repo):
    line = parent_line(git_repo, [("1.1.0", "1.0.0"), ("1.1.0", "1.0.5")])  # the second commit moves child to the safe version itself
    first, second = line.run(CHILD, parents=PARENTS).picks
    assert (first.code, first.closing) == ("skip: no-closure", [])
    assert (second.code, second.closing, second.via_path, second.closes_by) == ("picked: full", ["CVE-C"], [], "direct")


def test_a_held_pick_leaves_only_its_direct_ids_as_leftovers_a_path_id_never(git_repo):
    line = parent_line(git_repo, [("1.1.0", "1.0.0")])
    pick = line.run(CHILD, parents=PARENTS, held={"*": ("CVE-X",)}).picks[0]
    assert (pick.code, pick.held_ids, pick.closing) == ("hold: new-id", [], ["CVE-C"])
    records = [Record("CVE-P", "parent", "lang", "HIGH", False, True, "1.1.0"), *CHILD]
    both = line.run(records, parents=PARENTS, held={"*": ("CVE-X",)}).picks[0]
    assert (both.closing, both.via_path, both.held_ids) == (["CVE-C", "CVE-P"], ["CVE-C"], ["CVE-P"])


@pytest.mark.parametrize("record, parents, retries, not_applied", [
    (Record("CVE-1", "lodash", "lang", "HIGH", False, True, "1.2.0"), None, 1, ["CVE-1"]),  # the control: a direct pick is retried with its prerequisite
    (Record("CVE-D", "dep", "lang", "HIGH", False, True, "9"), {"dep": {"lodash"}}, 0, []),  # a path pick is not
])
def test_a_path_pick_that_fails_leaves_no_not_applied_id_and_starts_no_prerequisite_retry(git_repo, record, parents, retries, not_applied):
    line = Line(git_repo, {"package.json": manifest_of(m="1.0.0", q="1.0.0"), LOCK: lock_of(q="1")})
    line.base("base lock", {LOCK: lock_of("1.0.5", q="1")})
    line.dev("bump q", {"package.json": manifest_of(m="1.0.0", q="1.0.1"), LOCK: lock_of(q="2")})  # a non-closing candidate on the same files
    line.dev("bump lodash", {"package.json": manifest_of("1.2.0", m="1.0.0", q="1.0.1"), LOCK: lock_of("1.2.0", q="2")})
    r = lock_runner(regen=lambda cwd: '"^1.2.0"' in (cwd / "package.json").read_text("utf-8"))
    stack = picks.run(Git(line.repo.path, protected=()), "release", "main", Poms(FakeRegistry(NOW)), [record], locks=Locks(r, env={}), parents=parents)
    pick = stack.picks[1]
    assert (pick.code, pick.retry_trials, pick.not_applied) == ("skip: lock", retries, not_applied)


def stacked(git_repo, bumps):
    """The picks of ``parent_line`` run to a built stack, as ``job.build`` has it: the checkout is on the stack branch."""
    line = parent_line(git_repo, bumps)
    g = Git(line.repo.path, protected=())
    stack = line.run(CHILD, parents=PARENTS)
    return g, stack, SimpleNamespace(stack=stack, bumps=Bumps(), failed=False)


def test_unconfirmed_names_the_landed_path_picks_whose_claim_is_not_closed_and_a_bump_takes_an_id_from_the_claim(git_repo):
    g, stack, built = stacked(git_repo, [("1.1.0", "1.0.0")])
    pick = stack.picks[0]
    assert job.unconfirmed(built, resolve.Closure(frozenset({"CVE-C"}), {}, {}, {})) == set()
    assert job.unconfirmed(built, resolve.Closure(frozenset(), {"CVE-C": resolve.NO_LOCK}, {}, {})) == {pick.sha}  # unpredicted is not confirmed
    built.bumps = Bumps([bumps.Bump("child", "npm", "1.0.0", "1.0.5", ["CVE-C"], new_sha="b" * 40)])
    assert job.claim(built, pick) == set() and job.unconfirmed(built, resolve.Closure(frozenset({"CVE-C"}), {}, {}, {})) == {pick.sha}


def two_files(parent, extra):
    data = json.loads(npm_lock(parent))
    data["packages"]["node_modules/extra"] = {"version": extra, "resolved": f"https://registry.npmjs.org/extra-{extra}.tgz", "integrity": f"sha512-extra{extra}"}
    return {"package.json": json.dumps({"name": "app", "engines": {"npm": "10.x"}, "dependencies": {"parent": f"^{parent}", "pad1": "1.0.0", "pad2": "1.0.0", "pad3": "1.0.0", "extra": f"^{extra}"}}, indent=2) + "\n",
            LOCK: json.dumps(data, indent=2) + "\n"}


def test_a_path_pick_is_taken_out_of_the_built_stack_without_a_rebuild_and_the_other_commits_are_replayed_with_their_new_ids(git_repo):
    line = Line(git_repo, two_files("1.0.0", "1.0.0"))
    line.dev("bump parent", two_files("1.1.0", "1.0.0"))  # a path pick for child
    line.dev("bump extra", two_files("1.1.0", "1.0.1"))  # a direct pick for extra, on top of the first
    g = Git(line.repo.path, protected=())
    records = [*CHILD, Record("CVE-E", "extra", "lang", "HIGH", False, True, "1.0.1")]
    stack = line.run(records, parents=PARENTS)
    built = SimpleNamespace(stack=stack, bumps=Bumps(), failed=False)
    first, second = stack.picks
    assert (first.closes_by, second.closes_by, first.code, second.code) == ("path", "direct", "picked: full", "picked: full")
    before = second.new_sha
    job.remove_picks(g, built, stack.base, {first.sha})
    assert (first.code, first.new_sha, first.closing, first.closes_by) == ("skip: no-closure", None, [], None)
    assert second.new_sha != before and g("rev-parse", "HEAD") == second.new_sha == stack.head and g("rev-list", "--count", f"{stack.base}..HEAD") == "1"
    assert g("status", "--porcelain") == "" and "1.0.1" in g.show("HEAD", "package.json")


def test_a_path_claim_goes_to_the_first_path_pick_that_lands_a_held_one_hands_it_on(git_repo):
    line = Line(git_repo, two_files("1.0.0", "1.0.0"))
    shas = [line.dev("bump parent", two_files("1.1.0", "1.0.0")), line.dev("bump extra", two_files("1.1.0", "1.0.1"))]  # both are on a path to child
    first, second = line.run(CHILD, parents={"child": {"parent", "extra"}}, held={shas[0]: ("CVE-X",)}).picks
    assert (first.code, first.held_ids, first.via_path) == ("hold: new-id", [], ["CVE-C"])
    assert (second.code, second.via_path, second.closes_by) == ("picked: full", ["CVE-C"], "path")  # the held pick never held the claim


def test_a_kept_pick_that_does_not_replay_ends_skip_conflict_with_its_direct_ids_not_applied_and_the_lane_goes_on(git_repo):
    line = parent_line(git_repo, [("1.1.0", "1.0.0"), ("1.2.0", "1.0.0")])
    g = Git(line.repo.path, protected=())
    stack = line.run([Record("CVE-C", "child", "lang", "HIGH", False, True, "1.0.5"), Record("CVE-P", "parent", "lang", "HIGH", False, True, "1.2.0")], parents={"child": {"parent"}})
    first, second = stack.picks
    assert (first.closes_by, second.closes_by, second.code) == ("path", "direct", "picked: full")
    built = SimpleNamespace(stack=stack, bumps=Bumps(), failed=False)
    job.remove_picks(g, built, stack.base, {first.sha})
    assert (first.code, first.new_sha) == ("skip: no-closure", None)
    assert (second.code, second.new_sha, second.not_applied, second.closes) == ("skip: conflict", None, ["CVE-P"], []) and "does not replay" in second.detail[0]
    assert g("rev-parse", "HEAD") == stack.head == stack.base and g("status", "--porcelain") == ""


def test_a_kept_bump_that_does_not_replay_leaves_its_ids_not_applied(git_repo):
    line = Line(git_repo, two_files("1.0.0", "1.0.0"))
    line.dev("bump parent", two_files("1.1.0", "1.0.0"))
    line.dev("bump parent again", two_files("1.2.0", "1.0.0"))
    g = Git(line.repo.path, protected=())
    stack = line.run([*CHILD, Record("CVE-P", "parent", "lang", "HIGH", False, True, "1.2.0")], parents=PARENTS)
    first, second = stack.picks
    bump = bumps.Bump("parent", "npm", "1.1.0", "1.2.0", ["CVE-P"], new_sha=second.new_sha)  # the second commit stands for a bump
    built = SimpleNamespace(stack=picks.Stack(stack.base, stack.dev, stack.merge_base, bump.new_sha, [first], []), bumps=Bumps([bump]), failed=False)
    job.remove_picks(g, built, stack.base, {first.sha})
    assert [(b.code, b.new_sha) for b in built.bumps.bumps] == [("skip: conflict", None)] and built.bumps.leftovers == {"CVE-P": "not-applied"}
    assert bumps.why(built.bumps.bumps[0]) == "not-applied" and g("rev-parse", "HEAD") == stack.base


def test_a_kept_pick_whose_lockfile_fails_the_solver_check_after_the_replay_goes_out_with_the_reason(git_repo):
    line = Line(git_repo, two_files("1.0.0", "1.0.0"))
    line.dev("bump parent", two_files("1.1.0", "1.0.0"))
    line.dev("bump extra", two_files("1.1.0", "1.0.1"))
    g = Git(line.repo.path, protected=())
    records = [*CHILD, Record("CVE-E", "extra", "lang", "HIGH", False, True, "1.0.1")]
    stack = line.run(records, parents=PARENTS)
    first, second = stack.picks
    built = SimpleNamespace(stack=stack, bumps=Bumps(), failed=False)
    locks = Locks(lock_runner(ci=lambda text: "extra1.0.1" in text), env={})
    job.remove_picks(g, built, stack.base, {first.sha}, locks)
    assert (first.code, second.code, second.not_applied) == ("skip: no-closure", "skip: conflict", ["CVE-E"])
    assert "npm ci --dry-run" in second.detail[0] and second.detail[0].startswith(LOCK) and g("rev-parse", "HEAD") == stack.base


def test_a_failing_lockfile_is_matched_to_a_kept_commit_that_changed_only_the_manifest_beside_it(git_repo):
    line = Line(git_repo, two_files("1.0.0", "1.0.0"))
    line.dev("bump parent", {LOCK: two_files("1.1.0", "1.0.0")[LOCK]})  # the lockfile only: the path pick that goes out
    line.dev("range of extra", {"package.json": two_files("1.1.0", "1.0.1")["package.json"]})  # the manifest only: kept
    g = Git(line.repo.path, protected=())
    stack = line.run([*CHILD, Record("CVE-E", "extra", "lang", "HIGH", False, True, "1.0.1")], parents=PARENTS)
    first, second = stack.picks
    assert first.new_sha and second.new_sha
    built = SimpleNamespace(stack=stack, bumps=Bumps(), failed=False)
    job.remove_picks(g, built, stack.base, {first.sha}, Locks(lock_runner(ci=lambda text: True), env={}))
    assert (first.code, second.code) == ("skip: no-closure", "skip: conflict") and second.detail[0].startswith(LOCK) and g("rev-parse", "HEAD") == stack.base


def test_the_solver_reason_is_the_detail_of_every_pick_a_failed_whole_stack_check_takes_out():
    pick = picks.Pick("a" * 40, "s", [LOCK], "picked: full", "full", "b" * 40, closes=["CVE-1"])
    built = SimpleNamespace(stack=picks.Stack("b", "d", "m", "h", [pick, picks.Pick("c" * 40, "t", [], "skip: no-closure")], unsolved={LOCK: "npm ci: boom"}), bumps=Bumps(), failed=False)
    out = job.unapplied(built).stack.picks
    assert (out[0].code, out[0].detail, out[0].not_applied, out[1].detail) == ("revert: solver", (f"{LOCK}: npm ci: boom",), ["CVE-1"], ())


def test_closes_by_is_for_landed_picks_only():
    held = picks.Pick("a" * 40, "s", [], "hold: new-id", closing=["CVE-C"], via_path=["CVE-C"])
    assert held.closes_by == "path"  # a candidate
    assert result.deps_lane(None, picks.Stack("b", "d", "m", "h", [held], []), Bumps(), SimpleNamespace(closed={}))["picks"][0]["closes_by"] is None


def test_the_npm_major_source_is_recorded_for_a_bump_only_result_too(tmp_path):
    sim = Sim(tmp_path, vulns=[vuln(ID, fixed="4.17.21")])
    doc = sim.run()
    assert doc["lanes"]["deps"]["picks"] == [] and [b["package"] for b in doc["lanes"]["deps"]["bumps"]] == ["lodash"]
    assert [(x["path"], x["npm_major_source"]) for x in doc["lockfiles"]] == [("package-lock.json", ".tool-versions")]


def test_the_python_source_is_recorded_per_poetry_lockfile_also_when_it_comes_from_the_policy(git_repo):
    poetry = (Path(__file__).parent / "data" / "poetry-2.lock").read_text("utf-8")
    line = Line(git_repo, {"pyproject.toml": '[tool.poetry.dependencies]\npython = ">=3.11,<3.12"\n', "poetry.lock": poetry})
    line.dev("lock", {"poetry.lock": poetry + "\n# touched\n"})
    g = Git(line.repo.path, protected=())
    g("checkout", "-q", "main")
    for python, source in ((None, "tool.poetry.dependencies.python"), ("3.13", "policy")):
        assert [x["python_source"] for x in picks.lockfiles(g, "release", "main", python)[0]] == [source]
