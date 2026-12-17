"""The dependency paths of Base (5.2 rule 5): the graph per ecosystem, the closing candidates by path, the credit that waits for the closure."""

import json
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fakes import FakeRegistry
from sim import Sim
from test_picks import Line
from worlds import NOW, vuln

from sca.backport import graph, picks, resolve, result
from sca.backport.bumps import Bumps
from sca.backport.findings import Record
from sca.backport.gitrepo import Git
from sca.backport.gradle import Poms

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
    g = Git(line.repo.path)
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
    g = Git(line.repo.path)
    pick = line.run(records, parents=graph.parents([LOCK], lambda path: g.show("release", path))).picks[0]
    assert (pick.closing, pick.via_path, pick.closes, pick.closes_by) == (["CVE-C", "CVE-P"], ["CVE-C"], ["CVE-P"], "direct")


def test_the_document_names_how_a_pick_closes_and_the_lockfile_the_npm_source_and_the_solver_reason():
    pick = picks.Pick("a" * 40, "s", [LOCK], "picked: full", "full", "b" * 40, closing=["CVE-C"], via_path=["CVE-C"])
    stack = picks.Stack("b", "d", "m", "h", [pick], lockfiles=[{"path": LOCK, "format": "npm", "version": "3", "entries": 1, "entries_without_integrity": 0, "npm_major_source": "packageManager"},
                                                              {"path": "svc/poetry.lock", "format": "poetry", "version": "2", "entries": 1, "entries_without_integrity": 0}],
                        unsolved={"svc/poetry.lock": "poetry check --lock: Declared README file does not exist"})
    assert result.deps_lane(None, stack, Bumps(), SimpleNamespace(closed={}))["picks"][0]["closes_by"] == "path"
    npm, poetry = result.lockfiles(stack, Bumps())
    assert npm["npm-major-source"] == "packageManager" and npm["solver"]["ok"] and "detail" not in npm["solver"]
    assert "npm-major-source" not in poetry and poetry["solver"]["ok"] is False and "README" in poetry["solver"]["detail"]


# -- the Gradle graph of the same resolution run ---------------------------------------------------------------------------------------------
GRADLE = {"gradlew": "#!/bin/sh\n", "build.gradle": "plugins {}\n"}


class Generator:
    """The generator at its boundary: the lockfile and, as the init script does, the graph file of the same run (``graph`` False: an older generator)."""

    def __init__(self, graph=True):
        self.graph = graph

    def __call__(self, tree, seconds=60):
        (tree / "gradle.lockfile").write_text("io.x:mid:1.0=runtimeClasspath\n", "utf-8")
        if self.graph:
            (tree / resolve.GRAPH).mkdir()
            (tree / resolve.GRAPH / "graph-%3A.json").write_text(json.dumps(GRAPH), "utf-8")


def test_the_gradle_edges_come_from_the_run_that_wrote_the_lockfiles_once_per_build(git_repo):
    git_repo.commit("base", GRADLE)
    g = Git(git_repo.path)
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
    g = Git(line.repo.path)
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
            (tree / resolve.GRAPH).mkdir()
            (tree / resolve.GRAPH / "graph-%3A.json").write_text(json.dumps({"configurations": {"runtimeClasspath": {"direct": [f"io.x:app-lib:{version}"], "modules": {
                f"io.x:app-lib:{version}": [f"io.x:leaf:{child_of(version)}"], f"io.x:leaf:{child_of(version)}": []}}}}), "utf-8")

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
