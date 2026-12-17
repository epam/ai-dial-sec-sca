"""Closure by resolved versions (RD16): the version gate per ecosystem, the Trivy cross-check, ``unpredicted``, the Gradle resolution in a scratch tree
with its timing and failures, and what the scans and the document show of it."""

import json
import shutil
import stat
from datetime import timedelta
from pathlib import Path

import pytest
from sim import ID, Sim
from worlds import vuln

from sca.backport import account, ownscan, resolve
from sca.backport.findings import Record
from sca.backport.gitrepo import Git
from sca.backport.resolve import Unresolved

DATA = Path(__file__).parent / "data"
GRADLE = {"gradlew": "#!/bin/sh\n", "build.gradle": "plugins {}\n"}
LOCK = "# generated\nio.netty:netty-codec:{}=runtimeClasspath\nempty=x\n"


def rec(id_="CVE-1", pkg="lodash", fixed="4.17.21", **kw):
    return Record(id_, pkg, "lang", "HIGH", False, True, fixed, **kw)


def npm_lock(**versions):
    entry = lambda n, v: {f"node_modules/{n}": {"version": v, "resolved": f"https://registry.npmjs.org/{n}-{v}.tgz", "integrity": f"sha512-{n}{v}"}}
    packages = {"": {"name": "app"}}
    for name, v in versions.items():
        for i, one in enumerate(v if isinstance(v, list) else [v]):  # several versions of one package: nested copies
            packages |= entry(name, one) if i == 0 else {f"node_modules/x{i}/node_modules/{name}": {"version": one, "resolved": f"https://registry.npmjs.org/{name}-{one}.tgz", "integrity": "sha512-n"}}
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages})


@pytest.fixture
def versions(git_repo):
    def read(base: dict, head: dict, gradle=None):
        git_repo.commit("base", base)
        b = git_repo.git("rev-parse", "HEAD")
        git_repo.commit("head", head | {"marker": "head\n"})
        g = Git(git_repo.path)
        return resolve.read(g, b, gradle), resolve.read(g, "HEAD", gradle)
    return read


def test_npm_closed_when_every_version_in_the_result_is_safe_and_one_at_base_was_not(versions):
    base, head = versions({"package-lock.json": npm_lock(lodash="4.17.15")}, {"package-lock.json": npm_lock(lodash="4.17.21")})
    out = resolve.closure([rec()], base, head, {"CVE-1"}, set())
    assert out.closed == {"CVE-1"} and out.unpredicted == {} and out.crosscheck == {"CVE-1": "agree"}


def test_a_transitive_lock_entry_counts_and_one_unsafe_version_among_several_keeps_the_id_open(versions):
    base, head = versions({"package-lock.json": npm_lock(lodash=["4.17.15", "4.17.20"])}, {"package-lock.json": npm_lock(lodash=["4.17.21", "4.17.20"])})
    assert head.versions["lodash"] == {"4.17.21", "4.17.20"}
    out = resolve.closure([rec()], base, head, set(), set())
    assert out.closed == frozenset() and out.unpredicted == {} and out.crosscheck == {"CVE-1": "n/a"}  # O1: all versions must be safe
    _, head = versions({"package-lock.json": npm_lock(lodash="4.17.15")}, {"package-lock.json": npm_lock(lodash=["4.17.21", "4.17.22"])})
    assert resolve.closure([rec()], base, head, set(), set()).closed == {"CVE-1"}


def test_a_package_gone_from_the_result_is_closed_and_one_already_safe_at_base_is_not(versions):
    base, head = versions({"package-lock.json": npm_lock(lodash="4.17.15")}, {"package-lock.json": npm_lock(other="1.0.0")})
    assert resolve.closure([rec()], base, head, set(), set()).closed == {"CVE-1"}
    base, head = versions({"package-lock.json": npm_lock(lodash="4.17.21")}, {"package-lock.json": npm_lock(lodash="4.17.22")})
    assert resolve.closure([rec()], base, head, set(), set()).closed == frozenset()


@pytest.mark.parametrize(("name", "path", "pkg", "old", "new"), [("poetry-2.lock", "poetry.lock", "aiohttp", "3.14.3", "3.14.4"), ("uv.lock", "uv.lock", "anyio", "4.16.0", "4.16.1")])
def test_poetry_and_uv_locks_give_the_versions_too(versions, name, path, pkg, old, new):
    text = (DATA / name).read_text("utf-8")
    pair = f'name = "{pkg}"\nversion = "{old}"'
    assert pair in text
    base, head = versions({path: text}, {path: text.replace(pair, pair.replace(old, new))})
    assert (base.versions[pkg], head.versions[pkg]) == ({old}, {new})
    assert resolve.closure([rec(pkg=pkg, fixed=new)], base, head, set(), set()).closed == {"CVE-1"}
    assert resolve.closure([rec(pkg=pkg, fixed="9.0.0")], base, head, set(), set()).closed == frozenset()


def test_ids_only_osv_or_snyk_find_are_closed_by_versions_and_the_cross_check_says_n_a(versions):
    base, head = versions({"package-lock.json": npm_lock(lodash="4.17.15")}, {"package-lock.json": npm_lock(lodash="4.17.21")})
    out = resolve.closure([rec("GHSA-osv")], base, head, before={"CVE-other"}, after=set())  # Trivy does not report the id at Base
    assert out.closed == {"GHSA-osv"} and out.crosscheck == {"GHSA-osv": "n/a"}


def test_the_cross_check_names_a_disagreement_and_never_changes_the_verdict(versions):
    base, head = versions({"package-lock.json": npm_lock(lodash="4.17.15")}, {"package-lock.json": npm_lock(lodash="4.17.21")})
    out = resolve.closure([rec()], base, head, before={"CVE-1"}, after={"CVE-1"})  # Trivy still sees the id in the result
    assert out.closed == {"CVE-1"} and out.crosscheck == {"CVE-1": "trivy-open"}
    base, head = versions({"package-lock.json": npm_lock(lodash="4.17.15")}, {"package-lock.json": npm_lock(lodash="4.17.16")})
    out = resolve.closure([rec()], base, head, before={"CVE-1"}, after=set())  # Trivy says gone, the versions say open
    assert out.closed == frozenset() and out.crosscheck == {"CVE-1": "trivy-closed"}


@pytest.mark.parametrize(("files", "reason"), [
    ({"package-lock.json": "{"}, resolve.LOCK_UNPARSABLE),
    ({"package-lock.json": npm_lock(other="1.0.0")}, resolve.NO_VERSION),  # no entry of the package at Base
    ({"package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"resolved": "https://registry.npmjs.org/l.tgz"}}})}, resolve.NO_VERSION)])
def test_versions_that_cannot_be_read_make_the_id_unpredicted_with_the_reason(versions, files, reason):
    base, head = versions(files, files)
    out = resolve.closure([rec()], base, head, {"CVE-1"}, {"CVE-1"})
    assert out.closed == frozenset() and out.unpredicted == {"CVE-1": reason} and out.crosscheck == {"CVE-1": "n/a"}
    assert account.account([rec()], out.closed, unpredicted=out.unpredicted).leftovers == {"CVE-1": reason}  # neither closed nor a guessed leftover


def test_a_version_the_engine_cannot_order_is_no_version():
    out = resolve.closure([rec(fixed="not-a-version")], resolve.Tree({"lodash": {"1.0.0"}}), resolve.Tree({"lodash": {"1.0.1"}}), set(), set())
    assert out.unpredicted == {"CVE-1": resolve.NO_VERSION}


def test_only_the_deps_ids_with_a_fixed_version_are_judged():
    records = [rec(), Record("CVE-os", "musl", "os", "HIGH", False, True, "1.2.5"),
               Record("CVE-img", "lodash", "lang", "HIGH", False, True, "4.17.21", in_source=False), Record("CVE-nofix", "lodash", "lang", "HIGH", False, False, "")]
    out = resolve.closure(records, resolve.Tree({"lodash": {"4.17.15"}}), resolve.Tree({"lodash": {"4.17.21"}}), set(), set())
    assert set(out.crosscheck) == {"CVE-1"}


# -- Gradle ---------------------------------------------------------------------------------------------------------------------------------
class Generator:
    """A stub of the generator at its boundary: writes ``gradle.lockfile`` into the scratch tree, or fails."""

    def __init__(self, *versions, fail=None):
        self.versions, self.fail, self.trees = list(versions), fail, []

    def __call__(self, tree: Path) -> None:
        self.trees.append(tree)
        if self.fail:
            raise Unresolved(self.fail, "boom")
        (tree / "app").mkdir(exist_ok=True)
        (tree / "app" / "gradle.lockfile").write_text(LOCK.format(self.versions.pop(0)), "utf-8")
        (tree / "build").mkdir(exist_ok=True)  # junk of a build that must not be read as a lockfile


def gradle_repo(git_repo):
    git_repo.commit("base", GRADLE | {"gradle.properties": "v=1\n"})
    base = git_repo.git("rev-parse", "HEAD")
    git_repo.commit("head", {"gradle.properties": "v=2\n"})
    return Git(git_repo.path), base


def test_the_generated_gradle_lockfiles_give_the_versions_and_stay_out_of_the_repo(git_repo):
    g, base = gradle_repo(git_repo)
    gen = Generator("4.1.100.Final", "4.1.108.Final")
    gradle = resolve.Gradle(gen)
    before, after = resolve.read(g, base, gradle), resolve.read(g, "HEAD", gradle)
    assert before.versions == {"io-netty:netty-codec": {"4.1.100.Final"}} and after.versions == {"io-netty:netty-codec": {"4.1.108.Final"}}
    r = rec(pkg="io.netty:netty-codec", fixed="4.1.105.Final")
    assert resolve.closure([r], before, after, set(), set()).closed == {"CVE-1"}
    assert g("status", "--porcelain") == "" and not list(git_repo.path.rglob("*.lockfile")) and g("worktree", "list").count("\n") == 0  # nothing left in the clone
    assert not any(t.exists() for t in gen.trees) and all(t.name == "tree" for t in gen.trees)
    assert [(r["sha"][:7], r["lockfiles"], r["failure"]) for r in gradle.runs] == [(base[:7], 1, None), (g("rev-parse", "HEAD")[:7], 1, None)] and all(r["seconds"] >= 0 for r in gradle.runs)
    resolve.read(g, base, gradle)
    assert len(gen.trees) == 2  # once per commit


def test_a_tree_without_a_gradle_build_is_not_resolved(git_repo):
    git_repo.commit("x", {"package.json": "{}"})
    gen = Generator()
    assert resolve.Gradle(gen).lockfiles(Git(git_repo.path), "HEAD") == {} and gen.trees == []


@pytest.mark.parametrize("reason", [resolve.GRADLE_FAILED, resolve.RATE_LIMIT])
def test_a_failed_gradle_resolution_makes_the_maven_ids_unpredicted_not_failed(git_repo, reason):
    g, base = gradle_repo(git_repo)
    gradle = resolve.Gradle(Generator(fail=reason))
    before, after = resolve.read(g, base, gradle), resolve.read(g, "HEAD", gradle)
    out = resolve.closure([rec(pkg="io.netty:netty-codec", fixed="4.1.105.Final"), rec("CVE-npm", pkg="lodash")], before, after, set(), set())
    assert out.unpredicted["CVE-1"] == reason and gradle.runs[0]["failure"] == reason and gradle.failed is False
    assert gradle.scan_files(g, base) == {} and gradle.failed  # the scans stop reading generated lockfiles
    assert g("worktree", "list").count("\n") == 0


def test_the_scans_get_the_generated_lockfiles_and_none_once_a_resolution_failed(git_repo):
    g, base = gradle_repo(git_repo)
    seen = []
    runner = lambda tree: seen.append(sorted(p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file())) or {"Results": []}
    scanner = ownscan.Scanner(runner, resolve.Gradle(Generator("1.0")).scan_files)
    scanner.scan(g, base)
    assert seen[-1] == ["app/gradle.lockfile", "build.gradle", "gradle.properties"]  # the dependency files of Base and the generated lock
    scanner = ownscan.Scanner(runner, resolve.Gradle(Generator(fail=resolve.GRADLE_FAILED)).scan_files)
    scanner.scan(g, base)
    assert seen[-1] == ["build.gradle", "gradle.properties"]


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash")
def test_the_script_generator_names_the_failure_class_of_the_script(tmp_path, monkeypatch):
    script = tmp_path / "generate.sh"
    for out, code, reason in [("log\ngradle-failure: rate-limit\n", 1, resolve.RATE_LIMIT), ("log\ngradle-failure: resolution\n", 1, resolve.GRADLE_FAILED), ("ok\n", 0, None)]:
        script.write_text(f"echo 'saw GPR='$GPR_USERNAME ' graph='$GRAPH_DIR\nprintf '{out}'\nexit {code}\n")
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setattr(resolve, "GENERATOR", script)
        run = resolve.script_generator({"GPR_USERNAME": "me"})
        if reason is None:
            run(tmp_path)
            continue
        with pytest.raises(Unresolved) as error:
            run(tmp_path)
        assert error.value.reason == reason and "GPR=me" in str(error.value)


def test_the_generator_is_the_one_script_of_the_scan_action():
    action = (Path(resolve.__file__).parents[3] / "actions" / "generate_gradle_lockfiles" / "action.yml").read_text("utf-8")
    assert "src/sca/gradle/generate_lockfiles.sh" in action and "./gradlew" not in action and resolve.GENERATOR.is_file()
    assert "resolveAndLockAllConfigurations --write-locks" in resolve.GENERATOR.read_text("utf-8")


# -- the job ---------------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def sim(tmp_path):
    return Sim(tmp_path)


def test_an_id_only_the_artifact_knows_is_closed_by_versions_and_a_disagreeing_trivy_is_shown(sim):
    sim.set_findings([vuln(ID, fixed="4.17.21"), vuln("GHSA-osv", fixed="4.17.21")])
    sim.scan_ids = [ID]  # Trivy sees CVE-1 only: GHSA-osv is OSV-only
    sim.dev("4.17.21")
    doc = sim.run()
    assert {c["id"]: c["crosscheck"] for c in doc["closure"]} == {ID: "agree", "GHSA-osv": "n/a"} and {c["id"] for c in doc["lanes"]["deps"]["closed"]} == {ID, "GHSA-osv"}
    assert doc["leftovers"] == [] and doc["resolution"] == []
    body = (sim.out / "pr-body.md").read_text("utf-8")
    assert "Closure by resolved versions: 2 of 2 fixable ids closed" in body and "cross-check" not in body


def test_trivy_disagreeing_with_the_versions_is_in_the_document_and_the_body_and_closes_the_id_anyway(sim, monkeypatch):
    sim.dev("4.17.21")
    real = sim.trivy
    sim.trivy = lambda tree: real(tree) | {"Results": [{**real(tree)["Results"][0], "Vulnerabilities": [{"VulnerabilityID": ID, "PkgName": "lodash", "InstalledVersion": "4.17.21", "FixedVersion": "4.17.21", "Severity": "HIGH"}]}]}
    doc = sim.run()
    assert [(c["id"], c["crosscheck"]) for c in doc["closure"]] == [(ID, "trivy-open")] and [c["id"] for c in doc["lanes"]["deps"]["closed"]] == [ID]
    assert f"Trivy cross-check (trivy v0.0.0) disagrees: {ID} (trivy-open)" in (sim.out / "pr-body.md").read_text("utf-8")


def test_a_line_without_a_lockfile_has_unpredicted_ids_not_a_guessed_leftover(sim):
    sim.origin.git("checkout", "-q", "release-1.2")
    sim.origin.commit("drop the lock", {"package-lock.json": None})
    sim.origin.git("checkout", "-q", "development")
    sim.dev("4.17.21")
    doc = sim.run()
    assert [(c["id"], c["unpredicted"]) for c in doc["closure"]] == [(ID, resolve.NO_VERSION)] and doc["lanes"]["deps"]["closed"] == []
    assert doc["leftovers"][0]["reason"] == resolve.NO_VERSION and resolve.NO_VERSION in doc["codes"]


def gradle_line(sim, generator):
    sim.origin.git("checkout", "-q", "release-1.2")
    sim.origin.commit("gradle", GRADLE)
    sim.origin.git("checkout", "-q", "development")
    sim.dev("4.17.21")
    sim.gradle = generator
    sim.set_findings([vuln(ID, fixed="4.17.21")], age=timedelta(days=3))  # a stale artifact: the own scan


def test_the_own_scan_of_a_gradle_line_whose_resolution_failed_says_so_instead_of_nothing_to_fix(sim):
    gradle_line(sim, Generator(fail=resolve.RATE_LIMIT))
    doc = sim.run()
    assert doc["findings_source"] == "own-scan" and "findings: gradle-unresolved" in doc["codes"]
    assert [(r["lockfiles"], r["failure"]) for r in doc["resolution"]] == [(0, resolve.RATE_LIMIT)]


def test_the_own_scan_of_a_gradle_line_whose_resolution_worked_has_no_code_and_records_the_timing(sim):
    gradle_line(sim, Generator("4.1.100.Final", "4.1.100.Final", "4.1.100.Final"))
    doc = sim.run()
    assert doc["findings_source"] == "own-scan" and "findings: gradle-unresolved" not in doc["codes"]
    assert doc["resolution"] and all(r["failure"] is None and r["lockfiles"] == 1 for r in doc["resolution"])


def test_the_toolchain_of_a_gradle_build_in_the_root_names_gradle():
    from sca.backport import evaluate
    from test_cli import tree_gh

    gh, _ = tree_gh({"gradlew": "", "build.gradle.kts": ""})
    assert evaluate.toolchain(gh, "o/r", "b" * 40, None) == {"gradle": "true"}
    gh, _ = tree_gh({"gradlew": "", "sub/build.gradle": ""})
    assert evaluate.toolchain(gh, "o/r", "b" * 40, None) == {}
