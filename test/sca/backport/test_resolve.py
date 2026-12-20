"""Closure by resolved versions (RD16): the version gate per ecosystem, the Trivy cross-check, ``unpredicted``, the Gradle resolution in a scratch tree
with its timing and failures, and what the scans and the document show of it."""

import json
import shutil
import stat
import subprocess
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
        g = Git(git_repo.path, protected=())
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
    ({"package-lock.json": npm_lock(other="1.0.0")}, resolve.NO_LOCK),  # no entry of the package at Base
    ({"package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"resolved": "https://registry.npmjs.org/l.tgz"}}})}, resolve.NO_VERSION)])
def test_versions_that_cannot_be_read_make_the_id_unpredicted_with_the_reason(versions, files, reason):
    base, head = versions(files, files)
    out = resolve.closure([rec()], base, head, {"CVE-1"}, {"CVE-1"})
    assert out.closed == frozenset() and out.unpredicted == {"CVE-1": reason} and out.crosscheck == {"CVE-1": "n/a"}
    assert account.account("deps", [rec()], out.closed, unpredicted=out.unpredicted).leftovers == {"CVE-1": reason}  # neither closed nor a guessed leftover


def test_a_version_the_engine_cannot_order_is_no_version():
    out = resolve.closure([rec(fixed="not-a-version")], resolve.Tree({"lodash": {"1.0.0"}}), resolve.Tree({"lodash": {"1.0.1"}}), set(), set())
    assert out.unpredicted == {"CVE-1": resolve.VERSION_UNPARSABLE}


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

    def __call__(self, tree: Path, seconds: float = 60) -> None:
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
    return Git(git_repo.path, protected=()), base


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
    assert resolve.Gradle(gen).lockfiles(Git(git_repo.path, protected=()), "HEAD") == {} and gen.trees == []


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
            run(tmp_path, 60)
            continue
        with pytest.raises(Unresolved) as error:
            run(tmp_path, 60)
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
    assert [(c["id"], c["unpredicted"]) for c in doc["closure"]] == [(ID, resolve.NO_LOCK)] and doc["lanes"]["deps"]["closed"] == []
    assert doc["leftovers"][0]["reason"] == resolve.NO_LOCK and resolve.NO_LOCK in doc["codes"]


def gradle_line(sim, generator, dev=True):
    sim.origin.git("checkout", "-q", "release-1.2")
    sim.origin.commit("gradle", GRADLE)
    sim.origin.git("checkout", "-q", "development")
    if dev:
        sim.dev("4.17.21")
    else:
        sim.sync()
    sim.gradle = generator
    sim.set_findings([vuln(ID, fixed="4.17.21")], age=timedelta(days=3))  # a stale artifact: the own scan


def test_the_own_scan_of_a_gradle_line_whose_resolution_failed_says_so_instead_of_nothing_to_fix(sim):
    gradle_line(sim, Generator(fail=resolve.RATE_LIMIT))
    doc = sim.run()
    assert doc["findings_source"] == "own-scan" and "findings: gradle-unresolved" in doc["codes"]
    assert [(r["lockfiles"], r["failure"], r["used_for_scans"]) for r in doc["resolution"]][0] == (0, resolve.RATE_LIMIT, False)
    assert doc["resolution"][0]["detail"] == "boom" and doc["codes"] == ["findings: gradle-unresolved", "skip: no-trigger"]
    assert doc["lanes"]["deps"]["picks"] == [] and doc["stack"] == [] and doc["pr"]["action"] == "none" and doc["planned_writes"] == []  # no known ids: no deps PR (RD6)


def test_the_own_scan_of_a_gradle_line_whose_resolution_worked_has_no_code_and_records_the_timing(sim):
    gradle_line(sim, Generator("4.1.100.Final", "4.1.100.Final", "4.1.100.Final"))
    doc = sim.run()
    assert doc["findings_source"] == "own-scan" and "findings: gradle-unresolved" not in doc["codes"]
    assert doc["resolution"] and all(r["failure"] is None and r["lockfiles"] == 1 for r in doc["resolution"])


def test_the_toolchain_of_a_gradle_build_in_the_root_names_gradle():
    from sca.backport import evaluate
    from test_cli import tree_gh

    gh, _ = tree_gh({"gradlew": "", "build.gradle.kts": ""})
    assert evaluate.toolchain(gh, "b" * 40, None) == {"gradle": "true"}
    gh, _ = tree_gh({"gradlew": "", "sub/build.gradle": ""})
    assert evaluate.toolchain(gh, "b" * 40, None) == {}


# -- the real script, ecosystems, pins, reuse, budget -----------------------------------------------------------------------------------------
def script_repo(git_repo, gradlew):
    """A Gradle build with a wrapper and a ``gradlew`` that is ``gradlew`` (the text), committed executable."""
    git_repo.commit("gradle", GRADLE | {"gradlew": gradlew, "gradle/wrapper/gradle-wrapper.properties": "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.10-bin.zip\n"})
    git_repo.git("update-index", "--chmod=+x", "gradlew")
    git_repo.git("commit", "-q", "-m", "exec")
    return Git(git_repo.path, protected=())


def script_env(tmp_path):
    (tmp_path / "jdk").mkdir()
    return {"JAVA_HOME_21_X64": str(tmp_path / "jdk"), "GRADLE_USER_HOME": str(tmp_path / "gh"), "GRADLE_RETRY_PAUSES": "1 1", "COUNT": str(tmp_path / "count")}


needs = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("jq") is None, reason="bash and jq")


@needs
@pytest.mark.parametrize(("text", "attempts", "reason"), [("status code 429 from Maven Central", 3, resolve.RATE_LIMIT), ("Could not resolve io.netty:netty-codec", 1, resolve.GRADLE_FAILED)])
def test_the_real_script_retries_a_rate_limit_and_names_the_class_and_a_partial_run_credits_no_closure(git_repo, tmp_path, capfd, text, attempts, reason):
    g = script_repo(git_repo, f"#!/bin/sh\necho x >> \"$COUNT\"\nprintf 'io.netty:netty-codec:4.1.108.Final=x\\n' > gradle.lockfile\necho '{text}' >&2\nexit 1\n")
    gradle = resolve.Gradle(resolve.script_generator(script_env(tmp_path)))
    head = resolve.read(g, "HEAD", gradle)  # the failed run left a partial lockfile with the fixed version: it is not read
    assert (tmp_path / "count").read_text().count("x") == attempts and head.failures == {"maven": reason} and head.versions == {}
    base = resolve.Tree({"io-netty:netty-codec": {"4.1.100.Final"}}, failures={"maven": reason})
    out = resolve.closure([rec(pkg="io.netty:netty-codec", fixed="4.1.105.Final")], base, head, set(), set())
    assert out.closed == frozenset() and out.unpredicted == {"CVE-1": reason}
    assert gradle.runs[0]["failure"] == reason and gradle.runs[0]["lockfiles"] == 0
    assert text in gradle.runs[0]["detail"] and f"gradle-failure: {reason.split(': ')[1].replace('gradle-resolution', 'resolution')}" in gradle.runs[0]["detail"]
    assert text in capfd.readouterr().err  # the same tail in the job log


@needs
def test_the_real_script_with_a_working_gradlew_gives_the_lockfiles(git_repo, tmp_path):
    g = script_repo(git_repo, "#!/bin/sh\ngraph=${4#*=}\nmkdir -p app \"$graph\"\nprintf 'io.netty:netty-codec:4.1.108.Final=x\\n' > app/gradle.lockfile\necho '{}' > \"$graph/graph-a.json\"\n")
    found = resolve.Gradle(resolve.script_generator(script_env(tmp_path))).lockfiles(g, "HEAD")
    assert list(found) == ["app/gradle.lockfile"]


@needs
def test_the_script_is_killed_at_the_budget_and_the_class_is_time_budget(git_repo, tmp_path, monkeypatch):
    script = tmp_path / "slow.sh"
    script.write_text("sleep 20\n")
    monkeypatch.setattr(resolve, "GENERATOR", script)
    with pytest.raises(Unresolved) as error:
        resolve.script_generator()(tmp_path, 1)
    assert error.value.reason == resolve.TIME_BUDGET


def test_a_broken_lock_of_one_ecosystem_does_not_make_the_ids_of_the_others_unpredicted(versions):
    poetry = (DATA / "poetry-2.lock").read_text("utf-8")
    pair = 'name = "aiohttp"\nversion = "3.14.3"'
    base, head = versions({"package-lock.json": "{", "poetry.lock": poetry}, {"package-lock.json": "{", "poetry.lock": poetry.replace(pair, pair.replace("3.14.3", "3.14.4"))})
    out = resolve.closure([rec("CVE-py", pkg="aiohttp", fixed="3.14.4"), rec("CVE-scoped", pkg="@scope/pkg"), rec("CVE-maven", pkg="a:b"), rec("CVE-ambiguous", pkg="lodash")], base, head, set(), set())
    assert out.closed == {"CVE-py"} and out.unpredicted == {"CVE-scoped": resolve.LOCK_UNPARSABLE, "CVE-ambiguous": resolve.LOCK_UNPARSABLE, "CVE-maven": resolve.NO_LOCK}


def test_exact_pins_of_requirements_files_are_resolved_versions_and_nothing_else_is(versions):
    base, head = versions({"requirements.txt": "flask==1.0\nrequests>=2\nurllib3[socks]==1.26.0 ; python_version > '3'\nDjango==3.*\n# note\n-r other.txt\n", "constraints-dev.txt": "idna==2.0 # c\n"},
                          {"requirements.txt": "flask==2.0\nrequests>=2\nurllib3[socks]==1.26.5 ; python_version > '3'\nDjango==3.*\n-r other.txt\n", "constraints-dev.txt": "idna==3.1 \\\n"})
    assert base.versions == {"flask": {"1.0"}, "urllib3": {"1.26.0"}, "idna": {"2.0"}} and head.versions["urllib3"] == {"1.26.5"} and head.versions["idna"] == {"3.1"}
    records = [rec("C-flask", pkg="flask", fixed="1.5"), rec("C-req", pkg="requests", fixed="2.5"), rec("C-dj", pkg="django", fixed="3.5"), rec("C-url", pkg="urllib3", fixed="1.26.2")]
    out = resolve.closure(records, base, head, set(), set())
    assert out.closed == {"C-flask", "C-url"} and out.unpredicted == {"C-req": resolve.NO_LOCK, "C-dj": resolve.NO_LOCK}  # a range or a wildcard is no resolved version


def test_commits_with_the_same_build_logic_share_one_resolution_and_another_build_file_does_not(git_repo):
    g, base = gradle_repo(git_repo)
    first = git_repo.git("rev-parse", "HEAD")
    git_repo.commit("code", {"src/App.java": "x\n"})
    same = git_repo.git("rev-parse", "HEAD")
    git_repo.commit("props", {"gradle.properties": "v=3\n"})
    gen = Generator("1", "2", "3")
    gradle = resolve.Gradle(gen)
    for rev in (base, first, same, "HEAD", same):
        gradle.lockfiles(g, rev)
    assert len(gen.trees) == 3 and [r["reused"] for r in gradle.runs if r["sha"] == same] == [True]  # recorded once, as reused


def test_the_budget_of_the_line_caps_every_run_and_a_spent_one_is_time_budget_without_a_run(git_repo):
    g, base = gradle_repo(git_repo)
    seen = []
    gen = Generator("1")
    gradle = resolve.Gradle(lambda tree, seconds: seen.append(seconds) or gen(tree, seconds), budget=100)
    gradle.lockfiles(g, base)
    assert seen == [pytest.approx(100, abs=1)]
    gradle.runs[0]["seconds"] = 100.0  # all of it was used
    with pytest.raises(Unresolved) as error:
        gradle.lockfiles(g, "HEAD")
    assert error.value.reason == resolve.TIME_BUDGET and seen == [pytest.approx(100, abs=1)] and gradle.runs[1]["failure"] == resolve.TIME_BUDGET
    assert resolve.read(g, "HEAD", gradle).failures == {"maven": resolve.TIME_BUDGET}


def test_a_scan_that_ran_without_the_generated_lockfiles_is_recorded_and_shown(git_repo):
    g, base = gradle_repo(git_repo)
    gradle = resolve.Gradle(Generator(fail=resolve.GRADLE_FAILED))
    assert gradle.scan_files(g, base) == {} and gradle.scan_files(g, "HEAD") == {} and gradle.scan_files(g, "HEAD") == {}
    assert [(r["failure"], r["used_for_scans"]) for r in gradle.runs] == [(resolve.GRADLE_FAILED, False), (None, False)]


@pytest.mark.parametrize("head", [{"requirements.txt": "flask>=1.0\n"}, {"requirements.txt": "flask~=1.0\n"}, {"requirements.in": "flask==2.0\n", "requirements.txt": "-r requirements.in\n"},
                                  {"requirements.txt": "-r base.txt\n", "base.txt": "flask==2.0\n"}, {"requirements.txt": "# flask==2.0\n"}])
def test_a_pin_gone_at_the_result_is_not_a_closure(versions, head):
    base, after = versions({"requirements.txt": "flask==1.0\n"}, head)
    out = resolve.closure([rec(pkg="flask", fixed="1.5")], base, after, set(), set())
    assert out.closed == frozenset() and out.unpredicted == {"CVE-1": resolve.NO_LOCK}


def test_a_pin_moved_to_a_safe_pin_closes_and_a_lock_entry_removed_still_closes(versions):
    base, after = versions({"requirements.txt": "flask==1.0\n"}, {"requirements.txt": "-r requirements-prod.txt\n", "requirements-prod.txt": "flask==2.0\n"})
    assert resolve.closure([rec(pkg="flask", fixed="1.5")], base, after, set(), set()).closed == {"CVE-1"}


def build_repo(git_repo):
    git_repo.commit("base", GRADLE | {"versions.properties": "a=1\n", "build-logic/settings.gradle.kts": "x\n", "build-logic/src/Plugin.kt": "1\n", "app/src/App.java": "1\n", "docs/readme.md": "1\n"})
    return Git(git_repo.path, protected=())


@pytest.mark.parametrize(("path", "again"), [("versions.properties", True), ("build-logic/src/Plugin.kt", True), ("libs.versions.toml", True), ("app/src/App.java", False), ("docs/readme.md", False)])
def test_the_build_key_follows_the_build_logic_incl_properties_toml_and_included_builds(git_repo, path, again):
    g = build_repo(git_repo)
    base = git_repo.git("rev-parse", "HEAD")
    git_repo.commit("change", {path: "changed\n"})
    gen = Generator("1", "2")
    gradle = resolve.Gradle(gen)
    gradle.lockfiles(g, base)
    gradle.lockfiles(g, "HEAD")
    assert len(gen.trees) == (2 if again else 1)


@pytest.mark.skipif(not Path("/proc/self/stat").exists() or shutil.which("bash") is None, reason="linux")
def test_the_budget_kill_takes_the_whole_process_group_with_it(tmp_path, monkeypatch):
    import time

    pid = tmp_path / "child.pid"
    script = tmp_path / "gen.sh"
    script.write_text(f"sleep 60 &\necho $! > {pid}\nsleep 60\n")
    monkeypatch.setattr(resolve, "GENERATOR", script)
    with pytest.raises(Unresolved) as error:
        resolve.script_generator()(tmp_path, 1)
    assert error.value.reason == resolve.TIME_BUDGET
    child = pid.read_text().strip()
    for _ in range(50):  # killed: gone, or a zombie nobody reaped yet
        stat = Path(f"/proc/{child}/stat")
        if not stat.exists() or stat.read_text().rsplit(")", 1)[1].split()[0] == "Z":
            break
        time.sleep(0.1)
    else:
        raise AssertionError("the child of the script survived the budget kill")


def test_with_no_known_ids_an_open_pr_stays_and_is_stale(sim):
    from test_scenarios import published

    sim.dev("4.17.21")
    published(sim, sim.run())
    gradle_line(sim, Generator(fail=resolve.GRADLE_FAILED), dev=False)
    doc = sim.run()
    assert doc["findings_source"] == "own-scan" and doc["codes"][-2:] == ["findings: gradle-unresolved", "pr: stale"] and doc["planned_writes"] == []


def test_an_artifact_sourced_gradle_line_is_not_stopped_by_a_failed_resolution(sim):
    sim.origin.git("checkout", "-q", "release-1.2")
    sim.origin.commit("gradle", GRADLE)
    sim.origin.git("checkout", "-q", "development")
    sim.dev("4.17.21")
    sim.gradle = Generator(fail=resolve.GRADLE_FAILED)
    doc = sim.run()
    assert doc["findings_source"].startswith("artifact") and doc["lanes"]["deps"]["picks"] and "findings: gradle-unresolved" not in doc["codes"]


# -- Git LFS in the scratch worktree --------------------------------------------------------------------------------------------------------
def lfs_repo(git_repo):
    import hashlib

    from sca.backport.gitrepo import neutral_attributes

    neutral_attributes(git_repo.path)  # as the clone of the engine: no filter, LFS files stay pointers
    data = b"JARDATA"
    oid = hashlib.sha256(data).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {len(data)}\n"
    store = git_repo.path / ".git" / "lfs" / "objects" / oid[:2] / oid[2:4]
    store.mkdir(parents=True)
    (store / oid).write_bytes(data)
    git_repo.commit("lfs", GRADLE | {".gitattributes": "*.jar filter=lfs diff=lfs merge=lfs -text\n", "gradle/wrapper/gradle-wrapper.jar": pointer})
    return Git(git_repo.path, protected=())


@pytest.mark.skipif(subprocess.run(["git", "lfs", "version"], capture_output=True, check=False).returncode != 0, reason="git-lfs")
def test_the_scratch_worktree_of_a_resolution_gets_the_lfs_files_and_the_clone_does_not(git_repo):
    g = lfs_repo(git_repo)
    seen = []
    store = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "lfs.storage", "GIT_CONFIG_VALUE_0": str(git_repo.path / ".git" / "lfs")}  # no LFS server in the test: the objects are local
    gradle = resolve.Gradle(lambda tree, seconds: seen.append((tree / "gradle/wrapper/gradle-wrapper.jar").read_bytes()), git_env=store)
    gradle.lockfiles(g, "HEAD")
    assert seen == [b"JARDATA"] and gradle.runs[0]["failure"] is None
    assert (git_repo.path / "gradle/wrapper/gradle-wrapper.jar").read_text().startswith("version https://git-lfs")  # the pick and verify paths keep pointers


def test_a_tree_with_lfs_files_and_no_git_lfs_fails_the_resolution_and_says_so(git_repo, monkeypatch):
    g = lfs_repo(git_repo)
    real = subprocess.run
    monkeypatch.setattr(resolve.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "git: 'lfs' is not a git command") if cmd[1:3] == ["lfs", "version"] else real(cmd, **kw))
    gradle = resolve.Gradle(Generator("1"))
    with pytest.raises(Unresolved, match="git lfs is not installed"):
        gradle.lockfiles(g, "HEAD")
    assert gradle.runs[0]["failure"] == resolve.GRADLE_FAILED and "git lfs is not installed" in gradle.runs[0]["detail"]


def test_a_tree_without_lfs_files_never_runs_git_lfs(git_repo, monkeypatch):
    g, _ = gradle_repo(git_repo)
    real, calls = subprocess.run, []
    monkeypatch.setattr(resolve.subprocess, "run", lambda cmd, **kw: calls.append(cmd) or real(cmd, **kw))
    assert resolve.Gradle(Generator("1")).lockfiles(g, "HEAD")
    assert not [c for c in calls if "lfs" in c]


def test_the_token_header_is_scoped_to_the_github_server_only(monkeypatch):
    from sca.backport.forge import github as gitrepo

    only = gitrepo.auth("tok")
    assert only["GIT_CONFIG_COUNT"] == "1" and [k for k in only if k.startswith("GIT_CONFIG_KEY")] == ["GIT_CONFIG_KEY_0"] and only["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://ghe.example.com/")
    assert gitrepo.auth("tok")["GIT_CONFIG_KEY_0"] == "http.https://ghe.example.com/.extraheader" and gitrepo.auth(None) == {}


def test_an_own_scan_gradle_line_without_resolution_still_runs_the_image_lane(tmp_path):
    sim = Sim(tmp_path, image_lane=True, pinned=True)  # the FROM is pinned to an old digest: the digest trigger
    sim.origin.git("checkout", "-q", "release-1.2")
    sim.origin.commit("gradle", GRADLE)
    sim.origin.git("checkout", "-q", "development")
    sim.dev("4.17.21")
    sim.gradle = Generator(fail=resolve.GRADLE_FAILED)
    sim.set_findings([sim.os_vuln(), vuln(ID, fixed="4.17.21")], age=timedelta(days=3))  # a stale artifact: the own scan
    deps = sim.run()
    image = sim.docs["image"]
    assert image["findings_source"] == deps["findings_source"] == "own-scan" and "findings: gradle-unresolved" in deps["codes"] and "digest" in image["triggers"]
    assert len(image["lanes"]["image"]["commits"]) == 1 and deps["lanes"]["deps"]["picks"] == [] and deps["lanes"]["deps"]["bumps"] == [] and deps["stack"] == []
    assert all(s.startswith("Dockerfile@") for s in image["stack"])


WENT_WRONG = """gradle: Gradle: network failure, retry in 30 s
> Task :resolveAndLockAllConfigurations FAILED
FAILURE: Build failed with an exception.
* What went wrong:
Execution failed for task ':resolveAndLockAllConfigurations'.
> Could not resolve io.netty:netty-codec:4.1.108.Final.
* Try:
> Run with --stacktrace option to get the stack trace.
BUILD FAILED in 12s
::error::Gradle failed to resolve dependencies
gradle-failure: resolution"""


def test_the_cause_in_the_pr_body_is_the_line_after_what_went_wrong_else_the_last_line_that_is_no_boilerplate():
    from sca.backport import render

    assert render.cause_of(WENT_WRONG) == "Execution failed for task ':resolveAndLockAllConfigurations'."
    assert render.cause_of("gradle: Gradle: network failure, retry in 30 s\nstatus code 429 from Maven Central\n::error::Gradle failed to resolve dependencies\ngradle-failure: rate-limit") \
        == "status code 429 from Maven Central"
    assert render.cause_of("::error::x\ngradle-failure: resolution\nBUILD FAILED") == ""


def test_the_failure_tail_in_the_job_log_cannot_run_workflow_commands(git_repo, capfd):
    g, _ = gradle_repo(git_repo)
    gradle = resolve.Gradle(lambda tree, seconds: (_ for _ in ()).throw(Unresolved(resolve.GRADLE_FAILED, "::add-mask::secret\n::error::x")))
    gradle.scan_files(g, "HEAD")
    lines = capfd.readouterr().err.splitlines()
    first, last = lines[0], lines[-1]
    assert first.startswith("::stop-commands::") and last == f"::{first.removeprefix('::stop-commands::')}::" and "::add-mask::secret" in lines


def test_the_lfs_steps_and_the_generator_share_one_deadline(git_repo):
    import time

    g = lfs_repo(git_repo)
    with pytest.raises(Unresolved) as error:
        resolve.lfs_tree(g, g("rev-parse", "HEAD"), git_repo.path / "x", time.monotonic() - 1, {})
    assert error.value.reason == resolve.TIME_BUDGET
    seen = []
    gradle = resolve.Gradle(lambda tree, seconds: seen.append(seconds), budget=100, git_env={"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "lfs.storage", "GIT_CONFIG_VALUE_0": str(git_repo.path / ".git" / "lfs")})
    if subprocess.run(["git", "lfs", "version"], capture_output=True, check=False).returncode == 0:
        gradle.lockfiles(g, "HEAD")
        assert 0 < seen[0] < 100  # what the LFS steps used is not left to Gradle


def credited(git_repo, base, steps, ids=("CVE-1",), pkg="lodash"):
    """The credit of ``ids`` over the commits of ``steps`` (each the files of one commit) on a Base with the files ``base``."""
    git_repo.commit("base", base)
    b = git_repo.git("rev-parse", "HEAD")
    shas = []
    for i, files in enumerate(steps):
        git_repo.commit(f"step {i}", files)
        shas.append((f"s{i}:full", git_repo.git("rev-parse", "HEAD")))
    return resolve.credit(Git(git_repo.path, protected=()), [rec(i, pkg) for i in ids], ids, b, shas)


def test_a_lock_only_step_is_credited_by_the_versions_its_lockfile_resolves(git_repo):
    out = credited(git_repo, {"package-lock.json": npm_lock(lodash="4.17.15")}, [{"other": "x\n"}, {"package-lock.json": npm_lock(lodash="4.17.21")}, {"other": "y\n"}])
    assert out == {"CVE-1": ("s1:full",)}


def test_the_first_step_after_which_no_unsafe_version_is_resolved_gets_the_credit(git_repo):
    out = credited(git_repo, {"package-lock.json": npm_lock(lodash="4.17.15")},
                   [{"package-lock.json": npm_lock(lodash="4.17.16")}, {"package-lock.json": npm_lock(lodash="4.17.21")}, {"package-lock.json": npm_lock(lodash="4.17.22")}])
    assert out == {"CVE-1": ("s1:full",)}


def test_a_step_that_leaves_one_of_several_unsafe_versions_is_not_credited(git_repo):
    old = {"package-lock.json": npm_lock(lodash=["4.17.15", "4.17.16"])}
    assert credited(git_repo, old, [{"package-lock.json": npm_lock(lodash=["4.17.21", "4.17.16"])}, {"package-lock.json": npm_lock(lodash="4.17.21")}]) == {"CVE-1": ("s1:full",)}


def test_a_maven_package_is_not_credited_by_versions_the_caller_falls_back(git_repo):
    assert credited(git_repo, {"build.gradle": "plugins {}\n"}, [{"build.gradle": "plugins { }\n"}], pkg="io.netty:netty-codec") == {}


def test_an_id_with_no_record_to_judge_is_not_credited_to_the_first_step(git_repo):
    git_repo.commit("base", {"package-lock.json": npm_lock(lodash="4.17.15")})
    b = git_repo.git("rev-parse", "HEAD")
    git_repo.commit("step", {"other": "x\n"})
    assert resolve.credit(Git(git_repo.path, protected=()), [], ["CVE-9"], b, [("s0:full", git_repo.git("rev-parse", "HEAD"))]) == {}
