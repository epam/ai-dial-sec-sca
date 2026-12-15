"""The in-major bump (6): rewrites that keep the operator per ecosystem, the targeted lock update, the leftovers and the hygiene of bumps."""

import json
from datetime import timedelta

import pytest
from fakes import FakeRegistry
from test_locks_solver import Runner
from test_picks import Line
from test_picks_locks import LOCK, manifest, npm_lock
from worlds import NOW

from sca.backport import bumps, hygiene, picks
from sca.backport.findings import Record
from sca.backport.gitrepo import Git
from sca.backport.gradle import Poms
from sca.backport.locks.solver import Locks
from sca.backport.policy import DEFAULT_REGISTRIES
from sca.rules import norm


@pytest.mark.parametrize("spec, version, ok", [
    ("^1.0.0", "1.2.0", True), ("^1.0.0", "2.0.0", False), ("^0.2.3", "0.2.9", True), ("^0.2.3", "0.3.0", False), ("~1.2.3", "1.2.9", True),
    ("~1.2.3", "1.3.0", False), ("1.2.3", "1.2.3", True), ("1.2.3", "1.2.4", False), ("1.2.x", "1.2.9", True), (">=1.0.0 <2", "1.5.0", True),
    ("^1.0.0 || ^2.0.0", "2.3.0", True), ("*", "9.9.9", True), ("", "1.0.0", True),
    ("==1.0", "1.0.0", True), ("==1.0", "1.1", False), (">=1.0,<2", "1.5", True), (">=1.0,<1.2", "1.5", False), ("~=1.2.3", "1.2.9", True), ("~=1.2.3", "1.3.0", False),
    ("~=1.2", "1.9", True), ("!=1.5", "1.5", False), ("1.0.0 - 2.0.0", "1.5.0", False),
])
def test_what_a_specifier_admits(spec, version, ok):
    assert bumps.admits(spec, version) is ok


@pytest.mark.parametrize("spec, new", [
    ("^1.0.0", "^1.2.0"), ("~1.0.0", "~1.2.0"), ("1.0.0", "1.2.0"), ("==1.0", "==1.2.0"), ("~=1.0.1", "~=1.2.0"), (">=1.0,<1.1", None),
    ("^1.0.0 || ^2.0.0", None), ("1.0.x", None), ("<1.1", None), ("v1.0.0", "v1.2.0"),
])
def test_the_rewrite_keeps_the_operator_and_never_a_spec_that_misses_the_target(spec, new):
    assert bumps.retarget(spec, "1.2.0") == new


def test_edits_of_each_manifest_kind_change_only_the_named_specifier():
    pkg = '{\n  "dependencies": {\n    "lodash.merge": "~1.0.0",\n    "other": "~1.0.0"\n  }\n}\n'
    assert bumps.edit_manifest("a/package.json", pkg, "lodash.merge", "~1.0.0", "~1.2.0") == pkg.replace('"lodash.merge": "~1.0.0"', '"lodash.merge": "~1.2.0"')
    req = "Foo_Bar[extra]==1.0  # keep\nother==1.0\n"
    assert bumps.edit_manifest("requirements.txt", req, "foo-bar", "==1.0", "==1.2") == "Foo_Bar[extra]==1.2  # keep\nother==1.0\n"
    poetry = '[tool.poetry.dependencies]\npython = "^3.9"\nurllib3 = "^1.0.0"\nrequests = {version = "^2.0.0", extras = ["x"]}\n'
    assert bumps.edit_manifest("pyproject.toml", poetry, "urllib3", "^1.0.0", "^1.26.0").count("^1.26.0") == 1
    assert 'version = "^2.5.0"' in bumps.edit_manifest("pyproject.toml", poetry, "requests", "^2.0.0", "^2.5.0")
    pep = '[project]\ndependencies = [\n  "Requests[security]>=2.0,<3 ; python_version > \'3\'",\n]\n'
    assert bumps.edit_manifest("pyproject.toml", pep, "requests", ">=2.0,<3", ">=2.5,<3") == pep.replace(">=2.0,<3", ">=2.5,<3")
    assert bumps.edit_manifest("package.json", pkg, "missing", "1", "2") is None


def test_gradle_edits_touch_the_catalog_version_or_the_property_and_never_a_version_shared_with_another_coordinate():
    catalog = '[versions]\nguava = "31.0-jre"\njackson = "2.15.0"\n[libraries]\nguava = { module = "com.google.guava:guava", version.ref = "guava" }\n' \
              'core = { module = "com.fasterxml.jackson.core:jackson-core", version.ref = "jackson" }\nbind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }\n' \
              'lit = "org.x:lit:1.0"\ntab = { group = "org.x", name = "tab", version = "1.1" }\n'
    files = {"gradle/libs.versions.toml": catalog}
    edited, old = bumps.java_edit(files, norm("com.google.guava:guava"), "31.1-jre")
    assert old == "31.0-jre" and edited == {"gradle/libs.versions.toml": catalog.replace('guava = "31.0-jre"', 'guava = "31.1-jre"')}
    assert bumps.java_edit(files, norm("com.fasterxml.jackson.core:jackson-databind"), "2.15.4") is None  # shared ref
    assert bumps.java_edit(files, norm("org.x:lit"), "1.1")[0]["gradle/libs.versions.toml"].count('lit = "org.x:lit:1.1"') == 1
    assert 'version = "1.2"' in bumps.java_edit(files, norm("org.x:tab"), "1.2")[0]["gradle/libs.versions.toml"]
    build = "dependencies {\n    implementation \"org.a:b:${bVersion}\"\n    implementation \"org.a:c:$shared\"\n    implementation \"org.a:d:$shared\"\n}\n"
    props = {"gradle.properties": "bVersion=1.0\nshared=2.0\n", "build.gradle": build}
    assert bumps.java_edit(props, norm("org.a:b"), "1.4") == ({"gradle.properties": "bVersion=1.4\nshared=2.0\n"}, "1.0")
    assert bumps.java_edit(props, norm("org.a:c"), "2.4") is None
    assert bumps.java_edit({"build.gradle": 'dependencies { implementation "org.a:e:1.0" }\n'}, norm("org.a:e"), "1.1") is None  # a literal in the build file: no path


def rec(id_, pkg="lodash", fixed="1.2.0", installed=("1.0.0",), **kw):
    return Record(id_, norm(pkg), "lang", "HIGH", False, True, fixed, installed, **kw)


def test_the_target_is_the_highest_engine_target_or_the_shared_rule_on_the_records_and_else_a_reason():
    assert bumps.target([rec("a", upgrades=(("1.0.0", "1.2.0", None),)), rec("b", upgrades=(("1.1.0", "1.3.0", None),))]) == ("1.3.0", "")
    assert bumps.target([rec("a", fixed="1.2.0, 1.5.0")]) == ("1.2.0", "")  # own scan: no upgrades
    assert bumps.target([rec("a", fixed="2.0.0")]) == (None, "major-only")
    assert bumps.target([rec("a", fixed="", upgrades=(("1.0.0", None, "no_fixed_version"),))]) == (None, "no-fix")
    assert bumps.target([rec("a", upgrades=(("1.0.0", None, "version_unparsable"),))]) == (None, "version-unparsable")


PACKAGE = '{\n  "name": "app",\n  "dependencies": {\n    "lodash": "~1.0.0",\n    "ms": "^2.1.3",\n    "react": "^17.0.0"\n  }\n}\n'
ALL = {
    "package.json": PACKAGE, "requirements.txt": "six==1.0\n", "pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.9"\nurllib3 = "~1.0.0"\n',
    "gradle.properties": "jackson=2.15.0\n", "build.gradle": 'dependencies {\n    implementation "com.fasterxml.jackson.core:jackson-databind:${jackson}"\n}\n',
    "gradle/libs.versions.toml": '[versions]\nguava = "31.0-jre"\n[libraries]\nguava = { module = "com.google.guava:guava", version.ref = "guava" }\n',
    "Pipfile": '[packages]\nflask = "==1.0"\n', "pom.xml": "<project><dependencies><dependency><groupId>org.x</groupId><artifactId>y</artifactId><version>1.0</version></dependency></dependencies></project>",
}


def registry(published=None):
    r = FakeRegistry(NOW)
    r.available = {("npm", "lodash"): ["1.0.0", "1.2.0"], ("pypi", "six"): ["1.0", "1.2"], ("pypi", "urllib3"): ["1.0.0", "1.26.0"],
                   ("maven", "com.fasterxml.jackson.core:jackson-databind"): ["2.15.0", "2.15.4"], ("maven", "com.google.guava:guava"): ["31.0-jre", "31.1-jre"],
                   ("npm", "ms"): ["2.1.3"], ("npm", "react"): ["17.0.0"], **(published or {})}
    return r


def bump(line, records, registry=None, stack=None, locks=None, **kw):
    stack = stack or line.run()
    g = Git(line.repo.path)
    return stack, g, bumps.run(g, stack, list(records), Poms(registry or FakeRegistry(NOW)), locks=locks, registry=registry, **kw)


def shown(g, path):
    return g.show("HEAD", path).replace("\r\n", "\n")


def test_bumps_per_ecosystem_rewrite_the_declaration_keep_the_operator_and_commit_one_package_each_with_the_trailer(git_repo):
    line = Line(git_repo, ALL)
    records = [rec("CVE-1"), rec("CVE-2", "six", "1.2", ("1.0",)), rec("CVE-3", "urllib3", "1.26.0"), rec("CVE-4", "com.fasterxml.jackson.core:jackson-databind", "2.15.4", ("2.15.0",)),
               rec("CVE-5", "com.google.guava:guava", "31.1-jre", ("31.0-jre",))]
    stack, g, out = bump(line, records, registry())
    assert [(b.pkg, b.old, b.new, b.code) for b in out.bumps] == [
        ("com.fasterxml.jackson.core:jackson-databind", "2.15.0", "2.15.4", ""), ("com.google.guava:guava", "31.0-jre", "31.1-jre", ""),
        ("lodash", "1.0.0", "1.2.0", ""), ("six", "1.0", "1.2", ""), ("urllib3", "1.0.0", "1.26.0", "")]
    assert out.leftovers == {}
    assert '"lodash": "~1.2.0"' in shown(g, "package.json") and '"ms": "^2.1.3"' in shown(g, "package.json")
    assert shown(g, "requirements.txt") == "six==1.2\n" and 'urllib3 = "~1.26.0"' in shown(g, "pyproject.toml")
    assert shown(g, "gradle.properties") == "jackson=2.15.4\n" and 'guava = "31.1-jre"' in shown(g, "gradle/libs.versions.toml")
    first = out.bumps[2]
    message = g("log", "-1", "--format=%B", first.new_sha)
    assert message.splitlines()[0] == "fix(deps): bump lodash from 1.0.0 to 1.2.0" and "CVE-1" in message
    assert message.endswith("Backport-Bump: lodash@1.0.0>1.2.0\nBackport-lane: deps") and "Claude" not in message
    assert g("rev-list", "--count", f"{stack.head}..HEAD") == "5" and g("status", "--porcelain") == ""


def test_leftovers_pending_release_no_direct_path_major_only_unsupported_ecosystem_and_the_reasons_of_the_target(git_repo):
    line = Line(git_repo, ALL)
    records = [rec("CVE-1", "ms", "2.1.3", ("2.1.0",)), rec("CVE-2", "left-pad", "1.3.0"), rec("CVE-3", "react", "18.0.0", ("17.0.0",)), rec("CVE-4", "flask", "1.1", ("1.0",)),
               rec("CVE-5", "org.x:y", "1.1", ("1.0",)), rec("CVE-6", "nofix", "", ("1.0",)), rec("CVE-7", "lodash", "1.9.0"), rec("CVE-8", "six", "1.2", ("1.0",))]
    stack, g, out = bump(line, records, registry({("pypi", "six"): ["1.0"]}))
    assert out.leftovers == {"CVE-1": "pending-release", "CVE-2": "no-direct-path", "CVE-3": "major-only", "CVE-4": "bump: unsupported-ecosystem",
                             "CVE-5": "bump: unsupported-ecosystem", "CVE-6": "no-fix", "CVE-7": "no-fix", "CVE-8": "no-fix"}
    assert out.bumps == [] and g("rev-parse", "HEAD") == stack.head  # a leftover writes nothing


def test_an_ecosystem_whose_lockfile_is_not_supported_on_the_line_has_no_bumps_and_an_id_a_pick_closed_is_not_bumped(git_repo):
    line = Line(git_repo, ALL)
    stack = line.run()
    stack.line_codes.append("line: unsupported-lock (npm)")
    _, _, out = bump(line, [rec("CVE-1")], stack=stack)
    assert out.leftovers == {"CVE-1": "bump: unsupported-ecosystem"}
    stack.line_codes.clear()
    stack.picks.append(picks.Pick("d" * 40, "s", [], "picked: full", new_sha="e" * 40, closes=["CVE-1"]))
    assert bump(line, [rec("CVE-1")], stack=stack)[2].bumps == []


def test_a_bump_of_a_version_younger_than_the_minimum_is_held_with_the_day_it_is_old_enough_and_the_tree_is_left_clean(git_repo):
    line = Line(git_repo, ALL)
    fake = registry()
    fake.released[("npm", "lodash", "1.2.0")] = NOW - timedelta(days=1)
    stack, g, out = bump(line, [rec("CVE-1")], fake, age=hygiene.Age(fake, 3, NOW))
    held = out.bumps[0]
    assert (held.code, held.until, held.detail, held.new_sha) == ("hold: min-age", "2026-12-17", ("lodash@1.2.0",), None)
    assert out.leftovers == {"CVE-1": "hold: min-age"} and g("rev-parse", "HEAD") == stack.head and g("status", "--porcelain") == ""


def test_a_package_the_new_id_rule_holds_is_not_bumped(git_repo):
    line = Line(git_repo, ALL)
    stack, g, out = bump(line, [rec("CVE-1")], registry(), held={"lodash": ("CVE-9",)})
    assert [(b.code, b.detail, b.new_sha) for b in out.bumps] == [("hold: new-id", ("CVE-9",), None)] and out.leftovers == {"CVE-1": "hold: new-id"}
    assert g("rev-parse", "HEAD") == stack.head


@pytest.fixture
def locked(git_repo):
    return Line(git_repo, {"package.json": manifest(), LOCK: npm_lock(), "src/a.js": "a\n"})


def runner(update=None, ci=None, host="registry.npmjs.org"):
    """npm 10; the targeted update locks lodash 1.2.0 and rewrites the manifest with ``--save-exact`` as npm does."""
    def targeted(cwd):
        if update:
            return update
        (cwd / LOCK).write_text(npm_lock("1.2.0", host=host), "utf-8")
        data = json.loads((cwd / "package.json").read_text("utf-8"))
        data["dependencies"]["lodash"] = "1.2.0"
        (cwd / "package.json").write_text(json.dumps(data), "utf-8")

    return Runner({"npm": "10.9.2"}, {"npm install lodash@": targeted, "npm ci": lambda cwd: ci})


def test_the_lock_step_is_the_targeted_update_the_manifest_keeps_its_range_and_the_solver_check_runs(locked):
    r = runner()
    stack, g, out = bump(locked, [rec("CVE-1")], locks=Locks(r, env={}))
    assert out.bumps[0].new_sha and out.leftovers == {}
    assert r.commands()[0] == "npm install lodash@1.2.0 --package-lock-only --ignore-scripts --no-audit --no-fund --save-exact"
    assert "npm install --package-lock-only --ignore-scripts --no-audit --no-fund" in r.commands()[1:2] and any(c.startswith("npm ci --dry-run") for c in r.commands())
    assert shown(g, "package.json") == manifest()  # ^1.0.0 admits 1.2.0: no manifest change, no --save-exact residue
    assert '"version": "1.2.0"' in g.show("HEAD", LOCK) and g("diff", "--name-only", f"{stack.head}..HEAD") == LOCK


@pytest.mark.parametrize("effects, code, leftover", [
    ({"update": 1}, "skip: lock", "not-applied"), ({"ci": 1}, "revert: solver", "not-applied"), ({"host": "evil.example"}, "hold: new-source", "hold: new-source"),
])
def test_a_failed_update_a_failed_solver_check_and_an_unknown_source_take_the_bump_out_again(locked, effects, code, leftover):
    stack, g, out = bump(locked, [rec("CVE-1")], locks=Locks(runner(**effects), env={}), allowed=DEFAULT_REGISTRIES)
    assert (out.bumps[0].code, out.leftovers) == (code, {"CVE-1": leftover})
    assert g("rev-parse", "HEAD") == stack.head and g("status", "--porcelain") == ""
