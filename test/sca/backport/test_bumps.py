"""The in-major bump (6): rewrites that keep the operator per ecosystem, the targeted lock update, the leftovers and the hygiene of bumps."""

import json
import re
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fakes import FakeRegistry
from test_locks_solver import Runner
from test_picks import Line
from test_picks_locks import LOCK, manifest, npm_lock
from worlds import NOW

from sca.backport import bumps, hygiene, picks, result
from sca.backport.findings import Record
from sca.backport.gitrepo import Git
from sca.backport.gradle import Poms
from sca.backport.hygiene import gradle_ok
from sca.backport.locks.solver import Locks
from sca.backport.policy import DEFAULT_REGISTRIES
from sca.backport.registry import RegistryError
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
    assert bumps.edit_manifest("a/package.json", pkg, "lodash.merge", "~1.0.0", "~1.2.0", "dependencies") == pkg.replace('"lodash.merge": "~1.0.0"', '"lodash.merge": "~1.2.0"')
    req = "Foo_Bar[extra]==1.0  # keep\nother==1.0\n"
    assert bumps.edit_manifest("requirements.txt", req, "foo-bar", "==1.0", "==1.2") == "Foo_Bar[extra]==1.2  # keep\nother==1.0\n"
    poetry = '[tool.poetry.dependencies]\npython = "^3.9"\nurllib3 = "^1.0.0"\nrequests = {version = "^2.0.0", extras = ["x"]}\n'
    assert bumps.edit_manifest("pyproject.toml", poetry, "urllib3", "^1.0.0", "^1.26.0").count("^1.26.0") == 1
    assert 'version = "^2.5.0"' in bumps.edit_manifest("pyproject.toml", poetry, "requests", "^2.0.0", "^2.5.0")
    pep = '[project]\ndependencies = [\n  "Requests[security]>=2.0,<3 ; python_version > \'3\'",\n]\n'
    assert bumps.edit_manifest("pyproject.toml", pep, "requests", ">=2.0,<3", ">=2.5,<3") == pep.replace(">=2.0,<3", ">=2.5,<3")
    assert bumps.edit_manifest("package.json", pkg, "missing", "1", "2", "dependencies") is None
    both = '{\n  "dependencies": {\n    "x": "~1.0.0"\n  },\n  "peerDependencies": {\n    "x": "~1.0.0"\n  },\n  "devDependencies": {\n    "x": "~1.0.0"\n  }\n}\n'
    out = bumps.edit_manifest("package.json", both, "x", "~1.0.0", "~1.2.0", "devDependencies")
    assert out.count("~1.2.0") == 1 and out.index("~1.2.0") > out.index("devDependencies") and bumps.edit_manifest("package.json", both, "x", "~1.0.0", "~1.2.0", "peerDependencies") is None


def edit(files, pkg, to):
    found = bumps.java_position(files, norm(pkg))
    return found if isinstance(found, tuple) else (bumps.java_rewrite(found, files, to), found.old, found.covered)


def test_a_gradle_position_is_a_catalog_entry_a_property_or_the_literals_and_says_which_coordinates_it_covers():
    catalog = '[versions]\nguava = "31.0-jre"\njackson = "2.15.0"\n[libraries]\nguava = { module = "com.google.guava:guava", version.ref = "guava" }\n' \
              'core = { module = "com.fasterxml.jackson.core:jackson-core", version.ref = "jackson" }\nbind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }\n' \
              'lit = "org.x:lit:1.0"\ntab = { group = "org.x", name = "tab", version = "1.1" }\n'
    files = {"gradle/libs.versions.toml": catalog}
    assert edit(files, "com.google.guava:guava", "31.1-jre") == ({"gradle/libs.versions.toml": catalog.replace('guava = "31.0-jre"', 'guava = "31.1-jre"')}, "31.0-jre", {"com.google.guava:guava"})
    edited, old, covered = edit(files, "com.fasterxml.jackson.core:jackson-databind", "2.15.4")  # a shared [versions] key: one edit, two coordinates
    assert old == "2.15.0" and covered == {"com.fasterxml.jackson.core:jackson-core", "com.fasterxml.jackson.core:jackson-databind"} and 'jackson = "2.15.4"' in edited["gradle/libs.versions.toml"]
    assert edit(files, "org.x:lit", "1.1")[0]["gradle/libs.versions.toml"].count('lit = "org.x:lit:1.1"') == 1
    assert 'version = "1.2"' in edit(files, "org.x:tab", "1.2")[0]["gradle/libs.versions.toml"]
    build = "dependencies {\n    implementation \"org.a:b:${bVersion}\"\n    implementation \"org.a:c:$shared\"\n    implementation \"org.a:d:$shared\"\n}\n"
    props = {"gradle.properties": "bVersion=1.0\nshared=2.0\n", "build.gradle": build}
    assert edit(props, "org.a:b", "1.4") == ({"gradle.properties": "bVersion=1.4\nshared=2.0\n"}, "1.0", {"org.a:b"})
    assert edit(props, "org.a:c", "2.4") == ({"gradle.properties": "bVersion=1.0\nshared=2.4\n"}, "2.0", {"org.a:c", "org.a:d"})
    one_line = {"build.gradle": 'dependencies { implementation "org.a:e:1.0" }\n'}  # not an allowed line: the hygiene would hold the edit
    assert edit(one_line, "org.a:e", "1.1") == ("bump: unsupported-ecosystem", "a version form the bump does not rewrite")
    assert edit({"build.gradle": 'dependencies {\n    implementation "org.a:e:1.0"\n}\n'}, "org.a:e", "1.1")[1:] == ("1.0", {"org.a:e"})
    assert edit({"build.gradle": 'dependencies {\n    implementation "org.a:e:$ver"\n}\next { ver = "1.0" }\n'}, "org.a:e", "1.1")[1].startswith("an ext")


def test_a_property_used_beyond_dependency_versions_is_not_edited():
    files = {"gradle.properties": "v=1.0\n", "build.gradle": 'plugins {\n    id "x.y" version "${v}"\n}\ndependencies {\n    implementation "org.a:b:$v"\n}\n'}
    assert edit(files, "org.a:b", "1.1") == ("bump: shared-property", "property used outside dependency versions (build.gradle)")
    tasks = {"gradle.properties": "v=1.0\n", "build.gradle": 'dependencies {\n    implementation "org.a:b:$v"\n}\ntasks.register("t") { println "$v" }\n'}
    assert edit(tasks, "org.a:b", "1.1")[0] == "bump: shared-property"


def test_a_substitution_target_is_a_dependency_reference_of_the_property():
    files = {"gradle.properties": "g=33.0-jre\n", "build.gradle": "configurations.all {\n    resolutionStrategy {\n        dependencySubstitution {\n"
             "            substitute module('com.google.guava:guava:31.0.1-jre') using module(\"com.google.guava:guava:${g}\") because 'cve'\n        }\n    }\n}\n"}
    assert edit(files, "com.google.guava:guava", "33.1-jre")[0] == {"gradle.properties": "g=33.1-jre\n"}


def test_literals_in_string_and_map_notation_in_every_build_file_are_rewritten_and_other_versions_left():
    groovy = "dependencies {\n    implementation 'org.a:lit:1.0'\n    implementation group: 'org.a', name: 'lit', version: '1.0'\n    runtimeOnly 'org.a:lit:1.5'\n}\n"
    kotlin = 'dependencies {\n    implementation("org.a:lit:1.0")\n    implementation(group = "org.a", name = "lit", version = "1.0")\n}\n'
    files = {"build.gradle": groovy, "sub/build.gradle.kts": kotlin}
    edited, old, covered = edit(files, "org.a:lit", "1.2")
    assert old == "1.0" and covered == {"org.a:lit"} and set(edited) == set(files)
    assert edited["build.gradle"] == groovy.replace("1.0'", "1.2'") and edited["sub/build.gradle.kts"] == kotlin.replace("1.0", "1.2")
    assert gradle_ok(groovy, edited["build.gradle"]) and gradle_ok(kotlin, edited["sub/build.gradle.kts"])
    for path in ("buildSrc/build.gradle", "build-logic/conventions.gradle", "settings.gradle"):
        assert edit({path: 'dependencies {\n    implementation "org.a:lit:1.0"\n}\n'}, "org.a:lit", "1.1") == ("bump: unsupported-ecosystem", f"literal in build logic ({path})")


def rec(id_, pkg="lodash", fixed="1.2.0", installed=("1.0.0",), **kw):
    return Record(id_, norm(pkg), "lang", "HIGH", False, True, fixed, installed, **kw)


def test_the_target_is_the_highest_engine_target_or_the_shared_rule_on_the_records_and_else_a_reason():
    assert bumps.target([rec("a", upgrades=(("1.0.0", "1.2.0", None),)), rec("b", upgrades=(("1.1.0", "1.3.0", None),))]) == ("1.3.0", "")
    assert bumps.target([rec("a", fixed="1.2.0, 1.5.0")]) == ("1.2.0", "")  # own scan: no upgrades
    assert bumps.target([rec("a", fixed="2.0.0")]) == (None, "major-only")
    assert bumps.target([rec("a", fixed="", upgrades=(("1.0.0", None, "no_fixed_version"),))]) == (None, "no-fix")
    assert bumps.target([rec("a", upgrades=(("1.0.0", None, "version_unparsable"),))]) == (None, "version-unparsable")


def test_a_gradle_target_keeps_the_version_family_of_the_installed_version():
    guava = "com.google.guava:guava"
    jre = ("33.4.8-jre",)
    only_android = rec("a", guava, "33.7.2-android", jre, upgrades=(("33.4.8-jre", "33.7.2-android", None),))
    assert bumps.target([only_android], java=True) == (None, "no-fix")  # the engine's target is another family, no fixed version of the family
    assert bumps.target([only_android]) == ("33.7.2-android", "")  # not a Gradle package: the engine target stands
    both = rec("b", guava, "33.7.2-android, 33.7.2-jre", jre, upgrades=(("33.4.8-jre", "33.7.2-android", None),))
    assert bumps.target([both], java=True) == ("33.7.2-jre", "")
    assert bumps.target([rec("c", guava, "33.7.2-android, 33.7.2-jre", jre)], java=True) == ("33.7.2-jre", "")  # own scan: no upgrades
    assert bumps.target([rec("d", guava, "33.7.2-jre", jre, upgrades=(("33.4.8-jre", "33.7.2-jre", None),))], java=True) == ("33.7.2-jre", "")
    assert bumps.target([rec("e", guava, "34.0-jre", jre)], java=True) == (None, "major-only")  # the family is there, in another major
    plain = rec("f", "org.x:plain", "1.2.1, 1.2.1-android", ("1.2.0",))
    assert bumps.target([plain], java=True) == ("1.2.1", "")  # a plain release stays plain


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
    g = Git(line.repo.path, protected=())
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
    assert out.details["CVE-5"] == "declared in a pom.xml" and out.details["CVE-4"] == "the manifest has no bump rewrite"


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
    if code != "hold: new-source":  # a failed lock step says why, in the record too
        assert out.bumps[0].detail[0] == LOCK and "boom" in out.bumps[0].detail[1]
        shown_bump = result.deps_lane(None, None, out, SimpleNamespace(closed={}))["bumps"][0]
        assert shown_bump["detail"] == list(out.bumps[0].detail) and shown_bump["code"] == code
    assert g("rev-parse", "HEAD") == stack.head and g("status", "--porcelain") == ""


JACKSON = "com.fasterxml.jackson.core:jackson-"
SHARED = {"gradle.properties": "jv=2.15.0\nother=1.0\n", "build.gradle": f'dependencies {{\n    implementation "{JACKSON}databind:${{jv}}"\n    implementation "{JACKSON}core:${{jv}}"\n'
          f'    implementation "{JACKSON}annotations:${{jv}}"\n    implementation "org.a:o:${{other}}"\n}}\n'}


def published(*names, versions=("2.15.0", "2.15.4", "2.15.6")):
    return registry({("maven", JACKSON + n): list(versions) for n in names})


def test_a_shared_property_moves_once_to_the_highest_target_and_the_commit_names_every_id(git_repo):
    records = [rec("CVE-1", JACKSON + "databind", "2.15.4", ("2.15.0",)), rec("CVE-2", JACKSON + "core", "2.15.6", ("2.15.0",)), rec("CVE-3", JACKSON + "databind", "2.15.4", ("2.15.0",))]
    stack, g, out = bump(Line(git_repo, SHARED), records, published("databind", "core", "annotations"))
    assert [(b.old, b.new, b.code, b.ids) for b in out.bumps] == [("2.15.0", "2.15.6", "", ["CVE-1", "CVE-2", "CVE-3"])] and out.leftovers == {}
    assert out.bumps[0].moves == [JACKSON + n for n in ("annotations", "core", "databind")]
    assert shown(g, "gradle.properties") == "jv=2.15.6\nother=1.0\n" and len(g.lines("rev-list", f"{stack.head}..HEAD")) == 1
    assert "Closes: CVE-1, CVE-2, CVE-3\nMoves: " + f"{JACKSON}annotations, {JACKSON}core, {JACKSON}databind (jv 2.15.0 -> 2.15.6)\n" in g("log", "-1", "--format=%B")
    assert bumps.message("p", "1", "2", ["CVE-1"], "a, b (jv 1 -> 2)") == "fix(deps): bump p from 1 to 2\n\nCloses: CVE-1\nMoves: a, b (jv 1 -> 2)\n\nBackport-Bump: p@1>2\n" + bumps.LANE
    assert "Moves" not in bumps.message("p", "1", "2", ["CVE-1"])


def test_a_shared_property_stays_when_a_sibling_lacks_the_version_and_names_it(git_repo):
    records = [rec("CVE-1", JACKSON + "databind", "2.15.4", ("2.15.0",)), rec("CVE-2", JACKSON + "core", "2.15.4", ("2.15.0",))]
    reg = published("databind", "core")
    reg.available["maven", JACKSON + "annotations"] = ["2.15.0"]
    stack, g, out = bump(Line(git_repo, SHARED), records, reg)
    assert out.leftovers == {"CVE-1": "bump: shared-property", "CVE-2": "bump: shared-property"} and out.details["CVE-1"] == f"{JACKSON}annotations has no 2.15.4"
    assert g("rev-parse", "HEAD") == stack.head


def test_a_shared_property_is_not_moved_when_the_registry_cannot_confirm(git_repo):
    reg = published("databind", "core")
    reg.versions = lambda eco, pkg: (_ for _ in ()).throw(RegistryError(pkg))
    stack, g, out = bump(Line(git_repo, SHARED), [rec("CVE-1", JACKSON + "databind", "2.15.4", ("2.15.0",))], reg)
    assert out.leftovers == {"CVE-1": "bump: shared-property"} and out.details["CVE-1"] == f"registry cannot confirm {JACKSON}annotations" and g("rev-parse", "HEAD") == stack.head
    assert bumps.siblings_block(None, {"org.a:b"}, "1.0", "1.1") == "registry cannot confirm org.a:b"


def test_a_sibling_that_would_change_major_or_family_blocks_the_shared_position():
    reg = registry({("maven", "org.a:b"): ["1.0-jre", "1.1", "2.0-jre"]})
    assert bumps.siblings_block(reg, {"org.a:b"}, "1.0-jre", "1.1") == "org.a:b family"
    assert bumps.siblings_block(reg, {"org.a:b"}, "1.0-jre", "2.0-jre") == "org.a:b major"
    assert bumps.siblings_block(reg, {"org.a:b"}, "1.0-jre", "9.9-jre") == "org.a:b has no 9.9-jre"
    assert bumps.siblings_block(reg, {"org.a:b"}, "1.0", "1.1") is None


def test_a_property_used_as_a_plugin_version_and_a_literal_in_build_logic_are_leftovers_with_a_detail(git_repo):
    files = {"gradle.properties": "v=1.0\n", "build.gradle": 'plugins {\n    id "x.y" version "${v}"\n}\ndependencies {\n    implementation "org.a:b:$v"\n}\n',
             "buildSrc/build.gradle": 'dependencies {\n    implementation "org.a:lit:1.0"\n}\n', "package.json": '{"dependencies": {"capped": ">=1.0.0 <1.1.0"}}\n'}
    records = [rec("CVE-1", "org.a:b", "1.1", ("1.0",)), rec("CVE-2", "org.a:lit", "1.1", ("1.0",)), rec("CVE-3", "capped", "1.2.0", ("1.0.0",))]
    stack, g, out = bump(Line(git_repo, files), records, registry({("maven", "org.a:b"): ["1.0", "1.1"], ("maven", "org.a:lit"): ["1.0", "1.1"]}))
    assert out.leftovers == {"CVE-1": "bump: shared-property", "CVE-2": "bump: unsupported-ecosystem", "CVE-3": "no-direct-path"}
    assert out.details["CVE-1"] == "property used outside dependency versions (build.gradle)" and out.details["CVE-2"] == "literal in build logic (buildSrc/build.gradle)"
    assert out.details["CVE-3"] == "range upper bound excludes 1.2.0" and g("rev-parse", "HEAD") == stack.head


def test_a_literal_in_two_build_files_is_bumped_in_one_commit_and_another_version_stays(git_repo):
    files = {"a/build.gradle": "dependencies {\n    implementation 'org.a:lit:1.0'\n}\n", "b/build.gradle.kts": 'dependencies {\n    implementation(group = "org.a", name = "lit", version = "1.0")\n}\n',
             "c/build.gradle": "dependencies {\n    implementation 'org.a:lit:1.5'\n}\n"}
    stack, g, out = bump(Line(git_repo, files), [rec("CVE-1", "org.a:lit", "1.1", ("1.0",))], registry({("maven", "org.a:lit"): ["1.0", "1.1", "1.5"]}), allowed=DEFAULT_REGISTRIES)
    assert [(b.new, b.code) for b in out.bumps] == [("1.1", "")] and out.leftovers == {}
    assert "'org.a:lit:1.1'" in shown(g, "a/build.gradle") and 'version = "1.1"' in shown(g, "b/build.gradle.kts") and "lit:1.5" in shown(g, "c/build.gradle")
    assert sorted(g.lines("diff", "--name-only", f"{stack.head}..HEAD")) == ["a/build.gradle", "b/build.gradle.kts"]


@pytest.mark.parametrize("bad", ["1.2.4\nsystemProp.x=1", "1.2.4 ", "-1.0", "1.2;rm", "1.2.4\r\nx=1", "x1.0"])
def test_a_target_that_is_not_a_plain_version_is_unparsable_before_any_file_is_touched(git_repo, bad):
    """The target reaches gradle.properties, the catalog, package.json and pyproject.toml: none may be written."""
    files = {**ALL, "gradle.properties": "jackson=2.15.0\nguava=31.0-jre\n"}
    line = Line(git_repo, files)
    names = [("lodash", "1.0.0"), ("urllib3", "1.0.0"), ("com.fasterxml.jackson.core:jackson-databind", "2.15.0"), ("com.google.guava:guava", "31.0-jre")]
    records = [rec(f"CVE-{n}", p, bad, (v,), upgrades=((v, bad, None),)) for n, (p, v) in enumerate(names)]
    stack, g, out = bump(line, records, registry())
    assert out.bumps == [] and set(out.leftovers.values()) == {"version-unparsable"} and len(out.leftovers) == 4
    assert g("rev-parse", "HEAD") == stack.head and g("status", "--porcelain") == ""


def workspace_runner(extra, **kw):
    """npm that, like ``--save-exact`` in a workspace, also rewrites the manifest of another package."""
    inner = runner(**kw)
    base = inner.effects["npm install lodash@"]

    def targeted(cwd):
        base(cwd)
        extra(cwd)

    inner.effects["npm install lodash@"] = targeted
    return inner


def test_the_targeted_update_puts_back_every_other_manifest_npm_touched_and_checks_the_locked_version(tmp_path):
    root = tmp_path
    (root / "packages").mkdir()
    (root / "package.json").write_text(manifest(), "utf-8")
    (root / "packages" / "package.json").write_text('{"name": "member"}', "utf-8")
    (root / LOCK).write_text(npm_lock(), "utf-8")
    r = workspace_runner(lambda cwd: (cwd / "packages" / "package.json").write_text('{"name": "member", "dependencies": {"lodash": "1.2.0"}}', "utf-8"))
    assert Locks(r, env={}).update(root, LOCK, "lodash", "1.2.0", manifest=("package.json", manifest())) is None
    assert (root / "packages" / "package.json").read_text("utf-8") == '{"name": "member"}' and (root / "package.json").read_text("utf-8") == manifest()
    # the lock still has the old version: the update did not happen
    (root / LOCK).write_text(npm_lock(), "utf-8")
    quiet = Runner({"npm": "10.9.2"}, {})
    assert "locked at 1.0.0, not 1.2.0" in Locks(quiet, env={}).update(root, LOCK, "lodash", "1.2.0", manifest=("package.json", manifest()))


@pytest.mark.parametrize("pkg, version", [("--registry=http://x", "1.2.0"), ("lodash", "-1.2.0")])
def test_a_name_that_looks_like_an_option_never_reaches_a_command(tmp_path, pkg, version):
    (tmp_path / "package.json").write_text(manifest(), "utf-8")
    (tmp_path / LOCK).write_text(npm_lock(), "utf-8")
    r = Runner({"npm": "10.9.2"}, {})
    assert "refused" in Locks(r, env={}).update(tmp_path, LOCK, pkg, version)
    assert r.calls == []


def test_a_registry_that_cannot_tell_which_versions_exist_leaves_the_target_standing(git_repo):
    class Broken(FakeRegistry):
        def versions(self, ecosystem, package):
            raise RegistryError("unexpected answer (KeyError)")

    line = Line(git_repo, {"package.json": PACKAGE})
    _, _, out = bump(line, [rec("CVE-1")], Broken(NOW))
    assert [(b.pkg, b.new, b.code) for b in out.bumps] == [("lodash", "1.2.0", "")]


def test_a_dependency_substitution_source_is_no_declaration_of_the_version():
    build = """dependencies {
    implementation 'com.google.guava:guava:32.1.3-jre'
    constraints {
        implementation 'com.google.guava:guava:32.1.3-jre'
    }
}
configurations.all {
    resolutionStrategy.dependencySubstitution {
        substitute module("com.google.guava:guava:31.0.1-jre") using module("com.google.guava:guava:32.1.3-jre")
        substitute(module('org.old:thing:1.0')) using module('org.new:thing:2.0')
    }
}
"""
    assert bumps.java_version({"build.gradle": build}, norm("com.google.guava:guava")) == "32.1.3-jre"
    assert bumps.java_version({"build.gradle": build}, norm("org.old:thing")) is None
    assert bumps.java_version({"build.gradle": build}, norm("org.new:thing")) == "2.0"


@pytest.mark.parametrize(("version", "expected"), [
    ("1.2.3", ""), ("4.1.136.Final", ""), ("5.3.1.RELEASE", ""), ("2.0.0-M1", ""), ("2.0.0-RC2", ""), ("2.0.0-alpha", ""), ("2.0.0-beta3", ""), ("2.0.0-CR1", ""),
    ("2.0.0-SNAPSHOT", ""), ("2.0.0.GA", ""), ("33.4.8-jre", "jre"), ("32.0-android", "android"), ("12.10.2.jre8", "jre8"), ("12.10.2.jre11", "jre11"),
])
def test_the_version_family_names_the_flavour_and_release_qualifiers_have_none(version, expected):
    assert bumps.family(version) == expected


def test_the_family_filter_accepts_a_later_release_of_the_same_family_only():
    final = rec("n", "io.netty:netty-codec", "4.1.108.Final, 4.1.108", ("4.1.100.Final",))
    assert bumps.target([final], java=True)[0] in ("4.1.108.Final", "4.1.108")  # .Final and plain are one family
    milestone = rec("n", "org.example:lib", "2.0.1", ("2.0.0-M1",))
    assert bumps.target([milestone], java=True)[0] == "2.0.1"  # from a milestone to a plain release
    mssql = rec("m", "x:y", "1.0.2-jre8, 1.0.2-jre11", ("1.0.1-jre11",))
    assert bumps.target([mssql], java=True)[0] == "1.0.2-jre11"
    only_jre8 = rec("m", "x:y", "1.0.2-jre8", ("1.0.1-jre11",))
    assert bumps.target([only_jre8], java=True)[0] is None


def test_the_replaced_module_of_a_substitution_is_never_a_position_but_its_target_is():
    text = ("configurations.all {\n    resolutionStrategy {\n        dependencySubstitution {\n            substitute module('org.a:lit:1.0') using module('org.a:lit:1.0') because 'x'\n"
            "        }\n    }\n}\ndependencies {\n    implementation 'org.a:lit:1.0'\n}\n")
    edited, old, covered = edit({"build.gradle": text}, "org.a:lit", "1.1")
    assert old == "1.0" and covered == {"org.a:lit"}
    assert edited["build.gradle"] == text.replace("using module('org.a:lit:1.0')", "using module('org.a:lit:1.1')").replace("implementation 'org.a:lit:1.0'", "implementation 'org.a:lit:1.1'")
    only_source = "configurations.all {\n    resolutionStrategy {\n        dependencySubstitution {\n            substitute module('org.a:lit:1.0') using project(':x')\n        }\n    }\n}\n"
    assert edit({"build.gradle": only_source}, "org.a:lit", "1.1")[0] == "bump: unsupported-ecosystem"


def build_tree(*lines):
    return "dependencies {\n" + "".join(f"    {x}\n" for x in lines) + "}\n"


def test_a_property_or_literal_in_the_build_classpath_is_a_use_of_the_build_not_of_the_project():
    classpath = 'buildscript {\n    dependencies {\n        classpath "org.a:b:$v"\n    }\n}\n' + build_tree('implementation "org.a:b:$v"')
    assert edit({"gradle.properties": "v=1.0\n", "build.gradle": classpath}, "org.a:b", "1.1") == ("bump: shared-property", "property used outside dependency versions (build.gradle)")
    lit = 'buildscript {\n    dependencies {\n        classpath "org.a:lit:1.0"\n    }\n}\n'
    assert edit({"build.gradle": lit}, "org.a:lit", "1.1") == ("bump: unsupported-ecosystem", "a version form the bump does not rewrite")
    both = {"build.gradle": lit + build_tree('implementation "org.a:lit:1.0"')}
    assert edit(both, "org.a:lit", "1.1")[0]["build.gradle"] == lit + build_tree('implementation "org.a:lit:1.1"')


@pytest.mark.parametrize("script", ['println findProperty("v")', 'def x = project.property("v")', "def x = project.v", 'def x = providers.gradleProperty("v").get()',
                                    'val v: String by project', build_tree('implementation "org.a:b:$v"')])
def test_a_property_read_by_a_script_of_the_tree_is_used_beyond_dependency_versions(script):
    files = {"gradle.properties": "v=1.0\n", "build.gradle": build_tree('implementation "org.a:b:$v"')}
    assert edit(files, "org.a:b", "1.1")[2] == {"org.a:b"}
    assert bumps.java_position(files, norm("org.a:b"), {"gradle/x.gradle.kts": script}) == ("bump: shared-property", "property used outside dependency versions (gradle/x.gradle.kts)")


def test_a_property_defined_twice_and_a_map_notation_reference():
    files = {"gradle.properties": "v=1.0\n", "sub/gradle.properties": "v=1.0\n", "build.gradle": build_tree('implementation group: "org.a", name: "b", version: "$v"')}
    assert edit(files, "org.a:b", "1.1") == ("bump: shared-property", "property defined in several gradle.properties")
    assert edit({**files, "sub/gradle.properties": ""}, "org.a:b", "1.1")[0] == {"gradle.properties": "v=1.1\n"}
    kotlin = {"gradle.properties": "p=1.0\n", "build.gradle.kts": 'dependencies {\n    implementation("org.a:b:$p")\n    implementation(group = "org.a", name = "c", version = "${p}")\n}\n'}
    assert edit(kotlin, "org.a:b", "1.1") == ({"gradle.properties": "p=1.1\n"}, "1.0", {"org.a:b", "org.a:c"})


def test_a_platform_coordinate_of_a_shared_position_is_marked_in_the_moves():
    bom = "com.fasterxml.jackson:jackson-bom"
    core = {"gradle.properties": "jackson_core_version=2.21.5\n", "build.gradle": build_tree(
        'api("com.fasterxml.jackson.core:jackson-databind:${jackson_core_version}")', 'api platform("%s:${jackson_core_version}")' % bom,
        'implementation("com.fasterxml.jackson.dataformat:jackson-dataformat-yaml:${jackson_core_version}")')}
    pos = bumps.java_position(core, norm("com.fasterxml.jackson.core:jackson-databind"))
    assert bumps.labelled(pos) == ["com.fasterxml.jackson.core:jackson-databind", "com.fasterxml.jackson.dataformat:jackson-dataformat-yaml", f"{bom} (platform)"]
    assert bumps.moves(pos, "2.21.7").endswith(f"{bom} (platform) (jackson_core_version 2.21.5 -> 2.21.7)")


def test_a_package_of_a_shared_position_held_by_new_id_holds_the_whole_position(git_repo):
    records = [rec("CVE-1", JACKSON + "core", "2.15.4", ("2.15.0",)), rec("CVE-2", JACKSON + "databind", "2.15.4", ("2.15.0",))]
    stack, g, out = bump(Line(git_repo, SHARED), records, published("databind", "core", "annotations"), held={norm(JACKSON + "databind"): ("CVE-X",)})
    assert out.leftovers == {"CVE-1": "hold: new-id", "CVE-2": "hold: new-id"} and g("rev-parse", "HEAD") == stack.head and all(b.detail == ("CVE-X",) for b in out.bumps)


def test_a_sibling_that_carries_a_new_id_blames_the_shared_bump_and_the_round_after_holds_it(git_repo):
    line = Line(git_repo, SHARED)
    g, reg = Git(git_repo.path, protected=()), published("databind", "core", "annotations")
    records = [rec("CVE-1", JACKSON + "core", "2.15.4", ("2.15.0",))]
    sibling = (norm(JACKSON + "annotations"), "2.15.4")

    def build(held):
        stack = line.run([], reg)
        made = bumps.run(g, stack, records, Poms(reg), None, reg, None, None, held)
        return SimpleNamespace(stack=stack, bumps=made, packages={norm(b.pkg): bumps.introduced(b) for b in made.bumps if b.new_sha})

    built, info = hygiene.new_ids(build, lambda b: {"CVE-X": {sibling}} if any(sibling in p for p in b.packages.values()) else {}, set())
    assert sibling in bumps.introduced(build({}).bumps.bumps[0]) and info.held == {norm(JACKSON + "core"): ("CVE-X",)} and not info.dropped and not built.packages


def test_ids_of_packages_that_are_not_still_to_fix_stay_out_of_a_shared_bump(git_repo):
    now = (("2.15.0", "2.15.0", None),)  # a target the position is at already
    records = [rec("CVE-A", JACKSON + "annotations", "2.15.0", ("2.15.0",), upgrades=now), rec("CVE-B", JACKSON + "core", "2.15.4", ("2.15.0",)),
               rec("CVE-D", JACKSON + "databind", "2.15.0", ("2.15.0",), upgrades=now)]
    stack, g, out = bump(Line(git_repo, SHARED), records, published("databind", "core", "annotations"))
    assert [(b.ids, b.code) for b in out.bumps] == [(["CVE-B"], "")] and out.leftovers == {"CVE-A": "pending-release", "CVE-D": "pending-release"}


def test_a_shared_bump_verifies_with_its_moves_line_and_a_tampered_line_is_refused(git_repo):
    from dataclasses import replace

    from sca.backport import verify
    from sca.backport.publish import PublishGit

    records = [rec("CVE-1", JACKSON + "core", "2.15.4", ("2.15.0",)), rec("CVE-2", JACKSON + "databind", "2.15.4", ("2.15.0",))]
    stack, g, out = bump(Line(git_repo, SHARED), records, published("databind", "core", "annotations"), allowed=DEFAULT_REGISTRIES)
    (made,) = out.bumps
    p = PublishGit(git_repo.path, protected=())
    commits = verify.read(p, stack.base, g("rev-parse", "HEAD"))
    doc = {"lanes": {"deps": {"bumps": [{"package": made.pkg, "from": made.old, "to": made.new, "closes": made.ids, "commit": made.new_sha}]}}}
    verify.check_bump(p, commits)
    verify.check_messages(p, doc, commits)
    assert "Moves: " in commits[0].message
    for tampered in (commits[0].message.replace("Moves: ", "Moves: evil:x, "), re.sub(r"Moves: .*\n", "", commits[0].message)):
        bad = [replace(commits[0], message=tampered)]
        with pytest.raises(verify.Refusal):
            verify.check_bump(p, bad)
            verify.check_messages(p, doc, bad)


# ---------------------------------------------------------------- transitive: the lock-only update of a package no manifest declares


def entry(version, **requires):
    return {"version": version, "resolved": f"https://registry.npmjs.org/x-{version}.tgz", "integrity": f"sha512-{version}", **({"dependencies": requires} if requires else {})}


def tree_lock(lib="1.0.0", nested=None, other="1.0.0", parent_range="^1.0.0", parent="1.0.0", extra=None):
    """npm lock of ``app`` -> ``parent`` -> ``lib``; ``nested``: a second ``lib`` instance under ``holder``, which requires exactly that version."""
    packages = {"": {"name": "app", "dependencies": {"parent": "^1.0.0"}}, "node_modules/parent": entry(parent, lib=parent_range), "node_modules/lib": entry(lib),
                "node_modules/other": entry(other), **(extra or {})}
    if lib is None:  # the parent no longer depends on the package
        packages["node_modules/parent"] = entry(parent)
        del packages["node_modules/lib"]
    if nested:
        packages.update({"node_modules/parent/node_modules/holder": entry("1.0.0", lib=nested), "node_modules/parent/node_modules/holder/node_modules/lib": entry(nested)})
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages}, indent=2) + "\n"


def parent_manifest():
    return json.dumps({"name": "app", "engines": {"npm": "10.x"}, "dependencies": {"parent": "^1.0.0"}}, indent=2) + "\n"


def write(cwd, **versions):
    """The effect of a fake tool: the lock of ``tree_lock(**versions)`` in ``cwd`` (None: exit code 0)."""
    (cwd / LOCK).write_text(tree_lock(**versions), "utf-8")


def lib_runner(after, error=0):
    """npm 10 whose ``npm update lib`` leaves the lock ``after`` (the text) and exits with ``error``."""
    def update(cwd):
        if not error:
            (cwd / LOCK).write_text(after, "utf-8")
        return error

    return Runner({"npm": "10.9.2"}, {"npm update lib": update})


def transitive_line(git_repo, nested=None):
    return Line(git_repo, {"package.json": parent_manifest(), LOCK: tree_lock(nested=nested), "src/a.js": "a\n"})


def test_a_transitive_package_moves_by_the_lock_only_update_with_no_manifest_change_and_one_record_flag(git_repo):
    r = lib_runner(tree_lock("1.2.0"))
    stack, g, out = bump(transitive_line(git_repo), [rec("CVE-1", "lib")], locks=Locks(r, env={}))
    (made,) = out.bumps
    assert (made.transitive, made.old, made.new, made.code, made.leftover) == (True, "1.0.0", "1.2.0", "", "") and made.new_sha and out.leftovers == {}
    assert r.commands()[0] == "npm update lib --package-lock-only --ignore-scripts --no-audit --no-fund" and any(c.startswith("npm ci --dry-run") for c in r.commands())
    assert g("diff", "--name-only", f"{stack.head}..HEAD") == LOCK and shown(g, "package.json") == parent_manifest()  # the manifest and its dependencies stay
    message = g("log", "-1", "--format=%B", made.new_sha)
    assert "\nLock-only (transitive)\n" in message and message.endswith("Backport-Bump: lib@1.0.0>1.2.0\nBackport-lane: deps")
    assert result.deps_lane(None, None, out, SimpleNamespace(closed={}))["bumps"][0]["transitive"] is True


def test_a_transitive_package_the_lock_of_base_already_has_fixed_is_pending_release_in_uv(git_repo):
    uv = ('[project]\nname = "app"\nversion = "0.1"\ndependencies = ["fastapi"]\n[tool.uv]\nconstraint-dependencies = ["authlib>=1.9.1"]\n')
    lock = '[[package]]\nname = "authlib"\nversion = "1.9.3"\n[[package]]\nname = "fastapi"\nversion = "0.1.0"\n'
    _, _, out = bump(Line(git_repo, {"pyproject.toml": uv, "uv.lock": lock, "src/a.py": "a\n"}), [rec("CVE-1", "authlib", "1.9.1", ("1.7.0",))], locks=Locks(Runner({}, {}), env={}))
    assert out.bumps == [] and out.leftovers == {"CVE-1": "pending-release"}  # the finding is of the released version: Base has the fix


def test_a_transitive_npm_package_the_lock_of_base_already_has_fixed_is_pending_release(git_repo):
    _, _, out = bump(Line(git_repo, {"package.json": parent_manifest(), LOCK: tree_lock("1.2.0"), "src/a.js": "a\n"}), [rec("CVE-2", "lib")], locks=Locks(Runner({"npm": "10.9.2"}, {}), env={}))
    assert out.bumps == [] and out.leftovers == {"CVE-2": "pending-release"}


def test_an_unaffected_instance_in_another_major_does_not_block_the_update(git_repo):
    r = lib_runner(tree_lock("1.2.0", nested="2.0.0"))
    _, _, out = bump(transitive_line(git_repo, nested="2.0.0"), [rec("CVE-1", "lib")], locks=Locks(r, env={}))
    assert out.bumps[0].new_sha and out.leftovers == {}


def test_a_lock_with_an_instance_no_parent_admits_is_put_back_and_the_parent_is_named(git_repo):
    r = lib_runner(tree_lock("1.2.0", nested="1.0.0"))  # the hoisted lib moves; the one under holder is pinned to 1.0.0
    stack, g, out = bump(transitive_line(git_repo, nested="1.0.0"), [rec("CVE-1", "lib")], locks=Locks(r, env={}))
    (made,) = out.bumps
    assert (made.new_sha, made.code, made.leftover, made.detail) == (None, "", "parent-range", ("holder@1.0.0 requires 1.0.0",))
    assert out.leftovers == {"CVE-1": "parent-range"} and out.details == {"CVE-1": "holder@1.0.0 requires 1.0.0"}
    assert g("rev-parse", "HEAD") == stack.head and g("status", "--porcelain") == ""  # the lockfile is put back


def test_every_instance_safe_in_its_own_major_stands(git_repo):
    r = lib_runner(tree_lock("1.2.0", nested="1.2.0"))
    _, g, out = bump(transitive_line(git_repo, nested="1.0.0"), [rec("CVE-1", "lib")], locks=Locks(r, env={}))
    assert out.bumps[0].new_sha and out.leftovers == {}


def test_an_update_into_another_major_is_not_safe_and_names_the_parent(git_repo):
    r = lib_runner(tree_lock("2.0.0", parent_range=">=1.0.0"))
    _, g, out = bump(transitive_line(git_repo), [rec("CVE-1", "lib")], locks=Locks(r, env={}))
    assert (out.bumps[0].leftover, out.bumps[0].detail) == ("parent-range", ("parent@1.0.0 requires >=1.0.0",)) and g("status", "--porcelain") == ""


def test_a_failed_transitive_update_is_skip_lock(git_repo):
    _, _, out = bump(transitive_line(git_repo), [rec("CVE-1", "lib")], locks=Locks(lib_runner("", error=1), env={}))
    assert (out.bumps[0].code, out.bumps[0].detail[0], out.leftovers) == ("skip: lock", LOCK, {"CVE-1": "not-applied"}) and "boom" in out.bumps[0].detail[1]


def test_a_transitive_update_the_solver_check_refuses_is_reverted(git_repo):
    r = lib_runner(tree_lock("1.2.0"))
    r.effects["npm ci"] = lambda cwd: 1
    stack, g, out = bump(transitive_line(git_repo), [rec("CVE-1", "lib")], locks=Locks(r, env={}))
    assert (out.bumps[0].code, out.leftovers) == ("revert: solver", {"CVE-1": "not-applied"}) and g("rev-parse", "HEAD") == stack.head


def test_a_transitive_package_is_held_by_new_id(git_repo):
    r = lib_runner(tree_lock("1.2.0"))
    _, _, out = bump(transitive_line(git_repo), [rec("CVE-1", "lib")], locks=Locks(r, env={}), held={"lib": ("CVE-9",)})
    assert [(b.code, b.detail, b.new_sha) for b in out.bumps] == [("hold: new-id", ("CVE-9",), None)] and r.commands() == []


def test_the_direct_bump_of_a_parent_runs_before_the_transitive_one_and_what_it_already_fixed_makes_no_commit(git_repo):
    manifest_text = '{"name": "app", "engines": {"npm": "10.x"}, "dependencies": {"parent": "~1.0.0"}}\n'
    records = [rec("CVE-1", "lib"), rec("CVE-2", "parent", "1.0.5")]  # ``lib`` sorts first: the order is the rule, not the alphabet

    r = Runner({"npm": "10.9.2"}, {"npm install parent@": lambda cwd: write(cwd, parent="1.0.5"), "npm update lib": lambda cwd: write(cwd, parent="1.0.5", lib="1.2.0")})
    _, g, out = bump(Line(git_repo, {"package.json": manifest_text, LOCK: tree_lock()}), records, locks=Locks(r, env={}))
    assert [(b.pkg, b.transitive, b.code, bool(b.new_sha)) for b in out.bumps] == [("parent", False, "", True), ("lib", True, "", True)] and out.leftovers == {}
    assert [c.split()[1] for c in r.commands() if c.startswith(("npm install parent", "npm update"))] == ["install", "update"]
    assert shown(g, "package.json") == manifest_text  # ~1.0.0 admits 1.0.5: the lock only


def test_what_the_direct_bump_of_a_parent_already_fixed_makes_no_commit(git_repo):
    manifest_text = '{"name": "app", "engines": {"npm": "10.x"}, "dependencies": {"parent": "~1.0.0"}}\n'
    r = Runner({"npm": "10.9.2"}, {"npm install parent@": lambda cwd: write(cwd, lib="1.2.0", parent="1.0.5")})
    _, g, out = bump(Line(git_repo, {"package.json": manifest_text, LOCK: tree_lock()}), [rec("CVE-1", "lib"), rec("CVE-2", "parent", "1.0.5")], locks=Locks(r, env={}))
    assert [b.pkg for b in out.bumps] == ["parent"] and out.leftovers == {} and not any(c.startswith("npm update") for c in r.commands())


def test_a_package_in_no_supported_lockfile_stays_no_direct_path_with_locks(git_repo):
    line = Line(git_repo, {"package.json": parent_manifest(), LOCK: tree_lock(), "requirements.txt": "six==1.0\n", "build.gradle": "dependencies {}\n"})
    r = lib_runner(tree_lock("1.2.0"))
    _, _, out = bump(line, [rec("CVE-3", "idna", "3.7", ("3.0",)), rec("CVE-4", "org.x:y", "1.1", ("1.0",))], locks=Locks(r, env={}))
    assert out.leftovers == {"CVE-3": "no-direct-path", "CVE-4": "no-direct-path"} and out.bumps == [] and r.commands() == []


def test_a_transitive_bump_verifies_and_a_lock_only_commit_for_a_declared_package_is_refused(git_repo):
    from dataclasses import replace

    from sca.backport import verify
    from sca.backport.publish import PublishGit

    stack, g, out = bump(transitive_line(git_repo), [rec("CVE-1", "lib")], locks=Locks(lib_runner(tree_lock("1.2.0")), env={}))
    (made,) = out.bumps
    p = PublishGit(git_repo.path, protected=())
    commits = verify.read(p, stack.base, g("rev-parse", "HEAD"))
    doc = {"lanes": {"deps": {"bumps": [{"package": made.pkg, "from": made.old, "to": made.new, "closes": made.ids, "commit": made.new_sha}]}}}
    verify.check_bump(p, commits)
    verify.check_messages(p, doc, commits)
    for tampered in (commits[0].message.replace("Lock-only (transitive)\n", ""), commits[0].message.replace("lib@1.0.0>1.2.0", "lib@1.0.0>1.1.0")):
        bad = [replace(commits[0], message=tampered)]
        with pytest.raises(verify.Refusal):
            verify.check_bump(p, bad)
            verify.check_messages(p, doc, bad)


def test_a_transitive_commit_that_also_edits_a_manifest_is_refused(git_repo):
    from sca.backport import verify
    from sca.backport.publish import PublishGit

    stack, g, out = bump(transitive_line(git_repo), [rec("CVE-1", "lib")], locks=Locks(lib_runner(tree_lock("1.2.0")), env={}))
    (git_repo.path / "package.json").write_text(parent_manifest().replace("^1.0.0", "^1.0.1"), "utf-8")
    g("add", "-A")
    g("commit", "-q", "--amend", "--no-edit")
    p = PublishGit(git_repo.path, protected=())
    with pytest.raises(verify.Refusal):
        verify.check_bump(p, verify.read(p, stack.base, g("rev-parse", "HEAD")))


def test_a_parent_bump_that_dropped_the_package_leaves_nothing_to_update(git_repo):
    manifest_text = '{"name": "app", "engines": {"npm": "10.x"}, "dependencies": {"parent": "~1.0.0"}}\n'
    r = Runner({"npm": "10.9.2"}, {"npm install parent@": lambda cwd: write(cwd, lib=None, parent="1.0.5")})
    _, _, out = bump(Line(git_repo, {"package.json": manifest_text, LOCK: tree_lock()}), [rec("CVE-1", "lib"), rec("CVE-2", "parent", "1.0.5")], locks=Locks(r, env={}))
    assert [b.pkg for b in out.bumps] == ["parent"] and out.leftovers == {} and not any(c.startswith("npm update") for c in r.commands())


def test_from_and_to_are_the_entries_the_commit_moved_and_verify_derives_the_same(git_repo):
    from sca.backport import verify
    from sca.backport.publish import PublishGit

    r = lib_runner(tree_lock("1.0.0", nested="2.1.3"))  # an unaffected hoisted 1.0.0 stays; the affected nested 2.1.0 moves
    stack, g, out = bump(transitive_line(git_repo, nested="2.1.0"), [rec("CVE-1", "lib", "2.1.3", ("2.1.0",))], locks=Locks(r, env={}))
    (made,) = out.bumps
    assert (made.old, made.new, bool(made.new_sha)) == ("2.1.0", "2.1.3", True) and "from 2.1.0 to 2.1.3" in g("log", "-1", "--format=%B", made.new_sha)
    p = PublishGit(git_repo.path, protected=())
    commits = verify.read(p, stack.base, g("rev-parse", "HEAD"))
    verify.check_bump(p, commits)
    verify.check_messages(p, {"lanes": {"deps": {"bumps": [{"package": "lib", "from": made.old, "to": made.new, "closes": made.ids, "commit": made.new_sha}]}}}, commits)


def test_an_unaffected_entry_that_moves_too_is_part_of_from_and_to(git_repo):
    from sca.backport import verify
    from sca.backport.publish import PublishGit

    r = lib_runner(tree_lock("1.0.1", nested="2.1.3"))
    stack, g, out = bump(transitive_line(git_repo, nested="2.1.0"), [rec("CVE-1", "lib", "2.1.3", ("2.1.0",))], locks=Locks(r, env={}))
    (made,) = out.bumps
    assert (made.old, made.new) == ("1.0.0", "1.0.1")
    p = PublishGit(git_repo.path, protected=())
    verify.check_bump(p, verify.read(p, stack.base, g("rev-parse", "HEAD")))


def test_the_new_id_rule_blames_the_transitive_bump_for_every_entry_it_added_or_changed(git_repo):
    sub = {"node_modules/sub": entry("3.0.0")}  # a sub-dependency the new version pulls in
    r = lib_runner(tree_lock("1.2.0", nested="1.2.0", extra=sub))
    stack, g, out = bump(transitive_line(git_repo, nested="1.0.0"), [rec("CVE-1", "lib")], locks=Locks(r, env={}))
    assert {("lib", "1.2.0"), ("sub", "3.0.0")} <= hygiene.commit_packages(g, out.bumps[0].new_sha, Poms(FakeRegistry(NOW)))


def test_a_target_that_is_not_published_is_the_lowest_published_safe_version_or_no_fix(git_repo):
    fake = FakeRegistry(NOW)
    fake.available = {("npm", "lib"): ["1.0.0", "1.1.0", "1.2.0"]}
    r = lib_runner(tree_lock("1.2.0"))
    _, _, out = bump(transitive_line(git_repo), [rec("CVE-1", "lib", "1.0.5")], fake, locks=Locks(r, env={}))
    assert out.bumps[0].new_sha and r.commands()[0].startswith("npm update lib")  # 1.0.5 is unpublished: 1.1.0 is the target, npm moves within ranges


def test_a_transitive_target_with_no_published_safe_version_is_no_fix(git_repo):
    fake = FakeRegistry(NOW)
    fake.available = {("npm", "lib"): ["1.0.0"]}
    r = lib_runner(tree_lock("1.2.0"))
    _, _, out = bump(transitive_line(git_repo), [rec("CVE-1", "lib", "1.5.0")], fake, locks=Locks(r, env={}))
    assert out.bumps == [] and out.leftovers == {"CVE-1": "no-fix"} and r.commands() == []


def test_a_transitive_update_that_writes_a_manifest_is_skip_lock(git_repo):
    def touches(cwd):
        write(cwd, lib="1.2.0")
        (cwd / "package.json").write_text(parent_manifest().replace("^1.0.0", "^1.0.1"), "utf-8")

    r = Runner({"npm": "10.9.2"}, {"npm update lib": touches})
    stack, g, out = bump(transitive_line(git_repo), [rec("CVE-1", "lib")], locks=Locks(r, env={}))
    assert (out.bumps[0].code, out.bumps[0].detail[0]) == ("skip: lock", "package.json") and g("rev-parse", "HEAD") == stack.head and g("status", "--porcelain") == ""


def test_a_lock_in_a_subdirectory_is_updated_where_it_lives(git_repo):
    line = Line(git_repo, {"svc/package.json": parent_manifest(), f"svc/{LOCK}": tree_lock(), "src/a.js": "a\n"})
    r = lib_runner(tree_lock("1.2.0"))
    _, g, out = bump(line, [rec("CVE-1", "lib")], locks=Locks(r, env={}))
    assert out.bumps[0].new_sha and g("diff", "--name-only", "HEAD~1", "HEAD") == f"svc/{LOCK}" and any(cwd.name == "svc" for _, cwd, _ in r.calls)


def test_a_workspaces_root_lock_with_package_entries_takes_the_update(git_repo):
    def workspace_lock(lib):
        packages = json.loads(tree_lock(lib))["packages"]
        packages[""] = {"name": "app", "workspaces": ["packages/*"]}
        packages["packages/app"] = {"name": "app-a", "version": "1.0.0", "dependencies": {"parent": "^1.0.0"}}
        packages["node_modules/app-a"] = {"resolved": "packages/app", "link": True}
        return json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages}, indent=2) + "\n"

    def update(cwd):
        (cwd / LOCK).write_text(workspace_lock("1.2.0"), "utf-8")

    files = {"package.json": json.dumps({"name": "app", "engines": {"npm": "10.x"}, "workspaces": ["packages/*"]}), "packages/app/package.json": '{"name": "app-a", "dependencies": {"parent": "^1.0.0"}}',
             LOCK: workspace_lock("1.0.0")}
    _, g, out = bump(Line(git_repo, files), [rec("CVE-1", "lib")], locks=Locks(Runner({"npm": "10.9.2"}, {"npm update lib": update}), env={}))
    assert out.bumps[0].new_sha and out.leftovers == {} and g("diff", "--name-only", "HEAD~1", "HEAD") == LOCK
