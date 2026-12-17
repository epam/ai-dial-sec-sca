import pytest
from fakes import FakeRegistry
from worlds import NOW

from sca.backport.change import major_of
from sca.backport.gradle import Poms, declared, diff, managed

BUILD = """plugins {
    id 'org.springframework.boot' version '%(boot)s'
    id 'io.freefair.lombok' version '8.10'
}
dependencies {
    implementation platform('io.netty:netty-bom:%(netty)s')
    implementation 'org.flywaydb:flyway-core'
    implementation "org.example:lib:${libVersion}"
    api("org.example:kts:1.0")
    constraints { implementation('org.example:pinned:1.0') { because 'cve' } }
}
configurations.all { resolutionStrategy { force 'org.example:forced:1.0' } }
checkstyle {
    toolVersion = '10.21.4'
}
"""
PROPS = "libVersion=%(lib)s\n"


def tree(boot="3.5.1", netty="4.1.100", lib="1.0.0", build=BUILD):
    values = {"boot": boot, "netty": netty, "lib": lib}
    return {"build.gradle": build % values, "gradle.properties": PROPS % values}


def pom(*managed_entries, parent=None, props=None, imports=()):
    entries = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>" for g, a, v in managed_entries)
    entries += "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version><type>pom</type><scope>import</scope></dependency>" for g, a, v in imports)
    head = f"<parent><groupId>{parent[0]}</groupId><artifactId>{parent[1]}</artifactId><version>{parent[2]}</version></parent>" if parent else ""
    properties = "<properties>" + "".join(f"<{k}>{v}</{k}>" for k, v in (props or {}).items()) + "</properties>"
    return f'<project xmlns="http://maven.apache.org/POM/4.0.0">{head}{properties}<dependencyManagement><dependencies>{entries}</dependencies></dependencyManagement></project>'


@pytest.fixture
def registry():
    r = FakeRegistry(NOW)
    boot = lambda v, flyway: pom(("org.flywaydb", "flyway-core", flyway), ("org.example", "unused", "1.0"), props={"flyway.version": "0"})
    r.poms["org.springframework.boot", "spring-boot-dependencies", "3.5.1"] = boot("3.5.1", "11.1.0")
    r.poms["org.springframework.boot", "spring-boot-dependencies", "3.5.2"] = boot("3.5.2", "11.2.0")
    r.poms["org.springframework.boot", "spring-boot-dependencies", "4.0.0"] = boot("4.0.0", "12.0.0")
    r.poms["io.netty", "netty-bom", "4.1.100"] = pom(("io.netty", "netty-all", "4.1.100"))
    r.poms["io.netty", "netty-bom", "4.1.101"] = pom(("io.netty", "netty-all", "4.1.101"))
    return r


def test_declarations_of_every_style():
    d = declared(tree())
    assert d.versions["plugin:org.springframework.boot"] == {"3.5.1"} and d.versions["tool:checkstyle"] == {"10.21.4"}
    assert d.versions["org.flywaydb:flyway-core"] == {None} and d.versions["org.example:lib"] == {"1.0.0"}  # unversioned, ${property} from gradle.properties
    assert d.versions["org.example:kts"] == {"1.0"} and d.versions["org.example:pinned"] == {"1.0"} and d.versions["org.example:forced"] == {"1.0"}
    assert d.boms == {"io.netty:netty-bom", "plugin:org.springframework.boot"}


def test_catalog_and_pom_declarations():
    catalog = '[versions]\nokhttp = "4.12.0"\n[libraries]\nokhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }\n[plugins]\nboot = { id = "org.springframework.boot", version = "3.5.1" }\n'
    changed = catalog.replace("4.12.0", "5.0.0").replace("3.5.1", "3.5.9")
    result = diff({"gradle/libs.versions.toml": catalog}, {"gradle/libs.versions.toml": changed}, Poms(FakeRegistry(NOW)))
    assert [(c.pkg, c.major, c.note) for c in result.changes] == [("com.squareup.okhttp3:okhttp", True, ""), ("plugin:org.springframework.boot", False, ""),
                                                                  ("plugin:org.springframework.boot", True, "bom unreadable")]  # the catalog Boot plugin is a BOM
    xml = lambda parent, jackson: (f'<project xmlns="http://maven.apache.org/POM/4.0.0"><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>{parent}</version></parent>'
                                   f'<properties><j>{jackson}</j></properties><dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>${{j}}</version></dependency></dependencies></project>')
    registry = FakeRegistry(NOW)  # the parent pom is unreadable: reported, not guessed
    result = diff({"pom.xml": xml("3.5.1", "2.18.1")}, {"pom.xml": xml("4.0.0", "2.18.4")}, Poms(registry))
    assert [(c.pkg, c.major, c.note) for c in result.changes] == [
        ("com.fasterxml.jackson.core:jackson-databind", False, ""), ("parent:org.springframework.boot:spring-boot-starter-parent", True, ""),
        ("parent:org.springframework.boot:spring-boot-starter-parent", True, "bom unreadable")]


@pytest.mark.parametrize("version, expected", [("4.2.21.Final", (4,)), ("3.5.15", (3,)), ("33.7.2-jre", (33,)), ("12.10.2.jre11", (12,)), ("0.11.3", (0, 11)),
                                               ("20260719", ()), ("2026.0.1", ()), ("24.1", (24,)), ("1.2.3.RELEASE", (1,)),
                                               ("r09", None), ("latest.release", None), ("+", None), ("[1.0,2.0)", None), ("${x}", None)])
def test_java_versions_have_the_documented_majors(version, expected):
    assert major_of(version) == expected


def test_a_literal_property_plugin_or_tool_major_is_held_and_in_major_is_not(registry):
    old = tree()
    new = tree(boot="3.5.2", lib="2.0.0", build=BUILD.replace("10.21.4", "14.5.0").replace("8.10", "9.8.3"))
    result = diff(old, new, Poms(registry))
    assert {c.pkg: c.major for c in result.changes} == {"org.example:lib": True, "plugin:io.freefair.lombok": True, "tool:checkstyle": True, "plugin:org.springframework.boot": False}
    assert result.added == []


def test_added_and_removed_declarations_are_not_major_changes_but_added_ones_are_new(registry):
    result = diff(tree(), tree(build=BUILD.replace("api(\"org.example:kts:1.0\")", "api(\"org.example:fresh:5.0\")")), Poms(registry))
    assert result.held() == [] and result.added == ["org.example:fresh"]


def test_a_unparsable_version_holds(registry):
    result = diff(tree(), tree(lib="[1.0,2.0)"), Poms(registry))
    assert [(c.pkg, c.note) for c in result.held()] == [("org.example:lib", "unparsable")]


def test_a_bom_change_exposes_the_major_of_an_unversioned_declaration(registry):
    quiet = diff(tree(boot="3.5.1"), tree(boot="3.5.2"), Poms(registry))
    assert quiet.held() == []
    loud = diff(tree(boot="3.5.1"), tree(boot="4.0.0"), Poms(registry))
    assert [(c.pkg, c.old, c.new, c.note) for c in loud.held() if c.pkg == "org.flywaydb:flyway-core"] == [
        ("org.flywaydb:flyway-core", ("11.1.0",), ("12.0.0",), "bom org.springframework.boot:spring-boot-dependencies")]
    assert all(c.pkg != "org.example:unused" for c in loud.held())  # managed but not declared by the repo


def test_a_platform_bom_is_expanded_too_and_an_unreadable_bom_holds(registry):
    assert diff(tree(netty="4.1.100"), tree(netty="4.1.101"), Poms(registry)).held() == []
    del registry.poms["io.netty", "netty-bom", "4.1.101"]
    held = diff(tree(netty="4.1.100"), tree(netty="4.1.101"), Poms(registry)).held()
    assert [(c.pkg, c.note) for c in held] == [("io.netty:netty-bom", "bom unreadable")]


def test_managed_follows_parent_properties_and_imports_to_the_depth(registry):
    registry.poms["g", "top", "1"] = pom(("g", "own", "${v}"), parent=("g", "mid", "1"), imports=[("g", "inner", "1")])
    registry.poms["g", "mid", "1"] = pom(parent=("g", "root", "1"), props={"x": "1"})
    registry.poms["g", "root", "1"] = pom(props={"v": "7.0"})
    registry.poms["g", "inner", "1"] = pom(("g", "deep", "2.0"), imports=[("g", "inner", "1")])  # a cycle ends at the depth
    assert managed(Poms(registry), "g", "top", "1") == {"g:own": "7.0", "g:deep": "2.0"}


def test_poms_are_read_once_per_coordinate(registry):
    calls = []
    registry.pom = lambda *key: (calls.append(key), FakeRegistry.pom(registry, *key))[1]
    poms = Poms(registry)
    diff(tree(netty="4.1.100"), tree(netty="4.1.101"), poms)
    diff(tree(netty="4.1.100"), tree(netty="4.1.101"), poms)
    assert len(calls) == 2


def test_a_one_line_tool_block_is_a_tool_version():
    assert declared({"build.gradle": "checkstyle { toolVersion = '10.0' }\n"}).versions == {"tool:checkstyle": {"10.0"}}


def test_a_catalog_platform_alias_is_a_bom(registry):
    catalog = '[versions]\nnetty = "%s"\n[libraries]\nnetty-bom = { module = "io.netty:netty-bom", version.ref = "netty" }\nflyway = { module = "org.flywaydb:flyway-core" }\n'
    build = "dependencies {\n    implementation platform(libs.netty.bom)\n    implementation libs.flyway\n}\n"
    registry.poms["io.netty", "netty-bom", "4.1.100"] = pom(("org.flywaydb", "flyway-core", "11.0"))
    registry.poms["io.netty", "netty-bom", "5.0.0"] = pom(("org.flywaydb", "flyway-core", "12.0"))
    side = lambda v: {"gradle/libs.versions.toml": catalog % v, "build.gradle": build}
    assert declared(side("4.1.100")).boms == {"io.netty:netty-bom"}
    held = diff(side("4.1.100"), side("5.0.0"), Poms(registry)).held()
    assert [(c.pkg, c.old, c.new) for c in held if c.pkg == "org.flywaydb:flyway-core"] == [("org.flywaydb:flyway-core", ("11.0",), ("12.0",))]


def test_spring_dependency_management_mavenbom_is_a_bom():
    d = declared({"build.gradle": "dependencyManagement {\n    imports {\n        mavenBom 'org.springframework.cloud:spring-cloud-dependencies:2024.0.0'\n    }\n}\n"})
    assert d.boms == {"org.springframework.cloud:spring-cloud-dependencies"} and d.versions["org.springframework.cloud:spring-cloud-dependencies"] == {"2024.0.0"}


def test_managed_versions_inherit_through_the_parent_chain_and_a_child_overrides(registry):
    """The shape of spring-boot-starter-parent: no entries of its own, the BOM is its parent."""
    registry.poms["org.springframework.boot", "spring-boot-dependencies", "3.5.1"] = pom(("org.flywaydb", "flyway-core", "${flyway.version}"), ("g", "kept", "1.0"), props={"flyway.version": "11.1.0"})
    registry.poms["org.springframework.boot", "spring-boot-dependencies", "4.0.0"] = pom(("org.flywaydb", "flyway-core", "${flyway.version}"), ("g", "kept", "1.0"), props={"flyway.version": "12.0.0"})
    for v in ("3.5.1", "4.0.0"):
        registry.poms["org.springframework.boot", "spring-boot-starter-parent", v] = pom(("g", "kept", "2.0"), parent=("org.springframework.boot", "spring-boot-dependencies", v))
    assert managed(Poms(registry), "org.springframework.boot", "spring-boot-starter-parent", "3.5.1") == {"org.flywaydb:flyway-core": "11.1.0", "g:kept": "2.0"}
    project = lambda v: (f'<project xmlns="http://maven.apache.org/POM/4.0.0"><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>{v}</version></parent>'
                         "<dependencies><dependency><groupId>org.flywaydb</groupId><artifactId>flyway-core</artifactId></dependency></dependencies></project>")
    held = diff({"pom.xml": project("3.5.1")}, {"pom.xml": project("4.0.0")}, Poms(registry)).held()
    assert [(c.pkg, c.old, c.new) for c in held if c.note.startswith("bom ")] == [("org.flywaydb:flyway-core", ("11.1.0",), ("12.0.0",))]


def test_a_bom_with_several_versions_in_a_tree_is_compared_for_each(registry):
    build = "dependencies {\n    implementation platform('io.netty:netty-bom:%s')\n    implementation platform('io.netty:netty-bom:%s')\n    implementation 'org.flywaydb:flyway-core'\n}\n"
    registry.poms["io.netty", "netty-bom", "1"] = pom(("org.flywaydb", "flyway-core", "11.0"))
    registry.poms["io.netty", "netty-bom", "2"] = pom(("org.flywaydb", "flyway-core", "11.5"))
    registry.poms["io.netty", "netty-bom", "3"] = pom(("org.flywaydb", "flyway-core", "12.0"))
    held = diff({"build.gradle": build % ("1", "2")}, {"build.gradle": build % ("1", "3")}, Poms(registry)).held()
    assert [(c.pkg, c.old, c.new) for c in held if c.note.startswith("bom ")] == [("org.flywaydb:flyway-core", ("11.0", "11.5"), ("11.0", "12.0"))]


def test_a_block_ends_at_its_closing_brace():
    build = "checkstyle {\n    toolVersion = '1'\n}\nother {\n}\nversion = '2.0'\nspotless {\n    version = '3'\n}\n"
    assert declared({"build.gradle": build}).versions == {"tool:checkstyle": {"1"}}


def test_a_version_with_a_property_and_a_suffix_is_read():
    assert declared({"build.gradle": 'dependencies { implementation "g:a:${v}-jre" }\nforce "g:b:${x.y}"\n', "gradle.properties": "v=1.0\n"}).versions == {"g:a": {"1.0-jre"}, "g:b": {"${x.y}"}}


MODULES = {"a/build.gradle": "dependencies {\n    implementation 'g:x:1.0'\n}\n", "b/build.gradle": "dependencies {\n    implementation 'g:x:1.0'\n}\n"}


def test_a_removal_is_judged_per_build_file_so_that_another_module_keeping_the_declaration_does_not_hide_it(registry):
    after = {**MODULES, "a/build.gradle": "dependencies {\n}\n"}
    assert diff(MODULES, after, Poms(registry), MODULES).removed == ["g:x"]  # still declared in b/build.gradle
    assert diff(MODULES, after, Poms(registry), {"a/build.gradle": "dependencies {\n}\n"}).removed == []  # not declared by that file at Base


CATALOG = {"gradle/libs.versions.toml": '[versions]\nfoo = "1.0"\n[libraries]\nfoo = { module = "g:foo", version.ref = "foo" }\nbar = { module = "g:bar", version = "2.0" }\n'
           '[bundles]\nboth = ["bar"]\n[plugins]\nlint = { id = "g.lint", version = "3.0" }\n',
           "build.gradle": "plugins { alias(libs.plugins.lint) }\ndependencies {\n    implementation(libs.foo)\n    implementation(libs.bundles.both)\n}\n"}


@pytest.mark.parametrize(("usage", "gone"), [("    implementation(libs.foo)\n", ["g:foo"]), ("    implementation(libs.bundles.both)\n", ["g:bar"]), ("plugins { alias(libs.plugins.lint) }\n", ["plugin:g.lint"])])
def test_a_catalog_alias_dropped_from_a_build_file_is_a_removal_while_the_catalog_keeps_the_entry(registry, usage, gone):
    after = {**CATALOG, "build.gradle": CATALOG["build.gradle"].replace(usage, "")}
    assert diff(CATALOG, after, Poms(registry), CATALOG).removed == gone  # the entry stays in the catalog, its use in the build file goes
