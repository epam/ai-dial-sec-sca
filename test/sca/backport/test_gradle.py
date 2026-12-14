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
    assert {c.pkg: c.major for c in result.changes} == {"com.squareup.okhttp3:okhttp": True, "plugin:org.springframework.boot": False}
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
