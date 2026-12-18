import json

import pytest

from sca.backport.hygiene import gradle_ok, inside, package_ok, pom_ok, references

GRADLE = """plugins {
    id 'org.springframework.boot' version '3.5.1'
}
dependencies {
    implementation 'org.example:lib:1.0'
    implementation "org.example:other:${otherVersion}"
    constraints {
        implementation('org.example:c:2.0') { because 'x' }
    }
}
checkstyle {
    toolVersion = '10.0'
}
"""


def test_blocks_are_tracked_at_any_depth():
    lines = GRADLE.splitlines()
    flags = dict(zip(lines, inside(lines)))
    assert flags["    id 'org.springframework.boot' version '3.5.1'"] and flags["        implementation('org.example:c:2.0') { because 'x' }"]
    assert not flags["    toolVersion = '10.0'"] and not flags["dependencies {"]


@pytest.mark.parametrize("old, new, ok", [
    ("'org.example:lib:1.0'", "'org.example:lib:1.1'", True),
    ("'org.example:lib:1.0'", "'org.example:lib:${libVersion}'", True),
    ("'org.example:lib:1.0'", "'org.example:renamed:1.0'", False),
    ("version '3.5.1'", "version '3.5.2'", True),
    ("toolVersion = '10.0'", "toolVersion = '11.0'", False),
    ("because 'x'", "because 'y'", False),
])
def test_gradle_hunks_may_only_change_a_version_string_inside_dependencies_or_plugins(old, new, ok):
    assert gradle_ok(GRADLE, GRADLE.replace(old, new)) is ok


def test_added_and_removed_lines_are_not_a_version_change():
    assert not gradle_ok(GRADLE, GRADLE.replace("    implementation 'org.example:lib:1.0'\n", ""))
    assert not gradle_ok(GRADLE, GRADLE.replace("dependencies {\n", "dependencies {\n    implementation 'org.example:new:1.0'\n"))
    assert gradle_ok(GRADLE, GRADLE)


def test_package_json_areas():
    old = json.dumps({"name": "a", "version": "1", "scripts": {"t": "x"}, "dependencies": {"x": "1"}})
    assert package_ok("package.json", old, old.replace('"x": "1"', '"x": "2"'), {})
    assert package_ok("package.json", old, json.dumps({**json.loads(old), "overrides": {"y": "1"}}), {})
    assert not package_ok("package.json", old, old.replace('"version": "1"', '"version": "2"'), {})
    assert not package_ok("package.json", old, old.replace('"t": "x"', '"t": "y"'), {})
    assert not package_ok("package.json", old, "not json", {})


def test_pyproject_areas():
    old = '[project]\nname = "a"\nversion = "1"\ndependencies = ["x>=1"]\n[tool.poetry.group.dev.dependencies]\ny = "^1"\n[tool.ruff]\nline-length = 100\n'
    assert package_ok("pyproject.toml", old, old.replace("x>=1", "x>=2").replace('"^1"', '"^2"'), {})
    assert not package_ok("pyproject.toml", old, old.replace('version = "1"', 'version = "2"'), {})
    assert not package_ok("pyproject.toml", old, old.replace("100", "120"), {})
    assert not package_ok("pyproject.toml", old, "[broken", {})


def test_catalog_and_pom():
    catalog = '[versions]\na = "1"\n[libraries]\nx = {module = "g:x", version.ref = "a"}\n'
    assert package_ok("gradle/libs.versions.toml", catalog, catalog.replace('"1"', '"2"'), {})
    pom = ("<project xmlns='http://maven.apache.org/POM/4.0.0'><parent><groupId>g</groupId><version>1</version></parent><name>n</name>"
           "<properties><v>1</v><java>17</java></properties><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${v}</version></dependency></dependencies></project>")
    assert pom_ok(pom, pom.replace("<v>1</v>", "<v>2</v>").replace("<dependencies>", "<dependencies><dependency><artifactId>b</artifactId></dependency>"))
    assert pom_ok(pom, pom.replace("<parent><groupId>g</groupId><version>1", "<parent><groupId>g</groupId><version>2"))
    assert not pom_ok(pom, pom.replace("<java>17", "<java>21"))
    assert not pom_ok(pom, pom.replace("<name>n", "<name>m"))
    assert not pom_ok(pom, "<project")


def test_gradle_properties_keys_must_be_referenced_from_dependencies_or_plugins():
    tree = {"build.gradle": GRADLE}
    assert package_ok("gradle.properties", "otherVersion=1\n", "otherVersion=2\n", tree)
    assert not package_ok("gradle.properties", "other=1\n", "other=2\n", tree)
    assert not package_ok("gradle.properties", "", "otherVersion=2\nzzz=1\n", tree)
    assert package_ok("gradle.properties", "# c\na=1\n", "# d\na=1\n", tree)


def test_other_dependency_files_have_no_allow_list():
    assert package_ok("requirements.txt", "a==1\n", "a==2\nb==1\n", {}) and package_ok("Pipfile", "x", "y", {})


CORE = """configurations.configureEach {
    resolutionStrategy {
        force 'com.google.code.gson:gson:2.11.0'
        eachDependency { details ->
            details.useVersion('1.75.0')
        }
        // keep netty on one version
        force "io.netty:netty-buffer:${netty_version}"
        force("a:b:1.0", "c:d:1.0")
    }
}
"""


def test_existing_force_pins_may_change_their_version_only():
    assert gradle_ok(CORE, CORE.replace("gson:2.11.0", "gson:2.12.0").replace('"a:b:1.0", "c:d:1.0"', '"a:b:1.1", "c:d:2.0"'))
    assert gradle_ok(CORE, CORE.replace("${netty_version}", "4.1.1"))
    assert not gradle_ok(CORE, CORE.replace("        force 'com.google.code.gson:gson:2.11.0'\n", "        force 'com.google.code.gson:gson:2.11.0'\n        force 'x:y:1'\n"))
    assert not gradle_ok(CORE, CORE.replace("        force 'com.google.code.gson:gson:2.11.0'\n", ""))
    assert not gradle_ok(CORE, CORE.replace("gson:2.11.0", "gson:2.12.0").replace("details.useVersion('1.75.0')", "details.useVersion('1.76.0')"))
    assert not gradle_ok(CORE, CORE.replace("gson:2.11.0", "other:gson:2.12.0"))
    assert not gradle_ok(CORE, CORE.replace("keep netty", "keep all"))


def test_properties_referenced_from_force_pins_count_as_referenced():
    assert package_ok("gradle.properties", "netty_version=1\n", "netty_version=2\n", {"build.gradle": CORE})


POM_PROPS = ("<project><parent><groupId>g</groupId><version>1</version></parent><properties><repo>1</repo><repo.url>http://a</repo.url><shared>1</shared></properties>"
             "<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${repo}</version></dependency>"
             "<dependency><groupId>g</groupId><artifactId>b</artifactId><version>${shared}</version></dependency></dependencies>%s</project>")


def test_a_pom_property_matches_by_exact_name_not_by_prefix():
    pom = POM_PROPS % ""
    assert pom_ok(pom, pom.replace("<repo>1<", "<repo>2<"))
    assert not pom_ok(pom, pom.replace("http://a", "http://evil"))  # ``repo.url`` is not ``repo``


def test_a_pom_property_the_old_file_uses_outside_declarations_cannot_change():
    old = POM_PROPS % "<repositories><repository><url>${repo.url}</url></repository></repositories>"
    assert not pom_ok(old, old.replace("http://a", "http://evil"))
    assert not pom_ok(POM_PROPS % "<name>${shared}</name>", (POM_PROPS % "<name>${shared}</name>").replace("<shared>1", "<shared>2"))


def test_a_reference_added_by_the_commit_does_not_make_a_property_changeable():
    old = POM_PROPS % ""
    new = (POM_PROPS % "<repositories><repository><url>${repo.url}</url></repository></repositories>").replace("http://a", "http://evil")
    assert not pom_ok(old, new)


def test_gradle_properties_used_outside_dependency_lines_in_the_old_tree_cannot_change():
    build = GRADLE + "ext {\n    note = \"${otherVersion}\"\n}\n"
    assert not package_ok("gradle.properties", "otherVersion=1\n", "otherVersion=2\n", {"build.gradle": build})
    assert not package_ok("gradle.properties", "a=${b}\nb=1\n", "a=${b}\nb=2\n", {"build.gradle": "dependencies {\n    implementation 'g:a:${b}'\n}\n"})


def test_hostile_manifests_are_a_failed_allow_list_not_a_crash():
    assert not package_ok("pyproject.toml", "[" * 100000, "", {})
    assert not package_ok("package.json", "", "[" * 100000, {})


SUBSTITUTED = """configurations.configureEach {
    resolutionStrategy {
        force "com.google.guava:guava:${guava_version}"
        dependencySubstitution {
            substitute module('com.google.guava:guava:31.0.1-jre') using module("com.google.guava:guava:${guava_version}") because "CVE"
        }
    }
}
dependencies {
    implementation group: 'org.a', name: 'lit', version: '1.0'
}
"""


def test_a_property_in_a_substitution_target_is_an_inner_reference():
    assert references(SUBSTITUTED) == ({"guava_version"}, set())
    assert package_ok("gradle.properties", "guava_version=33.0-jre\n", "guava_version=33.1-jre\n", {"build.gradle": SUBSTITUTED})
    assert gradle_ok(SUBSTITUTED, SUBSTITUTED.replace('guava:${guava_version}") because', 'guava:33.1-jre") because'))


def test_only_the_replacement_of_a_substitution_may_change_its_version():
    assert not gradle_ok(SUBSTITUTED, SUBSTITUTED.replace("31.0.1-jre", "31.0.2-jre"))
    assert gradle_ok(SUBSTITUTED, SUBSTITUTED.replace("${guava_version}", "33.1-jre"))


def test_a_literal_edit_is_allowed_on_a_dependency_line_in_map_notation_and_held_elsewhere():
    assert gradle_ok(SUBSTITUTED, SUBSTITUTED.replace("version: '1.0'", "version: '1.2'"))
    outside = "ext {\n    lib = 'org.a:lit:1.0'\n}\n"
    assert not gradle_ok(outside, outside.replace("1.0", "1.2"))
