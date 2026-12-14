import json

import pytest

from sca.backport.majors import lowest, manifest_diff, specs


@pytest.mark.parametrize("spec, floor", [
    ("^1.2.3", "1.2.3"), ("~1.2", "1.2"), (">=1.2,<2", "1.2"), (">= 1.2, < 3", "1.2"), ("<2", "0"), ("*", "0"), ("", "0"), ("1.x", "1"),
    ("==1.*", "1"), ("~=2.1", "2.1"), (">=1.0 <2.0 || ^3", "1.0"), ("^3 || ^1.5", "1.5"), ("1.2.3 - 2.0.0", "1.2.3"), (">=1.0,>=1.4", "1.4"),
    ('{"version": "^1.0", "extras": ["a"]}', "1.0"), ("workspace:*", None), ("latest", None), ("npm:foo@1", None), ('{"git": "https://x/y"}', None),
    ("git+https://x/y.git#v1", None), (">=1.0+build5", None)])
def test_lowest_version_a_specifier_admits(spec, floor):
    assert lowest(spec) == floor


def test_specs_of_each_manifest():
    package = json.dumps({"dependencies": {"a": "^1"}, "devDependencies": {"b": "2"}, "peerDependencies": {"c": ">=3"}, "scripts": {"d": "x"}, "version": "1"})
    assert specs("web/package.json", package) == {"a": "^1", "b": "2", "c": ">=3"}
    assert specs("requirements-dev.txt", "Flask_X [a] >= 1.0, <2 ; python_version<'3'\n-r other.txt\nsix==1.0 # c\nhttpx @ https://x\n") == {"flask-x": ">= 1.0, <2", "six": "==1.0"}
    pyproject = ('[project]\ndependencies = ["Requests[socks]>=2.0; os_name=\'nt\'"]\n[project.optional-dependencies]\nx = ["pytest~=7.0"]\n'
                 '[dependency-groups]\ndev = ["ruff>=0.1", {include-group = "x"}]\n[tool.poetry.dependencies]\npython = "^3.12"\nDjango = {version = "^4.2", extras = ["a"]}\n'
                 '[tool.poetry.group.test.dependencies]\nmock = "^5"\n')
    assert specs("pyproject.toml", pyproject) == {"requests": ">=2.0", "pytest": "~=7.0", "ruff": ">=0.1", "django": '{"extras": ["a"], "version": "^4.2"}', "mock": "^5"}
    assert specs("package.json", "not json") == {} and specs("Pipfile", '[packages]\nrequests = "*"\n[dev-packages]\nx = {version = ">=1"}\n') == {"requests": "*", "x": '{"version": ">=1"}'}


def diff(path, old, new):
    return manifest_diff({path: old}, {path: new})


def test_a_new_major_is_held_and_an_in_major_change_is_not():
    result = diff("package.json", json.dumps({"dependencies": {"a": "^1.0.0", "b": "^2.0.0", "c": "~0.3.1", "d": "0.4.0"}}),
                  json.dumps({"dependencies": {"a": "^2.0.0", "b": "^2.5.0", "c": "~0.4.0", "d": "0.4.1"}}))
    assert {c.pkg: c.major for c in result.changes} == {"a": True, "b": False, "c": True, "d": False}  # 0.x: the minor is the major
    assert result.held()[0].old == ("1.0.0",) and result.held()[0].new == ("2.0.0",)


def test_only_the_lowest_admitted_version_counts_an_upper_bound_alone_is_no_major_change():
    assert diff("requirements.txt", "x>=1.0,<2\ny<2\n", "x>=1.0,<3\ny<3\n").held() == []
    assert [c.pkg for c in diff("requirements.txt", "x>=1.0,<2\n", "x>=2.0,<3\n").held()] == ["x"]
    assert [c.pkg for c in diff("package.json", '{"dependencies": {"x": "*"}}', '{"dependencies": {"x": "^2"}}').held()] == ["x"]
    assert diff("requirements.txt", "x>=1.0,<2\n", "x>=1.0, <3\n").held() == []


def test_a_specifier_that_is_not_a_version_range_holds_as_unparsable():
    result = diff("package.json", '{"dependencies": {"x": "^1.0.0", "y": "workspace:*", "z": "1.0.0"}}', '{"dependencies": {"x": "github:a/b", "y": "workspace:^", "z": "1.0.0"}}')
    assert [(c.pkg, c.note) for c in result.held()] == [("x", "unparsable"), ("y", "unparsable")]
    assert diff("pyproject.toml", '[tool.poetry.dependencies]\nx = {git = "a", rev = "1"}\n', '[tool.poetry.dependencies]\nx = {git = "a", rev = "2"}\n').held()[0].note == "unparsable"


def test_a_package_that_no_touched_manifest_declared_before_is_added():
    result = manifest_diff({"a/package.json": '{"dependencies": {"x": "1"}}'}, {"a/package.json": '{"dependencies": {"y": "1"}}', "b/package.json": '{"dependencies": {"x": "1", "z": "1"}}'})
    assert result.added == ["y", "z"] and result.changes == []
    assert manifest_diff({}, {"requirements.txt": "Foo_Bar==1\n"}).added == ["foo-bar"]
