import json
from collections import Counter
from pathlib import Path

import pytest

from sca.backport.locks import parse as parser
from sca.backport.locks.parse import Entry, LockError, host, new_sources, parse

DATA = Path(__file__).parent / "data"
ALLOWED = ("registry.npmjs.org", "pypi.org", "files.pythonhosted.org")


def lock(name, path="package-lock.json"):
    return parse(path, (DATA / name).read_text("utf-8"))


def hosts(parsed):
    return Counter(e.host for e in parsed.entries)


def test_npm_v3_matches_the_ro1_parser():
    parsed = lock("npm-v3.json")
    assert (parsed.fmt, parsed.version, len(parsed.entries), parsed.entries_without_integrity) == ("npm", "3", 16, 2)
    assert hosts(parsed) == {"registry.npmjs.org": 11, "workspace": 1, "workspace:libs/lib": 1, "default": 1, "git:git+ssh://git@github.com/x/pwn.git": 1, "evil.example.com": 1}
    by = {e.name: e for e in parsed.entries}
    assert by["real-pkg"] == Entry("real-pkg", "1.0.0", "sha512-x", "registry.npmjs.org")  # an alias is the real package
    assert {e.host for e in parsed.entries if e.name == "@scope/lib"} == {"workspace", "workspace:libs/lib"} and by["nointeg"].host == "default" and by["evil"].host == "evil.example.com"


def test_npm_other_lock_versions_are_unsupported():
    text = (DATA / "npm-v3.json").read_text("utf-8").replace('"lockfileVersion": 3', '"lockfileVersion": 2')
    with pytest.raises(LockError, match="lockfileVersion 2"):
        parse("package-lock.json", text)
    with pytest.raises(LockError):
        parse("npm-shrinkwrap.json", "{not json")


def test_poetry_1_and_2_versions_and_sources():
    one, two = lock("poetry-1.lock", "poetry.lock"), lock("poetry-2.lock", "poetry.lock")
    assert (one.version, one.tool_major, len(one.entries), one.entries_without_integrity) == ("2.0", 1, 3, 2)
    assert (two.version, two.tool_major, len(two.entries), two.entries_without_integrity) == ("2.1", 2, 6, 2)
    assert hosts(one) == {"pypi.org": 1, "pkgs.example.org": 1, "git:https://github.com/x/dep.git": 1}
    assert hosts(two) == {"pypi.org": 4, "download.pytorch.org": 1, "url:github.com": 1}
    assert one.entries[0].integrity.count("sha256:") == 2  # the hashes of the files, sorted


def test_uv_hosts_and_workspace():
    parsed = lock("uv.lock", "uv.lock")
    assert (parsed.fmt, parsed.version, len(parsed.entries), parsed.entries_without_integrity) == ("uv", "1", 6, 1)
    assert hosts(parsed) == {"pypi.org": 3, "url:evil.example.com": 1, "git:https://github.com/x/r?rev=1#abc": 1, "workspace": 1}


def test_empty_text_is_no_entries_and_other_formats_have_no_parser():
    assert parse("poetry.lock", "").entries == ()
    with pytest.raises(LockError, match="no parser"):
        parse("yarn.lock", "x")
    with pytest.raises(LockError):
        parse("uv.lock", "not = [toml")


def test_new_sources_ignore_known_allowed_default_and_workspace_entries():
    npm = lock("npm-v3.json")
    assert new_sources(npm, npm, parse("package-lock.json", ""), ALLOWED) == []  # head == Base: nothing is new
    empty = parse("package-lock.json", "")
    assert sorted(e.name for e in new_sources(npm, empty, empty, ALLOWED)) == ["@scope/lib", "evil", "pwn"]  # a link that Base and Dev lack is new
    dev = parse("package-lock.json", (DATA / "npm-v3.json").read_text("utf-8"))
    assert new_sources(npm, empty, dev, ALLOWED) == []  # the same entries in Dev
    assert [e.name for e in new_sources(npm, empty, empty, (*ALLOWED, "evil.example.com"), before=None)] == ["@scope/lib", "pwn"]
    assert [e.name for e in new_sources(npm, empty, empty, ALLOWED, before=npm)] == ["@scope/lib"]  # a link is known from Base or Dev only, not from the parent
    assert [e.name for e in new_sources(npm, empty, dev, ALLOWED, before=empty)] == []
    assert sorted(e.name for e in new_sources(lock("poetry-2.lock", "poetry.lock"), parse("poetry.lock", ""), parse("poetry.lock", ""), ALLOWED)) == ["model", "torch"]


@pytest.mark.parametrize("url", [
    "https://evil.com\\@registry.npmjs.org/x.tgz", "https://registry.npmjs.org@evil.com/x.tgz", "https://user:pw@registry.npmjs.org/x.tgz",
    "http://registry.npmjs.org/x.tgz", "ftp://registry.npmjs.org/x.tgz", "https://registry.npmjs.org:8443/x.tgz", "https://registry.npmjs.org:80/x.tgz",
    "https://r\u0435gistry.npmjs.org/x.tgz", "https://registry.npmjs.org /x.tgz", "https://registry.npmjs.org\t.evil.com/x.tgz",
    "https://-bad.example.com/x", "https://exa_mple.com/x", "https:///x.tgz", "//registry.npmjs.org/x.tgz", "registry.npmjs.org/x.tgz",
])
def test_a_url_that_is_not_a_plain_https_host_is_never_an_allowed_host(url):
    assert host(url) == "url:" + url


def test_plain_https_urls_give_the_lowercase_host():
    assert host("https://Registry.NPMjs.org/x/-/x-1.tgz") == "registry.npmjs.org"
    assert host("https://registry.npmjs.org:443/x") == "registry.npmjs.org"
    assert host(None) == host("") == "default"
    assert host("git+ssh://git@github.com/x/y.git#abc") == "git:git+ssh://git@github.com/x/y.git"


def test_a_tricky_resolved_url_is_a_new_source_in_a_lockfile():
    text = (DATA / "npm-v3.json").read_text("utf-8").replace("https://registry.npmjs.org/real-pkg/-/real-pkg-1.0.0.tgz", "https://evil.com\\\\@registry.npmjs.org/x.tgz")
    head, empty = parse("package-lock.json", text), parse("package-lock.json", "")
    assert [e.name for e in new_sources(head, empty, empty, ALLOWED) if e.name == "real-pkg"] == ["real-pkg"]


def npm_text(**packages):
    return json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "a"}, **packages}})


def test_a_known_key_from_another_host_is_a_new_source():
    plain = {"node_modules/lodash": {"version": "1.0.0"}}  # no resolved, no integrity: host ``default``
    moved = {"node_modules/lodash": {"version": "1.0.0", "resolved": "https://evil.example.com/lodash-1.0.0.tgz"}}
    base, head = parse("package-lock.json", npm_text(**plain)), parse("package-lock.json", npm_text(**moved))
    empty = parse("package-lock.json", "")
    assert [(e.name, e.host) for e in new_sources(head, base, empty, ALLOWED)] == [("lodash", "evil.example.com")]
    assert new_sources(head, empty, head, ALLOWED) == []  # the same entry from the same host in Dev
    assert new_sources(base, base, empty, ALLOWED) == []


def test_an_aliased_name_cannot_move_a_known_package_to_another_host():
    ok = {"node_modules/real": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/real-1.0.0.tgz", "integrity": "sha512-x"}}
    alias = {"node_modules/alias": {"name": "real", "version": "1.0.0", "resolved": "https://evil.example.com/real-1.0.0.tgz", "integrity": "sha512-x"}}
    base, head = parse("package-lock.json", npm_text(**ok)), parse("package-lock.json", npm_text(**alias))
    assert [(e.name, e.host) for e in new_sources(head, base, parse("package-lock.json", ""), ALLOWED)] == [("real", "evil.example.com")]


@pytest.mark.parametrize("text", [
    npm_text().replace("3,", "3.0,"), json.dumps({"lockfileVersion": True, "packages": {"": {}}}), json.dumps({"lockfileVersion": "3", "packages": {"": {}}}),
    json.dumps({"lockfileVersion": 3}), json.dumps({"lockfileVersion": 3, "packages": []}), json.dumps({"lockfileVersion": 3, "packages": {"node_modules/a": {}}}),
    json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": 1}}), "[]",
])
def test_an_npm_lock_needs_an_integer_version_3_and_a_packages_table_with_a_root(text):
    with pytest.raises(LockError):
        parse("package-lock.json", text)


def test_poetry_source_types_only_a_missing_source_is_pypi():
    text = ('[[package]]\nname = "a"\nversion = "1"\nfiles = []\n[[package]]\nname = "b"\nversion = "1"\nfiles = []\n[package.source]\ntype = "weird"\nurl = "https://x.example.org/simple"\n'
            '[[package]]\nname = "c"\nversion = "1"\nfiles = []\n[package.source]\ntype = "legacy"\nurl = "https://x.example.org\\\\@pypi.org/simple"\n')
    assert [e.host for e in parse("poetry.lock", text).entries] == ["pypi.org", "url:x.example.org", "url:https://x.example.org\\@pypi.org/simple"]


@pytest.mark.parametrize("name", ["package-lock.json", "poetry.lock", "uv.lock"])
def test_deeply_nested_input_is_a_lock_error_not_a_crash(name):
    with pytest.raises(LockError):
        parse(name, "[" * 100000)


def test_a_lock_over_the_size_cap_is_refused_before_parsing(monkeypatch):
    monkeypatch.setattr(parser, "MAX_LOCK_BYTES", 10)
    with pytest.raises(LockError, match="larger than"):
        parse("uv.lock", "version = 1\n" * 2)


@pytest.mark.parametrize(("resolved", "want"), [
    ("libs/lib", "workspace:libs/lib"), ("../x", "file:../x"), ("a/../../x", "file:a/../../x"), ("/etc", "file:/etc"), ("C:/x", "file:C:/x"),
    ("a\\b", "file:a\\b"), ("a\nb", "file:a\nb"), (None, "file:"), ("", "file:"), (5, "file:"),
])
def test_an_npm_link_is_a_workspace_only_inside_the_repo_root(resolved, want):
    text = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/l": {"resolved": resolved, "link": True}}})
    (entry,) = parse("package-lock.json", text).entries
    assert entry.host == want


def test_a_gradle_lockfile_gives_group_artifact_and_version_and_skips_comments_and_empty():
    parsed = parse("app/gradle.lockfile", "# This is a Gradle generated file\n# Manual edits can break the build.\n"
                   "io.netty:netty-codec:4.1.100.Final=compileClasspath,runtimeClasspath\norg.slf4j:slf4j-api:2.0.9=runtimeClasspath\n"
                   "io.netty:netty-codec:4.1.101.Final=testRuntimeClasspath\nempty=annotationProcessor\n\n")
    assert (parsed.fmt, len(parsed.entries)) == ("gradle", 3)
    assert parsed.entries[0] == Entry("io.netty:netty-codec", "4.1.100.Final", None, "default") and [e.version for e in parsed.entries if "netty" in e.name] == ["4.1.100.Final", "4.1.101.Final"]
    assert parse("gradle.lockfile", "").entries == () and parse("buildscript-gradle.lockfile", "a:b:1=x\n").entries[0].name == "a:b"


@pytest.mark.parametrize("text", ["a:b=x\n", "a:b:1:jar=x\n", "nonsense\n"])
def test_a_gradle_lockfile_line_that_is_not_group_artifact_version_does_not_parse(text):
    with pytest.raises(LockError, match="gradle lockfile"):
        parse("gradle.lockfile", text)
