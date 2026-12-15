from collections import Counter
from pathlib import Path

import pytest

from sca.backport.locks.parse import Entry, LockError, new_sources, parse

DATA = Path(__file__).parent / "data"
ALLOWED = ("registry.npmjs.org", "pypi.org", "files.pythonhosted.org")


def lock(name, path="package-lock.json"):
    return parse(path, (DATA / name).read_text("utf-8"))


def hosts(parsed):
    return Counter(e.host for e in parsed.entries)


def test_npm_v3_matches_the_ro1_parser():
    parsed = lock("npm-v3.json")
    assert (parsed.fmt, parsed.version, len(parsed.entries), parsed.entries_without_integrity) == ("npm", "3", 16, 2)
    assert hosts(parsed) == {"registry.npmjs.org": 11, "workspace": 2, "default": 1, "git:git+ssh://git@github.com/x/pwn.git": 1, "evil.example.com": 1}
    by = {e.name: e for e in parsed.entries}
    assert by["real-pkg"] == Entry("real-pkg", "1.0.0", "sha512-x", "registry.npmjs.org")  # an alias is the real package
    assert by["@scope/lib"].host == "workspace" and by["nointeg"].host == "default" and by["evil"].host == "evil.example.com"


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
    assert sorted(e.name for e in new_sources(npm, empty, empty, ALLOWED)) == ["evil", "pwn"]
    dev = parse("package-lock.json", (DATA / "npm-v3.json").read_text("utf-8"))
    assert new_sources(npm, empty, dev, ALLOWED) == []  # the same entries in Dev
    assert [e.name for e in new_sources(npm, empty, empty, (*ALLOWED, "evil.example.com"), before=None)] == ["pwn"]
    assert new_sources(npm, empty, empty, ALLOWED, before=npm) == []  # unchanged against the commit's parent
    assert sorted(e.name for e in new_sources(lock("poetry-2.lock", "poetry.lock"), parse("poetry.lock", ""), parse("poetry.lock", ""), ALLOWED)) == ["model", "torch"]
