from worlds import REPO, World

from sca.backport import candidates, window
from sca.backport.candidates import find, named
from sca.backport.files import is_dep, is_lock
from sca.backport.ghapi import GitHub


def test_dependency_and_lock_file_classes():
    assert all(is_dep(p) for p in ["package.json", "a/b/requirements-dev.txt", "x/settings.gradle.kts", "gradle/wrapper/gradle-wrapper.properties",
                                   "svc/uv.lock", "a.lockfile", "pom.xml", "libs.versions.toml", "constraints.txt"])
    assert not any(is_dep(p) for p in ["Dockerfile", ".trivyignore", ".github/workflows/a.yml", "src/a.js", "README.md"])
    assert is_lock("a/poetry.lock") and is_lock("gradle.lockfile") and not is_lock("requirements.txt") and not is_lock("package.json")


def test_first_parent_chain_picks_the_eligible_commits():
    w = World()
    fake = w.fake
    first = w.dev_commit(files=["src/a.js"])
    side = fake.add_commit("side", [first], files=["pom.xml"])  # reached through the merge's second parent only
    second = w.dev_commit(files=["svc/package-lock.json", "src/b.js"])
    merge = fake.add_commit("merge", [second, side], files=["README.md"])
    found = find(GitHub("t", fake), REPO, w.base["1.2"], merge)
    assert found.merge_base == w.root and not found.capped
    assert found.eligible == (second,)  # not the side commit, not the docs ones


def test_nothing_above_the_merge_base():
    w = World()
    assert find(GitHub("t", w.fake), REPO, w.base["1.2"], w.root).eligible == ()


def test_caps(monkeypatch):
    w = World()
    w.dev_commit(files=["package.json"])
    w.dev_commit(files=["pom.xml"])
    monkeypatch.setattr(candidates, "MAX_COMMITS", 1)
    assert find(GitHub("t", w.fake), REPO, w.base["1.2"], w.dev).capped
    monkeypatch.setattr(candidates, "MAX_COMMITS", 500)
    monkeypatch.setattr(candidates, "MAX_FILES", 1)
    assert find(GitHub("t", w.fake), REPO, w.base["1.2"], w.dev).capped


def test_compare_pages(monkeypatch):
    w = World()
    shas = [w.dev_commit(files=["package.json"]) for _ in range(5)]
    monkeypatch.setattr(candidates, "PAGE", 2)
    assert find(GitHub("t", w.fake), REPO, w.base["1.2"], w.dev).eligible == tuple(sorted(shas))


def test_trailers_name_the_dev_shas():
    a, b = "a" * 40, "b" * 40
    assert named([f"x\n\n(cherry picked from commit {a})", f"y\n\n(dependency part of commit {b})", "Backport-Bump: x@1>2"]) == {a, b}


def test_window_lines():
    lines = window.stable_lines(["release-0.9", "release-1.10", "release-1.2", "main", "release-1.2-hotfix"],
                                ["1.10.0", "2.0.0-rc.1", "1.1.5", "v3.0.0", "latest"])
    assert lines == ["1.10", "1.2", "1.1", "0.9"] and window.window(lines) == ["1.10", "1.2"]
