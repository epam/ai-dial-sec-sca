from worlds import World

from sca.backport import gitrepo, picks, window
from sca.backport.candidates import chain, find, named
from sca.backport.files import is_dep, is_lock


def test_dependency_and_lock_file_classes():
    assert all(is_dep(p, ()) for p in ["package.json", "a/b/requirements-dev.txt", "x/settings.gradle.kts", "gradle/wrapper/gradle-wrapper.properties",
                                   "svc/uv.lock", "a.lockfile", "pom.xml", "libs.versions.toml", "constraints.txt"])
    assert not any(is_dep(p, ()) for p in ["Dockerfile", ".trivyignore", ".github/workflows/a.yml", "src/a.js", "README.md"])
    assert is_lock("a/poetry.lock") and is_lock("gradle.lockfile") and not is_lock("requirements.txt") and not is_lock("package.json")


def merged_world():
    w = World()
    first = w.dev_commit(files=["src/a.js"])
    side = w.fake.add_commit("side", [first], files=["pom.xml"])  # reached through the merge's second parent only
    second = w.dev_commit(files=["svc/package-lock.json", "src/b.js"])
    merge = w.fake.add_commit("merge", [second, side], files=["README.md"])
    return w, first, second, merge


def test_first_parent_chain_picks_the_eligible_commits():
    w, first, second, merge = merged_world()
    found = find(w.git, w.base["1.2"], merge)
    assert found.merge_base == w.root
    assert found.eligible == (second,)  # not the side commit, not the docs ones


def test_the_chain_is_first_parent_oldest_first_without_the_merge_base_and_one_function_serves_the_backport():
    w, first, second, merge = merged_world()
    assert chain(w.git, w.root, merge) == [(first, ["src/a.js"]), (second, ["src/b.js", "svc/package-lock.json"]), (merge, ["README.md"])]
    assert picks.chain is chain


def test_nothing_above_the_merge_base():
    w = World()
    assert find(w.git, w.base["1.2"], w.root).eligible == ()


def test_a_rename_of_a_dependency_file_counts_with_its_old_path(git_repo):
    root = git_repo.commit("root", {"svc/package.json": "{}", "README.md": "x"})
    git_repo.commit("rename", {"svc/package.json": None, "svc/manifest.txt": "{}"})
    git_repo.commit("docs", {"README.md": "y"})
    g = gitrepo.Git(git_repo.path, protected=())
    assert chain(g, root, "HEAD")[0][1] == ["svc/manifest.txt", "svc/package.json"] and len(find(g, root, "HEAD").eligible) == 1


def test_there_are_no_caps_on_files_or_commits():
    w = World()
    many = w.dev_commit(files=["pom.xml", *(f"docs/{i}.md" for i in range(400))])
    shas = [w.dev_commit(files=["package.json"]) for _ in range(501)]
    assert find(w.git, w.base["1.2"], w.dev).eligible == tuple(sorted([many, *shas]))


def test_the_partial_fetch_gives_the_same_candidates_without_blobs():
    w, first, second, merge = merged_world()
    g = gitrepo.partial(f"file://{w.url}", protected=())(w.base["1.2"], merge)
    assert find(g, w.base["1.2"], merge) == find(w.git, w.base["1.2"], merge)
    assert "blob" not in g("cat-file", "--batch-all-objects", "--batch-check").split() and "commit" in g("cat-file", "--batch-all-objects", "--batch-check")


def test_a_later_fetch_sends_only_what_is_new():
    w = World()
    a = w.dev_commit(files=["package.json"])
    fetch = gitrepo.partial(f"file://{w.url}", protected=())
    g = fetch(a)
    before = len(g.lines("cat-file", "--batch-all-objects", "--batch-check"))
    b = w.dev_commit(files=["pom.xml"])
    fetch(a, b)
    assert len(g.lines("cat-file", "--batch-all-objects", "--batch-check")) - before == 2  # the commit and its tree
    assert len(g.lines("for-each-ref", "refs/sca")) == 2


def test_a_dependency_change_that_comes_only_through_a_merge_is_seen():
    w = World()
    first = w.dev_commit(files=["src/a.js"])
    side = w.fake.add_commit("side", [w.root], files=["pom.xml"])
    merge = w.fake.add_commit("merge", [first, side], files=["pom.xml"])  # the merge brings pom.xml against its first parent
    assert chain(w.git, w.root, merge)[-1] == (merge, ["pom.xml"]) and find(w.git, w.base["1.2"], merge).eligible == (merge,)


def test_a_root_commit_on_the_first_parent_chain_is_left_out():
    w = World()
    other = w.fake.add_commit("second root", [], files=["package.json"])  # a history of its own that Dev merged Base into
    merge = w.fake.add_commit("merge", [other, w.root], files=["README.md"])
    assert chain(w.git, w.root, merge) == [(merge, ["README.md"])]


def test_trailers_name_the_dev_shas():
    a, b = "a" * 40, "b" * 40
    assert named([f"x\n\n(cherry picked from commit {a})", f"y\n\n(dependency part of commit {b})", "Backport-Bump: x@1>2"]) == {a, b}


def test_window_lines():
    lines = window.stable_lines(["release-0.9", "release-1.10", "release-1.2", "main", "release-1.2-hotfix"],
                                ["1.10.0", "2.0.0-rc.1", "1.1.5", "v3.0.0", "latest"])
    assert lines == ["1.10", "1.2", "1.1", "0.9"] and window.window(lines) == ["1.10", "1.2"]
