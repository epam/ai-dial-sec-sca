"""The fakes behave like GitHub where the backport relies on it."""

import base64
import os
import subprocess
from datetime import datetime, timedelta

import pytest
from fakes import FakeGitHub, FakeRegistry
from sca.backport.forge.ghapi import GitHub, GitHubError

REPO = "repos/example/repo"
UPDATE = "mutation($input: UpdateRefsInput!) { updateRefs(input: $input) { clientMutationId } }"


def refs(before, after, name="refs/heads/sca-backport/release-1.0"):
    return {"input": {"repositoryId": "R_1", "refUpdates": [{"name": name, "beforeOid": before, "afterOid": after}]}}


def world():
    fake = FakeGitHub()
    return fake, GitHub("t", fake, sleep=lambda _: None)


def test_update_refs_lease_rejects_a_stale_oid():
    fake, api = world()
    first = fake.add_commit("one", [])
    second = fake.add_commit("two", [first])
    api.request("POST", f"{REPO}/git/refs", {"ref": "refs/heads/sca-backport/release-1.0", "sha": first})
    with pytest.raises(GitHubError, match="Expected"):
        api.graphql(UPDATE, refs(second, second))  # the lease says second, the ref is first
    assert fake.refs["heads/sca-backport/release-1.0"] == first
    api.graphql(UPDATE, refs(first, second))
    assert fake.refs["heads/sca-backport/release-1.0"] == second


ZERO = "0" * 40


def test_update_refs_zero_oid_creates_and_a_move_needs_a_fast_forward_or_force():
    fake, api = world()
    first = fake.add_commit("one", [])
    second = fake.add_commit("two", [first])
    other = fake.add_commit("other", [])  # not a descendant of first
    api.graphql(UPDATE, refs(ZERO, first))
    assert fake.refs["heads/sca-backport/release-1.0"] == first
    with pytest.raises(GitHubError, match="Expected"):
        api.graphql(UPDATE, refs(ZERO, second))  # the ref exists: create refused
    with pytest.raises(GitHubError, match="fast-forward"):
        api.graphql(UPDATE, refs(first, other))
    assert fake.refs["heads/sca-backport/release-1.0"] == first
    forced = refs(first, other)
    forced["input"]["refUpdates"][0]["force"] = True
    api.graphql(UPDATE, forced)
    assert fake.refs["heads/sca-backport/release-1.0"] == other


def test_a_lease_failure_keeps_the_graphql_errors():
    fake, api = world()
    first = fake.add_commit("one", [])
    with pytest.raises(GitHubError) as error:
        api.graphql(UPDATE, refs(first, first))
    assert error.value.errors[0]["path"] == ["updateRefs"]


def test_duplicate_pr_is_the_github_validation_error():
    fake, api = world()
    pull = {"title": "t", "head": "b", "base": "release-1.0"}
    api.request("POST", f"{REPO}/pulls", pull)
    with pytest.raises(GitHubError, match="Validation Failed") as error:
        api.request("POST", f"{REPO}/pulls", pull)
    assert error.value.status == 422 and "already exists for example:b" in error.value.errors[0]["message"]


def test_pulls_filter_by_state_and_come_newest_first():
    fake, api = world()
    for state in ("closed", "open", "closed"):
        fake.prs.append({"number": len(fake.prs) + 1, "state": state, "head": {"ref": "b"}})
    numbers = lambda query: [p["number"] for p in api.pages(f"{REPO}/pulls?{query}")]
    assert numbers("head=o:b") == [2] and numbers("state=all&head=o:b") == [3, 2, 1] and numbers("state=closed") == [3, 1]


def test_commit_shapes_follow_github():
    fake, api = world()
    sha = fake.add_commit("msg", [], author="Ann", login="ann[bot]")
    git = api.get(f"{REPO}/git/commits/{sha}")
    assert git["author"]["name"] == "Ann" and git["message"] == "msg" and "login" not in git["author"]
    rest = api.get(f"{REPO}/commits/{sha}")
    assert rest["author"] == {"login": "ann[bot]"} and rest["commit"]["author"]["name"] == "Ann"
    created = api.request("POST", f"{REPO}/git/commits", {"message": "m", "tree": "t", "parents": [], "author": {"name": "bot", "email": "e", "date": "d"}})
    assert fake.commits[created["sha"]]["author"]["name"] == "bot"


def test_existing_ref_and_existing_pr_are_422():
    fake, api = world()
    sha = fake.add_commit("one", [])
    body = {"ref": "refs/heads/b", "sha": sha}
    api.request("POST", f"{REPO}/git/refs", body)
    with pytest.raises(GitHubError) as error:
        api.request("POST", f"{REPO}/git/refs", body)
    assert error.value.status == 422
    pull = {"title": "t", "head": "b", "base": "release-1.0", "draft": True}
    assert api.request("POST", f"{REPO}/pulls", pull)["number"] == 1
    with pytest.raises(GitHubError) as error:
        api.request("POST", f"{REPO}/pulls", pull)
    assert error.value.status == 422
    fake.prs[0]["state"] = "closed"
    assert api.request("POST", f"{REPO}/pulls", pull)["number"] == 2  # a closed PR does not block


def test_compare_lists_the_commits_above_the_merge_base():
    fake, api = world()
    root = fake.add_commit("root", [])
    base = fake.add_commit("base", [root])
    dev1 = fake.add_commit("dev1", [root])
    dev2 = fake.add_commit("dev2", [dev1])
    answer = api.get(f"{REPO}/compare/{base}...{dev2}")
    assert answer["merge_base_commit"]["sha"] == root
    assert [c["sha"] for c in answer["commits"]] == [dev1, dev2]


def test_lists_are_paged_and_keyed():
    fake, api = world()
    fake.check_runs["abc"] = [{"name": f"c{i}"} for i in range(5)]
    assert [c["name"] for c in api.pages(f"{REPO}/commits/abc/check-runs?per_page=2", "check_runs")] == [f"c{i}" for i in range(5)]


def test_registry():
    now = datetime(2026, 12, 1)
    registry = FakeRegistry(now)
    registry.released["npm", "left-pad", "1.3.0"] = now - timedelta(days=2)
    assert registry.release_age("npm", "left-pad", "1.3.0") == timedelta(days=2)
    registry.digests["img", "1.0"] = "sha256:aa"
    assert registry.digest("img", "1.0") == "sha256:aa"
    with pytest.raises(KeyError):
        registry.pom("g", "a", "1")


def b64(text):
    return base64.b64encode(text.encode()).decode()


def put_blob(api, text):
    return api.request("POST", f"{REPO}/git/blobs", {"content": b64(text), "encoding": "base64"})["sha"]


def put_tree(api, entries, base=None):
    body = {"tree": [{"path": p, "mode": m, "type": "blob", "sha": s} for p, m, s in entries]}
    return api.request("POST", f"{REPO}/git/trees", {**body, "base_tree": base} if base else body)["sha"]


def git(repo, *args, stdin=None, **env):
    run = subprocess.run(["git", "-C", str(repo), *args], input=stdin, capture_output=True, check=True, env={**os.environ, **env})
    return run.stdout.decode().strip()


def test_issue_comments_are_stored_and_a_label_can_be_deleted():
    fake, api = world()
    api.request("POST", f"{REPO}/issues/7/comments", {"body": "one"})
    api.request("POST", f"{REPO}/issues/7/comments", {"body": "two"})
    assert fake.comments == {7: ["one", "two"]}
    api.request("POST", f"{REPO}/issues/7/labels", {"labels": ["sca-backport:routine", "sca-backport:hold"]})
    assert [label["name"] for label in api.request("DELETE", f"{REPO}/issues/7/labels/sca-backport%3Aroutine")] == ["sca-backport:hold"]
    assert fake.labels[7] == ["sca-backport:hold"]
    with pytest.raises(GitHubError) as error:
        api.request("DELETE", f"{REPO}/issues/7/labels/sca-backport%3Aroutine")
    assert error.value.status == 404


def test_repository_id_query_and_update_refs_accepts_it():
    fake, api = world()
    assert api.graphql("query($o: String!, $n: String!) { repository(owner: $o, name: $n) { id } }", {"o": "example", "n": "repo"}) == {"repository": {"id": fake.repository_id}}
    first = fake.add_commit("one", [])
    api.graphql(UPDATE, refs(ZERO, first))  # repositoryId in the input is accepted


def test_object_ids_equal_real_git_on_a_scratch_repo(tmp_path):
    """R5: the fake's hashing is a second implementation of git's; every id equals what git computes."""
    fake, api = world()
    git(tmp_path, "init", "-q")
    texts = {"hello\n": None, "#!/bin/sh\n": None, "target": None, "": None}
    for text in texts:
        texts[text] = put_blob(api, text)
        assert texts[text] == git(tmp_path, "hash-object", "-w", "--stdin", stdin=text.encode())
    blob, script, link, empty = texts.values()
    # nested dirs, git's order (a dir sorts as "a/": "a.txt" < "a/b" < "a0"), the three modes, a non-ASCII name
    entries = [("a/b", "100644", blob), ("a.txt", "100755", script), ("a0", "100644", empty), ("lnk", "120000", link),
               ("d/e/f", "100644", blob), ("\u00e9", "100644", blob)]
    for path, mode, digest in entries:
        git(tmp_path, "update-index", "--add", "--cacheinfo", f"{mode},{digest},{path}")
    tree = put_tree(api, entries)
    assert tree == git(tmp_path, "write-tree")
    assert put_tree(api, []) == git(tmp_path, "mktree", stdin=b"")  # the empty tree
    assert put_tree(api, [("b", "100644", blob), ("a", "100755", script)]) == git(tmp_path, "mktree", stdin=f"100644 blob {blob}\tb\n100755 blob {script}\ta\n".encode())
    # commits: author and committer lines, a date with an offset, a parent, messages without a trailing newline
    author = {"name": "App[bot]", "email": "1+app[bot]@users.noreply.github.com", "date": "2026-12-01T10:00:00+02:00"}
    committer = {"name": "Dev", "email": "dev@example.com", "date": "2026-12-02T00:00:00Z"}
    env = {"GIT_AUTHOR_NAME": author["name"], "GIT_AUTHOR_EMAIL": author["email"], "GIT_AUTHOR_DATE": author["date"],
           "GIT_COMMITTER_NAME": committer["name"], "GIT_COMMITTER_EMAIL": committer["email"], "GIT_COMMITTER_DATE": committer["date"]}
    root = api.request("POST", f"{REPO}/git/commits", {"message": "root\n", "tree": tree, "parents": [], "author": author, "committer": committer})["sha"]
    assert root == git(tmp_path, "commit-tree", tree, stdin=b"root\n", **env)
    message = "child\n\nBackport-lane: deps"
    child = api.request("POST", f"{REPO}/git/commits", {"message": message, "tree": tree, "parents": [root], "author": author})["sha"]  # committer = author
    same = {**env, "GIT_COMMITTER_NAME": author["name"], "GIT_COMMITTER_EMAIL": author["email"], "GIT_COMMITTER_DATE": author["date"]}
    assert child == git(tmp_path, "commit-tree", tree, "-p", root, stdin=message.encode(), **same)


def test_base_tree_changes_keep_modes_and_delete_with_a_null_sha():
    fake, api = world()
    one, two = put_blob(api, "one"), put_blob(api, "two")
    base = put_tree(api, [("a/x", "100755", one), ("a/y", "100644", one), ("z", "100644", one)])
    changed = put_tree(api, [("a/y", "100644", two)], base)
    assert fake.flatten(changed) == {"a/x": ("100755", one), "a/y": ("100644", two), "z": ("100644", one)}
    cut = api.request("POST", f"{REPO}/git/trees", {"base_tree": changed, "tree": [{"path": "a/x", "mode": "100755", "type": "blob", "sha": None}, {"path": "z", "mode": "100644", "type": "blob", "sha": None}]})["sha"]
    assert fake.flatten(cut) == {"a/y": ("100644", two)}
    assert cut == put_tree(api, [("a/y", "100644", two)])  # content identity: the same files, the same tree
    with pytest.raises(GitHubError) as error:
        put_tree(api, [("q", "100644", "f" * 40)])  # an unknown blob
    assert error.value.status == 422


def test_stored_objects_read_back_and_the_author_is_kept():
    fake, api = world()
    blob = put_blob(api, "text")
    assert base64.b64decode(api.get(f"{REPO}/git/blobs/{blob}")["content"]) == b"text" and fake.blobs[blob] == b"text"
    tree = put_tree(api, [("d/f", "100644", blob)])
    listed = api.get(f"{REPO}/git/trees/{tree}?recursive=1")["tree"]
    assert {(e["path"], e["type"]) for e in listed} == {("d/f", "blob")}
    author = {"name": "App[bot]", "email": "1+app[bot]@users.noreply.github.com", "date": "2026-12-01T00:00:00Z"}
    sha = api.request("POST", f"{REPO}/git/commits", {"message": "m", "tree": tree, "parents": [], "author": author})["sha"]
    git_view = api.get(f"{REPO}/git/commits/{sha}")
    assert git_view["tree"]["sha"] == tree and git_view["author"] == author and git_view["committer"] == author
    assert api.get(f"{REPO}/commits/{sha}")["commit"]["author"]["email"] == author["email"]
    with pytest.raises(GitHubError) as error:
        api.request("POST", f"{REPO}/git/commits", {"message": "m", "tree": tree, "parents": [], "author": {**author, "date": "nope"}})
    assert error.value.status == 422


def test_signing_gives_every_creation_a_fresh_sha():
    fake, api = world()
    tree = put_tree(api, [("f", "100644", put_blob(api, "x"))])
    body = {"message": "m", "tree": tree, "parents": []}
    make = lambda: api.request("POST", f"{REPO}/git/commits", body)["sha"]
    plain = make()
    assert make() == plain  # off: the real git id, the same every time
    fake.signing = True
    first, second = make(), make()
    assert len({plain, first, second}) == 3
    assert fake.commits[first]["tree"] == fake.commits[second]["tree"] == tree


def test_before_runs_once_before_the_next_matching_call_and_every_call_is_recorded():
    fake, api = world()
    first = fake.add_commit("one", [])
    seen = []
    fake.before("git/ref/", lambda: seen.append(len(fake.calls)))
    fake.refs["heads/b"] = first
    api.get(f"{REPO}/pulls")
    assert seen == []
    api.get(f"{REPO}/git/ref/heads/b")
    api.get(f"{REPO}/git/ref/heads/b")
    assert seen == [2]  # the call is already recorded when the hook runs; it fires once
    assert [m for m, _ in fake.calls] == ["GET"] * 3 and len(fake.tokens) == 3 and set(fake.tokens) == {"t"}


def test_a_hook_can_move_a_ref_before_the_lease_is_checked():
    fake, api = world()
    first = fake.add_commit("one", [])
    second = fake.add_commit("two", [first])
    api.request("POST", f"{REPO}/git/refs", {"ref": "refs/heads/b", "sha": first})
    fake.before("graphql", lambda: fake.refs.update({"heads/b": second}))
    with pytest.raises(GitHubError, match="Expected"):
        api.graphql(UPDATE, refs(first, second, "refs/heads/b"))
    assert fake.refs["heads/b"] == second


def test_each_client_token_is_recorded_per_call():
    fake = FakeGitHub()
    read, write = GitHub("read-tok", fake, sleep=lambda _: None), GitHub("app-tok", fake, sleep=lambda _: None)
    read.get(f"{REPO}/pulls")
    write.request("POST", f"{REPO}/issues/1/comments", {"body": "x"})
    assert fake.tokens == ["read-tok", "app-tok"]
