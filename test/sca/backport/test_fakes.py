"""The fakes behave like GitHub where the backport relies on it."""

from datetime import datetime, timedelta

import pytest
from fakes import FakeGitHub, FakeRegistry
from sca.backport.ghapi import GitHub, GitHubError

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
