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
