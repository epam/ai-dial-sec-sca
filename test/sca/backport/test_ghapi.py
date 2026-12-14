import json

import pytest
from fakes import FakeGitHub
from sca.backport.ghapi import BACKOFF, RETRIES, GitHub, GitHubError, Response

REPO = "repos/example/repo"


def client(fake):
    sleeps = []
    return GitHub("secret", fake, sleep=sleeps.append), sleeps


def test_pagination_follows_the_link_header_across_pages():
    fake = FakeGitHub()
    fake.rulesets = [{"id": i} for i in range(7)]
    api, _ = client(fake)
    assert [r["id"] for r in api.pages(f"{REPO}/rulesets?per_page=3")] == list(range(7))
    assert len([c for c in fake.calls if c[1].endswith("rulesets") or "rulesets?" in c[1]]) == 3


def test_pagination_of_a_keyed_answer():
    fake = FakeGitHub()
    fake.artifacts = [{"name": f"a{i}"} for i in range(4)]
    api, _ = client(fake)
    assert [a["name"] for a in api.pages(f"{REPO}/actions/artifacts?per_page=3", "artifacts")] == ["a0", "a1", "a2", "a3"]


@pytest.mark.parametrize("status", [403, 429])
def test_backoff_retries_then_succeeds(status):
    fake = FakeGitHub()
    fake.rulesets = [{"id": 1}]
    fake.inject("rulesets", status, (status, {"retry-after": "7"}))
    api, sleeps = client(fake)
    assert list(api.pages(f"{REPO}/rulesets")) == [{"id": 1}]
    assert sleeps == [BACKOFF, 7.0]


def test_backoff_gives_up_after_three_retries():
    fake = FakeGitHub()
    fake.inject("rulesets", *[429] * (RETRIES + 1))
    api, sleeps = client(fake)
    with pytest.raises(GitHubError) as error:
        api.get(f"{REPO}/rulesets")
    assert error.value.status == 429 and len(sleeps) == RETRIES
    assert sleeps == [BACKOFF, BACKOFF * 2, BACKOFF * 3]
    assert len(fake.calls) == RETRIES + 1


def test_other_errors_are_not_retried():
    fake = FakeGitHub()
    api, sleeps = client(fake)
    with pytest.raises(GitHubError) as error:
        api.get(f"{REPO}/nothing")
    assert error.value.status == 404 and not sleeps and len(fake.calls) == 1


def test_request_shape_and_graphql_errors():
    seen = []

    def transport(method, url, headers, body):
        seen.append((method, url, dict(headers), body))
        return Response(200, json.dumps({"data": None, "errors": [{"message": "boom"}]}).encode())

    api = GitHub("secret", transport)
    with pytest.raises(GitHubError, match="boom"):
        api.graphql("query { viewer { login } }", {"a": 1})
    method, url, headers, body = seen[0]
    assert (method, url) == ("POST", "https://api.github.com/graphql")
    assert headers["Authorization"] == "Bearer secret"
    assert json.loads(body) == {"query": "query { viewer { login } }", "variables": {"a": 1}}
