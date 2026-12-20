import json
import time
from email.utils import formatdate

import pytest
from fakes import FakeGitHub
from sca.backport.forge.ghapi import BACKOFF, MAX_WAIT, RETRIES, GitHub, GitHubError, Response, wait_of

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
    fake.inject("rulesets", (status, {"retry-after": "0"}) if status == 403 else status, (status, {"retry-after": "7"}))
    api, sleeps = client(fake)
    assert list(api.pages(f"{REPO}/rulesets")) == [{"id": 1}]
    assert sleeps == ([0.0, 7.0] if status == 403 else [BACKOFF, 7.0])


def test_a_403_is_retried_only_as_a_rate_limit():
    for failure in [(403, {"x-ratelimit-remaining": "0"}), (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(time.time() + 30)})]:
        fake = FakeGitHub()
        fake.rulesets = [{"id": 1}]
        fake.inject("rulesets", failure)
        api, sleeps = client(fake)
        assert list(api.pages(f"{REPO}/rulesets")) == [{"id": 1}] and len(sleeps) == 1
    assert 0 < sleeps[0] <= 30  # until x-ratelimit-reset
    fake = FakeGitHub()
    fake.rulesets = [{"id": 1}]
    api, sleeps = client(fake)
    plain = Response(403, b'{"message": "Resource not accessible by integration"}')
    with pytest.raises(GitHubError, match="not accessible") as error:
        GitHub("t", lambda *a: plain, sleep=sleeps.append).get("x")
    assert error.value.status == 403 and not sleeps
    limited = iter([Response(403, b'{"message": "You have exceeded a secondary rate limit"}'), Response(200, b"{}")])
    GitHub("t", lambda *a: next(limited), sleep=sleeps.append).get("x")
    assert sleeps == [BACKOFF]


def test_retry_after_may_be_an_http_date():
    when = formatdate(time.time() + 20, usegmt=True)
    assert 15 <= wait_of(Response(429, b"", {"retry-after": when}), 0, time.time()) <= 20
    assert wait_of(Response(429, b"", {"retry-after": "Wed, 21 Oct 2015 07:28:00 GMT"}), 0, time.time()) == 0


@pytest.mark.parametrize(("body", "text"), [(b"<html>Bad gateway</html>", "Bad gateway"), (b'["a"]', '["a"]'), (b"", "")])
def test_an_error_body_that_is_not_an_object_is_kept_as_text(body, text):
    with pytest.raises(GitHubError) as error:
        GitHub("t", lambda *a: Response(502, body)).get("x")
    assert error.value.status == 502 and text in str(error.value) and error.value.errors == []


def test_validation_errors_are_kept():
    answer = Response(422, b'{"message": "Validation Failed", "errors": [{"message": "exists"}]}')
    with pytest.raises(GitHubError) as error:
        GitHub("t", lambda *a: answer).get("x")
    assert error.value.errors == [{"message": "exists"}]


def test_pages_ask_for_100_per_page_unless_given():
    fake = FakeGitHub()
    api, _ = client(fake)
    list(api.pages(f"{REPO}/rulesets"))
    list(api.pages(f"{REPO}/pulls?state=all"))
    list(api.pages(f"{REPO}/rulesets?per_page=5"))
    assert [u.split("example/repo/")[1] for _, u in fake.calls] == ["rulesets?per_page=100", "pulls?state=all&per_page=100", "rulesets?per_page=5"]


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
    with pytest.raises(GitHubError, match="boom") as error:
        api.graphql("query { viewer { login } }", {"a": 1})
    assert error.value.errors == [{"message": "boom"}]
    method, url, headers, body = seen[0]
    assert (method, url) == ("POST", "https://api.github.com/graphql")
    assert headers["Authorization"] == "Bearer secret"
    assert json.loads(body) == {"query": "query { viewer { login } }", "variables": {"a": 1}}


def test_a_redirect_is_followed_without_the_token():
    fake = FakeGitHub()
    fake.run_artifacts[5] = [{"name": "a", "files": {"report.json": "{}"}}]
    api, _ = client(fake)
    assert api.send("GET", f"https://api.github.com/{REPO}/actions/artifacts/5000/zip").body.startswith(b"PK")
    assert fake.signed_headers == [{}]


@pytest.mark.parametrize("header", [{"retry-after": "100000"}, {"x-ratelimit-reset": str(time.time() + 100000)}])
def test_a_wait_above_the_cap_is_not_taken_and_the_call_fails(header):
    fake = FakeGitHub()
    fake.inject("rulesets", (429, header))
    api, sleeps = client(fake)
    with pytest.raises(GitHubError) as error:
        api.get(f"{REPO}/rulesets")
    assert error.value.status == 429 and sleeps == [] and len(fake.calls) == 1


def test_a_wait_at_the_cap_is_taken():
    fake = FakeGitHub()
    fake.rulesets = [{"id": 1}]
    fake.inject("rulesets", (429, {"retry-after": str(MAX_WAIT)}))
    api, sleeps = client(fake)
    assert api.get(f"{REPO}/rulesets") == [{"id": 1}] and sleeps == [float(MAX_WAIT)]
