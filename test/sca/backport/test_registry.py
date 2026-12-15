import json
from datetime import UTC, datetime, timedelta

import pytest

from sca.backport.ghapi import Response
from sca.backport.registry import MAVEN, NPM, PYPI, Registry, RegistryError

NOW = datetime(2026, 12, 14, 12, tzinfo=UTC)


class Transport:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, method, url, headers, body):
        self.calls.append(url)
        answer = self.answers[url]
        if isinstance(answer, list):
            answer = answer.pop(0)
        return answer if isinstance(answer, Response) else Response(200, answer if isinstance(answer, bytes) else json.dumps(answer).encode())


def registry(answers, sleeps=None):
    return Registry(Transport(answers), (sleeps if sleeps is not None else []).append, lambda: NOW)


NPM_DOC = {"versions": {"1.0.0": {}, "1.2.0": {}, "1.3.0-beta.1": {}, "2.0.0": {}}, "time": {"1.2.0": "2026-12-12T12:00:00.000Z"}}
PYPI_DOC = {"releases": {"1.0": [{"yanked": False}], "1.1": [{"yanked": True}], "1.2": [{"yanked": False}], "1.3": []}}
POM_META = b"<metadata><versioning><versions><version>2.15.0</version><version>2.15.4</version><version>2.16.0</version></versioning></versions></metadata>".replace(b"</versioning></versions>", b"</versions></versioning>")


def test_npm_versions_age_and_fix_versions_with_a_scoped_name():
    r = registry({"https://registry.npmjs.org/@a%2Fb": NPM_DOC})
    assert r.versions(NPM, "@a/b") == ["1.0.0", "1.2.0", "1.3.0-beta.1", "2.0.0"]
    assert r.release_age(NPM, "@a/b", "1.2.0") == timedelta(days=2)
    assert r.fix_versions(NPM, "@a/b", "1.1.0", "1.0.0") == ["1.2.0"]  # same major, no prerelease
    with pytest.raises(LookupError):
        r.release_age(NPM, "@a/b", "1.0.0")  # no publish time


def test_pypi_leaves_yanked_and_empty_releases_out_and_takes_the_first_upload():
    url = "https://pypi.org/pypi/six/json"
    r = registry({url: PYPI_DOC, "https://pypi.org/pypi/six/1.2/json": {"urls": [{"upload_time_iso_8601": "2026-12-13T12:00:00.000000Z"}, {"upload_time_iso_8601": "2026-12-14T00:00:00Z"}]}})
    assert r.versions(PYPI, "six") == ["1.0", "1.2"]
    assert r.release_age(PYPI, "six", "1.2") == timedelta(days=1)


def test_maven_versions_from_the_metadata_and_age_from_the_search():
    base = "https://repo1.maven.org/maven2/com/fasterxml/jackson/jackson-databind"
    search = "https://search.maven.org/solrsearch/select?q=g%3A%22com.fasterxml.jackson%22%20AND%20a%3A%22jackson-databind%22%20AND%20v%3A%222.15.4%22&core=gav&rows=1&wt=json"
    stamp = int((NOW - timedelta(days=5)).timestamp() * 1000)
    r = registry({f"{base}/maven-metadata.xml": POM_META, search: {"response": {"docs": [{"timestamp": stamp}]}}, f"{base}/2.15.4/jackson-databind-2.15.4.pom": b"<project/>"})
    name = "com.fasterxml.jackson:jackson-databind"
    assert r.versions(MAVEN, name) == ["2.15.0", "2.15.4", "2.16.0"]
    assert r.release_age(MAVEN, name, "2.15.4") == timedelta(days=5)
    assert r.fix_versions(MAVEN, name, "2.15.1", "2.15.0") == ["2.15.4", "2.16.0"]
    assert r.pom("com.fasterxml.jackson", "jackson-databind", "2.15.4") == "<project/>"


def test_retry_rules_of_ghapi_a_rate_limit_is_retried_three_times_any_other_error_fails_at_once():
    url = "https://pypi.org/pypi/six/json"
    sleeps = []
    ok = registry({url: [Response(429, b"", {"retry-after": "7"}), Response(403, b"", {"x-ratelimit-remaining": "0"}), Response(200, b"{\"releases\": {}}")]}, sleeps)
    assert ok.versions(PYPI, "six") == [] and sleeps[0] == 7.0 and len(sleeps) == 2
    never = registry({url: [Response(429, b"", {"retry-after": "1"})] * 5}, [])
    with pytest.raises(RegistryError):
        never.versions(PYPI, "six")
    assert len(never.transport.calls) == 4
    with pytest.raises(RegistryError):
        registry({url: Response(403, b"{\"message\": \"forbidden\"}")}).versions(PYPI, "six")
    with pytest.raises(LookupError):
        registry({url: Response(404)}).versions(PYPI, "six")


def test_a_redirect_is_followed_and_answers_are_cached():
    url = "https://registry.npmjs.org/x"
    r = registry({url: Response(301, b"", {"location": "https://mirror.example/x"}), "https://mirror.example/x": NPM_DOC})
    assert r.versions(NPM, "x")[0] == "1.0.0"
    r.versions(NPM, "x")
    assert r.transport.calls == [url, "https://mirror.example/x"]
