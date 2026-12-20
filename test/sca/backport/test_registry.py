import json
from datetime import UTC, datetime, timedelta

import pytest

from sca.backport.forge.ghapi import Response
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
PYPI_DOC = {"releases": {"1.0": [{"yanked": False, "upload_time_iso_8601": "2026-01-01T00:00:00Z"}], "1.1": [{"yanked": True, "upload_time_iso_8601": "2026-01-01T00:00:00Z"}],
                         "1.2": [{"yanked": False, "upload_time_iso_8601": "2026-12-13T12:00:00.000000Z"}, {"yanked": False, "upload_time_iso_8601": "2026-12-14T00:00:00Z"}], "1.3": []}}
META = b"<metadata><versioning><release>2.16.0</release><versions><version>2.15.0</version><version>2.15.4</version><version>2.16.0</version></versions><lastUpdated>20261213120000</lastUpdated></versioning></metadata>"
MAVEN_BASE = "https://repo1.maven.org/maven2/com/fasterxml/jackson/jackson-databind"


def test_npm_versions_age_and_fix_versions_with_a_scoped_name():
    r = registry({"https://registry.npmjs.org/@a%2Fb": NPM_DOC})
    assert r.versions(NPM, "@a/b") == ["1.0.0", "1.2.0", "1.3.0-beta.1", "2.0.0"]
    assert r.release_age(NPM, "@a/b", "1.2.0") == timedelta(days=2)
    assert r.fix_versions(NPM, "@a/b", "1.1.0", "1.0.0") == ["1.2.0"]  # same major, no prerelease
    with pytest.raises(LookupError):
        r.release_age(NPM, "@a/b", "1.0.0")  # published, but no publish time
    with pytest.raises(LookupError):
        r.release_age(NPM, "@a/b", "9.9.9")


def test_pypi_leaves_yanked_and_empty_releases_out_and_takes_the_first_upload_of_the_version():
    r = registry({"https://pypi.org/pypi/six/json": PYPI_DOC})
    assert r.versions(PYPI, "six") == ["1.0", "1.2"]
    assert r.release_age(PYPI, "six", "1.2") == timedelta(days=1)
    with pytest.raises(LookupError):
        r.release_age(PYPI, "six", "1.1")  # yanked


def test_a_missing_package_is_a_lookup_error_for_the_age_too():
    for kind, url in ((NPM, "https://registry.npmjs.org/x"), (PYPI, "https://pypi.org/pypi/x/json")):
        with pytest.raises(LookupError):
            registry({url: Response(404)}).release_age(kind, "x", "1.0")


def test_maven_age_is_the_last_modified_of_the_pom_on_repo1_else_the_metadata_for_the_newest_release_and_never_the_search():
    pom = {"last-modified": "Sat, 12 Dec 2026 12:00:00 GMT"}
    r = registry({f"{MAVEN_BASE}/maven-metadata.xml": META, f"{MAVEN_BASE}/2.15.4/jackson-databind-2.15.4.pom": Response(200, b"", pom),
                  f"{MAVEN_BASE}/2.16.0/jackson-databind-2.16.0.pom": Response(404), f"{MAVEN_BASE}/2.15.0/jackson-databind-2.15.0.pom": Response(200, b"")})
    name = "com.fasterxml.jackson:jackson-databind"
    assert r.versions(MAVEN, name) == ["2.15.0", "2.15.4", "2.16.0"]
    assert r.release_age(MAVEN, name, "2.15.4") == timedelta(days=2)  # the Maven lag is the pom's own date, whatever the metadata says
    assert r.release_age(MAVEN, name, "2.16.0") == timedelta(days=1)  # no pom date: lastUpdated of the newest release
    with pytest.raises(LookupError):
        r.release_age(MAVEN, name, "2.15.0")  # neither
    assert r.fix_versions(MAVEN, name, "2.15.1", "2.15.0") == ["2.15.4", "2.16.0"]
    assert all("search.maven.org" not in u for u in r.transport.calls)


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


def test_a_rate_limit_wait_above_max_wait_is_not_taken_and_the_call_fails():
    url, sleeps = "https://pypi.org/pypi/six/json", []
    late = registry({url: [Response(429, b"", {"retry-after": "301"}), Response(200, b"{}")]}, sleeps)
    with pytest.raises(RegistryError):
        late.versions(PYPI, "six")
    assert sleeps == [] and len(late.transport.calls) == 1


def test_a_redirect_is_followed_only_over_https_to_a_registry_host_and_parsed_answers_are_cached():
    url = "https://registry.npmjs.org/x"
    r = registry({url: Response(301, b"", {"location": "https://registry.npmjs.org/y"}), "https://registry.npmjs.org/y": NPM_DOC})
    assert r.versions(NPM, "x")[0] == "1.0.0"
    r.versions(NPM, "x")
    assert r.transport.calls == [url, "https://registry.npmjs.org/y"] and not hasattr(r, "cache")
    for bad in ("http://registry.npmjs.org/y", "file:///etc/passwd", "https://evil.example/y", "https://user@registry.npmjs.org/y"):
        with pytest.raises(RegistryError):
            registry({url: Response(302, b"", {"location": bad})}).versions(NPM, "x")


def test_only_https_urls_of_registry_hosts_are_fetched_and_an_answer_over_the_cap_is_refused(monkeypatch):
    with pytest.raises(RegistryError):
        registry({}).fetch("http://registry.npmjs.org/x")
    with pytest.raises(RegistryError):
        registry({}).fetch("https://evil.example/x")
    monkeypatch.setattr("sca.backport.registry.CAP", 10)
    with pytest.raises(RegistryError, match="over"):
        registry({"https://registry.npmjs.org/x": b"x" * 11}).versions(NPM, "x")


def test_the_default_opener_has_no_file_handler():
    from sca.backport.registry import OPENER

    assert not any(type(h).__name__ in ("FileHandler", "FTPHandler", "DataHandler") for h in OPENER.handlers)
