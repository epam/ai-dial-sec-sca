"""Release age, published versions and fix versions of packages on their registries: npm, PyPI and Maven Central (Gradle). All
network access goes through an injectable transport (the ``ghapi`` one: ``(method, url, headers, body) -> Response``), with the retry
rule of ``ghapi``: 429, or 403 as a rate limit, retried with backoff at most ``RETRIES`` times; no token is sent. Only https URLs of the
registry hosts are fetched (a redirect too); an answer over ``CAP`` bytes is an error; parsed versions and times are cached, not bodies."""

from __future__ import annotations

import email.utils
import json
import re
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from functools import cmp_to_key
from urllib.parse import quote, urlsplit

from sca.rules import VersionError, compare, major

from .ghapi import RETRIES, NoRedirect, Response, rate_limited, wait_of

NPM, PYPI, MAVEN = "npm", "pypi", "maven"
HOSTS = {NPM: "https://registry.npmjs.org", PYPI: "https://pypi.org/pypi", MAVEN: "https://repo1.maven.org/maven2"}
ALLOWED = frozenset(urlsplit(u).hostname for u in HOSTS.values()) | {"files.pythonhosted.org"}
CAP = 64 * 1024 * 1024
HEADERS = {"Accept": "application/json", "User-Agent": "sca-backport"}
PRE = re.compile(r"(?i)alpha|beta|\brc|[.\-_]rc|[.\-_]dev|snapshot|preview|[.\-_]m\d+$|[.\-_]pre")
OPENER = urllib.request.OpenerDirector()  # https only: no file: or ftp: handler
for handler in (NoRedirect(), urllib.request.HTTPSHandler(), urllib.request.HTTPErrorProcessor()):
    OPENER.add_handler(handler)


class RegistryError(RuntimeError):
    """A registry answered with an error (not a missing package, which is a ``LookupError``), or the answer is not acceptable."""


def transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Response:
    """``urllib`` over https; redirects are answered as they are (``Registry`` follows the acceptable ones); the body is read up to ``CAP``."""
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    try:
        with OPENER.open(request, timeout=60) as response:
            return Response(response.status, response.read(CAP + 1), {k.lower(): v for k, v in response.headers.items()})
    except urllib.error.HTTPError as error:
        return Response(error.code, error.read(CAP + 1), {k.lower(): v for k, v in error.headers.items()})


def instant(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)


def acceptable(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.hostname in ALLOWED and not parts.username and parts.port in (None, 443)


class Registry:
    def __init__(self, transport: Callable = transport, sleep: Callable[[float], None] = time.sleep,
                 now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self.transport, self.sleep, self.now = transport, sleep, now
        self.index: dict[tuple[str, str], tuple[list[str], dict[str, datetime]]] = {}  # (ecosystem, package) -> versions, publish times
        self.modified: dict[str, datetime] = {}

    def fetch(self, url: str, method: str = "GET") -> Response:
        """The answer for ``url`` (https, a registry host). ``LookupError`` for a 404; a rate limit is retried with backoff; a redirect is
        followed only to another acceptable URL."""
        if not acceptable(url):
            raise RegistryError(f"{url}: not an https URL of a registry host")
        for retry in range(RETRIES + 1):
            response = self.transport(method, url, HEADERS, None)
            for _ in range(3):
                if response.status not in (301, 302, 307, 308) or "location" not in response.headers:
                    break
                if not acceptable(response.headers["location"]):
                    raise RegistryError(f"{url}: redirect to {response.headers['location'][:80]}")
                response = self.transport(method, response.headers["location"], HEADERS, None)
            if not rate_limited(response) or retry == RETRIES:
                break
            self.sleep(wait_of(response, retry, time.time()))
        if response.status == 404:
            raise LookupError(url)
        if response.status >= 400:
            raise RegistryError(f"{url}: HTTP {response.status}")
        if len(response.body) > CAP:
            raise RegistryError(f"{url}: answer over {CAP} bytes")
        return response

    def json(self, url: str) -> dict:
        return json.loads(self.fetch(url).body)

    def load(self, ecosystem: str, package: str) -> tuple[list[str], dict[str, datetime]]:
        """The published versions (oldest first; yanked PyPI releases and versions the order cannot read left out) and their publish times
        (npm, PyPI; a Maven time comes per version from the pom, see ``release_age``)."""
        if (ecosystem, package) not in self.index:
            times: dict[str, datetime] = {}
            if ecosystem == NPM:
                doc = self.json(f"{HOSTS[NPM]}/{quote(package, safe='@')}")
                found = list(doc["versions"])
                times = {v: instant(t) for v, t in doc.get("time", {}).items() if v in doc["versions"]}
            elif ecosystem == PYPI:
                found = []
                for v, files in self.json(f"{HOSTS[PYPI]}/{package}/json")["releases"].items():
                    if files and not all(f.get("yanked") for f in files):
                        found.append(v)
                        times[v] = min(instant(f["upload_time_iso_8601"]) for f in files)
            elif ecosystem == MAVEN:
                group, artifact = package.split(":")
                root = ET.fromstring(self.fetch(f"{HOSTS[MAVEN]}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml").body)
                found = [e.text.strip() for e in root.iter("version") if e.text]
                last, tag = root.findtext("versioning/lastUpdated"), root.findtext("versioning/release") or root.findtext("versioning/latest")
                if last and tag in found:  # where it fits: the newest release is the one the metadata was last updated for
                    times[tag] = datetime.strptime(last, "%Y%m%d%H%M%S").replace(tzinfo=UTC)
            else:
                raise ValueError(f"unknown ecosystem {ecosystem!r}")
            usable = []
            for version in found:
                try:
                    compare(version, version)
                    usable.append(version)
                except VersionError:
                    pass
            self.index[ecosystem, package] = (sorted(usable, key=cmp_to_key(compare)), times)
        return self.index[ecosystem, package]

    def versions(self, ecosystem: str, package: str) -> list[str]:
        return list(self.load(ecosystem, package)[0])

    def release_age(self, ecosystem: str, package: str, version: str) -> timedelta:
        """The time since ``version`` was published; ``LookupError`` when the registry cannot give it. Maven Central: the ``Last-Modified`` of
        the pom on repo1, else the ``lastUpdated`` of the metadata where ``version`` is its newest release (never search.maven.org)."""
        released = self.load(ecosystem, package)[1].get(version)
        if ecosystem == MAVEN:
            group, artifact = package.split(":")
            url = f"{HOSTS[MAVEN]}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"
            if url not in self.modified:
                try:
                    stamp = self.fetch(url, "HEAD").headers.get("last-modified")
                except LookupError:
                    stamp = None
                if stamp:
                    self.modified[url] = email.utils.parsedate_to_datetime(stamp).astimezone(UTC)
            released = self.modified.get(url) or released
        if released is None:
            raise LookupError(f"{package}@{version}")
        return self.now() - released

    def fix_versions(self, ecosystem: str, package: str, fixed: str, installed: str) -> list[str]:
        """The published versions at or above ``fixed`` in the major of ``installed``, oldest first; prereleases are left out."""
        try:
            return [v for v in self.versions(ecosystem, package) if compare(v, fixed) >= 0 and major(v) == major(installed) and not PRE.search(v)]
        except VersionError:
            return []

    def pom(self, group: str, artifact: str, version: str) -> str:
        """A pom of Maven Central (the ``Poms`` registry of the majors)."""
        return self.fetch(f"{HOSTS[MAVEN]}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom").body.decode("utf-8", "replace")
