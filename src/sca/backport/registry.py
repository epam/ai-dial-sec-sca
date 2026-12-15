"""Release age, published versions and fix versions of packages on their registries: npm, PyPI and Maven Central (Gradle). All
network access goes through an injectable transport (the ``ghapi`` one: ``(method, url, headers, body) -> Response``), with the retry
rule of ``ghapi``: 429, or 403 as a rate limit, retried with backoff at most ``RETRIES`` times; no token is sent."""

from __future__ import annotations

import json
import re
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import cmp_to_key
from urllib.parse import quote

from sca.rules import VersionError, compare, major

from .ghapi import RETRIES, rate_limited, urllib_transport, wait_of

NPM, PYPI, MAVEN = "npm", "pypi", "maven"
HOSTS = {NPM: "https://registry.npmjs.org", PYPI: "https://pypi.org/pypi", MAVEN: "https://repo1.maven.org/maven2"}
SEARCH = "https://search.maven.org/solrsearch/select"
HEADERS = {"Accept": "application/json", "User-Agent": "sca-backport"}
PRE = re.compile(r"(?i)alpha|beta|\brc|[.\-_]rc|[.\-_]dev|snapshot|preview|[.\-_]m\d+$|[.\-_]pre")


class RegistryError(RuntimeError):
    """A registry answered with an error (not a missing package, which is a ``LookupError``)."""


def instant(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)


class Registry:
    def __init__(self, transport: Callable = urllib_transport, sleep: Callable[[float], None] = time.sleep,
                 now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self.transport, self.sleep, self.now, self.cache = transport, sleep, now, {}

    def get(self, url: str) -> bytes:
        """The body of ``url`` (cached). ``LookupError`` for a 404; a rate limit is retried with backoff."""
        if url not in self.cache:
            for retry in range(RETRIES + 1):
                response = self.transport("GET", url, HEADERS, None)
                for _ in range(3):  # a registry redirect (no token is sent)
                    if response.status not in (301, 302, 307, 308) or "location" not in response.headers:
                        break
                    response = self.transport("GET", response.headers["location"], HEADERS, None)
                if not rate_limited(response) or retry == RETRIES:
                    break
                self.sleep(wait_of(response, retry, time.time()))
            if response.status == 404:
                raise LookupError(url)
            if response.status >= 400:
                raise RegistryError(f"{url}: HTTP {response.status}")
            self.cache[url] = response.body
        return self.cache[url]

    def json(self, url: str) -> dict:
        return json.loads(self.get(url))

    def npm(self, package: str) -> dict:
        return self.json(f"{HOSTS[NPM]}/{quote(package, safe='@')}")

    def versions(self, ecosystem: str, package: str) -> list[str]:
        """The published versions, oldest first (yanked PyPI releases left out)."""
        if ecosystem == NPM:
            found = list(self.npm(package)["versions"])
        elif ecosystem == PYPI:
            found = [v for v, files in self.json(f"{HOSTS[PYPI]}/{package}/json")["releases"].items() if files and not all(f.get("yanked") for f in files)]
        elif ecosystem == MAVEN:
            group, artifact = package.split(":")
            root = ET.fromstring(self.get(f"{HOSTS[MAVEN]}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"))
            found = [e.text.strip() for e in root.iter("version") if e.text]
        else:
            raise ValueError(f"unknown ecosystem {ecosystem!r}")
        usable = []
        for version in found:
            try:
                compare(version, version)
                usable.append(version)
            except VersionError:
                pass
        return sorted(usable, key=cmp_to_key(compare))

    def release_age(self, ecosystem: str, package: str, version: str) -> timedelta:
        """The time since ``version`` was published (``LookupError`` when the registry does not know it)."""
        if ecosystem == NPM:
            released = self.npm(package)["time"].get(version)
            if not released:
                raise LookupError(f"{package}@{version}")
            return self.now() - instant(released)
        if ecosystem == PYPI:
            files = self.json(f"{HOSTS[PYPI]}/{package}/{version}/json")["urls"]
            if not files:
                raise LookupError(f"{package}@{version}")
            return self.now() - min(instant(f["upload_time_iso_8601"]) for f in files)
        group, artifact = package.split(":")
        query = f'g:"{group}" AND a:"{artifact}" AND v:"{version}"'
        docs = self.json(f"{SEARCH}?q={quote(query)}&core=gav&rows=1&wt=json")["response"]["docs"]
        if not docs:
            raise LookupError(f"{package}@{version}")
        return self.now() - datetime.fromtimestamp(docs[0]["timestamp"] / 1000, UTC)

    def fix_versions(self, ecosystem: str, package: str, fixed: str, installed: str) -> list[str]:
        """The published versions at or above ``fixed`` in the major of ``installed``, oldest first; prereleases are left out."""
        try:
            return [v for v in self.versions(ecosystem, package) if compare(v, fixed) >= 0 and major(v) == major(installed) and not PRE.search(v)]
        except VersionError:
            return []

    def pom(self, group: str, artifact: str, version: str) -> str:
        """A pom of Maven Central (the ``Poms`` registry of the majors)."""
        return self.get(f"{HOSTS[MAVEN]}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom").decode("utf-8", "replace")

