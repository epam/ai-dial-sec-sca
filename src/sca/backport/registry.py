"""Release age, published versions and fix versions of packages on their registries: npm, PyPI and Maven Central (Gradle). All
network access goes through an injectable transport (the ``transport`` module's: ``(method, url, headers, body) -> Response``), with the retry
rule of ``transport``: 429, or 403 as a rate limit, retried with backoff at most ``RETRIES`` times; no token is sent. Only https URLs of the
registry hosts are fetched (a redirect too); an answer over ``CAP`` bytes is an error; parsed versions and times are cached, not bodies.
The image part (``digest``, ``image_tags``) speaks the OCI distribution API to a short list of public registries, anonymously (the token
dance of the registry, its realm on the same list); any other host is ``Denied``, the caller's ``image: private-registry``."""

from __future__ import annotations

import base64
import email.utils
import hashlib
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

from . import transport as shared
from .transport import MAX_WAIT, RETRIES, NoRedirect, Response

NPM, PYPI, MAVEN = "npm", "pypi", "maven"
HOSTS = {NPM: "https://registry.npmjs.org", PYPI: "https://pypi.org/pypi", MAVEN: "https://repo1.maven.org/maven2"}
ALLOWED = frozenset(urlsplit(u).hostname for u in HOSTS.values()) | {"files.pythonhosted.org"}
CAP = 64 * 1024 * 1024
IMAGE_HOSTS = {"docker.io": "registry-1.docker.io", **{h: h for h in (
    "ghcr.io", "quay.io", "mcr.microsoft.com", "gcr.io", "registry.k8s.io", "public.ecr.aws", "registry.access.redhat.com", "nvcr.io", "docker.elastic.co")}}
REALMS = {"docker.io": {"auth.docker.io"}, "nvcr.io": {"authn.nvidia.com"}, "docker.elastic.co": {"docker-auth.elastic.co"}}  # token hosts besides the registry itself
IMAGE_CAP = 4 * 1024 * 1024
MANIFESTS = ", ".join(("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                       "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"))
CHALLENGE = re.compile(r'(\w+)="([^"]*)"')
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
NAME = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*")
TAG_PAGES = 20
BASIC = "Basic "
HEADERS = {"Accept": "application/json", "User-Agent": "sca-backport"}
PRE = re.compile(r"(?i)alpha|beta|\brc|[.\-_]rc|[.\-_]dev|snapshot|preview|[.\-_]m\d+$|[.\-_]pre")
OPENER = urllib.request.OpenerDirector()  # https only: no file: or ftp: handler
for handler in (NoRedirect(), urllib.request.HTTPSHandler(), urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
    OPENER.add_handler(handler)


def rate_limited(response: Response) -> bool:
    return shared.rate_limited(response, lambda r: r.headers.get("x-ratelimit-remaining") == "0")


def wait_of(response: Response, retry: int, now: float) -> float:
    return shared.wait_of(response, retry, now, lambda r, n: max(0.0, float(r.headers["x-ratelimit-reset"]) - n) if r.headers.get("x-ratelimit-reset") else None)


class RegistryError(RuntimeError):
    """A registry answered with an error (not a missing package, which is a ``LookupError``), or the answer is not acceptable."""


class Truncated(RegistryError):
    """A tag listing hit the page cap: the newest patch tag may be missing."""


class Denied(RegistryError):
    """401 or 403 (not a rate limit): the registry wants credentials. ``challenge`` is its ``WWW-Authenticate`` header."""

    def __init__(self, message: str, challenge: str = "") -> None:
        super().__init__(message)
        self.challenge = challenge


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


def acceptable(url: str, hosts: frozenset[str] = ALLOWED) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.hostname in hosts and not parts.username and parts.port in (None, 443)


class Registry:
    def __init__(self, transport: Callable = transport, sleep: Callable[[float], None] = time.sleep,
                 now: Callable[[], datetime] = lambda: datetime.now(UTC), base_registry: str | None = None, env: Mapping[str, str] | None = None) -> None:
        self.transport, self.sleep, self.now = transport, sleep, now
        self.hosts = {**IMAGE_HOSTS, **({base_registry: base_registry} if base_registry else {})}  # the registries contacted
        self.base = base_registry
        user, password = (env or {}).get("BASE_REGISTRY_USER"), (env or {}).get("BASE_REGISTRY_PASSWORD")
        self.credentials = base64.b64encode(f"{user}:{password}".encode()).decode() if base_registry and user and password else None  # for ``base`` only
        self.index: dict[tuple[str, str], tuple[list[str], dict[str, datetime]]] = {}  # (ecosystem, package) -> versions, publish times
        self.modified: dict[str, datetime] = {}
        self.tokens: dict[str, str] = {}  # (registry host, repository) -> anonymous bearer token
        self.manifests: dict[tuple[str, str], str] = {}

    def fetch(self, url: str, method: str = "GET", headers: Mapping[str, str] = HEADERS, hosts: frozenset[str] = ALLOWED,
              cap: int | None = None) -> Response:
        """The answer for ``url`` (https, a registry host). ``LookupError`` for a 404, ``Denied`` for 401 and 403; a rate limit is retried with
        backoff; a redirect is followed only to another acceptable URL, without an ``Authorization`` header to another host."""
        if not acceptable(url, hosts):
            raise RegistryError(f"{url}: not an https URL of a registry host")
        for retry in range(RETRIES + 1):
            response = self.transport(method, url, headers, None)
            for _ in range(3):
                if response.status not in (301, 302, 307, 308) or "location" not in response.headers:
                    break
                if not acceptable(response.headers["location"], hosts):
                    raise RegistryError(f"{url}: redirect to {response.headers['location'][:80]}")
                same = urlsplit(response.headers["location"]).hostname == urlsplit(url).hostname
                response = self.transport(method, response.headers["location"], headers if same else {k: v for k, v in headers.items() if k != "Authorization"}, None)
            if not rate_limited(response) or retry == RETRIES:
                break
            if (wait := wait_of(response, retry, time.time())) > MAX_WAIT:
                break  # not taken: the call fails below
            self.sleep(wait)
        if response.status == 404:
            raise LookupError(url)
        if response.status in (401, 403):
            raise Denied(f"{url}: HTTP {response.status}", response.headers.get("www-authenticate", ""))
        if response.status >= 400:
            raise RegistryError(f"{url}: HTTP {response.status}")
        if len(response.body) > (cap or CAP):
            raise RegistryError(f"{url}: answer over {cap or CAP} bytes")
        return response

    def json(self, url: str) -> dict:
        try:
            doc = json.loads(self.fetch(url).body)
        except (ValueError, RecursionError) as error:  # not JSON (an HTML or empty answer), or nested too deep
            raise RegistryError(f"{url}: not JSON ({type(error).__name__})") from error
        if not isinstance(doc, dict):
            raise RegistryError(f"{url}: not a JSON object")
        return doc

    def listing(self, ecosystem: str, package: str) -> tuple[list[str], dict[str, datetime]]:
        """The versions the registry names and their publish times, as the answer gives them."""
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
        return found, times

    def load(self, ecosystem: str, package: str) -> tuple[list[str], dict[str, datetime]]:
        """The published versions (oldest first; yanked PyPI releases and versions the order cannot read left out) and their publish times
        (npm, PyPI; a Maven time comes per version from the pom, see ``release_age``). An answer of another shape is a ``RegistryError``."""
        if (ecosystem, package) not in self.index:
            try:
                found, times = self.listing(ecosystem, package)
            except (TypeError, AttributeError, KeyError, ValueError, ET.ParseError, RecursionError) as error:
                raise RegistryError(f"{ecosystem} {package}: unexpected answer ({type(error).__name__})") from error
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

    def image_get(self, image: str, path: str, accept: str, method: str = "GET") -> Response:
        """``/v2/<repository>/<path>`` of ``image`` (``<host>/<repository>``): anonymous, with one bearer token on a challenge (a cached token that is
        refused is dropped and the challenge redone once). ``Denied`` for an unlisted registry (nothing is fetched) or one that refuses; ``LookupError``
        for a 404. ``BASE_REGISTRY_*`` go to the ``base_registry`` host only, and to its token realm only when that realm is the same host."""
        host, _, repository = image.partition("/")
        if host not in self.hosts or not NAME.fullmatch(repository):
            raise Denied(f"{image}: not a registry in the list or not an image name")
        api = self.hosts[host]
        allowed = frozenset({api, *REALMS.get(host, ())})
        url, key = f"https://{api}/v2/{repository}/{path}", f"{host}/{repository}"
        headers = {**HEADERS, "Accept": accept}
        for attempt in range(2):
            if key in self.tokens:
                headers["Authorization"] = f"Bearer {self.tokens[key]}"
            elif self.credentials and host == self.base:
                headers["Authorization"] = BASIC + self.credentials
            try:
                return self.fetch(url, method, headers, allowed, IMAGE_CAP)
            except Denied as denied:
                self.tokens.pop(key, None)
                headers.pop("Authorization", None)
                challenge = dict(CHALLENGE.findall(denied.challenge)) if denied.challenge.lower().startswith("bearer") else {}
                if attempt or "realm" not in challenge:
                    raise
                query = "&".join(f"{k}={quote(challenge[k], safe=':/')}" for k in ("service", "scope") if k in challenge)
                realm = f"{challenge['realm']}{'&' if '?' in challenge['realm'] else '?'}{query}" if query else challenge["realm"]
                asking = {**HEADERS}
                if self.credentials and host == self.base and urlsplit(realm).hostname == api:
                    asking["Authorization"] = BASIC + self.credentials
                answer = json.loads(self.fetch(realm, headers=asking, hosts=allowed, cap=IMAGE_CAP).body)
                token = answer.get("token") or answer.get("access_token")
                if not isinstance(token, str) or not re.fullmatch(r"[\w.~+/=-]+", token):
                    raise RegistryError(f"{realm}: no usable token") from None
                self.tokens[key] = token
        raise Denied(f"{url}: refused after a token")

    def digest(self, image: str, tag: str) -> str:
        """The index (manifest list) digest of ``image:tag`` (a single-platform image: its manifest digest): ``HEAD`` and ``Docker-Content-Digest``,
        else ``GET`` with the digest computed from the body (and compared with the header when there is one)."""
        if not TAG.fullmatch(tag):
            raise RegistryError(f"not a tag: {tag[:40]!r}")
        if (image, tag) not in self.manifests:
            found = self.image_get(image, f"manifests/{tag}", MANIFESTS, "HEAD").headers.get("docker-content-digest", "")
            if not DIGEST.fullmatch(found):
                response = self.image_get(image, f"manifests/{tag}", MANIFESTS)
                found = "sha256:" + hashlib.sha256(response.body).hexdigest()
                header = response.headers.get("docker-content-digest")
                if header and header != found:
                    raise RegistryError(f"{image}:{tag}: Docker-Content-Digest does not match the manifest")
            self.manifests[image, tag] = found
        return self.manifests[image, tag]

    def image_tags(self, image: str) -> list[str]:
        """The tags of ``image`` (``tags/list``, a page at a time); a name that is not a tag is left out. ``Truncated`` at the page cap."""
        tags, path = [], "tags/list?n=1000"
        for _ in range(TAG_PAGES):
            response = self.image_get(image, path, "application/json")
            tags += [t for t in json.loads(response.body).get("tags") or [] if isinstance(t, str) and TAG.fullmatch(t)]
            more = re.search(r'<([^>]*)>;\s*rel="next"', response.headers.get("link", ""))
            if not more:
                return tags
            path = more.group(1).split("/v2/" + image.partition("/")[2] + "/", 1)[-1]
        raise Truncated(f"{image}: tag list truncated")
