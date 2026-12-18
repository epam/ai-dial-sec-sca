"""Lockfile parsers (standard library only): npm ``package-lock.json`` / ``npm-shrinkwrap.json`` (version 3), Poetry 1.x and 2.x, uv, and
Gradle ``*.lockfile`` (the files the resolution of RD16 generates; read for versions only). Entry key ``(name, version, integrity)``; host = registry host of the resolved URL, ``default`` where the format records none,
``git:``, ``file:``, ``url:`` for non-registry sources, ``workspace`` for local links."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from typing import NamedTuple
from urllib.parse import urlparse

from sca.rules import norm

from ..files import MAX_LOCK_BYTES, NPM_LOCK_VERSION, NPM_LOCKS, PARSE_ERRORS, matches

PYPI_FILES = "files.pythonhosted.org"
NPM, POETRY, UV, GRADLE = "npm", "poetry", "uv", "gradle"


class LockError(ValueError):
    """The lockfile is not in a supported format or version (5.4)."""


class Entry(NamedTuple):
    name: str
    version: str | None
    integrity: str | None
    host: str

    @property
    def key(self) -> tuple[str, str | None, str | None]:
        return self[:3]


@dataclass(frozen=True)
class Lock:
    fmt: str  # ``npm``, ``poetry``, ``uv`` or ``gradle``
    version: str  # lockfileVersion (npm), the lock-version (Poetry) or the version of the file (uv)
    entries: tuple[Entry, ...]
    tool_major: int | None = None  # Poetry: the major of the generating Poetry (the header)

    @property
    def keys(self) -> set[tuple]:
        return {e.key for e in self.entries}

    @property
    def entries_without_integrity(self) -> int:
        return sum(1 for e in self.entries if e.integrity is None and not e.host.startswith("workspace"))


HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z")


def host(url: str | None) -> str:
    """The host class of a resolved URL; an empty URL is ``default``. A URL that is not a plain ``https://host/...`` (a backslash,
    userinfo, a non-ASCII character, whitespace, another scheme or port, a host that is no DNS name) is ``url:`` plus the raw URL."""
    if not url:
        return "default"
    if url.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:", "ssh:")) or ".git" in url.split("#")[0]:
        return "git:" + url.split("#")[0]
    if url.startswith(("file:", "link:")):
        return "file:" + url.split(":", 1)[1]
    odd = any(c.isspace() or c == "\\" or not c.isascii() or ord(c) < 32 for c in url)
    try:
        parts = urlparse(url)
        name = (parts.hostname or "") if not odd and parts.scheme == "https" and "@" not in parts.netloc and parts.port in (None, 443) else ""
    except ValueError:
        name = ""
    return name if HOSTNAME.match(name) else "url:" + url


def link_host(resolved: object) -> str:
    """The host class of an npm ``link: true`` entry: a relative target without ``..``, backslash, drive or control character stays inside
    the repo root (``workspace:<target>``); any other target is a ``file:`` source."""
    r = resolved if isinstance(resolved, str) else ""
    inside = r and not r.startswith("/") and ".." not in r.split("/") and ":" not in r and not any(c == "\\" or ord(c) < 32 for c in r)
    return f"workspace:{r}" if inside else f"file:{r}"


def npm(text: str) -> Lock:
    data = json.loads(text)
    version = data.get("lockfileVersion")
    if type(version) is not int or version != NPM_LOCK_VERSION:
        raise LockError(f"npm lockfileVersion {version!r} is not supported (only {NPM_LOCK_VERSION})")
    packages = data.get("packages")
    if not isinstance(packages, dict) or not isinstance(packages.get(""), dict) or not all(isinstance(v, dict) for v in packages.values()):
        raise LockError("npm lockfile: no packages table with a root entry")
    out = []
    for path, v in packages.items():
        if not path:  # the root project
            continue
        if v.get("link"):  # a symlink: ``workspace:<target>`` while the target stays inside the repo root, else a ``file:`` source
            out.append(Entry(v.get("name") or path.rsplit("node_modules/", 1)[-1], v.get("version"), None, link_host(v.get("resolved"))))
        elif "node_modules/" not in path:  # a workspace directory
            out.append(Entry(v.get("name") or path.rsplit("node_modules/", 1)[-1], v.get("version"), None, "workspace"))
        else:  # "name" is the alias target
            out.append(Entry(v.get("name") or path.rsplit("node_modules/", 1)[-1], v.get("version"), v.get("integrity"), host(v.get("resolved"))))
    return Lock(NPM, str(NPM_LOCK_VERSION), tuple(out))


def poetry(text: str) -> Lock:
    data = tomllib.loads(text)
    out = []
    for p in data.get("package", []):
        s = p.get("source") or {}
        kind, url = s.get("type"), s.get("url", "")
        if not s:  # only a missing source is the default PyPI
            where = "pypi.org"
        elif kind == "git":
            where = "git:" + url
        elif kind in ("directory", "file"):
            where = "file:" + url
        elif kind == "legacy":
            where = host(url)
        else:  # ``url`` and any type not known
            where = "url:" + (urlparse(url).hostname or url or str(kind))
        out.append(Entry(p["name"], p["version"], ",".join(sorted(f["hash"] for f in p.get("files", []) if "hash" in f)) or None, where))
    header = re.search(r"generated by Poetry (\d+)", text)  # the header only: no guess from the lock-version
    return Lock(POETRY, str(data.get("metadata", {}).get("lock-version", "")), tuple(out), int(header.group(1)) if header else None)


def uv(text: str) -> Lock:
    data = tomllib.loads(text)
    out = []
    for p in data.get("package", []):
        s = p.get("source") or {}
        files = ([p["sdist"]] if "sdist" in p else []) + p.get("wheels", [])
        if "registry" in s:
            where = host(s["registry"]) if s["registry"].startswith("http") else "file:" + s["registry"]
            foreign = {host(a["url"]) for a in files if a.get("url")} - {where, PYPI_FILES}
            if foreign:  # an artifact URL from another host than the index
                where = "url:" + ",".join(sorted(foreign))
        elif "git" in s:
            where = "git:" + s["git"]
        elif "url" in s:
            where = "url:" + (urlparse(s["url"]).hostname or "")
        else:  # editable or virtual: the project itself; directory or path: a local directory
            where = "workspace" if s.keys() & {"editable", "virtual"} else "file:" + str(next(iter(s.values()), ""))
        out.append(Entry(p["name"], p.get("version"), ",".join(sorted(a["hash"] for a in files if "hash" in a)) or None, where))
    return Lock(UV, str(data.get("version", "")), tuple(out))


def gradle(text: str) -> Lock:
    """``group:artifact:version=configurations`` per line (``#`` comments, ``empty=...`` for configurations without modules); the name is
    ``group:artifact``, the host ``default``."""
    out = []
    for line in text.splitlines():
        coordinates = line.strip().partition("=")[0]
        if not coordinates or coordinates.startswith("#") or coordinates == "empty":
            continue
        parts = coordinates.split(":")
        if len(parts) != 3:
            raise LockError(f"gradle lockfile: not group:artifact:version: {coordinates[:80]!r}")
        out.append(Entry(f"{parts[0]}:{parts[1]}", parts[2] or None, None, "default"))
    return Lock(GRADLE, "1", tuple(out))


def parse(path: str, text: str) -> Lock:
    """The entries of the supported lockfile at ``path``; an empty text (no file) has no entries. Raises ``LockError``
    for an unsupported format or version and for a file that does not parse."""
    parsers = [(NPM_LOCKS, npm, NPM), (("poetry.lock",), poetry, POETRY), (("uv.lock",), uv, UV), (("*.lockfile",), gradle, GRADLE)]
    for names, parser, fmt in parsers:
        if matches(path, names):
            if not text.strip():
                return Lock(fmt, "", ())
            if len(text) > MAX_LOCK_BYTES:
                raise LockError(f"{path}: larger than {MAX_LOCK_BYTES} bytes")
            try:
                return parser(text)
            except (*PARSE_ERRORS, KeyError, AttributeError, TypeError) as error:
                if isinstance(error, LockError):
                    raise
                raise LockError(f"{path}: {error}") from error
    raise LockError(f"{path}: no parser (unsupported lockfile)")


def requirers(path: str, text: str, name: str) -> list[tuple[str, str, list[tuple[str, str]], str]]:
    """``(parent, parent version, [(range, marker)], version of ``name`` it resolves to)`` for what requires ``name`` in an npm (peer ranges
    included) or Poetry lockfile (the version is empty in Poetry, which has one per name); uv.lock keeps no ranges and gives nothing."""
    out = []
    if matches(path, NPM_LOCKS):
        packages = json.loads(text)["packages"]
        for at, v in packages.items():
            if rng := {**v.get("peerDependencies", {}), **v.get("optionalDependencies", {}), **v.get("dependencies", {})}.get(name):
                here = at
                while (found := f"{here}/node_modules/{name}".lstrip("/")) not in packages and here:  # the nearest node_modules up the tree
                    here = here.rpartition("/node_modules/")[0] if "/node_modules/" in here else ""
                out.append((v.get("name") or at.rsplit("node_modules/", 1)[-1], v.get("version", ""), [(rng, "")], packages.get(found, {}).get("version", "")))
    elif matches(path, ("poetry.lock",)):
        for p in tomllib.loads(text).get("package", []):
            for n, r in (p.get("dependencies") or {}).items():
                if norm(n) == norm(name):  # a string, a table (version, markers) or a list of tables
                    specs = [(x.get("version", "*"), x.get("markers", "")) if isinstance(x, dict) else (str(x), "") for x in (r if isinstance(r, list) else [r])]
                    out.append((p["name"], p["version"], specs, ""))
    return out


def new_sources(head: Lock, base: Lock, dev: Lock, allowed: tuple[str, ...] | list[str], before: Lock | None = None) -> list[Entry]:
    """Entries ``head`` adds or changes against ``before`` (the commit's parent; ``None``: all of them) that are known in neither the
    Base nor the Dev lockfile and whose host is not ``default``, ``workspace`` or allowed (5.5 rule 6). Known = the same key
    ``(name, version, integrity)`` from the same host: an entry without integrity, or an alias, cannot move to another host unseen. An npm
    link (``workspace:<target>``) is exempt only as the same link of Base or Dev (a new link is a new source)."""
    seen = lambda *locks: {(e.key, e.host) for lock in locks if lock for e in lock.entries}
    known, linked = seen(base, dev, before), seen(base, dev)
    return [e for e in head.entries if (e.key, e.host) not in (linked if e.host.startswith("workspace:") else known) and e.host not in ("default", "workspace", *allowed)]
