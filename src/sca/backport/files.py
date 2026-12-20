"""Dependency file classes (5.1), the dependency part of a commit and the wrapper rule."""

from __future__ import annotations

import fnmatch
import json
import posixpath
from typing import TYPE_CHECKING
from urllib.parse import urlparse

if TYPE_CHECKING:
    from .gitrepo import Git

DEPENDENCY_FILES = (
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements*.txt", "constraints*.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile",
    "Pipfile.lock", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
    "gradle.properties", "libs.versions.toml", "*.lockfile", "gradle-wrapper.properties", "pom.xml",
)
LOCKFILES = (
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
    "Pipfile.lock", "*.lockfile",
)
UNSUPPORTED_LOCKS = ("yarn.lock", "pnpm-lock.yaml", "Pipfile.lock", "*.lockfile")
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
NPM_LOCK_VERSION = 3
PARSE_ERRORS = (ValueError, RecursionError, MemoryError)  # what a hostile JSON or TOML text can raise
SHAPE_ERRORS = (*PARSE_ERRORS, AttributeError, TypeError)  # and what a document of another shape than the reader expects raises
MAX_LOCK_BYTES = 64 * 1024 * 1024
PM_CONFIG = (".npmrc", "poetry.toml", "uv.toml")
WRAPPER_HOST = "services.gradle.org"
WRAPPER_URL, WRAPPER_SHA = "distributionUrl", "distributionSha256Sum"


def matches(path: str, patterns: tuple[str, ...]) -> bool:
    name = posixpath.basename(path)
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def is_dep(path: str, protected: tuple[str, ...]) -> bool:
    """A dependency file; the backport never changes a path under ``protected`` (the CI definitions of the host, ``Forge.limits``)."""
    return not path.startswith(protected) and matches(path, DEPENDENCY_FILES)


def is_lock(path: str) -> bool:
    return matches(path, LOCKFILES)


def unsupported_lock(path: str, text: str) -> bool:
    """A lockfile format the backport does not regenerate (5.4): other managers, or an npm lockfile that is not version 3."""
    if matches(path, UNSUPPORTED_LOCKS):
        return True
    if matches(path, NPM_LOCKS) and text.strip():
        if len(text) > MAX_LOCK_BYTES:
            return True
        try:
            version = json.loads(text).get("lockfileVersion")
        except (*PARSE_ERRORS, AttributeError):
            return True
        return type(version) is not int or version != NPM_LOCK_VERSION
    return False


ECOSYSTEMS = {
    "npm": ("package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"),
    "python": ("requirements*.txt", "constraints*.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock"),
    "java": ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradle.properties", "libs.versions.toml",
             "*.lockfile", "gradle-wrapper.properties", "pom.xml"),
}


def ecosystem(path: str) -> str | None:
    """The ecosystem a dependency file belongs to: ``npm``, ``python`` or ``java`` (Gradle, Maven)."""
    return next((name for name, patterns in ECOSYSTEMS.items() if matches(path, patterns)), None)


def unsupported_lines(locks) -> list[str]:
    """The ecosystems whose own lockfile at Base is not supported (5.4); ``locks`` yields ``(path, text)`` of the lockfiles there.
    Gradle has no lockfile on the lines: a ``*.lockfile`` makes ``java`` unsupported."""
    return sorted({ecosystem(p) for p, text in locks if is_lock(p) and unsupported_lock(p, text)})


def is_pm_config(path: str) -> bool:
    return matches(path, PM_CONFIG)


def properties(text: str) -> dict[str, str]:
    """``key=value`` lines of a Java properties file (``\\:`` unescaped, comments skipped)."""
    pairs = (line.split("=", 1) for line in text.splitlines() if "=" in line and not line.lstrip().startswith(("#", "!")))
    return {k.strip(): v.strip().replace("\\:", ":") for k, v in pairs}


def wrapper_ok(before: str, after: str) -> bool:
    """A wrapper change is applied only when ``distributionUrl`` is on ``services.gradle.org``
    and ``distributionSha256Sum`` is present and both change together (5.1)."""
    old, new = properties(before), properties(after)
    url, sha = new.get(WRAPPER_URL), new.get(WRAPPER_SHA)
    return bool(url and sha and urlparse(url).hostname == WRAPPER_HOST and url != old.get(WRAPPER_URL) and sha != old.get(WRAPPER_SHA))


def restore_non_dependency(g: Git, prev: str, keep) -> None:
    """Return every changed path that ``keep`` (dependency files of the live ecosystems) does not name to its state at ``prev`` (index and tree)."""
    other = [p for p in g.lines("diff", "--cached", "--name-only", "--no-renames", prev) if not keep(p)]
    if not other:
        return
    g("reset", "-q", prev, "--", *other)
    present = g.lines("ls-tree", "-r", "--name-only", prev, "--", *other)
    for path in set(other) - set(present):
        (g.path / path).unlink(missing_ok=True)
    if present:
        g("checkout", "-q", "--", *present)
