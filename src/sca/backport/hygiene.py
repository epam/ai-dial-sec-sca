"""The holds of a pick (5.1, 5.3, 5.5) that need no registry data of their own: ``pm-config``, ``wrapper``,
``unsupported-lock``, ``major``, ``new-source`` (manifest lines and lockfile entries), ``new-direct-dep`` and ``build-logic``.
``min-age`` and ``new-id`` are later."""

from __future__ import annotations

import difflib
import json
import posixpath
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .change import Diff
from .files import (
    PARSE_ERRORS,
    is_dep,
    is_pm_config,
    matches,
    properties,
    unsupported_lock,
    wrapper_ok,
)
from .gitrepo import Git
from .gradle import parse_xml
from .locks.parse import LockError, new_sources, parse

PACKAGE_JSON = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "overrides", "resolutions")
CATALOG_TABLES = ("versions", "libraries", "plugins", "bundles")
GRADLE_BLOCKS = ("dependencies", "plugins")
FORCE = re.compile(r"^\s*force\b")  # a pin line of ``resolutionStrategy {}``
GRADLE_FILES = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
POM_DECLARATIONS = ("dependencies", "dependencyManagement")
VERSION_STRING = (re.compile(r"""((?:['"][\w.\-]+:[\w.\-]+):)[^'":\s)]+"""), re.compile(r"""(\bversion\s*\(?\s*['"])[^'"]+"""))
SOURCE_LINE = re.compile(r"^\s*(?:(?:-i|--index-url|--extra-index-url|--find-links|-f)\b|(?:-e\s+)?(?:(?:git|hg|svn|bzr)\+|[a-z][a-z0-9+.\-]*://)|[\w.\-]+(?:\[[^\]]*\])?\s*@\s*\S)")
REFERENCE = re.compile(r"\$\{([\w.\-]+)\}|\$(\w+)")


@dataclass(frozen=True)
class Hold:
    code: str  # the reason code without the ``hold: `` prefix
    detail: tuple = field(default_factory=tuple)  # files, or the held changes


def without(table: dict, path: tuple[str, ...]) -> dict:
    """A copy of nested ``table`` without the entry at ``path`` (``*`` matches every key of a level)."""
    head, rest = path[0], path[1:]
    out = dict(table)
    for key in [k for k in out if head in ("*", k)]:
        if not rest:
            del out[key]
        elif isinstance(out[key], dict):
            out[key] = without(out[key], rest)
    return out


def load(loader, text: str) -> dict:
    return loader(text) if text.strip() else {}


def inside(lines: list[str], names: tuple[str, ...] = GRADLE_BLOCKS) -> list[bool]:
    """Per line: is it inside a block of one of ``names`` (at any depth)."""
    stack, flags = [], []
    for line in lines:
        flags.append(any(name in names for name in stack))
        for match in re.finditer(r"[{}]", line):
            if match.group() == "}":
                stack and stack.pop()
            else:
                name = re.search(r"(\w+)\s*(?:\([^()]*\))?\s*$", line[:match.start()])
                stack.append(name.group(1) if name else "")
    return flags


def mask(line: str) -> str:
    for pattern in VERSION_STRING:
        line = pattern.sub(r"\1V", line)
    return line


def references(text: str) -> tuple[set[str], set[str]]:
    """Property names a Gradle file uses on its allowed lines (``dependencies {}``, ``plugins {}``, ``force`` pins) and elsewhere."""
    lines = text.splitlines()
    inner, outer = set(), set()
    for line, flag in zip(lines, allowed_lines(lines)):
        (inner if flag else outer).update(a or b for a, b in REFERENCE.findall(line))
    return inner, outer


def allowed_lines(lines: list[str]) -> list[bool]:
    pins = inside(lines, ("resolutionStrategy",))
    return [a or (b and bool(FORCE.match(line))) for line, a, b in zip(lines, inside(lines), pins)]


def gradle_ok(before: str, after: str) -> bool:
    """Every changed line lies in a dependencies or plugins block, or is an existing ``force`` line of a
    ``resolutionStrategy {}``, and differs only in its version string."""
    old, new = before.splitlines(), after.splitlines()
    old_inside, new_inside = allowed_lines(old), allowed_lines(new)
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if tag != "replace" or i2 - i1 != j2 - j1:
            return False
        if not all(old_inside[i] and new_inside[j] and mask(old[i]) == mask(new[j]) for i, j in zip(range(i1, i2), range(j1, j2))):
            return False
    return True


def flat(element: ET.Element, prefix: str = "") -> list[tuple[str, str]]:
    path = f"{prefix}/{element.tag}"
    return [(path, (element.text or "").strip())] + [item for child in element for item in flat(child, path)]


def pom_ok(before: str, after: str) -> bool:
    """Only dependency declarations, the parent version and the properties the old pom references from declarations alone may change."""
    try:
        old, new = parse_xml(before), parse_xml(after)
    except ET.ParseError:
        return False
    texts = lambda elements: {a or b for e in elements for t in e.itertext() for a, b in REFERENCE.findall(t)}
    areas = {tag for tag in (*POM_DECLARATIONS, "parent")}
    inner = texts(e for tag in areas for e in old.findall(tag))
    outer = texts(e for e in old if e.tag not in areas)
    exact = {f"/project/{tag}" for tag in POM_DECLARATIONS} | {"/project/parent/version"} | {f"/project/properties/{name}" for name in inner - outer}
    covered = lambda path: path in exact or any(path.startswith(f"{p}/") for p in exact)
    rest = lambda root: [item for item in flat(root, "") if not covered(item[0])]
    return rest(old) == rest(new)


def package_ok(path: str, before: str, after: str, tree: dict[str, str]) -> bool:
    """The allow-list of 5.5 rule 4 for one changed file; ``tree`` maps the Gradle build files of the OLD tree to their text (for property references)."""
    name = posixpath.basename(path)
    try:
        if name == "package.json":
            keep = lambda text: {k: v for k, v in load(json.loads, text).items() if k not in PACKAGE_JSON}
            return keep(before) == keep(after)
        if name == "pyproject.toml":
            def keep(text):
                table = without(load(tomllib.loads, text), ("tool", "poetry", "dependencies"))
                for area in (("tool", "poetry", "group", "*", "dependencies"), ("project", "dependencies"), ("project", "optional-dependencies"), ("dependency-groups",)):
                    table = without(table, area)
                return table
            return keep(before) == keep(after)
        if name == "libs.versions.toml":
            keep = lambda text: {k: v for k, v in load(tomllib.loads, text).items() if k not in CATALOG_TABLES}
            return keep(before) == keep(after)
        if name == "pom.xml":
            return pom_ok(before, after)
        if name == "gradle.properties":
            old, new = properties(before), properties(after)
            inner, outer = set(), set()
            for text in tree.values():
                i, o = references(text)
                inner, outer = inner | i, outer | o
            outer |= {a or b for v in old.values() for a, b in REFERENCE.findall(v)}
            return {k for k in old.keys() | new.keys() if old.get(k) != new.get(k)} <= inner - outer
        if matches(name, GRADLE_FILES):
            return gradle_ok(before, after)
    except PARSE_ERRORS:
        return False
    return True


def pm_config_changed(g: Git, sha: str, files: list[str]) -> list[str]:
    """Changed package manager config files, ``[tool.uv]`` and ``[tool.poetry.source]`` of a pyproject included."""
    found = [p for p in files if is_pm_config(p)]
    for path in (p for p in files if posixpath.basename(p) == "pyproject.toml"):
        try:
            old, new = (load(tomllib.loads, g.show(rev, path)).get("tool", {}) for rev in (f"{sha}^1", sha))
        except PARSE_ERRORS:
            found.append(path)
            continue
        if old.get("uv") != new.get("uv") or old.get("poetry", {}).get("source") != new.get("poetry", {}).get("source"):
            found.append(path)
    return found


def manifest_sources(path: str, text: str) -> set[str]:
    """The lines of a requirements file, or the sources of a Pipfile, that name a place packages come from."""
    if posixpath.basename(path) == "Pipfile":
        try:
            table = load(tomllib.loads, text)
        except PARSE_ERRORS:
            return {text}
        packages = {**table.get("packages", {}), **table.get("dev-packages", {})}
        return {json.dumps(s, sort_keys=True) for s in table.get("source", [])} | {f"{n} index={v['index']}" for n, v in packages.items() if isinstance(v, dict) and "index" in v}
    return {line.strip() for line in text.splitlines() if SOURCE_LINE.match(line)}


def new_source(g: Git, sha: str, paths: list[str]) -> list[str]:
    """Manifests that add or change an index option, a URL or VCS requirement, or a Pipfile source (5.5 rule 6)."""
    found = []
    for path in paths:
        if matches(path, ("requirements*.txt", "constraints*.txt", "Pipfile")) and manifest_sources(path, g.show(sha, path)) - manifest_sources(path, g.show(f"{sha}^1", path)):
            found.append(path)
    return found


def lock_source(g: Git, sha: str, paths: list[str], base: str, dev: str, allowed: tuple[str, ...]) -> Hold | None:
    """The supported lockfiles of commit ``sha`` that add or change an entry that Base and Dev lack, from a host not allowed (5.5 rule 6);
    a lockfile that does not parse is ``unsupported-lock``."""
    found = []
    for path in (p for p in paths if matches(p, ("package-lock.json", "npm-shrinkwrap.json", "poetry.lock", "uv.lock"))):
        try:
            head, before, at_base, at_dev = (parse(path, g.show(rev, path)) for rev in (sha, f"{sha}^1", base, dev))
        except LockError:
            return Hold("unsupported-lock", (path,))
        if new_sources(head, at_base, at_dev, allowed, before):
            found.append(path)
    return Hold("new-source", tuple(found)) if found else None


def judge(g: Git, sha: str, files: list[str], diff: Diff, sources: tuple[str, str, tuple[str, ...]] | None = None) -> Hold | None:
    """The hold of commit ``sha`` (all its changed paths in ``files``), or None. First match wins: pm-config,
    wrapper, unsupported-lock, major, new-source, new-direct-dep, build-logic. ``sources`` = (Base, Dev, ``allowed_registries``)
    turns on the lockfile entries of ``new-source``."""
    parent = f"{sha}^1"
    if found := pm_config_changed(g, sha, files):
        return Hold("pm-config", tuple(found))
    paths = [p for p in files if is_dep(p)]
    if bad := [p for p in paths if posixpath.basename(p) == "gradle-wrapper.properties" and not wrapper_ok(g.show(parent, p), g.show(sha, p))]:
        return Hold("wrapper", tuple(bad))
    if bad := [p for p in paths if unsupported_lock(p, g.show(sha, p))]:
        return Hold("unsupported-lock", tuple(bad))
    if held := diff.held():
        return Hold("major", tuple(held))
    if found := new_source(g, sha, paths):
        return Hold("new-source", tuple(found))
    if sources and (hold := lock_source(g, sha, paths, *sources)):
        return hold
    if diff.added:
        return Hold("new-direct-dep", tuple(diff.added))
    tree = {p: g.show(parent, p) for p in g.lines("ls-tree", "-r", "--name-only", parent) if matches(p, GRADLE_FILES)} if "gradle.properties" in map(posixpath.basename, paths) else {}
    if bad := [p for p in paths if not package_ok(p, g.show(parent, p), g.show(sha, p), tree)]:
        return Hold("build-logic", tuple(bad))
    return None
