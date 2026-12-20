"""The holds of a pick or a bump (5.1, 5.3, 5.5): ``pm-config``, ``wrapper``, ``unsupported-lock``, ``major``, ``new-source``
(manifest lines and lockfile entries), ``new-direct-dep``, ``removes-dependency``, ``build-logic`` and ``min-age`` (registry age of what a commit
introduces); and the ``new-id`` rounds (rule 2) around a stack of commits."""

from __future__ import annotations

import difflib
import json
import posixpath
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta

from sca.rules import norm

from .change import Diff
from .files import (
    SHAPE_ERRORS,
    is_dep,
    is_pm_config,
    matches,
    properties,
    unsupported_lock,
    wrapper_ok,
)
from .gitrepo import Git
from .gradle import RE_SUBSTITUTED, parse_xml
from .locks.parse import NPM, LockError, new_sources, parse
from .majors import MANIFESTS, specs
from .majors import diff as declared_diff
from .registry import RegistryError

PACKAGE_JSON = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "overrides", "resolutions")
CATALOG_TABLES = ("versions", "libraries", "plugins", "bundles")
GRADLE_BLOCKS = ("dependencies", "plugins")
FORCE = re.compile(r"^\s*force\b")  # a pin line of ``resolutionStrategy {}``
USING = re.compile(r"\busing\s*\(?\s*module\s*\(")  # the replacement of a ``dependencySubstitution {}`` rule
GRADLE_FILES = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
POM_DECLARATIONS = ("dependencies", "dependencyManagement")
VERSION_STRING = (re.compile(r"""((?:['"][\w.\-]+:[\w.\-]+):)[^'":\s)]+"""), re.compile(r"""(\bversion\s*[:=]?\s*\(?\s*['"])[^'"]+"""))
SOURCE_LINE = re.compile(r"^\s*(?:(?:-i|--index-url|--extra-index-url|--find-links|-f)\b|(?:-e\s+)?(?:(?:git|hg|svn|bzr)\+|[a-z][a-z0-9+.\-]*://)|[\w.\-]+(?:\[[^\]]*\])?\s*@\s*\S)")
REFERENCE = re.compile(r"\$\{([\w.\-]+)\}|\$(\w+)")


@dataclass(frozen=True)
class Hold:
    code: str  # the reason code without the ``hold: `` prefix
    detail: tuple = field(default_factory=tuple)  # files, or the held changes
    until: str = ""  # ``min-age``: the day (ISO date) the youngest introduced version is old enough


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
    """``line`` with its version strings masked, except those of the replaced module of a ``substitute module(...)``."""
    def one(part: str) -> str:
        for pattern in VERSION_STRING:
            part = pattern.sub(r"\1V", part)
        return part
    return "".join(p if i % 2 else one(p) for i, p in enumerate(re.split(f"({RE_SUBSTITUTED.pattern})", line)))


def references(text: str) -> tuple[set[str], set[str]]:
    """Property names a Gradle file uses on its allowed lines (``dependencies {}``, ``plugins {}``, ``force`` pins, substitution targets) and elsewhere."""
    lines = text.splitlines()
    inner, outer = set(), set()
    for line, flag in zip(lines, allowed_lines(lines)):
        (inner if flag else outer).update(a or b for a, b in REFERENCE.findall(line))
    return inner, outer


def allowed_lines(lines: list[str]) -> list[bool]:
    pins, subs = inside(lines, ("resolutionStrategy",)), inside(lines, ("dependencySubstitution",))
    return [a or (b and bool(FORCE.match(line))) or (c and bool(USING.search(line))) for line, a, b, c in zip(lines, inside(lines), pins, subs)]


def gradle_ok(before: str, after: str) -> bool:
    """Every changed line lies in a dependencies or plugins block, or is an existing ``force`` line of a
    ``resolutionStrategy {}`` or the ``using module(...)`` of a substitution, and differs only in its version string."""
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
    except SHAPE_ERRORS:
        return False
    return True


def pm_config_changed(g: Git, sha: str, files: list[str]) -> list[str]:
    """Changed package manager config files, ``[tool.uv]`` and ``[tool.poetry.source]`` of a pyproject included."""
    found = [p for p in files if is_pm_config(p)]
    for path in (p for p in files if posixpath.basename(p) == "pyproject.toml"):
        try:
            old, new = (load(tomllib.loads, g.show(rev, path)).get("tool", {}) for rev in (f"{sha}^1", sha))
        except SHAPE_ERRORS:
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
        except SHAPE_ERRORS:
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


@dataclass(frozen=True)
class Age:
    """The ``min-age`` input: a registry with ``release_age(ecosystem, package, version) -> timedelta``, the minimum in days, the time now."""

    registry: object
    days: int
    now: datetime


LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "poetry.lock", "uv.lock")
DEFAULT_HOSTS = ("default", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org")  # the registries whose release time is known


def introduced(g: Git, sha: str, paths: list[str], changes: Diff, any_host: bool = False) -> set[tuple[str, str, str]]:
    """The ``(ecosystem, package, version)`` that commit ``sha`` newly introduces: lockfile entries from a registry that its first parent
    lacks (``any_host``: from any host, as closure is decided by the version alone), and the new lowest version of a changed manifest or Gradle
    declaration the lock does not cover. Ecosystems: npm, pypi, maven."""
    parent, out, locked, kinds = f"{sha}^1", set(), set(), {}
    for path in (p for p in paths if matches(p, LOCKS)):
        try:
            head, before = parse(path, g.show(sha, path)), parse(path, g.show(parent, path))
        except LockError:
            continue
        known = before.keys
        for e in head.entries:
            if e.key not in known and e.version:
                locked.add(norm(e.name))  # the lock decides this package, whatever its host
                if any_host or e.host in DEFAULT_HOSTS:
                    out.add(("npm" if head.fmt == NPM else "pypi", e.name, e.version))
    for path in (p for p in paths if matches(p, MANIFESTS)):
        kinds.update({name: "npm" if posixpath.basename(path) == "package.json" else "pypi" for name in specs(path, g.show(sha, path))})
    for change in changes.changes:
        kind = kinds.get(change.pkg) or ("maven" if ":" in change.pkg and not change.pkg.startswith(("plugin:", "tool:", "parent:")) else None)
        if kind and norm(change.pkg) not in locked:
            out.update((kind, change.pkg, v) for v in change.new)
    return out


def too_young(introduces: set[tuple[str, str, str]], age: Age) -> Hold | None:
    """``min-age`` (5.5 rule 1): a version younger than ``age.days``; ``until`` is the day the youngest becomes old enough. A version whose
    release time the registry cannot give is held too, with an unknown day (``until`` empty, listed as ``name@version?``) and checked
    again next run. ``introduces`` holds default-registry entries only (``introduced``): other hosts are not judged."""
    found, until = [], None
    for kind, name, version in sorted(introduces):
        try:
            old = age.registry.release_age(kind, name, version)
        except (LookupError, RegistryError):
            found.append(f"{name}@{version}?")
            continue
        if old < timedelta(days=age.days):
            moment = age.now - old + timedelta(days=age.days)
            day = moment.date() if moment.time() == time.min else moment.date() + timedelta(days=1)
            found.append(f"{name}@{version}")
            until = max(until or day, day)
    return Hold("min-age", tuple(found), until.isoformat() if until else "") if found else None


def commit_packages(g: Git, sha: str, poms, any_host: bool = False) -> set[tuple[str, str]]:
    """The ``(normalized package, version)`` that a commit of the stack introduces (the lock diff and the changed declarations)."""
    files = [p for p in g.lines("diff", "--name-only", "--no-renames", f"{sha}^1", sha) if is_dep(p, g.protected)]
    return {(norm(name), version) for _, name, version in introduced(g, sha, files, declared_diff(g, sha, files, poms), any_host)}


def judge(g: Git, sha: str, files: list[str], diff: Diff, sources: tuple[str, str, tuple[str, ...]] | None = None, age: Age | None = None) -> Hold | None:
    """The hold of commit ``sha`` (all its changed paths in ``files``), or None. First match wins: pm-config,
    wrapper, unsupported-lock, major, new-source, new-direct-dep, removes-dependency, build-logic, min-age. ``sources`` = (Base, Dev, ``allowed_registries``)
    turns on the lockfile entries of ``new-source``, ``age`` the ``min-age`` check (registry calls come last)."""
    parent = f"{sha}^1"
    if found := pm_config_changed(g, sha, files):
        return Hold("pm-config", tuple(found))
    paths = [p for p in files if is_dep(p, g.protected)]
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
    if diff.removed:
        return Hold("removes-dependency", tuple(diff.removed))
    tree = {p: g.show(parent, p) for p in g.lines("ls-tree", "-r", "--name-only", parent) if matches(p, GRADLE_FILES)} if "gradle.properties" in map(posixpath.basename, paths) else {}
    if bad := [p for p in paths if not package_ok(p, g.show(parent, p), g.show(sha, p), tree)]:
        return Hold("build-logic", tuple(bad))
    return too_young(introduced(g, sha, paths, diff), age) if age else None


ROUNDS = 3  # rebuilds and rescans of the ``new-id`` rule


@dataclass(frozen=True)
class NewIds:
    rounds: int  # rebuilds done
    dropped: bool  # the whole deps lane was dropped
    held: dict[str, tuple]  # key -> ids, the commits held by ``new-id``; ``*`` = every commit
    ids: tuple[str, ...] = ()  # the ids still new when the lane was dropped


def new_ids(build: Callable[[Mapping[str, tuple]], object], scan: Callable[[object], Mapping[str, set[tuple[str, str]]]], base: set[str],
            rounds: int = ROUNDS) -> tuple[object, NewIds]:
    """5.5 rule 2. ``build(held)`` makes the stack without the commits of ``held`` (key -> ids; ``*`` = every commit) and returns an object with
    ``packages``: key -> the ``(normalized package, version)`` its commit introduces; ``scan(built)`` is the after-scan of its tree,
    id -> the ``(package, version)`` that carry it; ``base`` are the ids of the Base scan. A new id holds the commits that introduced its
    package version (``hold: new-id``), the tree is rebuilt and rescanned, at most ``rounds`` times; ids still new then, or with no
    commit to blame, drop the whole lane. Returns the final build."""
    held: dict[str, tuple] = {}
    for done in range(rounds + 1):
        built = build(held)
        new = {i: carriers for i, carriers in scan(built).items() if i not in base}
        if not new:
            return built, NewIds(done, False, held)
        blamed = {key: tuple(sorted(i for i, carriers in new.items() if carriers & packages)) for key, packages in built.packages.items()}
        blamed = {k: v for k, v in blamed.items() if v}
        if done == rounds or not blamed:
            return build({"*": tuple(sorted(new))}), NewIds(done, True, {"*": tuple(sorted(new))}, tuple(sorted(new)))
        held = {**held, **blamed}
    raise AssertionError("unreachable")
