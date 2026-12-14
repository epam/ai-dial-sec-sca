"""The holds of a pick (5.1, 5.3, 5.5) that need no registry data of their own: ``pm-config``, ``wrapper``,
``major``, ``new-direct-dep`` and ``build-logic``. ``min-age``, ``new-id`` and ``new-source`` are later."""

from __future__ import annotations

import difflib
import json
import posixpath
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .change import Diff
from .files import is_dep, is_pm_config, matches, properties, wrapper_ok
from .gitrepo import Git
from .gradle import parse_xml

PACKAGE_JSON = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "overrides", "resolutions")
CATALOG_TABLES = ("versions", "libraries", "plugins", "bundles")
GRADLE_BLOCKS = ("dependencies", "plugins")
FORCE = re.compile(r"^\s*force\b")  # a pin line of ``resolutionStrategy {}``
GRADLE_FILES = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
POM_DECLARATIONS = ("dependencies", "dependencyManagement")
VERSION_STRING = (re.compile(r"""((?:['"][\w.\-]+:[\w.\-]+):)[^'":\s)]+"""), re.compile(r"""(\bversion\s*\(?\s*['"])[^'"]+"""))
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


def referenced(text: str) -> set[str]:
    """Property names used as ``${name}`` or ``$name`` on the lines of ``dependencies {}`` and ``plugins {}`` blocks."""
    lines = text.splitlines()
    pins = [flag and bool(FORCE.match(line)) for line, flag in zip(lines, inside(lines, ("resolutionStrategy",)))]
    return {a or b for line, flag, pin in zip(lines, inside(lines), pins) if flag or pin for a, b in REFERENCE.findall(line)}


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
    """Only dependency declarations, the parent version and the properties they reference may change."""
    try:
        old, new = parse_xml(before), parse_xml(after)
    except ET.ParseError:
        return False
    used = {a or b for root in (old, new) for tag in (*POM_DECLARATIONS, "parent") for e in root.findall(tag) for t in e.itertext() for a, b in REFERENCE.findall(t)}
    allowed = tuple(f"/project/{tag}" for tag in POM_DECLARATIONS) + ("/project/parent/version",) + tuple(f"/project/properties/{name}" for name in used)
    rest = lambda root: [item for item in flat(root, "") if not item[0].startswith(allowed)]
    return rest(old) == rest(new)


def package_ok(path: str, before: str, after: str, tree: dict[str, str]) -> bool:
    """The allow-list of 5.5 rule 4 for one changed file; ``tree`` maps Gradle build files to their text (for property references)."""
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
            names = set().union(*(referenced(t) for t in tree.values()))
            return {k for k in old.keys() | new.keys() if old.get(k) != new.get(k)} <= names
        if matches(name, GRADLE_FILES):
            return gradle_ok(before, after)
    except ValueError:
        return False
    return True


def pm_config_changed(g: Git, sha: str, files: list[str]) -> list[str]:
    """Changed package manager config files, ``[tool.uv]`` and ``[tool.poetry.source]`` of a pyproject included."""
    found = [p for p in files if is_pm_config(p)]
    for path in (p for p in files if posixpath.basename(p) == "pyproject.toml"):
        try:
            old, new = (load(tomllib.loads, g.show(rev, path)).get("tool", {}) for rev in (f"{sha}^1", sha))
        except ValueError:
            found.append(path)
            continue
        if old.get("uv") != new.get("uv") or old.get("poetry", {}).get("source") != new.get("poetry", {}).get("source"):
            found.append(path)
    return found


def judge(g: Git, sha: str, files: list[str], diff: Diff) -> Hold | None:
    """The hold of commit ``sha`` (all its changed paths in ``files``), or None. First match wins: pm-config,
    wrapper, major, new-direct-dep, build-logic."""
    parent = f"{sha}^1"
    if found := pm_config_changed(g, sha, files):
        return Hold("pm-config", tuple(found))
    paths = [p for p in files if is_dep(p)]
    if bad := [p for p in paths if posixpath.basename(p) == "gradle-wrapper.properties" and not wrapper_ok(g.show(parent, p), g.show(sha, p))]:
        return Hold("wrapper", tuple(bad))
    if held := diff.held():
        return Hold("major", tuple(held))
    if diff.added:
        return Hold("new-direct-dep", tuple(diff.added))
    tree = {p: g.show(sha, p) for p in g.lines("ls-tree", "-r", "--name-only", sha) if matches(p, GRADLE_FILES)} if "gradle.properties" in map(posixpath.basename, paths) else {}
    if bad := [p for p in paths if not package_ok(p, g.show(parent, p), g.show(sha, p), tree)]:
        return Hold("build-logic", tuple(bad))
    return None
