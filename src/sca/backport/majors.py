"""The major hold (5.3): direct dependencies of npm and Python manifests, and the JVM declarations,
compared between a commit and its first parent. The compared version is the lowest the specifier admits."""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from functools import cmp_to_key

from sca.rules import VersionError, compare, norm, version_key

from .change import Change, Diff, changed
from .files import SHAPE_ERRORS, matches
from .gitrepo import Git
from .gradle import JVM_FILE, Poms
from .gradle import diff as jvm_diff

MANIFESTS = ("package.json", "pyproject.toml", "Pipfile", "requirements*.txt", "constraints*.txt")
NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
CLAUSE = re.compile(r"^(>=|<=|===|==|~=|!=|=|<|>|\^|~)?v?(\d[\w.+\-*]*|\*|[xX])?$")
REQUIREMENT = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([=<>~!].*?)?\s*(?:;|#|\\|\s--|$)")
PY_REQUIREMENT = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)")


def specs(path: str, text: str) -> dict[str, str]:
    """``package -> specifier`` of the direct dependencies a manifest declares."""
    out: dict[str, str] = {}
    name = posixpath.basename(path)
    try:
        if name == "package.json":
            document = json.loads(text)
            for section in NPM_SECTIONS:
                out.update({n: str(v) for n, v in (document.get(section) or {}).items()})
        elif name.endswith(".txt"):
            for line in text.splitlines():
                if m := REQUIREMENT.match(line):
                    out[norm(m.group(1))] = m.group(2) or ""
        else:
            table = tomllib.loads(text)
            poetry = (table.get("tool") or {}).get("poetry") or {}
            groups = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}, table.get("packages") or {}, table.get("dev-packages") or {}]
            groups += [(g or {}).get("dependencies") or {} for g in (poetry.get("group") or {}).values()]
            for group in groups:
                out.update({norm(n): v if isinstance(v, str) else json.dumps(v, sort_keys=True) for n, v in group.items() if n.lower() != "python"})
            project = table.get("project") or {}
            requirements = list(project.get("dependencies") or []) + [r for v in (project.get("optional-dependencies") or {}).values() for r in v]
            requirements += [r for v in (table.get("dependency-groups") or {}).values() for r in v if isinstance(r, str)]
            for requirement in requirements:
                if m := PY_REQUIREMENT.match(requirement.split(";")[0]):
                    out[norm(m.group(1))] = m.group(2).strip()
    except SHAPE_ERRORS:
        return {}
    return out


def lowest(spec: str) -> str | None:
    """The lowest version a specifier admits (``0`` when it has no lower bound), None when it is not a version range."""
    if spec.startswith(("{", "[")):
        try:
            spec = str(json.loads(spec).get("version") or "")
        except SHAPE_ERRORS:
            return None
        if not spec:
            return None
    floors = []
    for alternative in spec.split("||"):
        alternative = re.sub(r"^\s*(\S+)\s+-\s+(\S+)\s*$", r">=\1 <=\2", alternative)
        alternative = re.sub(r"(>=|<=|===|==|~=|!=|[<>=~^])\s+", r"\1", alternative)
        bounds = []
        for clause in re.split(r"[,\s]+", alternative.strip()):
            if not clause:
                continue
            match = CLAUSE.match(clause)
            if not match:
                return None
            operator, version = match.groups()
            if operator in ("<", "<=", "!=") or version in (None, "*", "x", "X"):
                continue
            parts = re.split(r"\.", version)
            cut = next((i for i, p in enumerate(parts) if p in ("*", "x", "X")), len(parts))
            bounds.append(".".join(parts[:cut]) or "0")
        try:
            floor = max(bounds, key=cmp_to_key(compare)) if bounds else "0"
            version_key(floor)
        except VersionError:
            return None
        floors.append(floor)
    return min(floors, key=cmp_to_key(compare))


def manifest_diff(before: dict[str, str], after: dict[str, str], base: dict[str, str] | None = None) -> Diff:
    """Changes between two trees' manifests (``path -> text``): a spec present on both sides that differs, a new direct package, a direct package
    the manifest no longer declares (``removed``; with ``base``, the manifests at Base, only a package Base declares in that manifest)."""
    diff = Diff()
    names_before = {n for path, text in before.items() for n in specs(path, text)}
    for path in sorted(after):
        old, new = specs(path, before.get(path, "")), specs(path, after[path])
        diff.added += sorted(new.keys() - names_before)
        diff.removed += sorted(old.keys() - new.keys() if base is None else (old.keys() - new.keys()) & specs(path, base.get(path, "")).keys())
        for name in sorted(old.keys() & new.keys()):
            if old[name] == new[name]:
                continue
            low_old, low_new = lowest(old[name]), lowest(new[name])
            if low_old is None or low_new is None:
                diff.changes.append(Change(name, (old[name],), (new[name],), True, "unparsable"))
            else:
                diff.changes.append(changed(name, {low_old}, {low_new}))
    diff.added, diff.removed = sorted(set(diff.added)), sorted(set(diff.removed))
    return diff


def jvm_files(g: Git, rev: str) -> dict[str, str]:
    return {p: g.show(rev, p) for p in g.lines("ls-tree", "-r", "--name-only", rev) if JVM_FILE.search(p)}


def gradle_scripts(g: Git, rev: str) -> dict[str, str]:
    """The Gradle scripts of ``rev`` that ``jvm_files`` leaves out (``apply from:``): read to find the uses of a property beyond dependency versions."""
    return {p: g.show(rev, p) for p in g.lines("ls-tree", "-r", "--name-only", rev) if p.endswith((".gradle", ".gradle.kts")) and not JVM_FILE.search(p)}


def diff(g: Git, sha: str, paths: list[str], poms: Poms, base: str | None = None) -> Diff:
    """The direct-dependency changes of commit ``sha`` against its first parent; ``paths`` are its changed dependency files. ``base``: the tree
    whose declarations decide ``removed`` (the Base of the line, 5.5 rule 7); without it every removed declaration counts."""
    parent = f"{sha}^1"
    manifests = [p for p in paths if matches(p, MANIFESTS)]
    result = manifest_diff({p: g.show(parent, p) for p in manifests}, {p: g.show(sha, p) for p in manifests}, {p: g.show(base, p) for p in manifests} if base else None)
    if any(JVM_FILE.search(p) for p in paths):
        jvm = jvm_diff(jvm_files(g, parent), jvm_files(g, sha), poms, jvm_files(g, base) if base else None)
        result.changes += jvm.changes
        result.added += jvm.added
        result.removed += jvm.removed
    return result
