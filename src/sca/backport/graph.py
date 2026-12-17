"""The dependency paths of a Base tree (5.2 rule 5): for each package (normalized) the packages that depend on it, from the lockfiles of npm, Poetry
and uv and from the edges the Gradle generator writes next to its lockfiles (the same resolution run, no other). A tree whose edges are not known
has none for that ecosystem: a pick then closes by its own package only."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable, Iterable, Mapping

from sca.rules import norm

from .files import NPM_LOCKS, PARSE_ERRORS, matches

Parents = dict[str, set[str]]  # package -> the packages that depend on it


def add(out: Parents, edges: Iterable[tuple[str, str]]) -> None:
    for parent, child in edges:
        out.setdefault(norm(child), set()).add(norm(parent))


def npm_edges(text: str) -> Iterable[tuple[str, str]]:
    for path, entry in (json.loads(text).get("packages") or {}).items():
        if path:  # the root project declares, it does not depend
            name = entry.get("name") or path.rsplit("node_modules/", 1)[-1]
            yield from ((name, child) for kind in ("dependencies", "optionalDependencies", "peerDependencies") for child in entry.get(kind) or ())


def poetry_edges(text: str) -> Iterable[tuple[str, str]]:
    for entry in tomllib.loads(text).get("package", ()):
        yield from ((entry["name"], child) for child in entry.get("dependencies") or ())


def uv_edges(text: str) -> Iterable[tuple[str, str]]:
    for entry in tomllib.loads(text).get("package", ()):
        yield from ((entry["name"], child["name"]) for child in entry.get("dependencies") or ())


def gradle_edges(text: str) -> Iterable[tuple[str, str]]:
    """The graph file of the init script (``configurations -> modules: group:artifact:version -> [group:artifact:version]``), versions dropped."""
    ga = lambda module: module.rsplit(":", 1)[0]  # noqa: E731
    for configuration in json.loads(text).get("configurations", {}).values():
        for module, children in configuration.get("modules", {}).items():
            yield from ((ga(module), ga(child)) for child in children)


def parents(lines: Iterable[str], show: Callable[[str], str], sidecars: Iterable[str] = ()) -> Parents:
    """The graph of the lockfiles among the paths ``lines`` (``show(path)`` is the text) and of the Gradle graph files ``sidecars``; a file that does not parse adds nothing."""
    out: Parents = {}
    for path in lines:
        for names, edges in ((NPM_LOCKS, npm_edges), (("poetry.lock",), poetry_edges), (("uv.lock",), uv_edges)):
            if matches(path, names):
                try:
                    add(out, edges(show(path)))
                except (*PARSE_ERRORS, KeyError, AttributeError, TypeError):
                    pass
    for text in sidecars:
        try:
            add(out, gradle_edges(text))
        except (*PARSE_ERRORS, AttributeError, TypeError):
            pass
    return out


def ancestors(graph: Mapping[str, set[str]], pkg: str) -> set[str]:
    """Every package that depends on ``pkg``, directly or through others."""
    seen, todo = set(), [pkg]
    while todo:
        for parent in graph.get(todo.pop(), ()):
            if parent not in seen:
                seen.add(parent)
                todo.append(parent)
    return seen
