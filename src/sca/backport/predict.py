"""The prediction of the deps lane (8): the ids a delivered tree closes, from the own scan of Base and of that tree. It is advice; it never
blocks or auto-merges anything. The ids that are new in the delivered tree feed the ``new-id`` rule (``hygiene.new_ids``)."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass

from .gitrepo import Git
from .ownscan import Found, Scanner


@dataclass(frozen=True)
class Prediction:
    closed: tuple[str, ...]  # fixable ids present in the scan of Base and absent in the scan of the delivered tree
    new: tuple[str, ...]  # ids in the delivered tree that the scan of Base lacks


def carriers(scan: list[Found]) -> dict[str, set[tuple[str, str]]]:
    """id -> the ``(normalized package, version)`` that carry it (the input of ``hygiene.new_ids``)."""
    out: dict[str, set[tuple[str, str]]] = {}
    for f in scan:
        out.setdefault(f.id, set()).add((f.pkg, f.version))
    return out


def predict(scanner: Scanner, g: Git, base: str, head: str, fixable: Collection[str]) -> Prediction:
    before, after = {f.id for f in scanner.scan(g, base)}, {f.id for f in scanner.scan(g, head)}
    return Prediction(tuple(sorted(i for i in set(fixable) if i in before and i not in after)), tuple(sorted(after - before)))
