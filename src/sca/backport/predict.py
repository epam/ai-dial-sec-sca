"""The carriers of the ids of an own scan: the input of the ``new-id`` rule (``hygiene.new_ids``). What a delivered tree closes is decided by
resolved versions (``resolve.closure``); the Trivy diff is only its cross-check."""

from __future__ import annotations

from .ownscan import Found


def carriers(scan: list[Found]) -> dict[str, set[tuple[str, str]]]:
    """id -> the ``(normalized package, version)`` that carry it (the input of ``hygiene.new_ids``)."""
    out: dict[str, set[tuple[str, str]]] = {}
    for f in scan:
        out.setdefault(f.id, set()).add((f.pkg, f.version))
    return out
