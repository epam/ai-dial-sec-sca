"""The policy of a repo (the file named by ``Forge.limits().policy_path``): parsing, validation, defaults,
the hashed policy of a line and the narrowing of the window."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date
from typing import Any

WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
DEFAULT_REGISTRIES = ("files.pythonhosted.org", "pypi.org", "registry.npmjs.org")  # sorted: the hashed form
TOOLCHAIN = ("node", "python", "java")
LANES = ("deps", "image")
LINE = re.compile(r"[0-9]+\.[0-9]+")
HOST = re.compile(r"(?:[a-z0-9-]+\.)+[a-z0-9-]+")


class PolicyError(ValueError):
    """The policy file is not valid (the repo is then ``failed``)."""


@dataclass(frozen=True)
class LinePolicy:
    eol: date | None = None
    exclude: bool = False
    toolchain: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Policy:
    enabled: bool = False
    dry_run: bool = False
    assist: bool = False
    schedule: str = "mon"
    allowed_registries: tuple[str, ...] = DEFAULT_REGISTRIES
    base_registry: str | None = None  # the host of the private base image registry (``BASE_REGISTRY_*`` go to it only)
    lines: Mapping[str, LinePolicy] = field(default_factory=dict)

    def hashed(self, line: str) -> dict[str, Any]:
        """The part of the policy that feeds the need hash of a lane of ``line``: the repo-level fields and the entry of that line (other lines' entries are not hashed)."""
        entry = self.lines.get(line, LinePolicy())
        return {
            "enabled": self.enabled,
            "dry_run": self.dry_run,
            "assist": self.assist,
            "schedule": self.schedule,
            "allowed_registries": sorted(self.allowed_registries),
            "base_registry": self.base_registry,
            "line": {
                "eol": entry.eol.isoformat() if entry.eol else None,
                "exclude": entry.exclude,
                "toolchain": dict(sorted(entry.toolchain.items())),
            },
        }

    def line_code(self, line: str, today: date, requested: Iterable[str] | None = None) -> str | None:
        """``line: eol`` or ``line: excluded`` when the policy, or the ``lines`` input (``requested``),
        takes ``line`` out of the window (an eol line is still in the window on its eol day)."""
        entry = self.lines.get(line, LinePolicy())
        if entry.exclude or (requested is not None and line not in requested):
            return "line: excluded"
        return "line: eol" if entry.eol and today > entry.eol else None

    def narrow(self, window: Iterable[str], today: date, requested: Iterable[str] | None = None) -> list[str]:
        """The lines of the window that stay: not past eol, not excluded, and (the ``lines``
        input) only those requested; the input never extends the window."""
        wanted = None if requested is None else set(requested)
        return [line for line in window if self.line_code(line, today, wanted) is None]


def typed(table: Mapping[str, Any], key: str, kind: type, where: str, default: Any) -> Any:
    value = table.get(key, default)
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise PolicyError(f"{where}{key}: expected {kind.__name__}, got {value!r}")
    return value


def unknown(table: Mapping[str, Any], known: Iterable[str], where: str) -> None:
    if extra := sorted(set(table) - set(known)):
        raise PolicyError(f"{where or 'policy'}: unknown field(s) {', '.join(extra)}")


def parse_line(line: str, table: Any) -> LinePolicy:
    where = f"lines.{line}."
    if not isinstance(table, dict):
        raise PolicyError(f"lines.{line}: expected a table")
    unknown(table, ("eol", "exclude", "toolchain"), where)
    eol = table.get("eol")
    if eol is not None and (not isinstance(eol, date) or hasattr(eol, "hour")):
        raise PolicyError(f"{where}eol: expected a date such as 2026-12-31, got {eol!r}")
    toolchain = typed(table, "toolchain", dict, where, {})
    unknown(toolchain, TOOLCHAIN, f"{where}toolchain.")
    for key, value in toolchain.items():
        if not isinstance(value, str) or not value:
            raise PolicyError(f"{where}toolchain.{key}: expected a non-empty string, got {value!r}")
    return LinePolicy(eol, typed(table, "exclude", bool, where, False), toolchain)


def parse(text: str) -> Policy:
    """The policy of a policy file text; ``PolicyError`` when invalid."""
    try:
        table = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise PolicyError(f"policy: not valid TOML: {error}") from error
    unknown(table, ("enabled", "dry_run", "assist", "schedule", "allowed_registries", "base_registry", "lines"), "")
    schedule = typed(table, "schedule", str, "", "mon")
    if schedule not in WEEKDAYS:
        raise PolicyError(f"schedule: expected one of {', '.join(WEEKDAYS)}, got {schedule!r}")
    registries = typed(table, "allowed_registries", list, "", [])
    if not all(isinstance(host, str) and host for host in registries):
        raise PolicyError(f"allowed_registries: expected a list of host names, got {registries!r}")
    base = typed(table, "base_registry", str, "", "") or None
    if base is not None and not HOST.fullmatch(base):
        raise PolicyError(f"base_registry: expected a lower-case host name without scheme, port or path, got {base!r}")
    lines = typed(table, "lines", dict, "", {})
    if bad := [line for line in lines if not LINE.fullmatch(line)]:
        raise PolicyError(f"lines: {bad[0]!r} is not a release line of the form X.Y")
    return Policy(
        enabled=typed(table, "enabled", bool, "", False),
        dry_run=typed(table, "dry_run", bool, "", False),
        assist=typed(table, "assist", bool, "", False),
        schedule=schedule,
        allowed_registries=tuple(sorted({*DEFAULT_REGISTRIES, *registries})),  # RK2: "add per repo"
        base_registry=base,
        lines={line: parse_line(line, entry) for line, entry in lines.items()},
    )


def ignored(central: str | None, repo: bytes | None) -> list[str]:
    """The keys of the repo's policy file that a central policy ignores (all but ``enabled`` and ``dry_run``)."""
    return sorted(set(tomllib.loads(repo.decode())) - {"enabled", "dry_run"}) if central is not None and repo is not None else []


def load(central: str | None, repo: bytes | None) -> Policy:
    """The policy of a run: the repo's file (``repo``; None = no file, not opted in), or, for a central launch, the ``central`` text as the base
    that the repo's file can only restrict: its explicit ``enabled = false`` disables, its ``dry_run = true`` forces a dry run, all else is ignored.
    A repo file that is present but invalid is an error either way."""
    text = "" if repo is None else repo.decode()
    own = parse(text)
    if central is None:
        return own
    base = parse(central)
    if repo is None:
        return base
    table = tomllib.loads(text)
    return replace(base, enabled=base.enabled and table.get("enabled", True), dry_run=base.dry_run or own.dry_run)
