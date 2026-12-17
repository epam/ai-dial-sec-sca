"""The policy of a repo, ``.github/sca-backport.toml``: parsing, validation, defaults,
the hashed policy of a line and the narrowing of the window."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date
from typing import Any

PATH = ".github/sca-backport.toml"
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
class Demotion:
    """``[demotion.<lane>]`` (RK2): what a red PR of the lane becomes and when the backport acts on it (normative 8)."""
    on_red: str = "stop"
    grace_hours: int = 0
    checks: str | tuple[str, ...] = "required"  # ``"required"`` or the names of the check runs and status contexts that count
    restart_after_days: int | None = None


@dataclass(frozen=True)
class Policy:
    enabled: bool = False
    dry_run: bool = False
    assist: bool = False
    schedule: str = "mon"
    allowed_registries: tuple[str, ...] = DEFAULT_REGISTRIES
    base_registry: str | None = None  # the host of the private base image registry (``BASE_REGISTRY_*`` go to it only)
    lines: Mapping[str, LinePolicy] = field(default_factory=dict)
    demotion: Mapping[str, Demotion] = field(default_factory=lambda: {lane: Demotion() for lane in LANES})

    def hashed(self, line: str, lane: str) -> dict[str, Any]:
        """The part of the policy that feeds the need hash of ``lane`` of ``line``: the repo-level fields except ``demotion``, the entry of that
        line (other lines' entries are not hashed) and that lane's ``demotion`` table."""
        entry, demotion = self.lines.get(line, LinePolicy()), self.demotion[lane]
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
            "demotion": {"on_red": demotion.on_red, "grace_hours": demotion.grace_hours, "checks": demotion.checks if isinstance(demotion.checks, str) else sorted(demotion.checks),
                         "restart_after_days": demotion.restart_after_days},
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


def parse_demotion(lane: str, table: Any) -> Demotion:
    where = f"demotion.{lane}."
    if not isinstance(table, dict):
        raise PolicyError(f"demotion.{lane}: expected a table")
    unknown(table, ("on_red", "grace_hours", "checks", "restart_after_days"), where)
    on_red = typed(table, "on_red", str, where, "stop")
    if on_red == "closing-only":
        raise PolicyError(f"{where}on_red: \"closing-only\" is not available until RO3 is settled")
    if on_red != "stop":
        raise PolicyError(f"{where}on_red: expected \"stop\", got {on_red!r}")
    grace, restart = typed(table, "grace_hours", int, where, 0), table.get("restart_after_days")
    if grace < 0 or restart is not None and (not isinstance(restart, int) or isinstance(restart, bool) or restart < 1):
        raise PolicyError(f"{where}: grace_hours must be 0 or more and restart_after_days a whole number of days of 1 or more")
    checks = table.get("checks", "required")
    if checks != "required" and not (isinstance(checks, list) and checks and all(isinstance(n, str) and n for n in checks)):
        raise PolicyError(f"{where}checks: expected \"required\" or a list of check names, got {checks!r}")
    return Demotion(on_red, grace, checks if checks == "required" else tuple(checks), restart)


def parse(text: str) -> Policy:
    """The policy of a ``.github/sca-backport.toml`` text; ``PolicyError`` when invalid."""
    try:
        table = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise PolicyError(f"{PATH}: not valid TOML: {error}") from error
    unknown(table, ("enabled", "dry_run", "assist", "schedule", "allowed_registries", "base_registry", "lines", "demotion"), "")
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
    demotion = typed(table, "demotion", dict, "", {})
    unknown(demotion, LANES, "demotion.")
    return Policy(
        enabled=typed(table, "enabled", bool, "", False),
        dry_run=typed(table, "dry_run", bool, "", False),
        assist=typed(table, "assist", bool, "", False),
        schedule=schedule,
        allowed_registries=tuple(sorted({*DEFAULT_REGISTRIES, *registries})),  # RK2: "add per repo"
        base_registry=base,
        lines={line: parse_line(line, entry) for line, entry in lines.items()},
        demotion={lane: parse_demotion(lane, demotion.get(lane, {})) for lane in LANES},
    )
