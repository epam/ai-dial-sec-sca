"""Lock-only regeneration (5.4 rule 2) and the solver check (rule 3) with the line's own toolchain. Commands go through an
injectable runner ``run(cmd, cwd, env) -> (returncode, output)``; no scripts, no audit, no targeted update, and nothing is
installed in the working tree: the check runs in a temporary copy."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from .parse import NPM, POETRY, UV, LockError, parse

Runner = Callable[[list[str], Path, dict[str, str]], tuple[int, str]]
TAIL = 1500
NPM_FLAGS = ["--ignore-scripts", "--no-audit", "--no-fund"]
SKIP_COPY = (".git", "node_modules", ".venv")


class ToolError(RuntimeError):
    """No toolchain of the right major for the lockfile."""


def run(cmd: list[str], cwd: Path, env: dict[str, str], timeout: int = 1800) -> tuple[int, str]:
    try:
        done = subprocess.run([shutil.which(cmd[0], path=env.get("PATH")) or cmd[0], *cmd[1:]], cwd=cwd, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout, check=False)
        return done.returncode, (done.stdout + done.stderr)[-TAIL:]
    except FileNotFoundError as error:
        return 127, f"command not found: {error}"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def major(text: str) -> int | None:
    found = re.search(r"\d+", text or "")
    return int(found.group()) if found else None


def npm_major(root: Path) -> int | None:
    """The npm major of the Base tree: ``engines.npm`` of the root ``package.json``, else ``npm`` of ``.tool-versions``."""
    try:
        wanted = (json.loads((root / "package.json").read_text("utf-8")).get("engines") or {}).get("npm")
    except (OSError, ValueError, AttributeError):
        wanted = None
    if wanted and (found := major(str(wanted))):
        return found
    try:
        listed = re.search(r"^npm\s+(\S+)", (root / ".tool-versions").read_text("utf-8"), re.M)
    except OSError:
        return None
    return major(listed.group(1)) if listed else None


class Locks:
    """The toolchain of a line (``python``: its Python for uv) and the commands per lockfile."""

    def __init__(self, runner: Runner = run, python: str | None = None, env: dict[str, str] | None = None) -> None:
        self.runner, self.python, self.env = runner, python, dict(os.environ if env is None else env)

    def go(self, cmd: list[str], cwd: Path) -> tuple[int, str]:
        env = {**self.env, **({"UV_PYTHON": self.python} if self.python and cmd[0] == "uv" else {})}
        return self.runner(cmd, cwd, env)

    def tool(self, fmt: str, root: Path, lock: str, base_text: str) -> int | None:
        """The required major of ``npm`` or ``poetry`` (``None``: uv, any stable). Raises ``ToolError`` when it cannot be
        determined or the installed tool is another major."""
        if fmt == UV:
            return None
        if fmt == POETRY:
            wanted = parse(lock, base_text or (root / lock).read_text("utf-8")).tool_major
        else:
            wanted = npm_major(root)
        name = "npm" if fmt == NPM else "poetry"
        if wanted is None:
            raise ToolError(f"{name} major of the line is unknown")
        code, out = self.go([name, "--version"], root)
        if code or major(out.split("version")[-1] if fmt == POETRY else out) != wanted:
            raise ToolError(f"{name} {wanted} is required, found: {out.strip()[:80]}")
        return wanted

    def commands(self, fmt: str, wanted: int | None) -> tuple[list[str], list[list[str]]]:
        """The lock-only regeneration, and the check commands that come before it in the temporary copy."""
        if fmt == NPM:
            return ["npm", "install", "--package-lock-only", *NPM_FLAGS], [["npm", "ci", "--dry-run", *NPM_FLAGS]]
        if fmt == UV:
            return ["uv", "lock"], []
        return (["poetry", "lock"] if wanted >= 2 else ["poetry", "lock", "--no-update"]), [["poetry", "check", "--lock"]]

    def regenerate(self, root: Path, lock: str, base_text: str = "") -> str | None:
        """Regenerate ``lock`` (a path under ``root``) in place; ``None`` on success, else the reason."""
        try:
            fmt = parse(lock, (root / lock).read_text("utf-8")).fmt
            wanted = self.tool(fmt, root, lock, base_text)
        except (LockError, ToolError, OSError) as error:
            return str(error)
        cmd, _ = self.commands(fmt, wanted)
        code, out = self.go(cmd, root / PurePosixPath(lock).parent)
        return None if code == 0 else f"{' '.join(cmd)}: {out.strip()[-300:]}"

    def check(self, root: Path, lock: str, base_text: str = "") -> str | None:
        """The solver check of ``lock`` in a temporary copy of ``root``; ``None`` when it holds, else the reason. The copy
        regenerates the lock and the entry keys must be unchanged (metadata and bytes never count)."""
        try:
            before = parse(lock, (root / lock).read_text("utf-8"))
            wanted = self.tool(before.fmt, root, lock, base_text)
        except (LockError, ToolError, OSError) as error:
            return str(error)
        cmd, pre = self.commands(before.fmt, wanted)
        with tempfile.TemporaryDirectory(prefix="sca-backport-") as tmp:
            copy = Path(tmp) / "tree"
            shutil.copytree(root, copy, symlinks=True, ignore=shutil.ignore_patterns(*SKIP_COPY))
            cwd = copy / PurePosixPath(lock).parent
            if before.fmt == UV:  # ``uv lock --check`` is both the solver and the comparison
                code, out = self.go(["uv", "lock", "--check"], cwd)
                return None if code == 0 else f"uv lock --check: {out.strip()[-300:]}"
            for step in [*pre, cmd]:
                code, out = self.go(step, cwd)
                if code:
                    return f"{' '.join(step)}: {out.strip()[-300:]}"
            try:
                after = parse(lock, (copy / lock).read_text("utf-8"))
            except (LockError, OSError) as error:
                return str(error)
        return None if after.keys == before.keys else f"the lock changes: {len(after.keys ^ before.keys)} entries differ"
