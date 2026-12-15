"""Lock-only regeneration (5.4 rule 2) and the solver check (rule 3) with the line's own toolchain. Commands go through an
injectable runner ``run(cmd, cwd, env) -> (returncode, output)``; no scripts, no audit, no targeted update, and nothing is
installed in the working tree: the check runs in a temporary copy of the files the package manager needs. The tools get an
allowlisted environment (no tokens but ``GPR_*``) and an empty temporary home."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from sca.rules import norm

from ..files import PARSE_ERRORS
from .parse import NPM, POETRY, UV, LockError, parse

Runner = Callable[[list[str], Path, dict[str, str]], tuple[int, str]]
Reader = Callable[[str], str]  # path in the Base tree -> its text ("" when absent)
TAIL = 1500
NPM_FLAGS = ["--ignore-scripts", "--no-audit", "--no-fund"]
SKIP_COPY = (".git", "node_modules", ".venv")
MANIFESTS = ("package.json", "pyproject.toml")
PM_CONFIG = (".npmrc", "poetry.toml", "uv.toml")
COPY = {"package.json", "package-lock.json", "npm-shrinkwrap.json", "pyproject.toml", "poetry.lock", "uv.lock", ".python-version", *PM_CONFIG}
ENV_KEEP = {"PATH", "SYSTEMROOT", "TEMP", "TMP", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
            "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "UV_PYTHON"}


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


def allowlisted(source) -> dict[str, str]:
    """The variables of ``source`` a tool may see: the path, the temp dirs, proxy and CA settings, ``UV_PYTHON`` and ``GPR_*``."""
    return {k: v for k, v in source.items() if k.upper() in ENV_KEEP or k.startswith("GPR_")}


def major(text: str) -> int | None:
    found = re.search(r"\d+", text or "")
    return int(found.group()) if found else None


def engines_npm(text: str) -> int | None:
    try:
        wanted = (json.loads(text).get("engines") or {}).get("npm")
    except (*PARSE_ERRORS, AttributeError):
        return None
    return major(str(wanted)) if wanted else None


def npm_major(read: Reader, lock: str) -> int | None:
    """The npm major of the Base tree: ``engines.npm`` of the ``package.json`` of the lock's directory, then of the root, then
    ``npm`` of ``.tool-versions`` in the same two places."""
    here = str(PurePosixPath(lock).parent)
    places = [""] if here in ("", ".") else [here + "/", ""]
    for place in places:
        if found := engines_npm(read(place + "package.json")):
            return found
    for place in places:
        listed = re.search(r"^npm\s+(\S+)", read(place + ".tool-versions"), re.M)
        if listed and (found := major(listed.group(1))):
            return found
    return None


def linked(path: str | Path) -> bool:
    return os.path.islink(path) or (hasattr(os.path, "isjunction") and os.path.isjunction(path))


def symlink(root: Path, lock: str) -> str | None:
    """A reason when the lockfile, its manifest, a package manager config file or any parent directory up to ``root`` is a symlink."""
    rel = PurePosixPath(lock)
    names = [rel, *(rel.parent / n for n in (*MANIFESTS, *PM_CONFIG)), *(PurePosixPath(n) for n in PM_CONFIG), *(p for p in rel.parents if str(p) != ".")]
    bad = next((str(p) for p in names if linked(root / p)), None)
    return f"{bad} is a symlink" if bad else None


def snapshot(root: Path, lock: str, dest: Path) -> str | None:
    """Copy into ``dest`` the files the package manager needs for ``lock`` (manifests, locks, config of its directory tree, so npm
    workspace members and uv members are there, and the root config); a symlink in that set is a reason, nothing is followed."""
    top = root / PurePosixPath(lock).parent
    for name in PM_CONFIG:
        if linked(root / name):
            return f"{name} is a symlink"
        if (root / name).is_file():
            shutil.copyfile(root / name, dest / name)
    for directory, dirs, files in os.walk(top):
        found = [d for d in dirs if linked(Path(directory, d))] + [f for f in files if f in COPY and linked(Path(directory, f))]
        if found:
            return f"{Path(directory, found[0]).relative_to(root).as_posix()} is a symlink"
        dirs[:] = [d for d in dirs if d not in SKIP_COPY]
        target = dest / Path(directory).relative_to(root)
        for name in (f for f in files if f in COPY):
            target.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(Path(directory, name), target / name)
    return None


def manifests(root: Path) -> dict[Path, str]:
    """Every ``package.json`` under ``root`` (not in ``node_modules``) with its text."""
    out = {}
    for directory, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_COPY]
        if "package.json" in files and not linked(Path(directory, "package.json")):
            out[Path(directory, "package.json")] = Path(directory, "package.json").read_text("utf-8")
    return out


class Locks:
    """The toolchain of a line (``python``: its Python for uv) and the commands per lockfile. ``env`` is added to the allowlisted
    variables of the process and wins over them."""

    def __init__(self, runner: Runner = run, python: str | None = None, env: dict[str, str] | None = None) -> None:
        self.runner, self.python, self.explicit = runner, python, dict(env or {})
        self.base = allowlisted(os.environ)

    def go(self, cmd: list[str], cwd: Path) -> tuple[int, str]:
        with tempfile.TemporaryDirectory(prefix="sca-home-") as home:
            env = {**self.base, "HOME": home, "USERPROFILE": home, "APPDATA": home, "LOCALAPPDATA": home, "POETRY_NO_INTERACTION": "1", **self.explicit}
            if cmd[0] == "poetry":
                env["POETRY_VIRTUALENVS_CREATE"] = "false"
            if self.python and cmd[0] == "uv":
                env["UV_PYTHON"] = self.python
            return self.runner(cmd, cwd, env)

    def tool(self, fmt: str, root: Path, lock: str, read: Reader) -> int | None:
        """The required major of ``npm`` or ``poetry`` (``None``: uv, any stable). Raises ``ToolError`` with the reason when it
        cannot be determined or the installed tool is another major."""
        if fmt == UV:
            return None
        if fmt == POETRY:
            wanted = parse(lock, read(lock) or (root / lock).read_text("utf-8")).tool_major
            if wanted is None:
                raise ToolError("poetry major unknown: the lock has no Poetry header")
        else:
            wanted = npm_major(read, lock)
            if wanted is None:
                raise ToolError("npm major unknown: no engines.npm and no npm in .tool-versions at Base")
        name = "npm" if fmt == NPM else "poetry"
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

    def regenerate(self, root: Path, lock: str, read: Reader | None = None) -> str | None:
        """Regenerate ``lock`` (a path under ``root``) in place; ``None`` on success, else the reason. ``read`` gives the Base
        tree's files (default: the tree itself)."""
        read = read or (lambda path: (root / path).read_text("utf-8") if (root / path).is_file() else "")
        try:
            if why := symlink(root, lock):
                return why
            fmt = parse(lock, (root / lock).read_text("utf-8")).fmt
            wanted = self.tool(fmt, root, lock, read)
        except (LockError, ToolError, OSError) as error:
            return str(error)
        cmd, _ = self.commands(fmt, wanted)
        code, out = self.go(cmd, root / PurePosixPath(lock).parent)
        return None if code == 0 else f"{' '.join(cmd)}: {out.strip()[-300:]}"

    def update(self, root: Path, lock: str, pkg: str, version: str, read: Reader | None = None, manifest: tuple[str, str] | None = None) -> str | None:
        """The targeted update of ``pkg`` to ``version`` in ``lock`` in place (5.4 table, column Targeted update; allowed for bumps only,
        section 6); ``None`` on success, else the reason. ``manifest`` = (path, text) of the manifest the bump rewrote: npm's
        ``--save-exact`` rewrites it (and, in a workspace, others), so every ``package.json`` npm touched is put back, the edited one with its
        new text, and the lock is regenerated lock-only, which keeps the locked version and the operator of the specifier. The lock must
        then have ``version`` of ``pkg``, else the update failed."""
        if pkg.startswith("-") or version.startswith("-"):
            return f"refused: {pkg}@{version} looks like an option"
        read = read or (lambda path: (root / path).read_text("utf-8") if (root / path).is_file() else "")
        try:
            if why := symlink(root, lock):
                return why
            fmt = parse(lock, (root / lock).read_text("utf-8")).fmt
            wanted = self.tool(fmt, root, lock, read)
        except (LockError, ToolError, OSError) as error:
            return str(error)
        cmd = {NPM: ["npm", "install", f"{pkg}@{version}", "--package-lock-only", *NPM_FLAGS, "--save-exact"],
               UV: ["uv", "lock", "--upgrade-package", f"{pkg}=={version}"], POETRY: ["poetry", "update", pkg, "--lock"]}[fmt]
        cwd = root / PurePosixPath(lock).parent
        before = manifests(cwd) if fmt == NPM else {}
        code, out = self.go(cmd, cwd)
        if code == 0 and fmt == NPM:
            for path, text in before.items():
                if path.read_text("utf-8") != text:
                    path.write_text(text, "utf-8", newline="")
            if manifest:
                (root / manifest[0]).write_text(manifest[1], "utf-8", newline="")
            cmd = self.commands(fmt, wanted)[0]
            code, out = self.go(cmd, cwd)
        if code:
            return f"{' '.join(cmd)}: {out.strip()[-300:]}"
        try:
            locked = {e.version for e in parse(lock, (root / lock).read_text("utf-8")).entries if norm(e.name) == norm(pkg)}
        except (LockError, OSError) as error:
            return str(error)
        return None if version in locked else f"{pkg} is locked at {', '.join(sorted(v or '' for v in locked)) or 'nothing'}, not {version}"

    def check(self, root: Path, lock: str, read: Reader | None = None) -> str | None:
        """The solver check of ``lock`` in a temporary copy of what the package manager needs; ``None`` when it holds, else the
        reason. The copy regenerates the lock and the entry keys must be unchanged (metadata and bytes never count)."""
        read = read or (lambda path: (root / path).read_text("utf-8") if (root / path).is_file() else "")
        try:
            if why := symlink(root, lock):
                return why
            before = parse(lock, (root / lock).read_text("utf-8"))
            wanted = self.tool(before.fmt, root, lock, read)
        except (LockError, ToolError, OSError) as error:
            return str(error)
        cmd, pre = self.commands(before.fmt, wanted)
        with tempfile.TemporaryDirectory(prefix="sca-backport-") as tmp:
            copy = Path(tmp) / "tree"
            copy.mkdir()
            if why := snapshot(root, lock, copy):
                return why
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
