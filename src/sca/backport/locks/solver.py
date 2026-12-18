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
import tomllib
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from sca.rules import norm

from ..files import PARSE_ERRORS
from .parse import NPM, POETRY, UV, LockError, parse

Runner = Callable[[list[str], Path, dict[str, str]], tuple[int, str]]
Reader = Callable[[str], str]  # path in the Base tree -> its text ("" when absent)
TAIL = 1500
UNSATISFIABLE = "unsatisfiable"  # the start of the reason of a transitive uv update whose resolution has no solution (``brief`` would cut the proof)
NEWEST = "newest"  # npm major of lockfileVersion 3: the installed one, when it is 9 or later
NPM_FLAGS = ["--ignore-scripts", "--no-audit", "--no-fund"]
SKIP_COPY = (".git", "node_modules", ".venv")
MANIFESTS = ("package.json", "pyproject.toml")
PM_CONFIG = (".npmrc", "poetry.toml", "uv.toml")
COPY = {"package.json", "package-lock.json", "npm-shrinkwrap.json", "pyproject.toml", "poetry.lock", "uv.lock", ".python-version", *PM_CONFIG}
ENV_KEEP = {"PATH", "SYSTEMROOT", "TEMP", "TMP", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
            "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "UV_PYTHON"}


class ToolError(RuntimeError):
    """No toolchain of the right major for the lockfile."""


NPM_ERROR = re.compile(r"^npm (?:error|ERR!)", re.M)


def trimmed(text: str) -> str:
    """The output kept of a tool: the last ``TAIL`` characters, but the ``npm error`` / ``npm ERR!`` lines first when there are any (the update notices
    of npm come last and would hide them), then the rest of the tail, within ``TAIL``."""
    if not NPM_ERROR.search(text):
        return text[-TAIL:]
    lines = text.splitlines()
    errors = "\n".join(l for l in lines if NPM_ERROR.match(l))[:TAIL]
    return (errors + "\n" + "\n".join(l for l in lines if not NPM_ERROR.match(l))[-TAIL:])[:TAIL]


def brief(out: str) -> str:
    """The reason text of a tool output: the start when it begins with npm error lines, else the last 300 characters."""
    out = out.strip()
    return out[:300] if NPM_ERROR.match(out) else out[-300:]


def run(cmd: list[str], cwd: Path, env: dict[str, str], timeout: int = 1800) -> tuple[int, str]:
    try:
        done = subprocess.run([shutil.which(cmd[0], path=env.get("PATH")) or cmd[0], *cmd[1:]], cwd=cwd, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout, check=False)
        return done.returncode, trimmed(done.stdout + done.stderr)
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


def package_field(text: str, *keys: str) -> str | None:
    """``engines.npm`` (``keys`` = engines, npm) or ``packageManager`` of a ``package.json`` text, as text."""
    try:
        value = json.loads(text)
        for key in keys:
            value = value.get(key)
    except (*PARSE_ERRORS, AttributeError):
        return None
    return value if isinstance(value, str) else None


def npm_major(read: Reader, lock: str) -> tuple[int | str | None, str | None]:
    """The npm major of the Base tree and where it came from, in this order: ``engines.npm`` and ``packageManager`` (``npm@X.Y.Z``) of the
    ``package.json`` of the lock's directory, then of the root, ``npm`` of ``.tool-versions`` in the same two places, then the major the
    ``lockfileVersion`` implies (Dependabot practice: 1 is npm 6, 2 is npm 8, 3 is ``NEWEST``, the newest the toolchain provides, 9 or later).
    ``(None, None)`` when no source says."""
    here = str(PurePosixPath(lock).parent)
    places = [""] if here in ("", ".") else [here + "/", ""]
    for source, find in (("engines.npm", lambda p: package_field(read(p + "package.json"), "engines", "npm")),
                         ("packageManager", lambda p: (m.group(1) if (m := re.fullmatch(r"npm@(\S+)", package_field(read(p + "package.json"), "packageManager") or "")) else None)),
                         (".tool-versions", lambda p: (m.group(1) if (m := re.search(r"^npm\s+(\S+)", read(p + ".tool-versions"), re.M)) else None))):
        for place in places:
            if (found := major(find(place) or "")) is not None:
                return found, source
    try:
        implied = {1: 6, 2: 8, 3: NEWEST}.get(json.loads(read(lock)).get("lockfileVersion"))
    except (*PARSE_ERRORS, AttributeError):
        return None, None
    return implied, "lockfileVersion" if implied else None


PYTHONS = ("3.11", "3.12", "3.13", "3.14")  # the Python minors the toolchain offers, lowest first
CLAUSE = re.compile(r"(\^|~=|~|==|!=|>=|<=|>|<)?v?(\d+(?:\.\d+)*)(\.\*)?")


def holds(clause: str, v: tuple[int, ...]) -> bool:
    """Whether the version ``v`` (three numbers) satisfies one clause of a ``requires-python`` (PEP 440) or Poetry constraint."""
    found = CLAUSE.fullmatch(clause)
    if not found:
        raise ToolError(f"python constraint not understood: {clause!r}")
    op, text, star = found.groups()
    n = tuple(int(x) for x in text.split("."))
    k, pad = len(n), (n + (0, 0, 0))[:3]
    if op in (None, "=="):
        return v[:k] == n
    if op == "!=":
        return v[:k] != n if star else v != pad
    if op == "~=":
        return v >= pad and v[: max(k - 1, 1)] == n[: max(k - 1, 1)]
    if op in ("^", "~"):
        i = next((i for i, x in enumerate(n) if x), k - 1) if op == "^" else max(min(k, 2) - 1, 0)
        return v >= pad and v < (*n[:i], n[i] + 1)[: i + 1] + (0, 0, 0)[: 2 - i]
    return {">=": v >= pad, "<=": v <= pad, ">": v > pad, "<": v < pad}[op]


def admits(spec: str, x: int, y: int) -> bool:
    """Whether ``spec`` admits some patch of the minor ``x.y``."""
    alternatives = [re.split(r"\s*,\s*|\s+", re.sub(r"(\^|~=|~|==|!=|>=|<=|>|<)\s+", r"\1", alt.strip())) for alt in re.split(r"\|\|?", spec)]
    return any(all(holds(c, (x, y, p)) for c in alt if c) for alt in alternatives for p in range(31))


def lowest_python(spec: str, source: str) -> str:
    """The lowest supported minor that admits some patch of it under ``spec``; ``ToolError`` naming the constraint when none does."""
    for minor in PYTHONS:
        if admits(spec, *map(int, minor.split("."))):
            return minor
    raise ToolError(f"no supported Python ({PYTHONS[0]} to {PYTHONS[-1]}) satisfies {spec!r} ({source})")


def python_version(read: Reader, lock: str) -> tuple[str | None, str | None]:
    """See ``python_spec``: the version alone and its source."""
    version, source, _ = python_spec(read, lock)
    return version, source


def python_spec(read: Reader, lock: str) -> tuple[str | None, str | None, str | None]:
    """The Python of the Base tree for a Poetry or uv lockfile and where it came from: ``.python-version`` (the lock's directory, then the root), else
    the lowest supported minor that the ``requires-python`` (``[project]``) or ``python`` (``[tool.poetry.dependencies]``) of a ``pyproject.toml`` there
    admits. ``(None, None)`` when no source says; ``ToolError`` when the constraint admits no supported minor."""
    here = str(PurePosixPath(lock).parent)
    places = [""] if here in ("", ".") else [here + "/", ""]
    for place in places:
        if found := re.match(r"\s*(\d+(?:\.\d+){1,2})\s*$", (read(place + ".python-version").splitlines() or [""])[0]):
            return found.group(1), ".python-version", None
    for place in places:
        try:
            data = tomllib.loads(read(place + "pyproject.toml"))
        except tomllib.TOMLDecodeError:
            continue
        for spec, source in (((data.get("project") or {}).get("requires-python"), "requires-python"),
                             ((((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}).get("python"), "tool.poetry.dependencies.python")):
            if isinstance(spec, str) and spec.strip() not in ("", "*"):
                return lowest_python(spec, source), source, spec
    return None, None, None


def python_source(read: Reader, lock: str, policy: str | None = None) -> str | None:
    """Where the Python of a Poetry or uv lockfile comes from: ``policy`` (the line's ``toolchain.python`` wins), else the source of ``python_version``."""
    try:
        return "policy" if policy else python_version(read, lock)[1]
    except ToolError:
        return None


def linked(path: str | Path) -> bool:
    return os.path.islink(path) or (hasattr(os.path, "isjunction") and os.path.isjunction(path))


def symlink(root: Path, lock: str) -> str | None:
    """A reason when the lockfile, its manifest, a package manager config file or any parent directory up to ``root`` is a symlink."""
    rel = PurePosixPath(lock)
    names = [rel, *(rel.parent / n for n in (*MANIFESTS, *PM_CONFIG)), *(PurePosixPath(n) for n in PM_CONFIG), *(p for p in rel.parents if str(p) != ".")]
    bad = next((str(p) for p in names if linked(root / p)), None)
    return f"{bad} is a symlink" if bad else None


def readmes(text: str) -> list[str]:
    """The readme files a ``pyproject.toml`` declares (``[project] readme`` and ``[tool.poetry] readme``, a string, a list or ``{file = ...}``);
    ``poetry check`` fails without them. Nothing else a build might read."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    out = []
    for declared in ((data.get("project") or {}).get("readme"), ((data.get("tool") or {}).get("poetry") or {}).get("readme")):
        for item in declared if isinstance(declared, list) else [declared]:
            item = item.get("file") if isinstance(item, dict) else item
            if isinstance(item, str) and item not in out:
                out.append(item)
    return out


def snapshot(root: Path, lock: str, dest: Path) -> str | None:
    """Copy into ``dest`` the files the package manager needs for ``lock`` (manifests, locks, config of its directory tree, so npm
    workspace members and uv members are there, and the root config, and the readme files a ``pyproject.toml`` declares); a symlink in that set
    is a reason (the check then fails with it, as for any other file of the set), nothing is followed. A symlinked directory is skipped, not a reason
    (it holds nothing of the set); the lock's own directory or a parent of it that is one is (``symlink``). A declared readme that is a symlink or under one is a reason; one that is absent, not a regular file, absolute or outside the tree (``..``) is not copied."""
    top = root / PurePosixPath(lock).parent
    for name in PM_CONFIG:
        if linked(root / name):
            return f"{name} is a symlink"
        if (root / name).is_file():
            shutil.copyfile(root / name, dest / name)
    for directory, dirs, files in os.walk(top):
        found = [f for f in files if f in COPY and linked(Path(directory, f))]
        if found:
            return f"{Path(directory, found[0]).relative_to(root).as_posix()} is a symlink"
        dirs[:] = [d for d in dirs if d not in SKIP_COPY and not linked(Path(directory, d))]  # a symlinked directory is not walked: nothing of it is copied
        target = dest / Path(directory).relative_to(root)
        for name in (f for f in files if f in COPY):
            target.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(Path(directory, name), target / name)
        if "pyproject.toml" in files:
            for name in readmes(Path(directory, "pyproject.toml").read_text("utf-8", errors="replace")):
                rel = PurePosixPath(name)
                if rel.is_absolute() or ".." in rel.parts or Path(name).is_absolute():
                    continue
                if bad := next((Path(directory, *rel.parts[:i]) for i in range(1, len(rel.parts) + 1) if linked(Path(directory, *rel.parts[:i]))), None):
                    return f"{bad.relative_to(root).as_posix()} is a symlink"
                source = Path(directory, name)
                if source.is_file():
                    (target / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(source, target / name)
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
        self.current: str | None = None  # the Python derived for the lockfile in work (uv gets it as ``UV_PYTHON``)

    def go(self, cmd: list[str], cwd: Path) -> tuple[int, str]:
        with tempfile.TemporaryDirectory(prefix="sca-home-") as home:
            env = {**self.base, "HOME": home, "USERPROFILE": home, "APPDATA": home, "LOCALAPPDATA": home, "POETRY_NO_INTERACTION": "1", **self.explicit}
            if cmd[0] == "poetry":
                env["POETRY_VIRTUALENVS_CREATE"] = "false"
            if cmd[0] == "npm":
                env["NPM_CONFIG_UPDATE_NOTIFIER"] = "false"  # no update notice among the output lines that name the cause
            if (self.python or self.current) and cmd[0] == "uv":
                env["UV_PYTHON"] = self.python or self.current
            return self.runner(cmd, cwd, env)

    def tool(self, fmt: str, root: Path, lock: str, read: Reader) -> int | None:
        """The required major of ``npm`` or ``poetry`` (``None``: uv, any stable). Raises ``ToolError`` with the reason when it
        cannot be determined or the installed tool is another major."""
        if fmt != NPM:
            self.interpreter(fmt, root, lock, read)
        if fmt == UV:
            return None
        if fmt == POETRY:
            wanted = parse(lock, read(lock) or (root / lock).read_text("utf-8")).tool_major
            if wanted is None:
                raise ToolError("poetry major unknown: the lock has no Poetry header")
        else:
            wanted, source = npm_major(read, lock)
            if wanted is None:
                raise ToolError("npm major unknown: no engines.npm, packageManager, .tool-versions or lockfileVersion at Base")
        name = "npm" if fmt == NPM else "poetry"
        code, out = self.go([name, "--version"], root)
        found = None if code else major(out.split("version")[-1] if fmt == POETRY else out)
        if wanted == NEWEST:
            if found is None or found < 9:
                raise ToolError(f"npm 9 or later is required (lockfileVersion 3), found: {out.strip()[:80]}")
            return found
        if found != wanted:
            raise ToolError(f"{name} {wanted} is required{f' ({source})' if fmt == NPM else ''}, found: {out.strip()[:80]}")
        return wanted

    def interpreter(self, fmt: str, root: Path, lock: str, read: Reader) -> None:
        """The Python of a Poetry or uv lockfile: the line's ``toolchain.python`` when the policy has one, else the version of ``python_version``; Poetry
        runs on the Python on ``PATH``: a ``ToolError`` when that Python is another minor than ``.python-version`` or outside the project constraint
        (uv is told by ``UV_PYTHON``)."""
        self.current = None
        if self.python:
            return
        version, source, spec = python_spec(read, lock)
        if version is None:
            return
        self.current = version
        if fmt == POETRY:
            code, out = self.go(["python", "--version"], root)
            got = re.search(r"(\d+)\.(\d+)", out)
            if code or not got or not (admits(spec, *map(int, got.groups())) if spec else got.groups() == tuple(version.split(".")[:2])):
                raise ToolError(f"python {spec or version} is required ({source}), found: {out.strip()[:80]}")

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
        return None if code == 0 else f"{' '.join(cmd)}: {brief(out)}"

    def update(self, root: Path, lock: str, pkg: str, version: str, read: Reader | None = None, manifest: tuple[str, str] | None = None,
               transitive: bool = False) -> str | None:
        """The targeted update of ``pkg`` to ``version`` in ``lock`` in place (5.4 table, column Targeted update; allowed for bumps only,
        section 6); ``None`` on success, else the reason. ``transitive`` (``pkg`` has no manifest declaration, 6): ``npm update <pkg>`` and Poetry
        take the newest version the ranges of the parents admit, uv takes ``version``; no manifest is written and the caller judges what the lock
        holds. ``manifest`` = (path, text) of the manifest the bump rewrote: npm's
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
        cmd = {NPM: ["npm", *(["update", pkg] if transitive else ["install", f"{pkg}@{version}"]), "--package-lock-only", *NPM_FLAGS, *([] if transitive else ["--save-exact"])],
               UV: ["uv", "lock", "--upgrade-package", f"{pkg}=={version}"], POETRY: ["poetry", "update", pkg, "--lock"]}[fmt]
        cwd = root / PurePosixPath(lock).parent
        before = manifests(cwd) if fmt == NPM else {}
        code, out = self.go(cmd, cwd)
        if code == 0 and fmt == NPM and not transitive:
            for path, text in before.items():
                if path.read_text("utf-8") != text:
                    path.write_text(text, "utf-8", newline="")
            if manifest:
                (root / manifest[0]).write_text(manifest[1], "utf-8", newline="")
            cmd = self.commands(fmt, wanted)[0]
            code, out = self.go(cmd, cwd)
        if code:
            return f"{UNSATISFIABLE + ': ' if transitive and fmt == UV and 'unsatisfiable' in out else ''}{' '.join(cmd)}: {brief(out)}"
        if transitive:
            return None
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
                return None if code == 0 else f"uv lock --check: {brief(out)}"
            for step in [*pre, cmd]:
                code, out = self.go(step, cwd)
                if code:
                    return f"{' '.join(step)}: {brief(out)}"
            try:
                after = parse(lock, (copy / lock).read_text("utf-8"))
            except (LockError, OSError) as error:
                return str(error)
        return None if after.keys == before.keys else f"the lock changes: {len(after.keys ^ before.keys)} entries differ"
