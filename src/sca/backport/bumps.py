"""The in-major bump (6): for a direct dependency with a fixable id that no pick closes, the manifest goes to the engine's ``upgrades``
target with the operator of the specifier kept (npm, Poetry, uv, pip requirements, Gradle properties and version catalogs), the lock
follows by the targeted update of ``locks``, one commit per package with the trailer ``Backport-Bump``. The commit then passes the
hygiene of a pick (``hygiene.judge``: majors, new sources, ``min-age`` ...) and the solver check, or it is taken out again. What cannot be
bumped is a leftover with its code: ``pending-release``, ``no-direct-path``, ``major-only``, ``bump: unsupported-ecosystem`` (the
shared-rules reasons ``no-fix`` and ``version-unparsable`` come from the target)."""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cmp_to_key

from sca.rules import VersionError, compare, norm, release_part
from sca.rules.target import NEEDS_MAJOR, NO_FIXED_VERSION, VERSION_UNPARSABLE, safe_for, upgrade_target

from . import hygiene, majors
from .change import major_of
from .files import ecosystem, is_dep, matches
from .findings import Record
from .gitrepo import Git
from .gradle import Poms, declared
from .locks.parse import LockError, parse
from .locks.solver import Locks
from .picks import Stack

LANE = "Backport-lane: deps"
AUTHOR = "sca-backport <sca-backport@users.noreply.github.com>"
REASONS = {NO_FIXED_VERSION: "no-fix", NEEDS_MAJOR: "major-only", VERSION_UNPARSABLE: "version-unparsable"}
SUPPORTED = ("package.json", "pyproject.toml", "requirements*.txt", "constraints*.txt")
LOCK_NAMES = {"package.json": ("package-lock.json", "npm-shrinkwrap.json"), "pyproject.toml": ("poetry.lock", "uv.lock")}
REGISTRY = {"npm": "npm", "python": "pypi", "java": "maven"}
CLAUSE = re.compile(r"(?P<op>\^|~=|~|===|==|>=|<=|!=|>|<|=)?(?P<sp>\s*)(?P<v>v?)(?P<ver>\d[\w.+\-]*|[xX*])")
UPPER = ("<", "<=", "!=")


@dataclass
class Bump:
    pkg: str  # as declared: the npm name, the normalized Python name, ``group:artifact``
    eco: str  # npm, python, java
    old: str
    new: str
    ids: list[str]
    files: list[str] = field(default_factory=list)
    code: str = ""  # empty: applied; else ``hold: ...``, ``skip: lock``, ``revert: solver`` (section 11, as is)
    detail: tuple = ()
    until: str = ""  # ``hold: min-age``: the day it is old enough
    new_sha: str | None = None

    @property
    def stack_id(self) -> str:
        return f"{self.pkg}@{self.old}>{self.new}"


@dataclass
class Bumps:
    bumps: list[Bump] = field(default_factory=list)
    leftovers: dict[str, str] = field(default_factory=dict)  # id -> code, for the ids no applied bump covers


@dataclass(frozen=True)
class Decl:
    path: str
    name: str
    spec: str  # the specifier text; for a Poetry table the ``version`` inside
    lock: str | None  # the nearest supported lockfile of the manifest, if any


def newest(versions) -> str | None:
    return max(versions, key=cmp_to_key(compare), default=None)


def lowest_of(versions) -> str | None:
    return min(versions, key=cmp_to_key(compare), default=None)


# ---------------------------------------------------------------- specifiers


def admits(spec: str, version: str) -> bool:
    """Whether a npm, Poetry or PEP 440 specifier admits ``version``; False where it cannot tell (hyphen ranges)."""
    if re.search(r"\s-\s", spec):
        return False
    try:
        return any(all(clause(m["op"] or "", m["ver"], version) for m in CLAUSE.finditer(alt)) for alt in spec.split("||"))
    except VersionError:
        return False


def clause(op: str, ver: str, version: str) -> bool:
    parts = ver.split(".")
    cut = next((i for i, p in enumerate(parts) if p in ("x", "X", "*")), len(parts))
    if cut == 0:
        return True
    nums = list(release_part(".".join(parts[:cut])))
    floor, have = ".".join(map(str, nums)) if cut < len(parts) else ver, release_part(version)
    if op in ("", "=", "==", "===", "!="):
        same = have[: len(nums)] == tuple(nums) if cut < len(parts) or (op in ("", "=") and len(nums) < 3) else compare(version, ver) == 0
        return same != (op == "!=")
    if op in ("^", "~", "~="):
        if compare(version, floor) < 0:
            return False
        if op == "^":
            at = next((i for i, n in enumerate(nums) if n), len(nums) - 1)
            upper = nums[:at] + [nums[at] + 1]
        elif op == "~=":
            upper = nums[:-2] + [nums[-2] + 1] if len(nums) > 1 else [nums[0] + 1]
        else:
            upper = [nums[0] + 1] if len(nums) == 1 else nums[:1] + [nums[1] + 1]
        return compare(version, ".".join(map(str, upper))) < 0
    order = compare(version, floor)
    return {">=": order >= 0, ">": order > 0, "<=": order <= 0, "<": order < 0}[op]


def retarget(spec: str, version: str) -> str | None:
    """``spec`` with the version of its lower bound set to ``version``, the operator kept; None when that cannot be done (alternatives,
    hyphen ranges, wildcards) or the result would not admit ``version``."""
    if "||" in spec or re.search(r"\s-\s|[xX*]", spec):
        return None
    done = []

    def sub(m: re.Match) -> str:
        if m["op"] in UPPER:
            return m.group(0)
        done.append(m)
        return f"{m['op'] or ''}{m['sp']}{m['v']}{version}"

    new = CLAUSE.sub(sub, spec)
    return new if done and admits(new, version) else None


def name_pattern(path: str, name: str) -> str:
    return re.escape(name) if posixpath.basename(path) == "package.json" else "[-_.]+".join(map(re.escape, norm(name).split("-")))


def edit_manifest(path: str, text: str, name: str, old: str, new: str) -> str | None:
    """``text`` with the specifier ``old`` of dependency ``name`` replaced by ``new``; None when the text has no such declaration."""
    pat, base = name_pattern(path, name), posixpath.basename(path)
    if base == "package.json":
        patterns = [rf'("{pat}"\s*:\s*")({re.escape(old)})(")']
    elif base.endswith(".txt"):
        patterns = [rf"(?im)^(\s*{pat}(?:\[[^\]]*\])?\s*)({re.escape(old)})(?=\s*(?:;|#|\\|\s--|$))"]
    else:
        patterns = [rf"""(?im)^(\s*["']?{pat}["']?\s*=\s*["'])({re.escape(old)})(["'])""",
                    rf"""(?im)^(\s*["']?{pat}["']?\s*=\s*\{{[^}}\n]*?\bversion\s*=\s*["'])({re.escape(old)})(["'])""",
                    rf"""(?i)(["']\s*{pat}(?:\[[^\]]*\])?\s*)({re.escape(old)})(\s*(?:;[^"\n]*)?["'])"""]
    for pattern in patterns:
        out, count = re.subn(pattern, lambda m: m.group(1) + new + (m.group(3) if m.lastindex == 3 else ""), text)
        if count:
            return out
    return None


# ---------------------------------------------------------------- Gradle


def module(lib: object) -> tuple[str | None, object]:
    """``(group:artifact, version)`` of a catalog library: a table, or the string ``group:artifact:version``."""
    if isinstance(lib, dict):
        return lib.get("module") or f"{lib.get('group')}:{lib.get('name')}", lib.get("version")
    if isinstance(lib, str) and lib.count(":") == 2:
        key, _, version = lib.rpartition(":")
        return key, version
    return None, None


def java_edit(files: Mapping[str, str], pkg: str, to: str) -> tuple[dict[str, str], str] | None:
    """The new texts of the files and the old version, for the Gradle dependency whose normalized key is ``pkg``: its version lives in a
    ``[versions]`` entry of a catalog or in a ``gradle.properties`` property that no other coordinate shares; None otherwise."""
    for path, text in files.items():
        if not path.endswith(".versions.toml"):
            continue
        try:
            table = tomllib.loads(text)
        except (ValueError, RecursionError):
            continue
        versions, libs = table.get("versions", {}), {a: module(lib) for a, lib in table.get("libraries", {}).items()}
        for alias, (found, version) in libs.items():
            if not found or norm(found) != pkg:
                continue
            ref = version.get("ref") if isinstance(version, dict) else None
            if ref and isinstance(versions.get(ref), str):
                if any(isinstance(v, dict) and v.get("ref") == ref and norm(k or "") != pkg for k, v in libs.values()):
                    return None  # the version is shared with another coordinate
                old = versions[ref]
                new = re.sub(rf"""(?m)^(\s*{re.escape(ref)}\s*=\s*["']){re.escape(old)}(["'])""", lambda m: m.group(1) + to + m.group(2), text)
            elif isinstance(version, str):
                old = version
                new = re.sub(rf"""(?m)^(\s*{re.escape(alias)}\s*=\s*(?:\{{[^}}\n]*?\bversion\s*=\s*)?["'](?:[^"':]+:[^"':]+:)?){re.escape(old)}(["'])""", lambda m: m.group(1) + to + m.group(2), text)
            else:
                return None
            return ({path: new}, old) if new != text else None
    build = {p: t for p, t in files.items() if p.endswith((".gradle", ".gradle.kts"))}
    ref = re.compile(r"""['"]([\w.\-]+:[\w.\-]+):(?:\$\{(\w+)\}|\$(\w+))['"]""")
    uses: dict[str, set[str]] = {}
    for text in build.values():
        for m in ref.finditer(text):
            uses.setdefault(m[2] or m[3], set()).add(norm(m[1]))
    for prop, keys in sorted(uses.items()):
        if pkg in keys and keys == {pkg}:
            for path, text in files.items():
                if posixpath.basename(path) == "gradle.properties":
                    found = re.search(rf"(?m)^\s*{re.escape(prop)}\s*=\s*(\S+)\s*$", text)
                    if found:
                        return {path: re.sub(rf"(?m)^(\s*{re.escape(prop)}\s*=\s*)\S+(\s*)$", lambda m: m.group(1) + to + m.group(2), text)}, found[1]
    return None


def java_version(files: Mapping[str, str], pkg: str) -> str | None:
    """The lowest version the Gradle declarations (no pom) give the dependency ``pkg``."""
    found = declared({p: t for p, t in files.items() if not p.endswith("pom.xml")})
    return lowest_of(v for k, vs in found.versions.items() if norm(k) == pkg for v in vs if v and major_of(v) is not None)


# ---------------------------------------------------------------- targets and the tree


def target(recs: list[Record]) -> tuple[str | None, str]:
    """The highest engine target of the records of one package, else the code of the reason (shared rules, as leftover codes). The
    ``upgrades`` of the report are used; without them (own scan) the rule of the shared rules runs on the records."""
    entries = [u for r in recs for u in r.upgrades]
    if not entries:
        rows = [{"fixed": r.fixed, "installed": list(r.installed)} for r in recs]
        entries = [(v, found[0], found[2]) for v in sorted({v for r in recs for v in r.installed}) for found in [upgrade_target(v, rows)]]
    targets = [t for _, t, _ in entries if t]
    if targets:
        return newest(targets), ""
    reasons = [REASONS.get(reason or "") for _, _, reason in entries]
    return None, next((r for r in reasons if r), "no-fix")


def lock_of(tree: set[str], path: str) -> str | None:
    names, folder = LOCK_NAMES.get(posixpath.basename(path), ()), posixpath.dirname(path)
    while True:
        for name in names:
            if (found := posixpath.join(folder, name)) in tree:
                return found
        if not folder:
            return None
        folder = posixpath.dirname(folder)


def declarations(g: Git, tree: set[str], key: str) -> list[Decl]:
    out = []
    for path in sorted(p for p in tree if matches(p, majors.MANIFESTS)):
        text = g.show("HEAD", path)
        for name, spec in majors.specs(path, text).items():
            if norm(name) == key:
                out.append(Decl(path, name, json.loads(spec).get("version", "") if spec.startswith("{") else spec, lock_of(tree, path)))
    return out


def resolved(g: Git, rev: str, d: Decl) -> str | None:
    """The version of the dependency at ``rev``: the lowest the lockfile has, else the lowest the specifier admits."""
    if d.lock:
        try:
            found = [e.version for e in parse(d.lock, g.show(rev, d.lock)).entries if e.version and norm(e.name) == norm(d.name)]
        except LockError:
            found = []
        if found:
            return lowest_of(found)
    spec = majors.specs(d.path, g.show(rev, d.path)).get(d.name)
    low = majors.lowest(json.loads(spec).get("version", "") if spec and spec.startswith("{") else spec or "")
    return None if low in (None, "0") else low


# ---------------------------------------------------------------- the run


def run(g: Git, stack: Stack, records: list[Record], poms: Poms, locks: Locks | None = None, registry=None, allowed: tuple[str, ...] | None = None,
        age: hygiene.Age | None = None, held: Mapping[str, tuple] | None = None) -> Bumps:
    """The bumps on top of ``stack`` in the checkout ``g`` (at ``stack.head``). ``locks`` runs the targeted update and the solver check
    (without it the lockfiles are left alone), ``registry`` checks that the target is published, ``allowed``/``age`` feed ``hygiene.judge``,
    ``held`` (key = normalized package, ``*`` = all) keeps packages out by ``hold: new-id``."""
    tree, base = set(g.lines("ls-tree", "-r", "--name-only", "HEAD")), stack.base
    dead = {c.split("(")[1].rstrip(")") for c in stack.line_codes if c.startswith("line: unsupported-lock (")}
    done = {i for p in stack.picks if p.new_sha for i in p.closes}
    groups: dict[str, list[Record]] = {}
    for r in records:
        if r.cls == "lang" and r.fixable and not r.accepted and r.id not in done:
            groups.setdefault(r.pkg, []).append(r)
    out, sources = Bumps(), None if allowed is None else (base, stack.dev, tuple(allowed))
    show = lambda path: g.show(base, path)  # noqa: E731

    def leave(ids: list[str], code: str) -> None:
        for i in ids:
            out.leftovers.setdefault(i, code)

    for key in sorted(groups):
        ids = sorted({r.id for r in groups[key]})
        to, reason = target(groups[key])
        if to is None:
            leave(ids, reason)
            continue
        jvm, decls = majors.jvm_files(g, "HEAD"), declarations(g, tree, key)
        gradle = java_version(jvm, key)
        if not decls and gradle is None:
            pom = any(norm(k) == key for k in declared({p: t for p, t in jvm.items() if p.endswith("pom.xml")}).versions)
            leave(ids, "bump: unsupported-ecosystem" if pom else "no-direct-path")
            continue
        kinds = {ecosystem(d.path) for d in decls} | ({"java"} if gradle is not None else set())
        if kinds & dead or any(not matches(d.path, SUPPORTED) for d in decls):
            leave(ids, "bump: unsupported-ecosystem")
            continue
        try:
            old_head = lowest_of(filter(None, [resolved(g, "HEAD", d) for d in decls] + [gradle]))
            old_base = lowest_of(filter(None, [resolved(g, base, d) for d in decls] + [java_version(majors.jvm_files(g, base), key)]))
            if (old_base is not None and compare(old_base, to) >= 0) or (decls and gradle is None and all(admits(d.spec, to) and d.lock is None for d in decls)):
                leave(ids, "pending-release")  # Base already resolves, or a fresh resolution of the unlocked range will, the fixed version
                continue
            if old_head is not None and compare(old_head, to) >= 0:
                continue  # the picks took it
        except VersionError:
            leave(ids, "version-unparsable")
            continue
        name = decls[0].name if decls else next(k for k in declared(jvm).versions if norm(k) == key)
        eco = "npm" if decls and ecosystem(decls[0].path) == "npm" else "python" if decls else "java"
        bump = Bump(name, eco, old_head or "unknown", to, ids)
        if held and (key in held or "*" in held):
            bump.code, bump.detail = "hold: new-id", held.get(key) or held["*"]
        else:
            if registry:  # the target must be published; else the lowest published version that is safe for every record
                kind = REGISTRY[eco]
                try:
                    if to not in registry.versions(kind, name):
                        safe = [v for v in registry.fix_versions(kind, name, to, old_head or to) if all(safe_for(v, {"fixed": r.fixed}) for r in groups[key] if r.fixed)]
                        if not safe:
                            leave(ids, "no-fix")
                            continue
                        bump.new = safe[0]
                except LookupError:
                    pass
            apply(g, bump, key, decls, jvm, locks, show, poms, sources, age)
        if bump.new_sha or bump.code:
            out.bumps.append(bump)
        if not bump.new_sha:
            leave(ids, why(bump))
    for bump in out.bumps:
        if bump.new_sha:
            for i in bump.ids:
                out.leftovers.pop(i, None)
    return out


def why(bump: Bump) -> str:
    """The leftover code of the ids of a bump that did not land."""
    if bump.code in ("skip: lock", "revert: solver"):
        return "not-applied"
    return "major-only" if bump.code == "hold: major" else bump.code or "no-direct-path"


def apply(g: Git, bump: Bump, key: str, decls: list[Decl], jvm: dict[str, str], locks: Locks | None, show, poms: Poms, sources, age) -> None:
    """Rewrite the declarations, run the targeted update, commit, and judge the commit; a failed step resets to the previous HEAD and
    sets ``bump.code`` (or leaves ``new_sha`` empty when there was nothing to do: no path)."""
    prev, texts = g("rev-parse", "HEAD"), {}

    def undo(code: str, detail: tuple = ()) -> None:
        g("reset", "-q", "--hard", prev)
        bump.code, bump.detail = code, detail

    if bump.eco == "java":
        found = java_edit(jvm, key, bump.new)
        if not found:
            return
        texts = found[0]
    for d in decls:
        old, text = d.spec, texts.get(d.path) or g.show("HEAD", d.path)
        if admits(old, bump.new):
            if d.lock is None:  # no lock: a fresh resolution takes the fixed version
                continue
            texts.setdefault(d.path, text)
            continue
        new = retarget(old, bump.new)
        edited = new and edit_manifest(d.path, text, d.name, old, new)
        if not edited:
            return
        texts[d.path] = edited
    if not texts:
        return
    for path, text in texts.items():
        (g.path / path).write_text(text, "utf-8", newline="")
    if locks:
        for d in decls:
            if d.lock and (why := locks.update(g.path, d.lock, d.name, bump.new, show, (d.path, texts[d.path]))):
                return undo("skip: lock", (d.lock, why))
    g("add", "-A")
    if g.raw("diff", "--cached", "--quiet", check=False).returncode == 0:
        return undo("")
    bump.files = g.lines("diff", "--cached", "--name-only", "--no-renames")
    message = f"fix(deps): bump {bump.pkg} from {bump.old} to {bump.new}\n\nCloses: {', '.join(bump.ids)}\n\nBackport-Bump: {bump.stack_id}\n{LANE}"
    g("commit", "-q", "--author", AUTHOR, "-m", message)
    sha = g("rev-parse", "HEAD")
    files = g.lines("diff", "--name-only", "--no-renames", f"{sha}^1", sha)
    if hold := hygiene.judge(g, sha, files, majors.diff(g, sha, [f for f in files if is_dep(f)], poms), sources, age):
        bump.until = hold.until
        return undo(f"hold: {hold.code}", hold.detail)
    if locks:
        for d in decls:
            if d.lock and (reason := locks.check(g.path, d.lock, show)):
                return undo("revert: solver", (d.lock, reason))
    bump.new_sha = sha
