"""The in-major bump (6): for a direct dependency with a fixable id that no pick closes, the manifest goes to the engine's ``upgrades``
target with the operator of the specifier kept (npm, Poetry, uv, pip requirements, Gradle catalogs, properties and build-script literals; a shared Gradle position moves once, all or none), the lock
follows by the targeted update of ``locks``, one commit per package with the trailer ``Backport-Bump``. The commit then passes the
hygiene of a pick (``hygiene.judge``: majors, new sources, ``min-age`` ...) and the solver check, or it is taken out again. What cannot be
bumped is a leftover with its code: ``pending-release``, ``no-direct-path``, ``major-only``, ``bump: unsupported-ecosystem``, ``bump: shared-property`` (the
shared-rules reasons ``no-fix`` and ``version-unparsable`` come from the target). A package no manifest declares, that the npm, Poetry or uv lockfiles
hold, gets the targeted lock update alone after the direct bumps (``transitive``): the lockfile stands when every entry of it is safe in its own major, else
its ids are ``parent-range``."""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cmp_to_key

from sca.rules import VersionError, compare, norm, release_part
from sca.rules.target import NEEDS_MAJOR, NO_FIXED_VERSION, VERSION_UNPARSABLE, fixed_versions, safe_for, upgrade_target

from . import hygiene, majors
from .change import major_of
from .files import ecosystem, is_dep, matches
from .findings import Record
from .gitrepo import AUTHOR, Git
from .gradle import RE_SUBSTITUTED, Poms, declared
from .locks.parse import LockError, parse, requirers
from .locks.solver import UNSATISFIABLE, Locks
from .picks import Stack
from .registry import RegistryError

LANE = "Backport-lane: deps"
LOCK_ONLY = "Lock-only (transitive)"  # the line of the message of a bump that changes lockfiles only
REASONS = {NO_FIXED_VERSION: "no-fix", NEEDS_MAJOR: "major-only", VERSION_UNPARSABLE: "version-unparsable"}
SUPPORTED = ("package.json", "pyproject.toml", "requirements*.txt", "constraints*.txt")
LOCK_NAMES = {"package.json": ("package-lock.json", "npm-shrinkwrap.json"), "pyproject.toml": ("poetry.lock", "uv.lock")}
REGISTRY = {"npm": "npm", "python": "pypi", "java": "maven"}
CLAUSE = re.compile(r"(?P<op>\^|~=|~|===|==|>=|<=|!=|>|<|=)?(?P<sp>\s*)(?P<v>v?)(?P<ver>\d[\w.+\-]*|[xX*])")
UPPER = ("<", "<=", "!=")
LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "poetry.lock", "uv.lock")
SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+_-]*")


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
    moves: list[str] = field(default_factory=list)  # a shared position: the coordinates it moves (empty for one coordinate)
    until: str = ""  # ``hold: min-age``: the day it is old enough, empty when unknown
    new_sha: str | None = None
    leftover: str = ""  # the code its ids get when no commit was made (``bump: unsupported-ecosystem``, ``no-direct-path``, ``parent-range``), with ``detail``
    transitive: bool = False  # no manifest declares it: the commit is the lockfiles only; ``old``/``new`` are the lowest versions in the lockfiles it changed

    @property
    def stack_id(self) -> str:
        return f"{self.pkg}@{self.old}>{self.new}"


@dataclass
class Bumps:
    bumps: list[Bump] = field(default_factory=list)
    leftovers: dict[str, str] = field(default_factory=dict)  # id -> code, for the ids no applied bump covers
    details: dict[str, str] = field(default_factory=dict)  # id -> why (a short text) for the leftovers that have one


@dataclass(frozen=True)
class Decl:
    path: str
    name: str
    spec: str  # the specifier text; for a Poetry table the ``version`` inside
    lock: str | None  # the nearest supported lockfile of the manifest, if any
    section: str = ""  # package.json: the section the declaration is in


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


def edit_manifest(path: str, text: str, name: str, old: str, new: str, section: str = "") -> str | None:
    """``text`` with the specifier ``old`` of dependency ``name`` replaced by ``new`` (in a ``package.json`` only inside ``section``); None when
    the text has no such declaration."""
    pat, base = name_pattern(path, name), posixpath.basename(path)
    if base == "package.json":
        block = re.search(rf'"{re.escape(section)}"\s*:\s*\{{[^{{}}]*\}}', text) if section else None
        if not block or section == "peerDependencies":
            return None  # never a peer range
        edited = re.subn(rf'("{pat}"\s*:\s*")({re.escape(old)})(")', lambda m: m.group(1) + new + m.group(3), block.group(0))
        return text[: block.start()] + edited[0] + text[block.end():] if edited[1] else None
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


@dataclass
class Position:
    """Where the version of a Gradle dependency lives (6): its ``old`` version, every coordinate the position covers (``group:artifact`` as
    declared; several when a property or a catalog ``[versions]`` key is shared) and the ``sites`` to rewrite: (path, regex with the version
    between groups 1 and 2)."""

    old: str
    covered: set[str]
    sites: list[tuple[str, str]]
    name: str = ""  # the property or the catalog ``[versions]`` key, for the message
    platform: set[str] = field(default_factory=set)  # covered coordinates reached only through ``platform(...)``: their managed versions move too


COORD = re.compile(r"""['"]([\w.\-]+:[\w.\-]+):(?:\$\{(\w+)\}|\$(\w+))['"]""")  # a coordinate with a property reference
LITERAL = (re.compile(r"""['"]([\w.\-]+):([\w.\-]+):(\d[\w.+\-]*)(?=[:'"])"""),
           re.compile(r"""\bgroup\s*[:=]\s*['"]([\w.\-]+)['"]\s*,\s*name\s*[:=]\s*['"]([\w.\-]+)['"]\s*,\s*version\s*[:=]\s*['"](\d[\w.+\-]*)['"]"""))
MAPREF = re.compile(r"""\bgroup\s*[:=]\s*['"]([\w.\-]+)['"]\s*,\s*name\s*[:=]\s*['"]([\w.\-]+)['"]\s*,\s*version\s*[:=]\s*['"](?:\$\{(\w+)\}|\$(\w+))['"]""")
PLATFORM = re.compile(r"\b(?:enforcedPlatform|platform)\s*\(")
BUILD_LOGIC = re.compile(r"(^|/)(buildSrc|build-logic)/|(^|/)settings\.gradle(\.kts)?$")
UNSUPPORTED = "bump: unsupported-ecosystem"


def java_position(files: Mapping[str, str], pkg: str, scripts: Mapping[str, str] | None = None) -> Position | tuple[str, str]:
    """The position of the version of the Gradle dependency whose normalized key is ``pkg``: a ``[versions]`` entry or a library entry of a
    catalog, a ``gradle.properties`` property, else the version literals of the coordinate in the build files (6, rule 1); else
    ``(leftover code, detail)``. ``scripts``: the other Gradle scripts of the tree, read only for uses of a property beyond dependency versions."""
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
                old, covered = versions[ref], {k for k, v in libs.values() if k and isinstance(v, dict) and v.get("ref") == ref}
                site = rf"""(?m)^(\s*{re.escape(ref)}\s*=\s*["']){re.escape(old)}(["'])"""
            elif isinstance(version, str):
                old, covered, ref = version, {found}, ""
                site = rf"""(?m)^(\s*{re.escape(alias)}\s*=\s*(?:\{{[^}}\n]*?\bversion\s*=\s*)?["'](?:[^"':]+:[^"':]+:)?){re.escape(old)}(["'])"""
            else:
                return UNSUPPORTED, "no version in the catalog entry"
            return Position(old, covered, [(path, site)], ref) if re.search(site, text) else (UNSUPPORTED, "the version is not where the catalog says")
    build = {p: t for p, t in files.items() if p.endswith((".gradle", ".gradle.kts"))}
    uses: dict[str, set[str]] = {}
    outside: dict[str, str] = {}  # property -> a file that uses it beyond dependency versions: a plugin version, a build classpath, a task, a script
    platform, direct = set(), set()
    scanned = {**build, **(scripts or {})}  # a coordinate in a script is no position, so its property is shared with a script
    for path, text in scanned.items():
        for line, ok in dependency_lines(text):
            found = [(m[2] or m[3], m[1]) for m in COORD.finditer(line)] + [(m[3] or m[4], f"{m[1]}:{m[2]}") for m in MAPREF.finditer(line)]
            for prop in {a or b for a, b in hygiene.REFERENCE.findall(line)}:
                if ok and path in build and any(p == prop for p, _ in found):
                    uses.setdefault(prop, set()).update(c for p, c in found if p == prop)
                    (platform if PLATFORM.search(line) else direct).update(c for p, c in found if p == prop)
                else:
                    outside.setdefault(prop, path)
    for prop, coords in sorted(uses.items()):
        if pkg not in map(norm, coords):
            continue
        read = rf"""\b(?:findProperty|property|gradleProperty|getProperty)\s*\(\s*['"]{re.escape(prop)}['"]|\bproject\.{re.escape(prop)}\b|\b{re.escape(prop)}\b[^\n=]*\bby\s+project\b"""
        if used := next((path for path, text in scanned.items() if re.search(read, text)), outside.get(prop)):
            return "bump: shared-property", f"property used outside dependency versions ({used})"
        defined = [(path, found) for path, text in files.items() if posixpath.basename(path) == "gradle.properties" and (found := re.search(rf"(?m)^\s*{re.escape(prop)}\s*=\s*(\S+)\s*$", text))]
        if len(defined) > 1:
            return "bump: shared-property", "property defined in several gradle.properties"
        if defined:
            (path, found), = defined
            return Position(found[1], coords, [(path, rf"(?m)^(\s*{re.escape(prop)}\s*=\s*){re.escape(found[1])}(\s*)$")], prop, platform - direct)
        return UNSUPPORTED, "an ext or extra variable, not a gradle.properties property"
    seen = [(path, m[1], m[2], m[3]) for path, text in build.items() for part in dependency_parts(text) for pattern in LITERAL for m in pattern.finditer(part) if norm(f"{m[1]}:{m[2]}") == pkg]
    old = lowest_of(v for *_, v in seen)
    if old is None:
        return UNSUPPORTED, "a version form the bump does not rewrite"
    sites = sorted({(path, g, a) for path, g, a, v in seen if v == old})
    if bad := next((path for path, *_ in sites if BUILD_LOGIC.search(path)), None):
        return UNSUPPORTED, f"literal in build logic ({bad})"
    names = {f"{g}:{a}" for _, g, a in sites}
    return Position(old, names, [(path, rx) for path, g, a in sites for rx in (
        rf"""(['"]{re.escape(g)}:{re.escape(a)}:){re.escape(old)}(['":])""",
        rf"""(\bgroup\s*[:=]\s*['"]{re.escape(g)}['"]\s*,\s*name\s*[:=]\s*['"]{re.escape(a)}['"]\s*,\s*version\s*[:=]\s*['"]){re.escape(old)}(['"])""")])


def dependency_lines(text: str) -> list[tuple[str, bool]]:
    """Each line of a build file with whether it is an allowed line (``dependencies {}``, ``force`` pins, substitution targets) outside
    ``buildscript {}``: the classpath of the build itself is no dependency version of the project."""
    lines = text.splitlines()
    return list(zip(lines, (a and not b for a, b in zip(hygiene.allowed_lines(lines), hygiene.inside(lines, ("buildscript",))))))


def dependency_parts(text: str) -> list[str]:
    """The text of the dependency lines of a build file, without the replaced module of a ``substitute module(...)``: where a version literal
    may be a position (6, rule 1)."""
    return [p for line, ok in dependency_lines(text) if ok for p in RE_SUBSTITUTED.split(line)]


def java_rewrite(position: Position, files: Mapping[str, str], to: str) -> dict[str, str]:
    """The new texts of the files of the ``position`` with its version set to ``to``."""
    texts: dict[str, str] = {}
    for path, site in position.sites:
        text, sub = texts.get(path, files[path]), lambda part: re.sub(site, lambda m: m[1] + to + m[2], part)  # noqa: B023
        if path.endswith((".gradle", ".gradle.kts")):  # a literal: on the allowed lines only, never in the replaced module of a substitution
            lines = text.splitlines(True)
            for n, (_, ok) in enumerate(dependency_lines(text)):
                if ok:
                    lines[n] = "".join(p if i % 2 else sub(p) for i, p in enumerate(re.split(f"({RE_SUBSTITUTED.pattern})", lines[n])))
            text = "".join(lines)
        else:
            text = sub(text)
        texts[path] = text
    return texts


def labelled(position: Position) -> list[str]:
    """The coordinates a position covers, sorted; one reached only through ``platform(...)`` is marked, its managed versions move too."""
    return [f"{c} (platform)" if c in position.platform else c for c in sorted(position.covered)]


def introduced(bump: Bump) -> set[tuple[str, str]]:
    """The ``(normalized package, version)`` pairs a bump commit introduces: its package and every coordinate its shared position moves."""
    return {(norm(c.removesuffix(" (platform)")), bump.new) for c in [bump.pkg, *bump.moves]}


def moves(position: Position, to: str) -> str:
    """The ``Moves:`` value of a shared position: the coordinates it covers and what moves them; empty for one coordinate."""
    return f"{', '.join(labelled(position))} ({position.name or 'version'} {position.old} -> {to})" if len(position.covered) > 1 else ""


def siblings_block(registry, covered: set[str], old: str, to: str) -> str | None:
    """Why a shared position cannot move to ``to`` (6, rule 3): the first coordinate it covers that has no ``to`` in the registry, would
    change major or family, or whose registry answer is missing; None when every coordinate can follow."""
    for coord in sorted(covered):
        try:
            if registry is None:
                raise LookupError(coord)
            published = to in registry.versions(REGISTRY["java"], coord)
        except (LookupError, RegistryError):
            return f"registry cannot confirm {coord}"
        if not published:
            return f"{coord} has no {to}"
        if major_of(to) != major_of(old):
            return f"{coord} major"
        if family(to) != family(old):
            return f"{coord} family"
    return None


def java_version(files: Mapping[str, str], pkg: str) -> str | None:
    """The lowest version the Gradle declarations (no pom) give the dependency ``pkg``."""
    found = declared({p: t for p, t in files.items() if not p.endswith("pom.xml")})
    return lowest_of(v for k, vs in found.versions.items() if norm(k) == pkg for v in vs if v and major_of(v) is not None)


# ---------------------------------------------------------------- targets and the tree


def valid(version: str) -> bool:
    """A version that may reach a manifest, a property file or a command line: plain characters only, and one the engine can order."""
    try:
        compare(version, version)
    except VersionError:
        return False
    return VERSION.fullmatch(version) is not None


PLAIN_WORDS = {"final", "release", "ga", "m", "rc", "cr", "alpha", "beta", "snapshot"}  # release and pre-release qualifiers (Maven ordering): no family of their own


def family(version: str) -> str:
    """The qualifier family of a version: its flavour words with the digits that follow them (``33.4.8-jre`` is ``jre``, ``12.10.2.jre11`` is
    ``jre11``, ``32-android`` is ``android``). The release qualifiers (``.Final``, ``.RELEASE``, ``-GA``) and the pre-release ones (``-M1``, ``-RC2``,
    ``-alpha``, ``-beta``, ``-CR1``, ``-SNAPSHOT``) belong to the empty family, as a plain release does: a bump from them to a later release is in family."""
    return "".join(w for w in (x.lower() for x in re.findall(r"[A-Za-z]+\d*", version)) if re.sub(r"\d+$", "", w) not in PLAIN_WORDS)


def target(recs: list[Record], java: bool = False) -> tuple[str | None, str]:
    """The highest engine target of the records of one package, else the code of the reason (shared rules, as leftover codes). The
    ``upgrades`` of the report are used; without them (own scan) the rule of the shared rules runs on the records. ``java`` (a Gradle or
    Maven package, 6): a target keeps the family of the installed version, else the rule runs again on the fixed versions of that family."""
    def rule(installed: str) -> tuple[str, str | None, str | None]:
        rows = [{"fixed": ",".join(f for f in fixed_versions({"fixed": r.fixed}) if not java or family(f) == family(installed)), "installed": list(r.installed)} for r in recs]
        found = upgrade_target(installed, rows)
        return installed, found[0], found[2]

    entries = [u for r in recs for u in r.upgrades] or [rule(v) for v in sorted({v for r in recs for v in r.installed})]
    if java:
        entries = [u if not u[1] or not valid(u[1]) or family(u[1]) == family(u[0]) else rule(u[0]) for u in entries]
    targets = [t for _, t, _ in entries if t]
    if any(not valid(t) for t in targets):
        return None, "version-unparsable"
    if targets:
        return newest(targets), ""
    reasons = [REASONS.get(reason or "") for _, _, reason in entries]
    return None, next((r for r in reasons if r), "no-fix")


def published(registry, eco: str, name: str, to: str, old: str, recs: list[Record]) -> str | None:
    """The target must be published: ``to``, else the lowest published version in the major that is safe for every record (``None``: no-fix). A
    registry that cannot tell leaves the target standing."""
    kind = REGISTRY[eco]
    try:
        if to in registry.versions(kind, name):
            return to
        return next((v for v in registry.fix_versions(kind, name, to, old) if all(safe_for(v, {"fixed": r.fixed}) for r in recs if r.fixed)
                     and (eco != "java" or family(v) == family(to))), None)
    except (LookupError, RegistryError):
        return to


def lock_of(tree: set[str], path: str) -> str | None:
    names, folder = LOCK_NAMES.get(posixpath.basename(path), ()), posixpath.dirname(path)
    while True:
        for name in names:
            if (found := posixpath.join(folder, name)) in tree:
                return found
        if not folder:
            return None
        folder = posixpath.dirname(folder)


def declarations(g: Git, tree: set[str], key: str, rev: str = "HEAD") -> list[Decl]:
    """The declarations of the package in the manifests of ``rev``; in a ``package.json`` one per section (``peerDependencies`` is never one)."""
    out = []
    for path in sorted(p for p in tree if matches(p, majors.MANIFESTS)):
        text = g.show(rev, path)
        if posixpath.basename(path) == "package.json":
            try:
                document = json.loads(text)
            except ValueError:
                continue
            for section in SECTIONS:
                out += [Decl(path, n, str(v), lock_of(tree, path), section) for n, v in (document.get(section) or {}).items() if norm(n) == key]
            continue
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


def locked(g: Git, rev: str, paths, key: str) -> dict[str, list[str]]:
    """The versions of the package ``key`` per supported lockfile of ``paths`` at ``rev`` (only the lockfiles that hold it)."""
    out = {}
    for path in sorted(p for p in paths if matches(p, LOCKFILES)):
        try:
            found = [e.version for e in parse(path, g.show(rev, path)).entries if e.version and norm(e.name) == key]
        except LockError:
            continue
        if found:
            out[path] = found
    return out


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

    def leave(ids: list[str], code: str, detail: str = "") -> None:
        for i in ids:
            if i not in out.leftovers:
                out.leftovers[i] = code
                if detail:
                    out.details[i] = detail

    scripts = majors.gradle_scripts(g, "HEAD")
    taken: set[str] = set()  # packages a shared position took along with another one
    later: dict[str, str] = {}  # packages no manifest declares: the lock-only bumps come after the direct ones (a bumped parent has moved the range)
    for key in sorted(groups):
        if key in taken:
            continue
        ids = sorted({r.id for r in groups[key]})
        jvm, decls = majors.jvm_files(g, "HEAD"), declarations(g, tree, key)
        gradle = java_version(jvm, key)
        to, reason = target(groups[key], java=gradle is not None and not decls)
        if to is None:
            leave(ids, reason)
            continue
        if not decls and gradle is None:
            pom = any(norm(k) == key for k in declared({p: t for p, t in jvm.items() if p.endswith("pom.xml")}).versions)
            if not pom and locked(g, "HEAD", tree, key):
                later[key] = to
            else:
                leave(ids, "bump: unsupported-ecosystem" if pom else "no-direct-path", "declared in a pom.xml" if pom else "")
            continue
        kinds = {ecosystem(d.path) for d in decls} | ({"java"} if gradle is not None else set())
        if kinds & dead or any(not matches(d.path, SUPPORTED) for d in decls):
            leave(ids, "bump: unsupported-ecosystem", "the lockfile of the line is not supported" if kinds & dead else "the manifest has no bump rewrite")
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
        pos = java_position(jvm, key, scripts) if eco == "java" else None
        covers = [key, *map(norm, pos.covered)] if isinstance(pos, Position) else [key]  # a package of the position held by ``new-id`` holds all of it
        hold = next(((held.get(k) or held.get("*") or ()) for k in covers if held and (k in held or "*" in held)), None)
        if hold is not None:
            bump.code, bump.detail = "hold: new-id", hold
        else:
            if isinstance(pos, tuple):
                bump.leftover, bump.detail = pos[0], (pos[1],)
            elif pos and len(pos.covered) > 1:  # shared: the packages of the position go in one commit to the highest target, all or none (rule 2, 3)
                base_jvm = majors.jvm_files(g, base)

                def fresh(k: str, t: str) -> bool:  # still to fix: no id left over yet, the target above the position, not resolved by Base already
                    try:
                        return not any(r.id in out.leftovers for r in groups[k]) and compare(t, pos.old) > 0 and not ((b := java_version(base_jvm, k)) and compare(b, t) >= 0)
                    except VersionError:
                        return False

                mates = {k: t for k in sorted(groups) if k != key and k in map(norm, pos.covered) and (t := target(groups[k], java=True)[0]) and fresh(k, t)}
                taken |= mates.keys()
                ids = bump.ids = sorted(set(ids).union(*({r.id for r in groups[k]} for k in mates)))
                bump.new, bump.moves = newest([to, *mates.values()]), labelled(pos)
                if block := siblings_block(registry, pos.covered, pos.old, bump.new):
                    bump.leftover, bump.detail = "bump: shared-property", (block,)
            elif registry:
                if (found := published(registry, eco, name, to, old_head or to, groups[key])) is None:
                    leave(ids, "no-fix")
                    continue
                bump.new = found
            if not valid(bump.new):
                leave(ids, "version-unparsable")
                continue
            if not bump.leftover:
                apply(g, bump, decls, jvm, pos, locks, show, poms, sources, age)
        if bump.new_sha or bump.code or bump.leftover:
            out.bumps.append(bump)
        if not bump.new_sha:
            leave(ids, why(bump), "; ".join(map(str, bump.detail)) if not bump.code else "")
    for key, to in later.items():
        ids, found = sorted({r.id for r in groups[key]}), locked(g, "HEAD", tree, key)
        if not found:
            continue  # a direct bump dropped the package: the closure by versions decides (RD16)
        if (old := lowest_of(v for vs in found.values() for v in vs)) and compare(old, to) >= 0:
            if (b := lowest_of(v for vs in locked(g, base, tree, key).values() for v in vs)) and compare(b, to) >= 0:
                leave(ids, "pending-release")  # Base already locks the fixed version: the finding is of the released one
            continue  # else the picks took it
        name = next(e.name for p in found for e in parse(p, g.show("HEAD", p)).entries if norm(e.name) == key)
        bump = Bump(name, "npm" if matches(next(iter(found)), LOCKFILES[:2]) else "python", old or "unknown", to, ids, transitive=True)
        if held and (key in held or "*" in held):
            bump.code, bump.detail = "hold: new-id", held.get(key) or held.get("*") or ()
        elif (chosen := published(registry, bump.eco, name, to, old or to, groups[key]) if registry else to) is None:
            leave(ids, "no-fix")
            continue
        else:
            bump.new = chosen
            transitive(g, bump, groups[key], found, locks, show, poms, sources, age)
        if bump.new_sha or bump.code or bump.leftover:
            out.bumps.append(bump)
        if not bump.new_sha:
            leave(ids, why(bump), "; ".join(map(str, bump.detail)) if not bump.code else "")
    for bump in out.bumps:
        if bump.new_sha:
            for i in bump.ids:
                out.leftovers.pop(i, None)
    return out


def message(pkg: str, old: str, new: str, ids: list[str], moved: str = "", transitive: bool = False) -> str:
    """The message of a bump commit (``publish`` checks the published one against it); ``moved``: the ``Moves:`` line of a shared position;
    ``transitive``: the line ``LOCK_ONLY``."""
    return (f"fix(deps): bump {pkg} from {old} to {new}\n\nCloses: {', '.join(ids)}\n" + (f"Moves: {moved}\n" if moved else "") + (f"{LOCK_ONLY}\n" if transitive else "")
            + f"\nBackport-Bump: {pkg}@{old}>{new}\n{LANE}")


def why(bump: Bump) -> str:
    """The leftover code of the ids of a bump that did not land."""
    if bump.leftover:
        return bump.leftover
    if bump.code in ("skip: lock", "skip: conflict", "revert: solver"):
        return "not-applied"
    return "major-only" if bump.code == "hold: major" else bump.code or "no-direct-path"


def apply(g: Git, bump: Bump, decls: list[Decl], jvm: dict[str, str], pos: Position | None, locks: Locks | None, show, poms: Poms, sources, age) -> None:
    """Rewrite the declarations, run the targeted update, commit, and judge the commit; a failed step resets to the previous HEAD and
    sets ``bump.code`` (or leaves ``new_sha`` empty when there was nothing to do: no path)."""
    prev, texts = g("rev-parse", "HEAD"), {}
    undo = lambda code, detail=(): reset(g, bump, prev, code, detail)

    if pos:
        texts = java_rewrite(pos, jvm, bump.new)
    for d in decls:
        old, text = d.spec, texts.get(d.path) or g.show("HEAD", d.path)
        if admits(old, bump.new):
            if d.lock is None:  # no lock: a fresh resolution takes the fixed version
                continue
            texts.setdefault(d.path, text)
            continue
        new = retarget(old, bump.new)
        edited = new and edit_manifest(d.path, text, d.name, old, new, d.section)
        if not edited:
            bump.leftover = "no-direct-path"
            bump.detail = (f"range upper bound excludes {bump.new}" if re.search(r"<|\|\||\s-\s", old) else f"cannot rewrite {old!r} in {d.path}",)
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
    land(g, bump, prev, locks, [d.lock for d in decls if d.lock], show, poms, sources, age, moves(pos, bump.new) if pos else "")


def reset(g: Git, bump: Bump, prev: str, code: str, detail: tuple = ()) -> None:
    """Take the bump out again: back to ``prev`` with the code (empty: there was nothing to do)."""
    g("reset", "-q", "--hard", prev)
    bump.code, bump.detail = code, detail


def land(g: Git, bump: Bump, prev: str, locks: Locks | None, lockfiles: list[str], show, poms: Poms, sources, age, moved: str = "") -> None:
    """Commit the tree as the bump, judge the commit (hygiene) and check the solver on ``lockfiles``; a failed step takes the bump out again."""
    undo = lambda code, detail=(): reset(g, bump, prev, code, detail)
    g("add", "-A")
    if g.raw("diff", "--cached", "--quiet", check=False).returncode == 0:
        return undo("")
    bump.files = g.lines("diff", "--cached", "--name-only", "--no-renames")
    g("commit", "-q", "--author", AUTHOR, "-m", message(bump.pkg, bump.old, bump.new, bump.ids, moved, bump.transitive))
    sha = g("rev-parse", "HEAD")
    files = g.lines("diff", "--name-only", "--no-renames", f"{sha}^1", sha)
    if hold := hygiene.judge(g, sha, files, majors.diff(g, sha, [f for f in files if is_dep(f, g.protected)], poms), sources, age):
        bump.until = hold.until
        return undo(f"hold: {hold.code}", hold.detail)
    for lock in lockfiles if locks else ():
        if reason := locks.check(g.path, lock, show):
            return undo("revert: solver", (lock, reason))
    bump.new_sha = sha


def changed(before: str, after: str, lock: str, key: str) -> tuple[list[str], list[str]]:
    """The versions of ``key`` in the entries ``after`` the update lacks in ``before`` (removed) and the other way round (added): what the commit moved."""
    old, new = ({e.key for e in parse(lock, text).entries if e.version and norm(e.name) == key} for text in (before, after))
    return [k[1] for k in old - new], [k[1] for k in new - old]


def blame(lock: str, text: str, name: str, bad: list[str], to: str) -> str:
    """``<parent>@<version> requires <range>`` of the parent that holds an unsafe entry, the one whose range excludes ``to`` first; else the entry."""
    rows = [r for r in requirers(lock, text, name) if r[3] in (*bad, "")]
    parent = next((r for r in rows if not any(admits(v, to) for v, _ in r[2])), rows[0] if rows else None)
    return f"{parent[0]}@{parent[1]} requires {' | '.join(v + (f' ; {m}' if m else '') for v, m in parent[2])}" if parent else f"{name}@{bad[0]}"


def transitive(g: Git, bump: Bump, recs: list[Record], found: dict[str, list[str]], locks: Locks | None, show, poms: Poms, sources, age) -> None:
    """The lock-only bump of a package no manifest declares (6): in each lockfile that holds it, the targeted update of that package alone (the
    parents' ranges stay, nothing else is written). The lockfile stands when no entry is still affected, none left its major and the affected ones
    are safe, else it is put back and its parent is named; with no lockfile standing the ids are ``parent-range``. A tool error is ``skip: lock``,
    except uv's unsatisfiable resolution (the ranges of the parents exclude the target): ``parent-range`` with its text. ``old``/``new`` are the
    lowest versions the commit removed and added (``verify.check_lock_only`` derives the same)."""
    prev, key, why, took, to = g("rev-parse", "HEAD"), norm(bump.pkg), [], {}, bump.new
    if not locks:
        return
    installed = {v for r in recs for v in r.installed}

    def unsafe(version: str, olds: list[str]) -> bool:
        """Still affected (a version the records name), in a major it did not have, or in the major of an affected entry and not safe; an entry of
        another major that was never affected is ignored."""
        try:
            hit = {major_of(o) for o in olds if o in installed}
            return version in installed or major_of(version) not in {major_of(o) for o in olds} or (major_of(version) in hit and not all(safe_for(version, {"fixed": r.fixed}) for r in recs if r.fixed))
        except VersionError:
            return True

    for lock, olds in found.items():
        reason = locks.update(g.path, lock, bump.pkg, to, show, transitive=True)
        if reason and not reason.startswith(UNSATISFIABLE):
            return reset(g, bump, prev, "skip: lock", (lock, reason))
        if reason:
            why.append(reason)
            continue
        if stray := [p for p in g.lines("diff", "--name-only") if p not in found]:
            return reset(g, bump, prev, "skip: lock", (stray[0], "the update wrote a file other than a lockfile"))
        text = (g.path / lock).read_text("utf-8")
        try:
            news = [e.version for e in parse(lock, text).entries if e.version and norm(e.name) == key]
            removed, added = changed(g.show("HEAD", lock), text, lock, key)
        except LockError as error:
            return reset(g, bump, prev, "skip: lock", (lock, str(error)))
        if bad := [v for v in news if unsafe(v, olds)]:
            why.append(blame(lock, text, bump.pkg, bad, to))
        elif removed and added:
            took[lock] = (removed, added)
            continue
        g("checkout", "-q", "HEAD", "--", lock)
    if not took:
        bump.leftover, bump.detail = ("parent-range", (why[0],)) if why else ("", ())
        return
    bump.old, bump.new = (lowest_of(v for old, _ in took.values() for v in old), lowest_of(v for _, new in took.values() for v in new))
    land(g, bump, prev, locks, list(took), show, poms, sources, age)
