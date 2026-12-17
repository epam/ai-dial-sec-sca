"""Closure by resolved versions (RD16, 8 Prediction): the versions of every package in a tree, from the lockfiles of the supported formats (npm,
Poetry, uv) and from Gradle lockfiles generated in a scratch worktree (resolution only; the files never reach a commit), and the verdict per
id: closed (every resolved version in the result is safe for the record's ``fixed``, at least one at Base was not), open, or ``unpredicted``
with a reason. The Trivy diff is a cross-check per id (``agree``, ``trivy-open``, ``trivy-closed``, ``n/a``) and never changes the verdict."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from sca.rules import VersionError, norm
from sca.rules.target import safe_for

from .files import matches
from .findings import Record
from .gitrepo import Git
from .locks.parse import LockError, parse

GRADLE_FAILED, LOCK_UNPARSABLE, NO_VERSION, RATE_LIMIT = (f"unpredicted: {x}" for x in ("gradle-resolution", "lock-unparsable", "no-version", "rate-limit"))
GENERATOR = Path(__file__).resolve().parents[1] / "gradle" / "generate_lockfiles.sh"  # the script of the action generate_gradle_lockfiles
LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "poetry.lock", "uv.lock")


class Unresolved(RuntimeError):
    """The versions of a tree cannot be resolved: ``reason`` is the ``unpredicted: ...`` code."""

    def __init__(self, reason: str, note: str = "") -> None:
        super().__init__(note or reason)
        self.reason = reason


Generator = Callable[[Path], None]  # a Gradle build directory -> writes its ``gradle.lockfile`` files; raises ``Unresolved``


def script_generator(env: Mapping[str, str] | None = None) -> Generator:
    """The daily scan's generator (``generate_lockfiles.sh``: ``sca java`` picks the JDK of the wrapper, 3 attempts with pauses on a timeout or a
    repository outage or rate limit), run with ``env`` (``GPR_*``) and the interpreter of the engine. It says ``gradle-failure: rate-limit`` when the
    logs of the last attempt show HTTP 429."""
    def run(tree: Path) -> None:
        with tempfile.TemporaryDirectory(prefix="sca-gradle-graph-") as graph, tempfile.TemporaryDirectory(prefix="sca-gradle-out-") as out:
            done = subprocess.run(["bash", str(GENERATOR)], cwd=tree, capture_output=True, text=True, check=False,
                                  env={**os.environ, **(env or {}), "PYTHON": sys.executable, "GRAPH_DIR": f"{graph}/graph", "GITHUB_OUTPUT": f"{out}/output"})
        if done.returncode:
            rate = done.stdout.strip().endswith("gradle-failure: rate-limit")
            raise Unresolved(RATE_LIMIT if rate else GRADLE_FAILED, f"gradle: {(done.stdout + done.stderr).strip()[-300:]}")

    return run


def has_gradle(g: Git, rev: str) -> bool:
    """The daily scan's test of a Gradle build: ``gradlew`` and ``build.gradle(.kts)`` in the root."""
    names = set(g.lines("ls-tree", "--name-only", rev))
    return "gradlew" in names and bool(names & {"build.gradle", "build.gradle.kts"})


@dataclass
class Gradle:
    """The generated Gradle lockfiles of the commits of one run (once per commit, a failure too), with timing and failure class of each."""
    generate: Generator
    cache: dict[str, dict[str, str] | Unresolved] = field(default_factory=dict)
    runs: list[dict] = field(default_factory=list)  # ``backport.json`` ``resolution``: {sha, seconds, lockfiles, failure}
    failed: bool = False  # a resolution failed: the scans stop reading generated lockfiles (see ``scan_files``)

    def scan_files(self, g: Git, rev: str) -> dict[str, str]:
        """The generated lockfiles for a Trivy scan of ``rev``: none once any resolution failed. A tree scanned with lockfiles against a Base
        scanned without them would show every Gradle id as new (5.5 rule 2); the other way round only hides some."""
        try:
            return {} if self.failed else self.lockfiles(g, rev)
        except Unresolved:
            self.failed = True
            return {}

    def lockfiles(self, g: Git, rev: str) -> dict[str, str]:
        """path -> text of the generated lockfiles of ``rev`` (empty without a Gradle build); raises ``Unresolved``."""
        sha = g("rev-parse", f"{rev}^{{commit}}")
        if sha not in self.cache:
            self.cache[sha] = {} if not has_gradle(g, sha) else self.resolve(g, sha)
        if isinstance(self.cache[sha], Unresolved):
            raise self.cache[sha]
        return self.cache[sha]

    def resolve(self, g: Git, sha: str) -> dict[str, str] | Unresolved:
        start, found, failure = time.monotonic(), {}, None
        with tempfile.TemporaryDirectory(prefix="sca-gradle-") as tmp:
            tree = Path(tmp) / "tree"
            g("worktree", "add", "-q", "--detach", str(tree), sha)
            try:
                self.generate(tree)
                found = {p.relative_to(tree).as_posix(): p.read_text("utf-8", "replace") for p in sorted(tree.rglob("*.lockfile")) if p.is_file() and not p.is_symlink()}
            except Unresolved as error:
                failure = error
            finally:
                g("worktree", "remove", "--force", str(tree))
        self.runs.append({"sha": sha, "seconds": round(time.monotonic() - start, 1), "lockfiles": len(found), "failure": failure.reason if failure else None})
        return failure or found


@dataclass
class Tree:
    """The resolved versions of a tree: normalized package -> versions; ``blank``: packages with an entry without a version; ``failure``: why the
    versions of the tree are not known (a lockfile that does not parse, the Gradle resolution) as an ``unpredicted`` reason."""
    versions: dict[str, set[str]] = field(default_factory=dict)
    blank: set[str] = field(default_factory=set)
    failure: str | None = None
    gradle: str | None = None


def read(g: Git, rev: str, gradle: Gradle | None = None) -> Tree:
    """The versions of ``rev``: its supported lockfiles and the Gradle lockfiles generated for it. A lockfile that does not parse sets
    ``failure`` for the tree; a failed Gradle resolution sets ``gradle``, which applies to Maven coordinates (``group:artifact``)."""
    tree, files = Tree(), {}
    for path in g.lines("ls-tree", "-r", "--name-only", rev):
        if matches(path, LOCKS):
            files[path] = g.show(rev, path)
    try:
        files |= gradle.lockfiles(g, rev) if gradle else {}
    except Unresolved as error:
        tree.gradle = error.reason
    for path, text in files.items():
        try:
            lock = parse(path, text)
        except LockError:
            tree.failure = LOCK_UNPARSABLE
            continue
        for e in lock.entries:
            if e.version:
                tree.versions.setdefault(norm(e.name), set()).add(e.version)
            elif not e.host.startswith("workspace"):
                tree.blank.add(norm(e.name))
    return tree


@dataclass(frozen=True)
class Closure:
    closed: frozenset[str]
    unpredicted: dict[str, str]  # id -> reason code
    crosscheck: dict[str, str]  # id -> agree, trivy-open, trivy-closed or n/a


def judge(r: Record, base: Tree, head: Tree) -> bool | str:
    """True: closed; False: open; a reason code: the versions are not known."""
    pkg = norm(r.pkg)
    if ":" in pkg and (reason := base.gradle or head.gradle):
        return reason
    if base.failure or head.failure:
        return base.failure or head.failure
    if pkg in base.blank or pkg in head.blank or not base.versions.get(pkg):
        return NO_VERSION
    try:
        unsafe = lambda versions: [v for v in versions if not safe_for(v, {"fixed": r.fixed})]
        return bool(unsafe(base.versions[pkg])) and not unsafe(head.versions.get(pkg, ()))
    except VersionError:
        return NO_VERSION


def closure(records: Collection[Record], base: Tree, head: Tree, before: Collection[str], after: Collection[str]) -> Closure:
    """The verdict per deps id (a language id with a fixable record found in source): closed when every record of the id is closed, open when one
    is open, else ``unpredicted``. ``before``, ``after``: the Trivy ids of Base and of the result tree (the cross-check)."""
    by_id: dict[str, list[bool | str]] = {}
    for r in records:
        if r.cls == "lang" and r.in_source and r.fixable and r.fixed:
            by_id.setdefault(r.id, []).append(judge(r, base, head))
    closed, unpredicted, crosscheck = set(), {}, {}
    for vid, verdicts in by_id.items():
        reasons = [v for v in verdicts if isinstance(v, str)]
        if False in verdicts:
            decided = False
        elif reasons:
            unpredicted[vid], decided = reasons[0], None
        else:
            closed.add(vid)
            decided = True
        crosscheck[vid] = "n/a" if decided is None or vid not in before else "agree" if decided == (vid not in after) else "trivy-open" if decided else "trivy-closed"
    return Closure(frozenset(closed), unpredicted, crosscheck)
