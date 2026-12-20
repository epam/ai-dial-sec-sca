"""Closure by resolved versions (RD16, 8 Prediction): the versions of every package in a tree, from the lockfiles of the supported formats (npm,
Poetry, uv) and from Gradle lockfiles generated in a scratch worktree (resolution only; the files never reach a commit), and the verdict per
id: closed (every resolved version in the result is safe for the record's ``fixed``, at least one at Base was not), open, or ``unpredicted``
with a reason. The Trivy diff is a cross-check per id (``agree``, ``trivy-open``, ``trivy-closed``, ``n/a``) and never changes the verdict."""

from __future__ import annotations

import os
import posixpath
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from sca.rules import VersionError, norm
from sca.rules.target import safe_for

from .files import NPM_LOCKS, matches
from .findings import Record
from .gitrepo import ENV, Git
from .locks.parse import LockError, parse

GRADLE_FAILED, LOCK_UNPARSABLE, NO_VERSION, RATE_LIMIT, NO_LOCK, VERSION_UNPARSABLE, TIME_BUDGET = (
    f"unpredicted: {x}" for x in ("gradle-resolution", "lock-unparsable", "no-version", "rate-limit", "no-lock", "version-unparsable", "time-budget"))
GENERATOR = Path(__file__).resolve().parents[1] / "gradle" / "generate_lockfiles.sh"  # the script of the action generate_gradle_lockfiles
LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "poetry.lock", "uv.lock")
PINS = ("requirements*.txt", "constraints*.txt")  # exact ``==`` pins are the resolved versions of Python packages without a lock (the files Trivy reads)
PIN = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)(?:\s*(?:;|#|\\|--hash).*)?\s*")
ECOSYSTEM = {"npm": "npm", "poetry": "pypi", "uv": "pypi", "gradle": "maven"}  # lock format -> ecosystem
RESOLUTION_BUDGET = 30 * 60  # seconds of Gradle resolution per line (all its trees); past it the Maven ids are ``unpredicted: time-budget``
DETAIL_LINES, DETAIL_CHARS = 20, 2000  # the output tail kept per failed resolution
ATTEMPT_TIMEOUT = 15 * 60  # the script's default timeout of one Gradle attempt; the remaining budget caps it
BUILD_LOGIC = ("*.gradle", "*.gradle.kts", "*.properties", "*.toml")  # file names, any directory (also refreshVersions ``versions.properties``); besides ``gradle/``, ``buildSrc/`` and the included builds


def tail(text: str) -> str:
    """The last ``DETAIL_LINES`` lines of a log, at most ``DETAIL_CHARS`` characters: the cause of a failed resolution for ``backport.json`` and the log."""
    return "\n".join(text.strip().splitlines()[-DETAIL_LINES:])[-DETAIL_CHARS:]


class Unresolved(RuntimeError):
    """The versions of a tree cannot be resolved: ``reason`` is the ``unpredicted: ...`` code."""

    def __init__(self, reason: str, note: str = "") -> None:
        super().__init__(note or reason)
        self.reason = reason


Generator = Callable[[Path, float], list[str] | None]  # a Gradle build directory, the seconds it may take -> writes its ``gradle.lockfile`` files, returns the texts of the graph files of the same run (None: it has none); raises ``Unresolved``


def script_generator(env: Mapping[str, str] | None = None) -> Generator:
    """The daily scan's generator (``generate_lockfiles.sh``: ``sca java`` picks the JDK of the wrapper, 3 attempts with pauses on a timeout or a
    repository outage or rate limit), run with ``env`` (``GPR_*``), the interpreter of the engine and the time it may take (the attempt timeout is
    capped by it, the whole run is killed at it: ``time-budget``). It says ``gradle-failure: rate-limit`` when the logs of the last attempt show HTTP 429."""
    def run(tree: Path, seconds: float) -> list[str]:
        limit = {"GRADLE_ATTEMPT_TIMEOUT": f"{max(1, min(ATTEMPT_TIMEOUT, int(seconds)))}s"}
        with tempfile.TemporaryDirectory(prefix="sca-gradle-graph-") as graph, tempfile.TemporaryDirectory(prefix="sca-gradle-out-") as out:
            # its own session (POSIX): at the budget the whole process group dies, Gradle and its daemons with the script. ``GITHUB_OUTPUT`` is the output file of
            # ``generate_lockfiles.sh``, the script the daily scan's GitHub action shares; it is that script's own input contract, no host fact, and the file is a scratch one here
            proc = subprocess.Popen(["bash", str(GENERATOR)], cwd=tree, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
                                    env={**os.environ, **limit, **(env or {}), "PYTHON": sys.executable, "GRAPH_DIR": f"{graph}/graph", "GITHUB_OUTPUT": f"{out}/output"})
            try:
                stdout, stderr = proc.communicate(timeout=max(1, seconds))
            except subprocess.TimeoutExpired as error:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate()
                raise Unresolved(TIME_BUDGET, "gradle: the time budget of the line ran out") from error
            texts = [p.read_text("utf-8", "replace") for p in sorted(Path(graph, "graph").glob("*.json")) if p.is_file() and not p.is_symlink()]
        if proc.returncode:
            rate = stdout.strip().endswith("gradle-failure: rate-limit")
            raise Unresolved(RATE_LIMIT if rate else GRADLE_FAILED, f"gradle: {tail(stderr + chr(10) + stdout)}")  # stdout last: the Gradle log and the class line are the end of the tail
        return texts

    return run


def has_gradle(g: Git, rev: str) -> bool:
    """The daily scan's test of a Gradle build: ``gradlew`` and ``build.gradle(.kts)`` in the root."""
    names = set(g.lines("ls-tree", "--name-only", rev))
    return "gradlew" in names and bool(names & {"build.gradle", "build.gradle.kts"})


def build_key(g: Git, sha: str) -> str:
    """What the Gradle resolution of a tree depends on, as the git object ids of its build logic: the ``BUILD_LOGIC`` files, ``gradle/``, ``buildSrc/``
    and every file under a directory that has its own ``settings.gradle(.kts)`` (an included build such as ``build-logic/``). Commits with the same
    key resolve the same. Included builds are found by that settings file only."""
    rows = [(info.split()[2], path) for info, _, path in (line.partition("\t") for line in g.lines("ls-tree", "-r", "--full-tree", sha))]
    included = tuple(posixpath.dirname(p) + "/" for _, p in rows if posixpath.basename(p) in ("settings.gradle", "settings.gradle.kts") and "/" in p)
    return "\n".join(sorted(f"{oid} {path}" for oid, path in rows if matches(path, BUILD_LOGIC) or path.startswith(("gradle/", "buildSrc/", *included))))


def uses_lfs(g: Git, sha: str) -> bool:
    """The tree has a ``.gitattributes`` with ``filter=lfs``."""
    return any("filter=lfs" in g.show(sha, p) for p in g.lines("ls-tree", "-r", "--name-only", sha) if posixpath.basename(p) == ".gitattributes")


def lfs_tree(g: Git, sha: str, tree: Path, deadline: float, env: Mapping[str, str]) -> None:
    """The one place the backport uses Git LFS. The clone disables attribute filters (``info/attributes`` is shared by its worktrees), so a tree
    with LFS files (``gradle/wrapper/gradle-wrapper.jar`` of many repos) would have pointers and the wrapper would not run. A resolution of such a
    tree gets its scratch tree as a repo of its own: it reads the objects of the clone (``alternates``), has the clone's ``origin`` for the LFS server,
    runs ``git lfs install --local`` and checks ``sha`` out, so that the LFS smudge fetches every file of the tree, as ``actions/checkout`` with
    ``lfs: true`` does for the daily scan. No ``git lfs``: ``Unresolved`` (``gradle-resolution``) that says so. The stack, pick and verify paths
    never get LFS files."""
    def run(*args: str) -> subprocess.CompletedProcess:
        left = deadline - time.monotonic()  # one deadline for every step of a resolution (``Gradle.resolve``)
        if left <= 0:
            raise Unresolved(TIME_BUDGET, "git lfs: the time budget of the line ran out")
        return subprocess.run(["git", *args], cwd=tree, env={**ENV, **env}, capture_output=True, text=True, check=False, timeout=left)

    try:
        if run("lfs", "version").returncode:
            raise Unresolved(GRADLE_FAILED, "git lfs is not installed, and the build has Git LFS files (the Gradle wrapper jar?)")
        origin = g.raw("remote", "get-url", "origin", check=False).stdout.decode().strip()
        steps = [("init", "-q"), *([("remote", "add", "origin", origin)] if origin else []), ("lfs", "install", "--local"), ("checkout", "-q", "--detach", sha)]
        for n, args in enumerate(steps):
            if (done := run(*args)).returncode:
                raise Unresolved(GRADLE_FAILED, f"git {' '.join(args[:2])} failed: {tail(done.stdout + done.stderr)}")
            if n == 0:
                (tree / ".git" / "objects" / "info" / "alternates").write_text(g("rev-parse", "--path-format=absolute", "--git-common-dir") + "/objects\n", "utf-8")
    except subprocess.TimeoutExpired as error:
        raise Unresolved(TIME_BUDGET, "git lfs: the time budget of the line ran out") from error


@dataclass
class Gradle:
    """The generated Gradle lockfiles of the trees of one line, once per ``build_key`` (a failure too), with timing and failure class of each run.
    ``budget``: the seconds all the runs of the line may take."""
    generate: Generator
    budget: float = RESOLUTION_BUDGET
    cache: dict[str, dict[str, str] | Unresolved] = field(default_factory=dict)
    graphs: dict[str, list[str]] = field(default_factory=dict)  # build key -> the texts of the graph files of its run (none: a generator without a graph)
    runs: list[dict] = field(default_factory=list)  # ``backport.json`` ``resolution``
    failed: bool = False  # a resolution failed: the scans stop reading generated lockfiles (see ``scan_files``)
    noted: set[str] = field(default_factory=set)
    git_env: Mapping[str, str] = field(default_factory=dict)  # the environment of ``git lfs`` (the token header for a private repo)

    def lockfiles(self, g: Git, rev: str) -> dict[str, str]:
        """path -> text of the generated lockfiles of ``rev`` (empty without a Gradle build); raises ``Unresolved``."""
        sha = g("rev-parse", f"{rev}^{{commit}}")
        if not has_gradle(g, sha):
            return {}
        key, reused = build_key(g, sha), True
        if key not in self.cache:
            self.cache[key], reused = self.resolve(g, sha, key), False
        found = self.cache[key]
        if reused and not any(r["sha"] == sha for r in self.runs):
            self.runs.append({"sha": sha, "seconds": 0.0, "lockfiles": 0 if isinstance(found, Unresolved) else len(found),
                              "failure": found.reason if isinstance(found, Unresolved) else None, "detail": str(found) if isinstance(found, Unresolved) else None, "reused": True, "used_for_scans": not isinstance(found, Unresolved)})
        if isinstance(found, Unresolved):
            raise found
        return found

    def edges(self, g: Git, rev: str) -> list[str]:
        """The graph files (texts) of the resolution of ``rev``; none without a Gradle build, after a failed resolution or from a generator without a graph."""
        try:
            self.lockfiles(g, rev)
        except Unresolved:
            return []
        return self.graphs.get(build_key(g, g("rev-parse", f"{rev}^{{commit}}")), [])

    def resolve(self, g: Git, sha: str, key: str) -> dict[str, str] | Unresolved:
        start, found, failure = time.monotonic(), {}, None
        left = self.budget - sum(r["seconds"] for r in self.runs)
        if left <= 0:
            failure = Unresolved(TIME_BUDGET, "the resolution budget of the line is spent")
        else:
            with tempfile.TemporaryDirectory(prefix="sca-gradle-") as tmp:
                tree, lfs = Path(tmp) / "tree", uses_lfs(g, sha)
                tree.mkdir()
                if not lfs:
                    g("worktree", "add", "-q", "--detach", str(tree), sha)
                try:
                    if lfs:
                        lfs_tree(g, sha, tree, start + left, self.git_env)
                    graph = self.generate(tree, start + left - time.monotonic())
                    found = {p.relative_to(tree).as_posix(): p.read_text("utf-8", "replace") for p in sorted(tree.rglob("*.lockfile")) if p.is_file() and not p.is_symlink()}
                    self.graphs[key] = list(graph or ())
                except Unresolved as error:
                    failure = error
                finally:
                    if not lfs:
                        g("worktree", "remove", "--force", str(tree))
        if failure:
            stop = secrets.token_hex(16)  # the tail is output of the build: no workflow command in it (``::error::``, ``::add-mask::``) may act
            print(f"::stop-commands::{stop}\ngradle resolution of {sha[:12]} failed ({failure.reason}):\n{failure}\n::{stop}::", file=sys.stderr)
        self.runs.append({"sha": sha, "seconds": round(time.monotonic() - start, 1), "lockfiles": len(found), "failure": failure.reason if failure else None,
                          "detail": str(failure) if failure else None, "reused": False, "used_for_scans": failure is None})
        return failure or found

    def scan_files(self, g: Git, rev: str) -> dict[str, str]:
        """The generated lockfiles for a Trivy scan of ``rev``: none once any resolution failed (the scan of such a tree is a run with
        ``used_for_scans: false`` in the record). A tree scanned with lockfiles against a Base scanned without them would show every Gradle id as
        new (5.5 rule 2); the other way round only hides some."""
        try:
            if self.failed and has_gradle(g, rev):
                sha = g("rev-parse", f"{rev}^{{commit}}")
                if sha not in self.noted:
                    self.noted.add(sha)
                    self.runs.append({"sha": sha, "seconds": 0.0, "lockfiles": 0, "failure": None, "detail": None, "reused": False, "used_for_scans": False})
                return {}
            return self.lockfiles(g, rev)
        except Unresolved:
            self.failed = True
            return {}


@dataclass
class Tree:
    """The resolved versions of a tree: normalized package -> versions, the ecosystems each package was seen in, the packages with an entry
    without a version (``blank``) and, per ecosystem (``npm``, ``pypi``, ``maven``), why its versions are not known (``failures``: a lockfile that
    does not parse, the Gradle resolution) as an ``unpredicted`` reason."""
    versions: dict[str, set[str]] = field(default_factory=dict)
    blank: set[str] = field(default_factory=set)
    failures: dict[str, str] = field(default_factory=dict)
    seen: dict[str, set[str]] = field(default_factory=dict)
    places: dict[str, dict[str, set[str]]] = field(default_factory=dict)  # package -> version -> the files (lockfiles, requirements) that resolve it
    pins: set[str] = field(default_factory=set)  # packages with a version from an exact pin of a requirements file
    locked: set[str] = field(default_factory=set)  # packages with a version from a lockfile

    def pinned_only(self, pkg: str) -> bool:
        """The version of the package is a pin alone: a missing package at the result then means "not known", not "removed"."""
        return pkg in self.pins and pkg not in self.locked

    def add(self, name: str, version: str | None, eco: str, path: str, *, local: bool = False, pin: bool = False) -> None:
        if version:
            (self.pins if pin else self.locked).add(norm(name))
            self.versions.setdefault(norm(name), set()).add(version)
            self.places.setdefault(norm(name), {}).setdefault(version, set()).add(path)
            self.seen.setdefault(norm(name), set()).add(eco)
        elif not local:
            self.blank.add(norm(name))


def read(g: Git, rev: str, gradle: Gradle | None = None) -> Tree:
    """The versions of ``rev``: its supported lockfiles, the exact ``==`` pins of its ``requirements*.txt`` and ``constraints*.txt`` (Python
    packages without a lock) and the Gradle lockfiles generated for it. A lockfile that does not parse and a failed Gradle resolution set the
    ``failures`` of their ecosystem."""
    tree, files, pins = Tree(), {}, []
    for path in g.lines("ls-tree", "-r", "--name-only", rev):
        if matches(path, LOCKS):
            files[path] = g.show(rev, path)
        elif matches(path, PINS):
            pins.append(path)
    try:
        files |= gradle.lockfiles(g, rev) if gradle else {}
    except Unresolved as error:
        tree.failures["maven"] = error.reason
    for path, text in files.items():
        try:
            lock = parse(path, text)
        except LockError:
            tree.failures["maven" if matches(path, ("*.lockfile",)) else "npm" if matches(path, NPM_LOCKS) else "pypi"] = LOCK_UNPARSABLE
            continue
        for e in lock.entries:
            tree.add(e.name, e.version, ECOSYSTEM[lock.fmt], path, local=e.host.startswith("workspace"))
    for path in pins:
        for line in g.show(rev, path).splitlines():
            if found := PIN.fullmatch(line):
                tree.add(found[1], found[2], "pypi", path, pin=True)
    return tree


@dataclass(frozen=True)
class Closure:
    closed: frozenset[str]
    unpredicted: dict[str, str]  # id -> reason code
    crosscheck: dict[str, str]  # id -> agree, trivy-open, trivy-closed or n/a
    remaining: dict[str, list[dict]] = field(default_factory=dict)  # open id -> the unsafe versions the result still resolves, with their files


def ecosystems(pkg: str, *trees: Tree) -> set[str]:
    """The ecosystems of a package: where the trees saw it; else from its name, as a record carries no ecosystem: ``group:artifact`` is Maven, an
    ``@scope/name`` is npm, any other name is npm or Python."""
    seen = set().union(*(t.seen.get(pkg, set()) for t in trees))
    return seen or ({"maven"} if ":" in pkg else {"npm"} if pkg.startswith("@") else {"npm", "pypi"})


def judge(r: Record, base: Tree, head: Tree) -> bool | str:
    """True: closed; False: open; a reason code: the versions are not known."""
    pkg = norm(r.pkg)
    eco = ecosystems(pkg, base, head)
    if reason := next((t.failures[e] for t in (base, head) for e in sorted(eco) if e in t.failures), None):
        return reason
    if pkg in base.blank or pkg in head.blank:
        return NO_VERSION
    if not base.versions.get(pkg) or (base.pinned_only(pkg) and not head.versions.get(pkg)):
        return NO_LOCK  # no resolved version at Base, or a pin that is gone at the result (relaxed, moved to a file not read): it may still be installed
    try:
        unsafe = lambda versions: [v for v in versions if not safe_for(v, {"fixed": r.fixed})]
        return bool(unsafe(base.versions[pkg])) and not unsafe(head.versions.get(pkg, ()))
    except VersionError:
        return VERSION_UNPARSABLE


def remaining(r: Record, head: Tree) -> list[dict]:
    """Where the result still resolves a version unsafe for ``r``: ``{path, module, version}`` per file and version (``module``: the directory of the
    file, ``.`` for the root: the Gradle module or workspace the lockfile belongs to)."""
    pkg = norm(r.pkg)
    return [{"path": path, "module": posixpath.dirname(path) or ".", "version": version} for version, paths in sorted(head.places.get(pkg, {}).items())
            if not safe_for(version, {"fixed": r.fixed}) for path in sorted(paths)]


def closure(records: Collection[Record], base: Tree, head: Tree, before: Collection[str], after: Collection[str]) -> Closure:
    """The verdict per deps id (a language id with a fixable record found in source): closed when every record of the id is closed, open when one
    is open, else ``unpredicted``. ``before``, ``after``: the Trivy ids of Base and of the result tree (the cross-check)."""
    by_id: dict[str, list[bool | str]] = {}
    for r in records:
        if r.cls == "lang" and r.in_source and r.fixable and r.fixed:
            by_id.setdefault(r.id, []).append(judge(r, base, head))
    closed, unpredicted, crosscheck, open_at = set(), {}, {}, {}
    for vid, verdicts in by_id.items():
        reasons = [v for v in verdicts if isinstance(v, str)]
        if False in verdicts:
            decided = False
            open_at[vid] = [w for r in records if r.id == vid and r.cls == "lang" and r.in_source and r.fixable and r.fixed for w in remaining(r, head)]
        elif reasons:
            unpredicted[vid], decided = reasons[0], None
        else:
            closed.add(vid)
            decided = True
        crosscheck[vid] = "n/a" if decided is None or vid not in before else "agree" if decided == (vid not in after) else "trivy-open" if decided else "trivy-closed"
    return Closure(frozenset(closed), unpredicted, crosscheck, open_at)


def credit(g: Git, records: Collection[Record], closed: Collection[str], base_sha: str, steps: Collection[tuple[str, str]]) -> dict[str, tuple[str, ...]]:
    """The first step (a stack id, its commit; in stack order) after whose commit no lockfile of the tree resolves the package of the closed id to an unsafe
    version (9 rule 1). The lockfiles are read at every commit; Gradle ones are not generated per step, so a Maven package, a package with a failure
    or a pin that is gone at a step has no credit here (the caller falls back)."""
    base, trees = read(g, base_sha), [(stack_id, read(g, sha)) for stack_id, sha in steps]
    out = {}
    for vid in closed:
        recs = [r for r in records if r.id == vid and r.cls == "lang" and r.in_source and r.fixable and r.fixed]
        for stack_id, tree in trees if recs else ():  # no record to judge: no credit by versions
            try:
                if all(_safe_at(r, base, tree) for r in recs):
                    out[vid] = (stack_id,)
                    break
            except (VersionError, LookupError):
                break
    return out


def _safe_at(r: Record, base: Tree, tree: Tree) -> bool:
    """Whether no version ``tree`` resolves for the package of ``r`` is unsafe; LookupError where the versions of the step are not known."""
    pkg = norm(r.pkg)
    eco = ecosystems(pkg, base, tree)
    if "maven" in eco or pkg in tree.blank or any(e in tree.failures for e in eco) or (base.pinned_only(pkg) and not tree.versions.get(pkg)):
        raise LookupError(pkg)
    return all(safe_for(v, {"fixed": r.fixed}) for v in tree.versions.get(pkg, ()))
