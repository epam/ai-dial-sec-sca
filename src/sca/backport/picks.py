"""The pick loop (5.2): the closing dev commits of the first-parent chain applied to a Base checkout, whole or as their dependency part, with the
holds of ``hygiene``, the prerequisite retry, closes-linking and the ``skip:`` codes; with a ``Locks`` the regeneration of conflicted lockfiles
(5.4 rule 2) and the solver check with its revert loop (rule 3)."""

from __future__ import annotations

import posixpath
import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field

from sca.rules import VersionError, norm
from sca.rules.target import safe_for

from . import hygiene
from .graph import ancestors
from .change import Change
from .files import ecosystem, is_dep, is_lock, matches, restore_non_dependency, unsupported_lines
from .findings import Record
from .gitrepo import Git, base_history, patch_id
from .gradle import Poms
from .locks.parse import NPM, LockError, parse
from .locks.solver import Locks, npm_major, python_source
from .majors import diff

BRANCH = "sca-backport-work"
LANE = "Backport-lane: deps"
RETRY = ("skip: conflict", "skip: lock")  # the codes of a closing pick that get the prerequisite retry (5.2 rule 6)
NOT_APPLIED = (*RETRY, "revert: solver")  # the codes whose closed ids are ``not-applied`` (11)


@dataclass
class Pick:
    """A dev commit on the stack. Lock-only picks have empty ``closes`` and ``not_applied``: ids are linked from manifest changes only (tracked gap)."""

    sha: str
    subject: str
    files: list[str]
    code: str = ""  # ``picked: full``, ``picked: part``, ``picked: prerequisite``, ``skip: ...``, ``hold: ...`` (section 11, shown as is)
    how: str = ""  # ``full`` or ``part``: how a landed pick was applied (the trailer, the stack id)
    new_sha: str | None = None
    detail: tuple = ()  # conflict files, or the held changes, or the held files
    locks: list[str] = field(default_factory=list)  # lockfiles that conflicted and kept the Base side: to regenerate
    lock_only: bool = False  # the pick changes lockfiles only
    closes: list[str] = field(default_factory=list)
    not_applied: list[str] = field(default_factory=list)  # the ids the pick would close, when it ended in a code of NOT_APPLIED
    held_ids: list[str] = field(default_factory=list)  # the ids the pick would close, when it was held (``hold: ...``)
    until: str = ""  # ``hold: min-age``: the day it is old enough
    closing: list[str] = field(default_factory=list)  # the ids the commit closes by version math (5.2 rule 5) or may close by a dependency path; empty: a non-closing candidate
    via_path: list[str] = field(default_factory=list)  # the ids of ``closing`` that only a dependency path of Base links to the commit: credited when the closure confirms them
    retry_trials: int = 0  # the stacks the prerequisite retry built for this closing pick (prune trials and the final one)

    @property
    def closes_by(self) -> str | None:
        """``direct`` when a package of a fixable id changes to a safe version, else ``path`` (a parent of the package changes); ``None``: not a closing pick."""
        return None if not self.closing else "direct" if self.direct else "path"

    @property
    def direct(self) -> list[str]:
        """The ids of ``closing`` that the commit's own packages close by version math: what a held or failed pick leaves as leftovers."""
        return [i for i in self.closing if i not in self.via_path]

    @property
    def stack_id(self) -> str:
        return f"{self.sha}:{self.how}"


@dataclass
class Stack:
    base: str
    dev: str
    merge_base: str
    head: str
    picks: list[Pick]
    line_codes: list[str] = field(default_factory=list)  # ``line: unsupported-lock``, once per ecosystem: ``line: unsupported-lock (npm)``
    lockfiles: list[dict] = field(default_factory=list)  # per changed supported lockfile: path, format, version, entries, entries_without_integrity
    unsolved: dict[str, str] = field(default_factory=dict)  # lockfile -> reason where the solver check fails with no lock-only pick left: the lane is not delivered: ``skip: lock`` (5.4)


def closes(changes: list[Change], records: list[Record]) -> list[str]:
    """The fixable ids of language packages whose package a pick changes to a version the engine rules consider fixed."""
    new = {norm(c.pkg): c.new for c in changes}
    ids = set()
    for record in records:
        if record.cls != "lang" or not record.fixable or not record.fixed or record.pkg not in new:
            continue
        for version in new[record.pkg]:
            try:
                if safe_for(version, {"fixed": record.fixed}):
                    ids.add(record.id)
            except VersionError:
                pass
    return sorted(ids)


def would_close(g: Git, sha: str, changes: list[Change], records: list[Record], poms: Poms, above: Mapping[str, set[str]] | None = None) -> tuple[list[str], list[str]]:
    """The ids a commit would close: by its manifest changes, and by the lock entries it introduces (a lock-only pick of a transitive package);
    and, with ``above`` (package -> the packages above it on the dependency paths of Base), the ids whose package a package the commit changes
    depends on, however far (``via_path``: the closure of section 8 decides whether they close). Returns the first, then the second set minus the first."""
    ids, names = set(closes(changes, records)), {norm(c.pkg) for c in changes}
    for name, version in hygiene.commit_packages(g, sha, poms, any_host=True):
        names.add(name)
        for record in records:
            try:
                if record.cls == "lang" and record.fixable and record.fixed and record.pkg == name and safe_for(version, {"fixed": record.fixed}):
                    ids.add(record.id)
            except VersionError:
                pass
    via = {r.id for r in records if above and r.cls == "lang" and r.fixable and r.fixed and names & above.get(r.pkg, set())} - ids
    return sorted(ids), sorted(via)


def apply(g: Git, pick: Pick, changes: list[Change], records: list[Record], live=is_dep, regen=None) -> None:
    """Apply ``pick`` on HEAD; fills the code and the result. ``live`` names the dependency files of the ecosystems whose lane runs;
    ``regen(path)`` regenerates a lockfile that kept the Base side and returns the failure, or None."""
    sha, prev = pick.sha, g("rev-parse", "HEAD")
    full = all(live(f) for f in pick.files)

    def skip(code: str, detail: tuple = ()) -> None:
        g.raw("cherry-pick", "--quit", check=False)
        g("reset", "-q", "--hard", prev)
        pick.code, pick.detail, pick.locks, pick.new_sha = code, detail, [], None

    merge = ("-m", "1") if len(g("show", "-s", "--format=%P", sha).split()) > 1 else ()
    done = g.raw("cherry-pick", "-n", *merge, sha, check=False)
    unmerged = g.lines("diff", "--name-only", "--diff-filter=U")
    if done.returncode and not (done.returncode == 1 and unmerged):
        skip("failed")
        raise RuntimeError(f"git cherry-pick {sha}: {done.stderr.decode('utf-8', 'replace')[-500:]}")
    if not full:
        restore_non_dependency(g, prev, live)
    unmerged = g.lines("diff", "--name-only", "--diff-filter=U")
    lock_only = all(is_lock(f) for f in pick.files if live(f))
    # a lock-only pick whose lockfile conflicts would keep the Base side and be empty: it is a conflict, deliberately
    if any(not is_lock(f) for f in unmerged) or (unmerged and lock_only):
        return skip("skip: conflict", tuple(unmerged))
    for path in unmerged:  # a conflict only in lockfiles of a mixed pick: keep the Base side, regenerate later
        if g.lines("ls-tree", "--name-only", prev, "--", path):
            g("checkout", "--ours", "--", path)
            g("add", "--", path)
        else:
            g("rm", "-q", "-f", "--", path)
    marked = [p for p in unmerged if (g.path / p).exists()]
    if regen and marked:
        for path in marked:
            if why := regen(path):
                return skip("skip: lock", (path, why))
        g("add", "--", *marked)
    if g.raw("diff", "--cached", "--quiet", prev, check=False).returncode == 0:
        return skip("skip: empty")
    changed = g.lines("diff", "--cached", "--name-only", "--no-renames", prev)
    g("commit", "-q", "--allow-empty-message", "--author", g("show", "-s", "--format=%an <%ae>", sha), "-m", message(g, sha, full))
    pick.code, pick.how, pick.new_sha, pick.locks = f"picked: {'full' if full else 'part'}", "full" if full else "part", g("rev-parse", "HEAD"), unmerged
    pick.lock_only = all(is_lock(f) for f in changed)
    pick.closes = closes(changes, records)


def message(g: Git, sha: str, full: bool) -> str:
    """The message of a pick of ``sha``: its message (``full``) or subject (``part``), then the trailer paragraph with its author
    (``publish`` checks the published one against it)."""
    body, original = g("show", "-s", f"--format=%{'B' if full else 's'}", sha), g("show", "-s", "--format=%an <%ae>", sha)
    trailer = f"(cherry picked from commit {sha})" if full else f"(dependency part of commit {sha})"
    return f"{body}\n\n{trailer}\n{LANE}\nCo-authored-by: {original}"


SUPPORTED = ("package-lock.json", "npm-shrinkwrap.json", "poetry.lock", "uv.lock")
MANIFESTS = ("package.json", "pyproject.toml")
ROUNDS, SECONDS = 10, 3600.0  # the budget of the revert loop


def lockfiles(g: Git, base: str, rev: str = "HEAD", python: str | None = None) -> tuple[list[dict], list[str], dict[str, str]]:
    """The lockfiles the solver check covers: those changed in ``base..HEAD`` and those whose directory's manifest changed. Returns
    the info of the parsed changed ones (path, format, version, entries, entries_without_integrity), the covered paths and, per
    covered lockfile that does not parse, the reason."""
    names = set(g.lines("diff", "--name-only", "--no-renames", base, rev))
    dirs = {posixpath.dirname(n) for n in names if posixpath.basename(n) in MANIFESTS}
    info, bad, paths = [], {}, []
    for path in g.lines("ls-tree", "-r", "--name-only", rev):
        if matches(path, SUPPORTED) and (path in names or posixpath.dirname(path) in dirs):
            paths.append(path)
            try:
                lock = parse(path, g.show(rev, path))
            except LockError as error:
                bad[path] = str(error)
                continue
            if path in names:
                info.append({"path": path, "format": lock.fmt, "version": lock.version, "entries": len(lock.entries),
                             "entries_without_integrity": lock.entries_without_integrity,
                             **({"npm_major_source": npm_major(lambda p: g.show(base, p), path)[1]} if lock.fmt == NPM else {}),
                             **({"python_source": source} if lock.fmt != NPM and (source := python_source(lambda p: g.show(base, p), path, python)) else {})})
    return info, paths, bad


def run(g: Git, base: str, dev: str, poms: Poms, records: list[Record] = (), branch: str = BRANCH, locks: Locks | None = None,
        allowed: tuple[str, ...] | None = None, rounds: int = ROUNDS, seconds: float = SECONDS, age: hygiene.Age | None = None,
        held: Mapping[str, tuple] | None = None, parents: Mapping[str, set[str]] | None = None, drop: Collection[str] = ()) -> Stack:
    """The stack of Dev's closing dependency commits and their prerequisites on Base, oldest first, in the checkout ``g`` (left on ``branch``). ``locks`` turns on
    lock regeneration and the solver check (at most ``rounds`` reverts and ``seconds`` in all, then the PR is stopped with
    ``solver-budget``: the lane is then not delivered), ``allowed`` (``allowed_registries``) the lockfile entries of ``hold: new-source``, ``age`` the ``hold: min-age``
    check, ``held`` the commits ``hold: new-id`` keeps out (key = dev sha, ``*`` = all), ``parents`` the dependency paths of Base (``graph.parents``: a commit
    that changes a package on a path to a vulnerable one is a closing candidate), ``drop`` the dev shas whose path-only closure the closure of section 8 did not confirm
    (they are candidates by their own packages only). A covered lockfile that
    does not parse is never dropped: it is reverted with its pick, or the lane is not delivered."""
    base_sha, dev_sha = g("rev-parse", f"{base}^{{commit}}"), g("rev-parse", f"{dev}^{{commit}}")
    merge_base = g("merge-base", base_sha, dev_sha)
    dead = unsupported_lines((p, g.show(base_sha, p)) for p in g.lines("ls-tree", "-r", "--name-only", base_sha) if is_lock(p))
    live = lambda f: is_dep(f) and ecosystem(f) not in dead  # noqa: E731
    above = {r.pkg: ancestors(parents, r.pkg) for r in records} if parents else None
    sources = None if allowed is None else (base_sha, dev_sha, tuple(allowed))
    show = lambda path: g.show(base_sha, path)  # noqa: E731
    regen = (lambda path: locks.regenerate(g.path, path, show)) if locks else None
    reverted: dict[str, list[str]] = {}  # lock-only picks the solver check took out, with the ids they would close
    reasons: dict[str, str] = {}  # the same picks -> the solver's message

    def build() -> Stack:
        g("checkout", "-q", "-B", branch, base_sha)
        g("reset", "-q", "--hard")
        present_ids, named = base_history(g, merge_base, base_sha)
        picks, diffs = [], {}

        def clear(pick: Pick) -> bool:
            """The checks every pick passes before it is applied, a prerequisite included: not reverted by the solver check, not in Base, no hold of 5.3 to 5.5."""
            if pick.sha in reverted:
                pick.code, pick.not_applied, pick.detail = "revert: solver", reverted[pick.sha], (reasons[pick.sha],)
            elif pick.sha in named or patch_id(g, f"{pick.sha}^1", pick.sha) in present_ids:
                pick.code = "skip: already-present"
            elif held and (pick.sha in held or "*" in held):
                pick.code, pick.detail = "hold: new-id", held.get(pick.sha) or held["*"]
                pick.held_ids = pick.direct
            elif hold := hygiene.judge(g, pick.sha, [f for f in pick.files if live(f) or not is_dep(f)], diffs[pick.sha], sources, age):
                pick.code, pick.detail, pick.until = f"hold: {hold.code}", hold.detail, hold.until
                pick.held_ids = pick.direct
            else:
                return True
            return False

        def prerequisites(pick: Pick) -> list[Pick]:
            """The non-closing candidates before ``pick`` on Dev that touch one of its dependency files (5.2 rule 6), oldest first: not picked,
            held or reverted, not in Base; one that failed an earlier retry (``skip: conflict``, ``skip: empty``) is a candidate again."""
            mine = {f for f in pick.files if live(f)}
            return [q for q in picks if not q.closing and q.code.startswith("skip:") and q.code != "skip: already-present" and mine & {f for f in q.files if live(f)}]

        def undo(q: Pick) -> None:
            q.code, q.detail, q.new_sha, q.locks, q.how, q.until, q.held_ids, q.not_applied = "skip: no-closure", (), None, [], "", "", [], []

        def attempt(pick: Pick) -> None:
            """A closing pick: applied, and when it conflicts or its lock fails, once more after prerequisites (5.2 rule 6). The candidates are the
            earlier non-closing commits on its dependency files, oldest first; one under a hold or that does not apply keeps its own outcome and is
            left out. When the pick then applies, the set is pruned to a minimal one with git alone (no solver, no lock regeneration): newest
            first, a prerequisite goes when the pick still applies without it. The kept set is applied once more with the lock regeneration."""
            if not clear(pick):
                return
            mark = g("rev-parse", "HEAD")
            apply(g, pick, diffs[pick.sha].changes, list(records), live, regen)
            if pick.code in RETRY and pick.direct and (before := prerequisites(pick)):  # a path-only pick gets no retry
                first = (pick.code, pick.detail)

                def stack(pre: list[Pick], lock) -> bool:
                    pick.retry_trials += 1  # no cap: at most one trial per prerequisite plus the final one, each applying the set, so quadratic in the candidates
                    g("reset", "-q", "--hard", mark)
                    for q in pre:
                        apply(g, q, diffs[q.sha].changes, list(records), live, lock)
                        if not q.new_sha:
                            return False
                    apply(g, pick, diffs[pick.sha].changes, list(records), live, lock)
                    return bool(pick.new_sha)

                pre = []
                for q in before:
                    if not clear(q):
                        continue
                    apply(g, q, diffs[q.sha].changes, list(records), live)
                    if q.new_sha:  # a prerequisite that is empty (5.2 rule 4) or does not apply keeps its code and the retry goes on
                        pre.append(q)
                apply(g, pick, diffs[pick.sha].changes, list(records), live)  # on the tree the prerequisites left
                ready = bool(pick.new_sha)
                for q in reversed(pre) if ready else ():
                    if len(pre) > 1 and stack(rest := [x for x in pre if x is not q], None):
                        pre = rest
                        undo(q)
                if ready:  # a failed trial leaves the tree of the trial: the kept set is always built once more, with the lock regeneration
                    ready = stack(pre, regen)
                if ready:
                    for q in pre:
                        q.code, q.detail = "picked: prerequisite", (f"prerequisite of {pick.sha}",)
                else:  # the stack is restored; the closing pick keeps its code, a prerequisite its own hold, revert or failure, the others are non-closing again
                    g("reset", "-q", "--hard", mark)
                    for q in pre:
                        undo(q)
                    pick.code, pick.detail, pick.new_sha, pick.locks, pick.how = *first, None, [], ""
            if pick.code in NOT_APPLIED:
                pick.not_applied = pick.direct

        cands, predicted = [], set()  # predicted: the ids a direct candidate closes
        for sha in g.lines("rev-list", "--first-parent", "--reverse", f"{merge_base}..{dev_sha}"):
            if not g("show", "-s", "--format=%P", sha):
                continue
            files = g.lines("diff", "--name-only", "--no-renames", f"{sha}^1", sha)
            if not any(live(f) for f in files):
                continue
            pick = Pick(sha, g("show", "-s", "--format=%s", sha), files)
            diffs[sha] = diff(g, sha, [f for f in files if live(f)], poms, base_sha)
            direct, pick.via_path = would_close(g, sha, diffs[sha].changes, list(records), poms, None if sha in drop else above)
            pick.closing = direct
            predicted |= set(direct)
            cands.append((pick, direct, pick.via_path))
        claimed: set[str] = set()  # the path ids a path pick that landed holds
        for pick, direct, via in cands:  # a path claim: only an id no direct pick predicts and no earlier path pick that landed holds
            pick.via_path = [i for i in via if i not in predicted and i not in claimed]
            pick.closing = sorted({*direct, *pick.via_path})
            sha = pick.sha
            if pick.closing:
                attempt(pick)
                if pick.new_sha:
                    claimed |= set(pick.via_path)
            elif sha in named or patch_id(g, f"{sha}^1", sha) in present_ids:
                pick.code = "skip: already-present"
            else:
                pick.code = "skip: no-closure"
            picks.append(pick)
        order = g.lines("rev-list", "--reverse", f"{base_sha}..HEAD")  # the picks are listed in the order of their commits (the trailers)
        slots = [i for i, p in enumerate(picks) if p.new_sha]
        for slot, pick in zip(slots, sorted((picks[i] for i in slots), key=lambda p: order.index(p.new_sha))):
            picks[slot] = pick
        return Stack(base_sha, dev_sha, merge_base, g("rev-parse", "HEAD"), picks, [f"line: unsupported-lock ({name})" for name in dead])

    started = time.monotonic()
    for _ in range(rounds + 1):
        stack = build()
        stack.lockfiles, covered, failing = lockfiles(g, base_sha, python=locks.python if locks else None) if any(p.new_sha for p in stack.picks) else ([], [], {})
        if not locks:
            stack.unsolved = failing
            return stack
        for path in covered:
            if path not in failing and (why := locks.check(g.path, path, show)):
                failing[path] = why
        if not failing:
            return stack
        newest = next((p for p in reversed(stack.picks) if p.lock_only and p.new_sha and failing.keys() & set(p.files)), None)
        if newest is None:
            stack.unsolved = failing
            return stack
        if time.monotonic() - started > seconds:
            break
        reverted[newest.sha], reasons[newest.sha] = newest.closes, "; ".join(f"{f}: {failing[f]}" for f in newest.files if f in failing)
    stack.unsolved = {path: f"solver-budget: {why}" for path, why in failing.items()}
    return stack
