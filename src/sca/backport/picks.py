"""The pick loop (5.2): dev commits of the first-parent chain applied to a Base checkout, whole or as their
dependency part, with the holds of ``hygiene``, one retry of conflicts, closes-linking and the ``skip:`` codes."""

from __future__ import annotations

from dataclasses import dataclass, field

from sca.rules import VersionError, norm
from sca.rules.target import safe_for

from . import hygiene
from .change import Change
from .files import is_dep, is_lock, restore_non_dependency
from .findings import Record
from .gitrepo import Git, base_history, patch_id
from .gradle import Poms
from .majors import diff

BRANCH = "sca-backport-work"
LANE = "Backport-lane: deps"
RETRY = ("skip: conflict",)  # lock regeneration failures (``skip: lock``) join it with the lock steps


@dataclass
class Pick:
    sha: str
    subject: str
    files: list[str]
    code: str = ""  # ``picked: full``, ``picked: part``, ``skip: ...``, ``hold: ...`` (section 11, shown as is)
    new_sha: str | None = None
    detail: tuple = ()  # conflict files, or the held changes, or the held files
    locks: list[str] = field(default_factory=list)  # lockfiles that conflicted and kept the Base side: to regenerate
    lock_only: bool = False  # the pick changes lockfiles only
    closes: list[str] = field(default_factory=list)

    @property
    def stack_id(self) -> str:
        return f"{self.sha}:{self.code.split(': ')[1]}"


@dataclass
class Stack:
    base: str
    dev: str
    merge_base: str
    head: str
    picks: list[Pick]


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


def apply(g: Git, pick: Pick, changes: list[Change], records: list[Record]) -> None:
    """Apply ``pick`` on HEAD; fills the code and the result."""
    sha, prev = pick.sha, g("rev-parse", "HEAD")
    full = all(is_dep(f) for f in pick.files)

    def skip(code: str, detail: tuple = ()) -> None:
        g.raw("cherry-pick", "--quit", check=False)
        g("reset", "-q", "--hard", prev)
        pick.code, pick.detail, pick.locks = code, detail, []

    merge = ("-m", "1") if len(g("show", "-s", "--format=%P", sha).split()) > 1 else ()
    done = g.raw("cherry-pick", "-n", *merge, sha, check=False)
    unmerged = g.lines("diff", "--name-only", "--diff-filter=U")
    if done.returncode and not (done.returncode == 1 and unmerged):
        skip("failed")
        raise RuntimeError(f"git cherry-pick {sha}: {done.stderr.decode('utf-8', 'replace')[-500:]}")
    if not full:
        restore_non_dependency(g, prev)
    unmerged = g.lines("diff", "--name-only", "--diff-filter=U")
    lock_only = all(is_lock(f) for f in pick.files if is_dep(f))
    if any(not is_lock(f) for f in unmerged) or (unmerged and lock_only):
        return skip("skip: conflict", tuple(unmerged))
    for path in unmerged:  # a conflict only in lockfiles of a mixed pick: keep the Base side, regenerate later
        if g.lines("ls-tree", "--name-only", prev, "--", path):
            g("checkout", "--ours", "--", path)
            g("add", "--", path)
        else:
            g("rm", "-q", "-f", "--", path)
    if g.raw("diff", "--cached", "--quiet", prev, check=False).returncode == 0:
        return skip("skip: empty")
    changed = g.lines("diff", "--cached", "--name-only", "--no-renames", prev)
    original = g("show", "-s", "--format=%an <%ae>", sha)
    body = g("show", "-s", "--format=%B", sha) if full else pick.subject
    trailer = f"(cherry picked from commit {sha})" if full else f"(dependency part of commit {sha})"
    g("commit", "-q", "--allow-empty-message", "--author", original, "-m", f"{body}\n\n{trailer}\n{LANE}\nCo-authored-by: {original}")
    pick.code, pick.new_sha, pick.locks = f"picked: {'full' if full else 'part'}", g("rev-parse", "HEAD"), unmerged
    pick.lock_only = all(is_lock(f) for f in changed)
    pick.closes = closes(changes, records)


def run(g: Git, base: str, dev: str, poms: Poms, records: list[Record] = (), branch: str = BRANCH) -> Stack:
    """The stack of Dev's dependency commits on Base, oldest first, in the checkout ``g`` (left on ``branch``)."""
    base_sha, dev_sha = g("rev-parse", f"{base}^{{commit}}"), g("rev-parse", f"{dev}^{{commit}}")
    merge_base = g("merge-base", base_sha, dev_sha)
    g("checkout", "-q", "-B", branch, base_sha)
    g("reset", "-q", "--hard")
    present_ids, named = base_history(g, merge_base, base_sha)
    picks, diffs = [], {}

    def attempt(pick: Pick) -> None:
        if pick.sha in named or patch_id(g, f"{pick.sha}^1", pick.sha) in present_ids:
            pick.code = "skip: already-present"
        elif hold := hygiene.judge(g, pick.sha, pick.files, diffs[pick.sha]):
            pick.code, pick.detail = f"hold: {hold.code}", hold.detail
        else:
            apply(g, pick, diffs[pick.sha].changes, list(records))

    for sha in g.lines("rev-list", "--first-parent", "--reverse", f"{merge_base}..{dev_sha}"):
        if not g("show", "-s", "--format=%P", sha):
            continue
        files = g.lines("diff", "--name-only", "--no-renames", f"{sha}^1", sha)
        if not any(is_dep(f) for f in files):
            continue
        pick = Pick(sha, g("show", "-s", "--format=%s", sha), files)
        diffs[sha] = diff(g, sha, [f for f in files if is_dep(f)], poms)
        attempt(pick)
        picks.append(pick)
    for pick in picks:  # one more pass on top of the result
        if pick.code in RETRY:
            attempt(pick)
    order = g.lines("rev-list", "--reverse", f"{base_sha}..HEAD")  # the picks are listed in the order of their commits (the trailers)
    slots = [i for i, p in enumerate(picks) if p.new_sha]
    for slot, pick in zip(slots, sorted((picks[i] for i in slots), key=lambda p: order.index(p.new_sha))):
        picks[slot] = pick
    return Stack(base_sha, dev_sha, merge_base, g("rev-parse", "HEAD"), picks)
