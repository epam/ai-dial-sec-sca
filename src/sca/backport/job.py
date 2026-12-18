"""``sca backport run`` (4): evaluate the two lanes of the line, clone once, then per lane (deps, then image, each on its own tree from Base) the lane,
the verification and the prediction, the accounting, the reconcile with its branch and PR, and the output in a directory of
the lane: ``backport.json``, ``pr-body.md`` and ``stack.bundle`` (RK6). Nothing is written to GitHub: ``publish`` does that, and not at all when
the result is a dry run. A failure of one lane leaves the other written (N.2)."""

from __future__ import annotations

import json
import posixpath
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from sca.rules import norm

from . import account, bumps, evaluate, graph, hygiene, image, ownscan, picks, predict, reconcile, render, resolve, result, state
from .ghapi import GitHub, GitHubError
from .gitrepo import Git
from .gradle import Poms
from .locks.solver import Locks
from .policy import LANES
from .registry import RegistryError

FAILURES = (GitHubError, RegistryError, ownscan.ScanError, OSError, RuntimeError, ValueError, subprocess.SubprocessError)
BUNDLE, DOC, BODY = "stack.bundle", "backport.json", "pr-body.md"


@dataclass
class Job:
    gh: GitHub
    repo: str
    line: str
    run: evaluate.Run
    clone: Callable[[Path], Git]  # destination directory -> the clone
    registry: Any
    runner: ownscan.Runner  # tree -> the Trivy JSON of the manifest scan
    scan_image: Callable[[str, str | None], image.Scanned]
    output: Path
    locks: Locks | None = None
    min_age_days: int = 3
    trivy_version: str = ownscan.PINNED
    dry_run: bool = False
    gradle: resolve.Generator | None = None  # the Gradle lockfile generator of RD16 (None: no Gradle resolution, as in the unit tests)
    git_env: Mapping[str, str] = field(default_factory=dict, repr=False)  # the token header for ``git lfs`` of a Gradle resolution (``gitrepo.auth``)


@dataclass
class Tools:
    """What the lanes of one run share: the evaluation inputs, the scanner, the Gradle resolution and the clone (made once)."""
    j: Job
    run: evaluate.Run
    scanner: ownscan.Scanner
    gradle: resolve.Gradle | None
    tmp: Path
    no_deps: bool = False  # own scan of a Gradle line whose resolution failed: the deps lane delivers nothing (3)
    g: Git | None = None

    def tree(self) -> Git:
        if self.g is None:
            self.g = self.j.clone(self.tmp / "repo")
        return self.g


def execute(j: Job) -> list[dict]:
    """Runs the line and writes the artifact contents into ``j.output/<lane>/``; returns the ``backport.json`` of each lane (deps, image)."""
    j.output = j.output.resolve()  # git runs elsewhere (cwd of the clone): the bundle needs an absolute path
    for lane in LANES:
        (j.output / lane).mkdir(parents=True, exist_ok=True)
        for name in (BUNDLE, BODY):
            (j.output / lane / name).unlink(missing_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="sca-backport-") as tmp:
            docs = plan(j, Path(tmp))
    except FAILURES as error:  # a shared step (clone, evaluation) failed: both lanes
        docs = {lane: (skeleton(j, lane, None, codes=["failed"], note=str(error)[:300]), None) for lane in LANES}
    for lane, (doc, text) in docs.items():
        (j.output / lane / DOC).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        if text:
            (j.output / lane / BODY).write_text(text, encoding="utf-8")
    return [docs[lane][0] for lane in LANES]


def empty_lane(lane: str) -> dict:
    return {"picks": [], "bumps": [], "closed": []} if lane == "deps" else {"commits": [], "expected": []}


def skeleton(j: Job, lane: str, ev: evaluate.Result | None, *, codes=(), note: str = "", **over: Any) -> dict:
    """The document of a lane that did not build (the evaluation ended it, or it failed)."""
    zero = "0" * 64
    base = {"lane": lane, "repo": j.repo, "line": j.line, "dev_branch": j.run.dev_branch, "base": (ev and ev.base_sha) or "", "dev": j.run.dev_sha,
            "triggers": ev.triggers if ev else [], "priority": (ev and ev.priority) or "routine",
            "need": {"hash": zero, "fixable_ids": []} | ((ev and ev.need) or {}), "source": (ev and ev.findings_source) or "artifact", "stack": [], "lane_doc": empty_lane(lane),
            "acct_leftovers": [], "ci": ev.ci if ev else None, "codes": list(ev.codes if ev else []) + list(codes),
            "branch": {"name": state.BRANCH.format(lane=lane, line=j.line), "action": "noop", "prev_sha": None, "head_sha": None},
            "pr": {"number": None, "url": None, "action": "none", "label": None, "sibling": None}, "skipped": [], "dry_run": j.dry_run or j.run.policy.dry_run, "writes": []}
    if lane == "deps":
        base["deps"] = {"held": [], "lockfiles": [], "prediction": {"scanner": "unavailable: lane not run", "before_ids": [], "after_ids": []}, "closure": [],
                        "resolution": over.pop("resolution", [])}
    base |= over
    if base["dry_run"]:
        base["codes"].append("dry-run")
    doc = result.document(**base)
    if note:
        doc["error"] = note
    return doc


def plan(j: Job, tmp: Path) -> dict[str, tuple[dict, str | None]]:
    run, line = j.run, j.line
    evs = evaluate.evaluate_one(run, line)
    gradle = resolve.Gradle(j.gradle, git_env=j.git_env) if j.gradle else None
    t = Tools(j, run, ownscan.Scanner(j.runner, gradle.scan_files if gradle else None), gradle, tmp)
    if scan := next((e for e in evs if e.effect == evaluate.OWN_SCAN), None):
        t.run = run = replace(run, own={line: ownscan.line_findings(t.scanner.scan(t.tree(), scan.base_sha), f"release-{line}")})
        evs = evaluate.evaluate_one(run, line)
    t.no_deps = bool(gradle and gradle.failed and evs[0].findings_source == "own-scan")
    if t.no_deps:
        # 3: the own scan of a Gradle line without its resolution knows no ids: a deps PR then is not security-driven (RD6). The deps lane delivers
        # nothing (no ids, no deps candidates; an open PR stays and is ``pr: stale``); the image lane acts as usual (its digest trigger needs no ids)
        t.run = run = replace(run, own={line: ownscan.line_findings([], f"release-{line}")})
        evs = evaluate.evaluate_one(run, line)
        evs[0].codes.append("findings: gradle-unresolved")
    out = {}
    for ev in evs:
        try:
            out[ev.lane] = lane_plan(t, ev)
        except FAILURES as error:  # one lane failed: the other is written (N.2)
            out[ev.lane] = (skeleton(j, ev.lane, ev, codes=["failed"], note=str(error)[:300]), None)
    return out


def lane_plan(t: Tools, ev: evaluate.Result) -> tuple[dict, str | None]:
    j, run, lane = t.j, t.run, ev.lane
    if ev.error:
        return skeleton(j, lane, ev, note=ev.error), None
    if ev.effect == evaluate.REFRESH_BODY:  # ``line: held``: nothing is pushed, the body and the marker carry the code
        pr = state.newest_pr(j.gh, j.repo, j.line, lane)
        if pr.marker is None:  # a held PR whose marker is missing or invalid: its body is left as it is
            return skeleton(j, lane, ev, codes=["pr: marker-lost"]), None
        return frozen(t, ev, run.findings.line(j.line) or run.own.get(j.line), pr, pr, pr.marker, "held", priority=None, source=found_source(ev, run))
    if ev.effect != evaluate.RUN:
        pr = state.newest_pr(j.gh, j.repo, j.line, lane) if ev.effect == evaluate.CLOSE_PR else None
        if pr and pr.state == "open":  # the only close the backport does (10.3)
            info = {"number": pr.number, "url": pr.url or None, "action": "closed", "label": None, "sibling": None}
            note = {"op": "close-pr", "number": pr.number, "comment": f"closed by the security backport: {ev.code}"}
            return skeleton(j, lane, ev, pr=info, writes=[note]), None
        return skeleton(j, lane, ev, **({"resolution": t.gradle.runs} if lane == "deps" and t.gradle else {})), None
    return build(t, ev)


def label(priority: str) -> str:
    return f"sca-backport:{priority}"


def sibling(t: Tools, lane: str) -> int | None:
    """The number of the other lane's open PR of the line (10.3)."""
    pr = state.newest_pr(t.j.gh, t.j.repo, t.j.line, next(x for x in LANES if x != lane))
    return pr.number if pr and pr.state == "open" else None


def build(t: Tools, ev: evaluate.Result) -> tuple[dict, str | None]:
    j, run, lane = t.j, t.run, ev.lane
    gh, repo, line, policy = j.gh, j.repo, j.line, run.policy
    found = run.findings.line(line) or run.own[line]
    base_sha, dev_sha, name = ev.base_sha, run.dev_sha, state.BRANCH.format(lane=lane, line=line)
    pr = state.newest_pr(gh, repo, line, lane)
    open_pr = pr if pr and pr.state == "open" else None
    marker = open_pr.marker if open_pr else None
    try:
        tip = gh.get(f"repos/{repo}/git/ref/heads/{name}")["object"]["sha"]
    except GitHubError as error:
        if error.status != 404:
            raise
        tip = None
    commits = state.branch_commits(gh, repo, base_sha, name) if tip else []
    human = "line: human-commit" in ev.codes or (pr is None and any(not state.is_own(c, run.app_slug) for c in commits))
    priority, source = ev.priority or "routine", found_source(ev, run)
    if human:
        return frozen(t, ev, found, pr, open_pr, marker, "blocked", priority=priority, source=source, commits=commits)
    g, records = t.tree(), list(found.records)
    g("checkout", "-q", "-B", picks.BRANCH, base_sha)
    g("reset", "-q", "--hard")

    def judge(built):
        """The closure of the built stack by resolved versions (RD16); the Trivy diff of Base and the result is its cross-check."""
        head = g("rev-parse", "HEAD")
        if not built.stack or built.failed:
            return resolve.Closure(frozenset(), {}, {}), {"scanner": "unavailable: nothing delivered", "before_ids": [], "after_ids": []}
        after = {f.id for f in t.scanner.scan(g, head)}
        before = resolve.read(g, base_sha, t.gradle)
        clo = resolve.closure(records, before, resolve.read(g, head, None if before.failures.get("maven") else t.gradle), built.base_ids, after)  # a failed Base resolution needs no second one
        fixable = found.fixable_for("deps")
        return clo, {"scanner": f"trivy {j.trivy_version}", "before_ids": [i for i in fixable if i in built.base_ids], "after_ids": sorted(after & set(fixable))}

    def deps(drop):
        built = build_deps(t, ev, g, records, drop)
        if built.stack and built.stack.unsolved:  # the solver check failed with no lock-only pick left to revert (5.4): nothing is delivered, an open PR is left as is
            built = unapplied(built)  # the lane is ``skip: lock`` and its ids ``not-applied``
        return (built, *judge(built))

    if lane == "deps":
        built, clo, pred = deps(frozenset())
        if gone := unconfirmed(built, clo):
            g("checkout", "-q", "-B", picks.BRANCH, base_sha)  # 5.2 rule 5: a pick linked by a path only that the closure does not confirm is not delivered; the stack is built once more
            g("reset", "-q", "--hard")
            built, clo, pred = deps(frozenset(gone))
        while gone := unconfirmed(built, clo):  # no second rebuild: the commits that remain are replayed without them
            remove_picks(g, built, base_sha, gone, t.j.locks)
            clo, pred = judge(built)
        for p in built.stack.picks if built.stack else ():
            p.closes = sorted({*p.closes, *(claim(built, p) & clo.closed if p.new_sha else ())})  # the path ids the closure confirmed
    else:
        built, clo, pred = build_image(t, ev, g, records, found, base_sha), resolve.Closure(frozenset(), {}, {}), {"scanner": "unavailable: nothing delivered", "before_ids": [], "after_ids": []}
    if lane == "deps" and built.stack and not built.failed:  # the lockfiles the picks change (measured at the last pick) and those only a bump changes, with the source of their npm major
        last = next((p.new_sha for p in reversed(built.stack.picks) if p.new_sha), None)
        python = t.j.locks.python if t.j.locks else None
        own = picks.lockfiles(g, base_sha, last, python)[0] if last else []
        built.stack.lockfiles = own + [x for x in picks.lockfiles(g, base_sha, python=python)[0] if x["path"] not in {y["path"] for y in own}]
    head = g("rev-parse", "HEAD")
    steps = {p.new_sha: p.stack_id for p in (built.stack.picks if built.stack else ()) if p.new_sha} | {b.new_sha: b.stack_id for b in built.bumps.bumps if b.new_sha}
    credited = resolve.credit(g, records, clo.closed, base_sha, [(steps[c], c) for c in g.lines("rev-list", "--reverse", f"{base_sha}..HEAD") if c in steps]) if clo.closed else None
    acct = account.account(lane, records, clo.closed, built.stack.picks if built.stack else (), built.bumps, built.expected, built.reasons,
                           details=built.details, unpredicted=clo.unpredicted, remaining=clo.remaining, credited=credited)
    messages = g.raw("log", "--reverse", "--format=%B%x00", f"{base_sha}..HEAD").stdout.decode("utf-8", "replace").split("\0")
    stack_ids = [] if built.failed else reconcile.stack_of(messages)
    verdict = reconcile.decide(stack_ids, pr, tip, commits, base_sha, run.app_slug)
    if stack_ids:
        g.raw("bundle", "create", str(j.output / lane / BUNDLE), f"{base_sha}..{picks.BRANCH}")
    codes = [*ev.codes, *(built.stack.line_codes if built.stack else ()), *(["skip: lock"] if built.failed else ()), *(verdict.code and [verdict.code] or ()),
             *(p.code for p in (built.stack.picks if built.stack else ())), *(b.code for b in built.bumps.bumps if b.code), *acct.leftovers.values()]
    labelled = label(priority)
    updated = pr and verdict.pr == "updated"
    info = {"number": pr.number if updated else None, "url": (pr.url or None) if updated else None, "action": verdict.pr,
            "label": labelled if verdict.pr in ("created", "updated") else None, "sibling": sibling(t, lane)}
    wrote = verdict.branch in ("created", "updated", "rebuilt")
    branch = {"name": name, "action": verdict.branch, "prev_sha": tip, "head_sha": head if wrote else tip}
    writes = ([{"op": "create-branch" if verdict.branch == "created" else "update-branch", "name": name, "mode": verdict.branch, "prev_sha": tip, "commits": len(messages) - 1}] if wrote else []) + \
        ([{"op": "create-pr", "base": f"release-{line}", "head": name, "draft": True, "labels": [labelled]}] if verdict.pr == "created" else
         [{"op": "update-pr", "number": pr.number, "labels": [labelled]}] if verdict.pr == "updated" else [])
    tomorrow = (run.now.date() + timedelta(days=1)).isoformat()
    extra = {"held": result.held(built.stack, built.bumps, tomorrow), "lockfiles": result.lockfiles(built.stack, built.bumps), "prediction": pred,
             "closure": [{"id": i, "crosscheck": clo.crosscheck[i], **({"unpredicted": clo.unpredicted[i]} if i in clo.unpredicted else {})} for i in account.ordered(clo.crosscheck)],
             "resolution": t.gradle.runs if t.gradle else []} if lane == "deps" else None
    doc = result.document(
        lane=lane, repo=repo, line=line, dev_branch=run.dev_branch, base=base_sha, dev=dev_sha, triggers=ev.triggers, priority=priority,
        need=ev.need, source=source, stack=stack_ids,
        lane_doc=result.deps_lane(g, built.stack, built.bumps, acct) if lane == "deps" else result.image_lane(built.lane, acct), acct_leftovers=result.leftovers(acct, records),
        ci=ev.ci, codes=[*codes, *(["dry-run"] if j.dry_run or policy.dry_run else [])], branch=branch, pr=info,
        skipped=result.skipped_inputs(g, built.stack, built.bumps, base_sha, dev_sha), dry_run=j.dry_run or policy.dry_run, writes=writes, deps=extra)
    return doc, render.body(doc) if verdict.pr in ("created", "updated") else None


def claim(built: SimpleNamespace, pick: picks.Pick) -> set[str]:
    """The ids a path pick may be credited with: its claim, but not an id a bump of the stack closes directly."""
    return set(pick.via_path) - {i for b in built.bumps.bumps if b.new_sha for i in b.ids}


def unconfirmed(built: SimpleNamespace, clo: resolve.Closure) -> set[str]:
    """The dev shas of the landed path-only picks whose claim the closure did not confirm (an unpredicted id is not confirmed either)."""
    if not built.stack or built.failed:
        return set()
    return {p.sha for p in built.stack.picks if p.new_sha and p.closes_by == "path" and not claim(built, p) & clo.closed}


def replay(g: Git, base_sha: str, commits: list[str], dropped: set[str]) -> tuple[str | None, dict[str, str]]:
    """The ``commits`` except ``dropped`` cherry-picked on Base in order; the first that conflicts (or None) and the new id of each replayed one."""
    g("reset", "-q", "--hard", base_sha)
    moved = {}
    for sha in commits:
        if sha in dropped:
            continue
        if g.raw("cherry-pick", "--allow-empty", "--keep-redundant-commits", sha, check=False).returncode:
            g.raw("cherry-pick", "--abort", check=False)
            return sha, moved
        moved[sha] = g("rev-parse", "HEAD")
    return None, moved


def remove_picks(g: Git, built: SimpleNamespace, base_sha: str, gone: set[str], locks: Locks | None = None) -> None:
    """Take the landed picks of the dev shas ``gone`` out of the built stack without a rebuild (no scan of its own): the other commits are replayed on
    Base in their order and the lockfiles the replay touched pass the solver check. A commit that conflicts, or the newest one that touches a lockfile
    that fails the check, is taken out too, one per round, and the replay starts again: a pick ends ``skip: conflict`` with its direct ids ``not-applied``,
    a bump leaves its ids ``not-applied``. The removed picks end ``skip: no-closure``."""
    commits = g.lines("rev-list", "--reverse", f"{base_sha}..HEAD")  # the picks and the bumps on top of them
    dropped = {p.new_sha for p in built.stack.picks if p.sha in gone and p.new_sha}
    out: dict[str, str] = {}  # commit -> why it went out besides the removal
    show = lambda path: g.show(base_sha, path)  # noqa: E731
    while True:
        bad, moved = replay(g, base_sha, commits, dropped)
        reason = "does not replay on Base without the removed pick"
        if bad is None and locks:
            failing = next(((path, why) for path in picks.lockfiles(g, base_sha)[1] if (why := locks.check(g.path, path, show))), None)
            if failing:
                near = {failing[0], *(posixpath.join(posixpath.dirname(failing[0]), m) for m in picks.MANIFESTS)}  # the lockfile and the manifests beside it
                bad = next((c for c in reversed(commits) if c not in dropped and near & set(g.lines("diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", c))), None)
                if bad is None:
                    raise RuntimeError(f"{failing[0]}: {failing[1]}")
                reason = f"{failing[0]}: {failing[1]}"
        if bad is None:
            break
        dropped.add(bad)
        out[bad] = reason
    kept = [c for c in commits if c in {p.new_sha for p in built.stack.picks} and c not in dropped]
    built.stack.head = moved[kept[-1]] if kept else base_sha  # the head of the picks, as ``picks.run`` leaves it
    for p in built.stack.picks:
        if p.sha in gone and p.new_sha:
            p.code, p.detail, p.new_sha, p.locks, p.how, p.closing, p.via_path, p.closes = "skip: no-closure", (), None, [], "", [], [], []
        elif p.new_sha in out:
            p.code, p.detail, p.new_sha, p.locks, p.how, p.not_applied, p.closes = "skip: conflict", (out[p.new_sha],), None, [], "", p.direct, []
        elif p.new_sha:
            p.new_sha = moved[p.new_sha]
    lost = {i for b in built.bumps.bumps if b.new_sha in out for i in b.ids}
    built.bumps.bumps = [replace(b, new_sha=None, code="skip: conflict", detail=(out[b.new_sha],)) if b.new_sha in out else replace(b, new_sha=moved[b.new_sha]) if b.new_sha else b
                         for b in built.bumps.bumps]
    built.bumps.leftovers = {**built.bumps.leftovers, **dict.fromkeys(lost, "not-applied")}


def build_deps(t: Tools, ev: evaluate.Result, g: Git, records: list, drop: frozenset[str] = frozenset()) -> SimpleNamespace:
    """The deps lane on the checkout at Base: picks, locks, bumps, with the ``new-id`` rounds (5.5 rule 2). Nothing without a stack (``no_deps``)."""
    j, run, base_sha = t.j, t.run, ev.base_sha
    out = SimpleNamespace(stack=None, bumps=bumps.Bumps(), lane=image.Lane(), expected=None, reasons=None, details=None, base_ids=set(), failed=False)
    if t.no_deps:
        return out
    try:
        out.base_ids = {f.id for f in t.scanner.scan(g, base_sha)}
    except (ownscan.ScanError, OSError, ValueError) as error:  # the after-scan of 5.5 rule 2 cannot run: the line fails
        why = "unavailable: trivy is not installed" if isinstance(error, FileNotFoundError) else f"unavailable: {error}"[:200]
        raise ownscan.ScanError(f"the after-scan cannot run, {why}") from error
    poms, age = Poms(j.registry), hygiene.Age(j.registry, j.min_age_days, run.now)
    parents = graph.parents(g.lines("ls-tree", "-r", "--name-only", base_sha), lambda path: g.show(base_sha, path), t.gradle.edges(g, base_sha) if t.gradle else ())  # the dependency paths of Base (5.2 rule 5)

    def attempt(held):
        s = picks.run(g, base_sha, run.dev_sha, poms, records, locks=j.locks, allowed=run.policy.allowed_registries, age=age, held=held, parents=parents, drop=drop)
        b = bumps.run(g, s, records, poms, j.locks, j.registry, run.policy.allowed_registries, age, held)
        names = {p.sha: hygiene.commit_packages(g, p.sha, poms) for p in s.picks if p.new_sha}
        names |= {norm(x.pkg): hygiene.commit_packages(g, x.new_sha, poms) if x.transitive else bumps.introduced(x) for x in b.bumps if x.new_sha}
        return SimpleNamespace(stack=s, bumps=b, packages=names, head=g("rev-parse", "HEAD"))

    made, _ = hygiene.new_ids(attempt, lambda built: predict.carriers(t.scanner.scan(g, built.head)), out.base_ids)
    out.stack, out.bumps = made.stack, made.bumps
    return out


def unapplied(built: SimpleNamespace) -> SimpleNamespace:
    """The deps lane when the solver check failed and no PR exists: nothing is delivered, the ids of every pick and bump that landed are ``not-applied``."""
    why = tuple(f"{path}: {reason}" for path, reason in built.stack.unsolved.items())  # the solver's reason is the detail of every pick it took out
    built.stack.picks = [replace(p, new_sha=None, code="revert: solver", detail=why, not_applied=sorted({*p.closes, *p.not_applied})) if p.new_sha else p for p in built.stack.picks]
    lost = {i for b in built.bumps.bumps if b.new_sha for i in b.ids}
    built.bumps = bumps.Bumps([replace(b, new_sha=None) if b.new_sha else b for b in built.bumps.bumps], {**built.bumps.leftovers, **dict.fromkeys(lost, "not-applied")}, built.bumps.details)
    built.failed = True
    return built


def build_image(t: Tools, ev: evaluate.Result, g: Git, records: list, found, base_sha: str) -> SimpleNamespace:
    """The image lane on the checkout at Base (7)."""
    j = t.j
    own = ev.findings_source == "own-scan"
    if own:  # no findings name the release images: the Dockerfiles of the Base tree are they (7.1)
        files = {p: p for p in image.dockerfiles(image.tree(g, base_sha))}
        images = dict.fromkeys(files, "")
    else:
        files, images = None, found.images
    out = SimpleNamespace(stack=None, bumps=bumps.Bumps(), lane=image.Lane(), failed=False, base_ids=set())
    if images:
        out.lane = image.run(g, base_sha, images, records, j.registry, j.scan_image, own_scan=own, files=files)
        if not out.lane.predicted and out.lane.commits:  # the base moved, the expected ids are unknown
            known = {r.id for r in records if r.fixable and (r.cls == "os" or not r.in_source)}
            out.lane.reasons |= {i: "image: not-predicted" for i in known - set(out.lane.expected) - set(out.lane.reasons)}
    out.expected, out.reasons, out.details = out.lane.expected or None, out.lane.reasons, out.lane.details
    return out


def found_source(ev: evaluate.Result, run: evaluate.Run) -> str:
    return "own-scan" if ev.findings_source == "own-scan" else f"artifact:{run.findings.run_id}" if run.findings.run_id else "artifact"


def frozen(t: Tools, ev: evaluate.Result, found, pr, open_pr, marker, mode: str, *, priority: str | None, source: str, commits=()) -> tuple[dict, str | None]:
    """The branch is not rewritten: ``blocked`` (a commit of another author, 10.2) or ``held`` (the label). The PR keeps its Security fixes; the
    Leftovers and the marker are refreshed, the marker keeps its hash, fixable_ids, base_sha and held. The ids are accounted again: those the marker's fixable ids delivered are closed
    (not new, not leftovers), the others get their reasons, ``blocked`` only the ids that neither the marker's fixable ids nor its leftovers know."""
    j, lane = t.j, ev.lane
    records = list(found.records) if found else []
    prior = {x["id"]: x["reason"] for x in marker.leftovers} if marker else {}
    delivered = {i for i in (marker.fixable_ids if marker else ()) if i not in prior}
    new = {r.id for r in records} - set(marker.fixable_ids if marker else ()) - set(prior) if mode == "blocked" and marker else set()
    if found is None:
        acct = account.Accounting({}, {}, dict(prior))
    else:
        acct = account.account(lane, records, delivered if lane == "deps" else (), expected={i: () for i in delivered} if lane == "image" else None, blocked=new)
        for i, reason in prior.items():  # a reason the records alone cannot tell (a hold, not-applied) stays
            if acct.leftovers.get(i) in ("no-direct-path", "image-unfixed"):
                acct.leftovers[i] = reason
    on_pr = open_pr is not None
    codes = [*ev.codes, *acct.leftovers.values(), *(["line: human-commit"] if mode == "blocked" and "line: human-commit" not in ev.codes else []),
             *(["line: held"] if mode == "held" and "line: held" not in ev.codes else [])]
    label_ = label(priority) if priority else None
    info = ({"number": pr.number, "url": pr.url or None, "action": "updated", "label": label_, "sibling": sibling(t, lane)} if on_pr
            else {"number": None, "url": None, "action": "none", "label": None, "sibling": None})
    tip = open_pr.head_sha if on_pr else None
    branch = {"name": state.BRANCH.format(lane=lane, line=j.line), "action": "blocked" if mode == "blocked" else "noop", "prev_sha": tip, "head_sha": tip}
    zero = "0" * 64
    deps = {"held": list(marker.held) if marker else [], "lockfiles": [], "prediction": {"scanner": "unavailable: lane not run", "before_ids": [], "after_ids": []},
            "closure": [], "resolution": []}
    doc = skeleton(j, lane, ev, codes=codes, source=source, priority=priority or "routine",
                   stack=reconcile.on_branch(commits) if mode != "held" else [], acct_leftovers=result.leftovers(acct, records), branch=branch, pr=info,
                   need={**({"hash": marker.hash, "fixable_ids": list(marker.fixable_ids)} if marker else {"hash": zero, "fixable_ids": []}), **(ev.need or {})},
                   writes=[{"op": "update-pr", "number": pr.number, "labels": [label_] if label_ else []}] if on_pr else [], **({"deps": deps} if lane == "deps" else {}))
    if not on_pr:
        return doc, None
    return doc, render.patch(pr.body, doc, marker)
