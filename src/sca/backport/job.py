"""``sca backport run`` (4): evaluate the line, clone, the lanes at the tier of the marker, the verification and the prediction, the accounting,
the reconcile with the branch and the PR, then the output: ``backport.json``, ``pr-body.md`` and ``stack.bundle`` (RK6). Nothing is written to
GitHub: ``publish`` does that, and not at all when the result is a dry run."""

from __future__ import annotations

import json
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from sca.rules import norm

from . import account, bumps, evaluate, hygiene, image, ownscan, picks, predict, reconcile, render, resolve, result, state, tiers
from .ghapi import GitHub, GitHubError
from .gitrepo import Git
from .gradle import Poms
from .locks.solver import Locks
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


def execute(j: Job) -> dict:
    """Runs the line and writes the artifact contents into ``j.output``; returns ``backport.json``."""
    j.output = j.output.resolve()  # git runs elsewhere (cwd of the clone): the bundle needs an absolute path
    j.output.mkdir(parents=True, exist_ok=True)
    for name in (BUNDLE, BODY):
        (j.output / name).unlink(missing_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="sca-backport-") as tmp:
            doc, text = plan(j, Path(tmp))
    except FAILURES as error:
        doc, text = skeleton(j, None, codes=["failed"], note=str(error)[:300]), None
    (j.output / DOC).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    if text:
        (j.output / BODY).write_text(text, encoding="utf-8")
    return doc


def skeleton(j: Job, ev: evaluate.Result | None, *, codes=(), note: str = "", **over: Any) -> dict:
    """The document of a line that did not run the lanes (the evaluation ended it, or it failed)."""
    base = {"repo": j.repo, "line": j.line, "dev_branch": j.run.dev_branch, "base": (ev and ev.base_sha) or "", "dev": j.run.dev_sha,
            "triggers": ev.triggers if ev else [], "priority": (ev and ev.priority) or "routine", "need": {"hash": "0" * 64, "tier_key": (ev and ev.tier_key) or "0" * 64, "tier_parts": (ev and ev.tier_parts) or {}, "fixable_ids": []} | ((ev and ev.need) or {}),
            "level": 0, "source": (ev and ev.findings_source) or "artifact", "stack": [], "lanes": {"image": {"commits": [], "expected": []}, "deps": {"picks": [], "bumps": [], "closed": []}},
            "acct_leftovers": [], "held": [], "lockfiles": [], "prediction": {"scanner": "unavailable: lanes not run", "before_ids": [], "after_ids": []}, "transitions": [],
            "ci": ev.ci if ev else None, "codes": list(ev.codes if ev else []) + list(codes), "branch": {"name": state.BRANCH.format(line=j.line), "action": "noop", "prev_sha": None, "head_sha": None},
            "pr": {"number": None, "url": None, "action": "none", "label": None}, "skipped": [], "dry_run": j.dry_run or j.run.policy.dry_run, "writes": []}
    base |= over
    if base["dry_run"]:
        base["codes"].append("dry-run")
    doc = result.document(**base)
    if note:
        doc["error"] = note
    return doc


def plan(j: Job, tmp: Path) -> tuple[dict, str | None]:
    run, line = j.run, j.line
    ev = evaluate.evaluate_one(run, line)
    gradle = resolve.Gradle(j.gradle, git_env=j.git_env) if j.gradle else None
    scanner, g = ownscan.Scanner(j.runner, gradle.scan_files if gradle else None), None
    if ev.effect == evaluate.OWN_SCAN:
        g = j.clone(tmp / "repo")
        run = replace(run, own={line: ownscan.line_findings(scanner.scan(g, ev.base_sha), f"release-{line}")})
        ev = evaluate.evaluate_one(run, line)
    no_deps = bool(gradle and gradle.failed and ev.findings_source == "own-scan")
    if no_deps:
        # 3: the own scan of a Gradle line without its resolution knows no ids: a deps PR then is not security-driven (RD6). The deps lane delivers
        # nothing (no ids, no deps candidates; an open PR stays and is ``pr: stale``); the image lane acts as usual (its digest trigger needs no ids)
        run = replace(run, own={line: ownscan.line_findings([], f"release-{line}")})
        ev = evaluate.evaluate_one(run, line)
        ev.codes.append("findings: gradle-unresolved")
    if ev.error:
        return skeleton(j, ev, note=ev.error), None
    if ev.effect == evaluate.REFRESH_BODY:  # ``line: held``: nothing is pushed, the body and the marker carry the code
        pr = state.newest_pr(j.gh, j.repo, line)
        return frozen(j, ev, run.findings.line(line) or run.own.get(line), pr, pr, pr.marker, "held", priority=None, source=found_source(ev, run))
    if ev.effect != evaluate.RUN:
        pr = state.newest_pr(j.gh, j.repo, line) if ev.effect == evaluate.CLOSE_PR else None
        if pr and pr.state == "open":  # the only close the backport does (10.3)
            info = {"number": pr.number, "url": pr.url or None, "action": "closed", "label": None}
            note = {"op": "close-pr", "number": pr.number, "comment": f"closed by the security backport: {ev.code}"}
            return skeleton(j, ev, pr=info, writes=[note]), None
        return skeleton(j, ev, resolution=gradle.runs if gradle else []), None
    return build(j, ev, run, g or j.clone(tmp / "repo"), scanner, gradle, no_deps)


def label(priority: str) -> str:
    return f"sca-backport:{priority}"


def build(j: Job, ev: evaluate.Result, run: evaluate.Run, g: Git, scanner: ownscan.Scanner, gradle: resolve.Gradle | None = None,
          no_deps: bool = False) -> tuple[dict, str | None]:
    gh, repo, line, policy = j.gh, j.repo, j.line, run.policy
    found = run.findings.line(line) or run.own[line]
    base_sha, dev_sha, name = ev.base_sha, run.dev_sha, state.BRANCH.format(line=line)
    pr = state.newest_pr(gh, repo, line)
    open_pr = pr if pr and pr.state == "open" else None
    marker = open_pr.marker if open_pr else None
    try:
        tip = gh.get(f"repos/{repo}/git/ref/heads/{name}")["object"]["sha"]
    except GitHubError as error:
        if error.status != 404:
            raise
        tip = None
    commits = state.branch_commits(gh, repo, base_sha, name) if tip else []
    own = ev.findings_source == "own-scan"
    if own:  # no findings name the release images: the Dockerfiles of the Base tree are they (7.1)
        files = {p: p for p in image.dockerfiles(image.tree(g, base_sha))}
        images = dict.fromkeys(files, "")
    else:
        files, images = None, found.images
    deps_c, image_c = not no_deps and (bool(ev.need["candidates"]) or bool(found.fixable("lang"))), bool(images)
    level = tiers.start(marker.level if marker else None, deps_c, image_c, key_changed=bool(marker) and marker.tier_key != ev.tier_key,
                        on_demand="on-demand" in ev.triggers, red="ci-red" in ev.triggers)
    moves = transitions(ev, marker, level)
    human = "line: human-commit" in ev.codes or (pr is None and any(not state.is_own(c, run.app_slug) for c in commits))
    records, tomorrow = list(found.records), (run.now.date() + timedelta(days=1)).isoformat()
    try:
        base_ids, why = {f.id for f in scanner.scan(g, base_sha)}, ""
    except (ownscan.ScanError, OSError, ValueError) as error:
        base_ids, why = None, "unavailable: trivy is not installed" if isinstance(error, FileNotFoundError) else f"unavailable: {error}"[:200]
    priority, source = ev.priority or "routine", found_source(ev, run)

    def construct(at: int) -> SimpleNamespace:
        lanes = tiers.LANES[at]
        g("checkout", "-q", "-B", picks.BRANCH, base_sha)
        g("reset", "-q", "--hard")
        stack, made = None, bumps.Bumps()
        if "deps" in lanes and not no_deps:
            poms, age = Poms(j.registry), hygiene.Age(j.registry, j.min_age_days, run.now)

            def attempt(held):
                s = picks.run(g, base_sha, dev_sha, poms, records, locks=j.locks, allowed=policy.allowed_registries, age=age, held=held)
                b = bumps.run(g, s, records, poms, j.locks, j.registry, policy.allowed_registries, age, held)
                names = {p.sha: hygiene.commit_packages(g, p.sha, poms) for p in s.picks if p.new_sha}
                names |= {norm(x.pkg): {(norm(x.pkg), x.new)} for x in b.bumps if x.new_sha}
                return SimpleNamespace(stack=s, bumps=b, packages=names, head=g("rev-parse", "HEAD"))

            if base_ids is None:  # the after-scan of 5.5 rule 2 cannot run: the line fails
                raise ownscan.ScanError(f"the after-scan cannot run, {why}")
            made_up, _ = hygiene.new_ids(attempt, lambda built: predict.carriers(scanner.scan(g, built.head)), base_ids)
            stack, made = made_up.stack, made_up.bumps
        lane = image.Lane()
        if "image" in lanes and images:
            lane = image.run(g, base_sha, images, records, j.registry, j.scan_image, own_scan=own, files=files)
            if not lane.predicted and lane.commits:  # the base moved, the expected ids are unknown
                known = {r.id for r in records if r.fixable and (r.cls == "os" or not r.in_source)}
                lane.reasons |= {i: "image: not-predicted" for i in known - set(lane.expected) - set(lane.reasons)}
        return SimpleNamespace(stack=stack, bumps=made, lane=lane)

    built = None
    while not human and level != 4:
        built = construct(level)
        nxt = tiers.settle(level, built.stack, deps_c, image_c) if built.stack else level
        if nxt == level:
            break
        moves.append({"from": level, "to": nxt, "cause": "solver", "ci": ev.ci and ev.ci["state"], "key_parts": []})
        level = nxt
    if human or level == 4:
        return frozen(j, ev, found, pr, open_pr, marker, "blocked" if human else "stopped", priority=priority, source=source, commits=commits, moves=moves)
    head = g("rev-parse", "HEAD")
    if built.stack:  # closure by resolved versions (RD16); the Trivy diff of Base and the result is its cross-check
        fixable, after = found.fixable("lang"), {f.id for f in scanner.scan(g, head)}
        before = resolve.read(g, base_sha, gradle)
        clo = resolve.closure(records, before, resolve.read(g, head, None if before.failures.get("maven") else gradle), base_ids, after)  # a failed Base resolution needs no second one
        pred = {"scanner": f"trivy {j.trivy_version}", "before_ids": [i for i in fixable if i in base_ids], "after_ids": sorted(after & set(fixable))}
    else:  # the deps lane did not run at this tier
        clo, pred = resolve.Closure(frozenset(), {}, {}), {"scanner": "unavailable: no deps lane at this tier", "before_ids": [], "after_ids": []}
    acct = account.account(records, clo.closed, built.stack.picks if built.stack else (), built.bumps, built.lane.expected or None, built.lane.reasons,
                           tiers.dropped(level), details=built.lane.details, unpredicted=clo.unpredicted)
    messages = g.raw("log", "--reverse", "--format=%B%x00", f"{base_sha}..HEAD").stdout.decode("utf-8", "replace").split("\0")
    stack_ids = reconcile.stack_of(messages)
    verdict = reconcile.decide(stack_ids, pr, tip, commits, base_sha, run.app_slug)
    if stack_ids:
        g.raw("bundle", "create", str(j.output / BUNDLE), f"{base_sha}..{picks.BRANCH}")
    codes = [*ev.codes, *(built.stack.line_codes if built.stack else ()), *tiers.codes(level), *(verdict.code and [verdict.code] or ()),
             *(p.code for p in (built.stack.picks if built.stack else ())), *(b.code for b in built.bumps.bumps if b.code), *acct.leftovers.values()]
    labelled = label(priority)
    info = {"number": pr.number if pr and verdict.pr == "updated" else None, "url": (pr.url or None) if pr and verdict.pr == "updated" else None, "action": verdict.pr,
            "label": labelled if verdict.pr in ("created", "updated") else None}
    wrote = verdict.branch in ("created", "updated", "rebuilt")
    branch = {"name": name, "action": verdict.branch, "prev_sha": tip, "head_sha": head if wrote else tip}
    writes = ([{"op": "create-branch" if verdict.branch == "created" else "update-branch", "name": name, "mode": verdict.branch, "prev_sha": tip, "commits": len(messages) - 1}] if wrote else []) + \
        ([{"op": "create-pr", "base": f"release-{line}", "head": name, "draft": True, "labels": [labelled]}] if verdict.pr == "created" else
         [{"op": "update-pr", "number": pr.number, "labels": [labelled]}] if verdict.pr == "updated" else [])
    doc = result.document(
        repo=repo, line=line, dev_branch=run.dev_branch, base=base_sha, dev=dev_sha, triggers=ev.triggers, priority=priority, need={**ev.need, "tier_key": ev.tier_key, "tier_parts": ev.tier_parts},
        level=level, source=source, stack=stack_ids, lanes={"image": result.image_lane(built.lane, acct), "deps": result.deps_lane(g, built.stack, built.bumps, acct)},
        acct_leftovers=result.leftovers(acct, records), held=result.held(built.stack, built.bumps, tomorrow), lockfiles=result.lockfiles(built.stack, built.bumps), prediction=pred,
        ci=ev.ci, codes=[*codes, *(["dry-run"] if j.dry_run or policy.dry_run else [])], branch=branch, pr=info,
        skipped=result.skipped_inputs(g, built.stack, built.bumps, base_sha, dev_sha), dry_run=j.dry_run or policy.dry_run, writes=writes,
        closure=[{"id": i, "crosscheck": clo.crosscheck[i], **({"unpredicted": clo.unpredicted[i]} if i in clo.unpredicted else {})} for i in account.ordered(clo.crosscheck)],
        resolution=gradle.runs if gradle else [], transitions=moves)
    return doc, render.body(doc) if verdict.pr in ("created", "updated") else None


def transitions(ev: evaluate.Result, marker: state.Marker | None, start: int) -> list[dict]:
    """The tier moves of the start of a run (8), for the later count of the demotion and ``tier_key`` decisions: from the marker's tier to the
    one the run starts at, with its cause and the CI state, and, when ``tier_key`` changed, the parts of it that differ from the short hashes the marker keeps
    (``base_sha``, ``base_digests``, ``fixable_ids``; ``unknown`` for a marker written before the marker kept them). A ``tier_key`` change is a move also when the tier stays."""
    if not marker or (start == marker.level and marker.tier_key == ev.tier_key):
        return []
    changed = marker.tier_key != ev.tier_key
    parts = ([p for p in ev.tier_parts if (marker.key_parts or {}).get(p) != ev.tier_parts[p]] if marker.key_parts is not None else ["unknown"]) if changed else []
    cause = "key-changed" if changed else "on-demand" if marker.level == 4 and "on-demand" in ev.triggers else "ci-red"
    return [{"from": marker.level, "to": start, "cause": cause, "ci": ev.ci and ev.ci["state"], "key_parts": parts}]


def found_source(ev: evaluate.Result, run: evaluate.Run) -> str:
    return "own-scan" if ev.findings_source == "own-scan" else f"artifact:{run.findings.run_id}" if run.findings.run_id else "artifact"


def frozen(j: Job, ev: evaluate.Result, found, pr, open_pr, marker, mode: str, *, priority: str | None, source: str, commits=(), moves=()) -> tuple[dict, str | None]:
    """The branch is not rewritten: ``blocked`` (a commit of another author, 10.2), ``stopped`` (tier 4, 8) or ``held`` (the label). The PR keeps
    its Security fixes; the Leftovers and the marker are refreshed. ``blocked`` and ``held`` keep the marker's hash, level, fixable_ids,
    base_sha, held; ``stopped`` keeps ``held``. The ids are accounted again: those the marker's fixable ids delivered are closed (not
    new, not leftovers), the others get their reasons, ``blocked`` only the ids that neither the marker's fixable ids nor its leftovers know,
    ``dropped-by-demotion`` only for a lane with no commit left on the branch."""
    records = list(found.records) if found else []
    prior = {x["id"]: x["reason"] for x in marker.leftovers} if marker else {}
    delivered = {i for i in (marker.fixable_ids if marker else ()) if i not in prior}
    new = {r.id for r in records} - set(marker.fixable_ids if marker else ()) - set(prior) if mode == "blocked" and marker else set()
    messages = [c["commit"]["message"] for c in commits]
    lanes = {"image" if "Backport-lane: image" in state.trailers(m) else "deps" for m in messages if state.stack_ids(m)} if mode == "stopped" else {"deps", "image"}
    if found is None:
        acct = account.Accounting({}, {}, dict(prior))
    else:
        os_ids = {r.id for r in records if r.cls == "os"}
        acct = account.account(records, delivered - os_ids, expected={i: () for i in delivered & os_ids}, dropped=tuple(l for l in ("deps", "image") if l not in lanes),
                               blocked=new)
        for i, reason in prior.items():  # a reason the records alone cannot tell (a hold, not-applied) stays
            if acct.leftovers.get(i) in ("no-direct-path", "image-unfixed"):
                acct.leftovers[i] = reason
    level = 4 if mode == "stopped" else marker.level if marker else 0
    on_pr = open_pr is not None
    codes = [*ev.codes, *tiers.codes(level), *acct.leftovers.values(), *(["line: human-commit"] if mode == "blocked" and "line: human-commit" not in ev.codes else []),
             *(["line: held"] if mode == "held" and "line: held" not in ev.codes else [])]
    label_ = label(priority) if priority else None
    info = {"number": pr.number, "url": pr.url or None, "action": "updated", "label": label_} if on_pr else {"number": None, "url": None, "action": "none", "label": None}
    tip = open_pr.head_sha if on_pr else None
    branch = {"name": state.BRANCH.format(line=j.line), "action": "blocked" if mode == "blocked" else "noop", "prev_sha": tip, "head_sha": tip}
    ids = reconcile.on_branch(commits) if mode != "held" else []
    doc = skeleton(j, ev, codes=codes, level=level, source=source, priority=priority or "routine", stack=ids, acct_leftovers=result.leftovers(acct, records), branch=branch,
                   pr=info, transitions=list(moves), need={**({"hash": marker.hash, "fixable_ids": list(marker.fixable_ids)} if marker else {"hash": "0" * 64, "fixable_ids": []}), **(ev.need or {}), "tier_key": ev.tier_key or "0" * 64, "tier_parts": ev.tier_parts or {}}, held=list(marker.held) if marker else [],
                   writes=[{"op": "update-pr", "number": pr.number, "labels": [label_] if label_ else []}] if on_pr else [])
    if not on_pr:
        return doc, None
    return doc, render.patch(pr.body, doc, marker, render.KEEP if mode != "stopped" else ("held",))
