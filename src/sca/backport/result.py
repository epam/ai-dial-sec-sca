"""``backport.json`` (RK3, schema 4): the result of one lane of a line, built from what the lane did. Validated by the tests against
``sca/schema/backport.schema.json`` (the engine's contract files)."""

from __future__ import annotations

import posixpath
from collections.abc import Collection, Mapping, Sequence

from .account import Accounting, ordered
from .bumps import Bumps
from .files import is_dep, is_lock
from .findings import Record
from .gitrepo import Git, patch_id
from .image import DOCKERFILE, Lane
from .picks import Stack

SCHEMA = 4
SOLVERS = {"npm": "npm ci --dry-run", "poetry": "poetry check --lock", "uv": "uv lock --check"}
SKIPPED = ("skip: conflict", "skip: lock")  # the codes the optional assist would work on (12)
HUNKS = 50


def status(code: str) -> str:
    return "picked" if code.startswith("picked") else "held" if code.startswith("hold") else "reverted" if code.startswith("revert") else "skipped"


def deps_lane(g: Git | None, stack: Stack | None, bumps: Bumps, acct: Accounting) -> dict:
    picks = [{"sha": p.sha, "patch_id": patch_id(g, f"{p.sha}^1", p.sha) if g else None, "subject": p.subject, "status": status(p.code), "code": p.code,
              "files": p.files, "pick": p.how if p.new_sha else None, "closes": p.closes if p.new_sha else [], "commit": p.new_sha,
              "detail": [str(d) for d in p.detail], "retry_trials": p.retry_trials, "closes_by": p.closes_by if p.new_sha else None} for p in (stack.picks if stack else ())]
    made = [{"package": b.pkg, "from": b.old, "to": b.new, "ecosystem": b.eco, "closes": [i for i in b.ids if i in acct.closed] if b.new_sha else [], "code": b.code or b.leftover or None,
             "commit": b.new_sha, "detail": [str(d) for d in b.detail], "moves": b.moves, "transitive": b.transitive} for b in bumps.bumps]
    return {"picks": picks, "bumps": made, "closed": [{"id": i, "stack": list(s), "credit": acct.credit.get(i, "stack")} for i, s in sorted(acct.closed.items())]}


def image_lane(lane: Lane, acct: Accounting) -> dict:
    return {"commits": [{"path": c.path, "stack": c.stack_ids, "commit": c.new_sha} for c in lane.commits],
            "expected": [{"id": i, "stack": list(s)} for i, s in sorted(acct.expected.items())]}


def leftovers(acct: Accounting, records: Collection[Record]) -> list[dict]:
    pkg = {}
    for r in records:
        pkg.setdefault(r.id, r.pkg)
    out = []
    for i in ordered(acct.leftovers):
        note = "; ".join(x for x in (f"until {acct.until[i]}" if i in acct.until else "", acct.details.get(i, "")) if x)
        out.append({"id": i, "package": pkg.get(i, ""), "reason": acct.leftovers[i], **({"note": note} if note else {}), **({"where": acct.where[i]} if i in acct.where else {})})
    return out


def held(stack: Stack | None, bumps: Bumps, today: str) -> list[dict]:
    """The picks and bumps held for ``min-age`` with the day they are old enough. An unknown day (the registry gives no release time) is
    written as today: the entry then fires ``hold-expired`` at the next run, which checks again (never an empty day)."""
    items = [(p.sha, p.until) for p in (stack.picks if stack else ()) if p.code == "hold: min-age"]
    return [{"sha": s, "until": u or today} for s, u in items + [(b.stack_id, b.until) for b in bumps.bumps if b.code == "hold: min-age"]]


def lockfiles(stack: Stack | None, bumps: Bumps) -> list[dict]:
    if not stack:
        return []
    redone = {x for p in stack.picks if p.new_sha for x in p.locks} | {f for b in bumps.bumps if b.new_sha for f in b.files if is_lock(f)}
    return [{"path": x["path"], "regenerated": x["path"] in redone, "solver": {"command": SOLVERS.get(x["format"], x["format"]), "ok": x["path"] not in stack.unsolved,
                                                                                                         **({"detail": stack.unsolved[x["path"]]} if x["path"] in stack.unsolved else {})},
             "entries_without_integrity": x["entries_without_integrity"], **{k: x[k] for k in ("npm_major_source", "python_source") if x.get(k)}} for x in stack.lockfiles]


def file_class(path: str, protected: tuple[str, ...]) -> str:
    return "lockfile" if is_lock(path) else "manifest" if is_dep(path, protected) else "Dockerfile" if DOCKERFILE.fullmatch(path) else "other"


def skipped_inputs(g: Git, stack: Stack | None, bumps: Bumps, base: str, dev: str) -> list[dict]:
    """The raw material of a later benchmark: per item skipped with a reason code, its files' class and the hunk headers of its dev commit."""
    items = [(p.sha, p.code, [str(d) for d in p.detail] or p.files, p.sha) for p in (stack.picks if stack else ()) if p.code in SKIPPED]
    items += [(b.stack_id, b.code, b.files, None) for b in bumps.bumps if b.code in SKIPPED]
    out = []
    for item, code, files, sha in items:
        hunks = [l for l in g.lines("diff-tree", "-p", "-U0", "--no-renames", f"{sha}^1", sha, "--", *files) if l.startswith("@@")][:HUNKS] if sha and files else []
        out.append({"item": item, "code": code, "base_sha": base, "dev_sha": dev, "file_class": file_class(posixpath.normpath(files[0]), g.protected) if files else "other", "hunks": hunks})
    return out


def document(*, lane: str, repo: str, line: str, dev_branch: str, base: str, dev: str, triggers: Sequence[str], priority: str, need: Mapping,
             source: str, stack: Sequence[str], lane_doc: Mapping, acct_leftovers: Sequence[dict], ci: Mapping | None, codes: Collection[str],
             branch: Mapping, pr: Mapping, skipped: Sequence[dict], dry_run: bool, writes: Sequence[dict],
             deps: Mapping | None = None) -> dict:
    """``deps``: the fields of the deps lane only (``held``, ``lockfiles``, ``prediction``, ``closure``, ``resolution``); absent for the image lane."""
    return {"schema": SCHEMA, "repo": repo, "line": line, "lane": lane, "base": {"ref": f"release-{line}", "sha": base}, "dev": {"ref": dev_branch, "sha": dev},
            "triggers": list(triggers), "priority": priority, "need": dict(need), "stack": list(stack),
            "findings_source": source, "lanes": {lane: dict(lane_doc)}, "leftovers": list(acct_leftovers), **(deps or {}),
            "ci": dict(ci or {"state": None, "head_sha": None, "base_state": None, "failed": []}), "codes": sorted(set(codes)), "branch": dict(branch), "pr": dict(pr),
            "skipped_inputs": list(skipped), "dry_run": dry_run, "planned_writes": list(writes)}
