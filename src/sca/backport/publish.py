"""``sca backport publish``: the only write path. Git runs here through ``PublishGit`` only. ``run`` publishes one lane of a line (``p.lane``,
the directory of that lane in the artifact; the caller runs the lanes one after the other, deps first, and a failure of one leaves the other
written). It checks the artifact and the repo state
(section 2 of the M6 spec: schema, identity of repo, line and lane, policy at the dev branch tip, base moved, dev anchor), then closes a PR that
left the window or verifies the bundle, re-renders the body, decides and writes the branch (``ForgeWriter.write_branch``, under a lease) and
writes the PR; every refusal and failure writes nothing reachable (``publish.json`` says why)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import bundle, evaluate, gitrepo, hygiene, job, policy, reconcile, render, state, verify
from .forge import AHEAD, IDENTICAL, Conflict, Forge, ForgeError, ForgeWriter, NotFound, Pr
from .gitrepo import Git
from .guard import Guarded
from .registry import Registry
from .verify import InfraError, Refusal, Verified

SCHEMAS = Path(__file__).resolve().parents[3] / "schema"
SCHEMA = 2  # of publish.json
MAX_DOC = 8 << 20  # bytes of backport.json read
PAUSE = 1.0  # seconds between two mutating calls (secondary rate limits)
BRANCH_OPS, PR_OPS = {"create-branch", "update-branch"}, {"create-pr", "update-pr"}
TITLES = {"deps": "chore(deps): security backport release-{line} from {dev}", "image": "chore(deps): security backport release-{line} base images"}
CLOSING = {"line: outside-window": "is no longer in the backport window", "line: eol": "is past its end of life", "line: excluded": "is excluded by the repo policy"}

# no hooks, no fsmonitor, every received object checked, no transport unless a call allows one; ``gitrepo.CONFIG`` (of ``run``) stays as is
CONFIG = [*gitrepo.CONFIG, "-c", "core.hooksPath=", "-c", "core.fsmonitor=false", "-c", "transfer.fsckObjects=true", "-c", "protocol.allow=never",
          "-c", "core.useReplaceRefs=false"]


def environment() -> dict[str, str]:
    """The caller's environment without any ``GIT_*`` variable (config, alternates, index, dirs) or token; no global or system config."""
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_") and "TOKEN" not in k.upper()}
    return {**clean, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


class PublishGit(Git):
    """The scratch clone of ``publish``: plumbing only, no checkout. ``credential`` (``Forge.remote``: the environment of a call that sends the read
    credential as an HTTP header) goes into the one call that passes ``auth=True``; ``allow`` names the one transport (``file`` or ``https``) a call may use."""

    def __init__(self, path: Path | str, credential: Mapping[str, str] | None = None, *, protected: tuple[str, ...]) -> None:
        super().__init__(path, protected=protected)
        self.credential = credential

    def raw(self, *args: str, input: bytes | None = None, check: bool = True, allow: str | None = None, auth: bool = False,
            cwd: Path | None = None) -> subprocess.CompletedProcess:
        config = [*CONFIG, *(["-c", f"protocol.{allow}.allow=always"] if allow else [])]
        env = {**environment(), **((self.credential or {}) if auth else {})}
        done = subprocess.run(["git", *config, *args], cwd=cwd or self.path, env=env, input=input, capture_output=True, check=False)
        if check and done.returncode:
            raise RuntimeError(f"git {' '.join(args)}: {done.stderr.decode('utf-8', 'replace')[-500:]}")
        return done

    def have(self, *shas: str) -> None:
        """Fetch from origin by sha each commit the clone lacks (Base, the anchored dev sha), before any bundle is unpacked; a commit origin
        does not give is an ``InfraError``."""
        url = self.raw("remote", "get-url", "origin", check=False).stdout.decode().strip()
        for sha in shas:
            if not re.fullmatch(r"[0-9a-f]{40}", sha):
                raise InfraError(f"not a commit sha: {sha[:60]!r}")
            if self.raw("cat-file", "-e", f"{sha}^{{commit}}", check=False).returncode:
                self.raw("fetch", "-q", "--no-tags", "--no-recurse-submodules", "origin", sha, check=False, auth=True,
                         allow="https" if url.startswith("https://") else "file")
            if self.raw("cat-file", "-e", f"{sha}^{{commit}}", check=False).returncode:
                raise InfraError(f"{sha} is not in origin")

    @classmethod
    def clone(cls, url: str, path: Path | str, credential: Mapping[str, str] | None = None, *, protected: tuple[str, ...]) -> PublishGit:
        """A clone without checkout over ``https`` (with the read credential) or of a local path (the test seam)."""
        g = cls(path, credential, protected=protected)
        done = g.raw("clone", "-q", "--no-checkout", str(url), str(path), check=False, allow="https" if str(url).startswith("https://") else "file",
                     auth=True, cwd=Path(path).parent)
        if done.returncode:
            raise InfraError(f"git clone failed: {done.stderr.decode('utf-8', 'replace')[-300:]}")
        gitrepo.neutral_attributes(path)
        return g


@dataclass
class Publish:
    """One publish of the lane ``lane`` of the line ``line``. ``read`` (the read credential) makes every read, ``write`` (the write credential) every write; ``registry``
    (anonymous) gives the release times and poms of the hold re-check. ``writes``, ``branch`` and ``pr`` collect what was written, so that
    ``publish.json`` lists it on every exit."""
    read: Forge
    write: ForgeWriter
    artifact: Path
    output: Path
    line: str
    lane: str
    clone: Callable[[Path], Git] | None = None
    sleep: Callable[[float], None] = time.sleep
    dev_branch: str = "development"
    dry_run: bool = False
    can_write: bool = True  # False: no write credential (the action mints none when the document says dry run); a write is then an infra error
    policy: Path | None = None  # a local policy file instead of the one at the dev branch tip
    registry: Any = field(default_factory=Registry)
    min_age_days: int = 3
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    wrote: bool = False
    writes: list[dict] = field(default_factory=list)
    branch: dict = field(default_factory=dict)
    pr: dict = field(default_factory=dict)
    codes: list[str] = field(default_factory=list)  # codes set on the way that are no failure (``pr: sibling-refresh-failed``)

    def __post_init__(self) -> None:
        self.write = Guarded(self.write, self.read.limits().protected_paths, self.line, self.lane)  # the trust invariants, whatever the adapter


def exit_code(out: Mapping) -> int:
    return 1 if "failed" in out["codes"] else 0


def invalid(value: Any, schema: Mapping, where: str = "$") -> list[str]:
    """The violations of the JSON Schema subset the engine's schemas use (type, enum, const, pattern, minimum, maxItems, items, required,
    properties, additionalProperties, anyOf); stdlib only, so ``publish`` can check ``backport.json`` without ``jsonschema``. A pattern must
    match the whole value: Python's ``$`` alone also matches before a trailing newline."""
    types = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
    kinds = schema.get("type")
    kinds = [kinds] if isinstance(kinds, str) else kinds or []
    fits = lambda k: (isinstance(value, int) and not isinstance(value, bool)) if k == "integer" else (
        isinstance(value, (int, float)) and not isinstance(value, bool)) if k == "number" else isinstance(value, types[k])
    if kinds and not any(fits(k) for k in kinds):
        return [f"{where}: not {'/'.join(kinds)}"]
    errors = []
    if "const" in schema and value != schema["const"]:
        errors.append(f"{where}: not {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{where}: {value!r} not in {schema['enum']}")
    if "anyOf" in schema and not any(not invalid(value, x, where) for x in schema["anyOf"]):
        errors.append(f"{where}: no alternative fits")
    if isinstance(value, str) and "pattern" in schema and not re.fullmatch(schema["pattern"], value):  # the schemas anchor every pattern
        errors.append(f"{where}: {value[:60]!r} does not match {schema['pattern']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value < schema.get("minimum", value):
        errors.append(f"{where}: below {schema['minimum']}")
    if isinstance(value, list):
        if len(value) > schema.get("maxItems", len(value)):
            errors.append(f"{where}: more than {schema['maxItems']} items")
        if isinstance(schema.get("items"), dict):
            errors += [e for i, x in enumerate(value) for e in invalid(x, schema["items"], f"{where}[{i}]")]
    if isinstance(value, dict):
        errors += [f"{where}.{k}: missing" for k in schema.get("required", []) if k not in value]
        props, extra = schema.get("properties", {}), schema.get("additionalProperties", True)
        for k, v in value.items():
            if k in props:
                errors += invalid(v, props[k], f"{where}.{k}")
            elif extra is False:
                errors.append(f"{where}.{k}: not allowed")
            elif isinstance(extra, dict):
                errors += invalid(v, extra, f"{where}.{k}")
    return errors[:5]


def load(p: Publish) -> dict:
    """``backport.json`` of the artifact, valid against its schema (a regular file, not a link, of a sane size)."""
    path = p.artifact / job.DOC
    if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_DOC:
        raise InfraError(f"{job.DOC} is missing or not a regular file of at most {MAX_DOC} bytes")
    try:
        doc = json.loads(path.read_text("utf-8"))
        if errors := invalid(doc, json.loads((SCHEMAS / "backport.schema.json").read_text("utf-8"))):
            raise InfraError(f"{job.DOC} does not match its schema: {'; '.join(errors)}")
    except (ValueError, OSError) as error:
        raise InfraError(f"{job.DOC}: {error}") from error
    return doc


def identity(p: Publish, doc: Mapping) -> None:
    """Check 1 (identity): the document is of this repo, line and lane, its branch is the lane's backport branch, its dev sha is a sha."""
    if doc["repo"] != p.read.repo or doc["line"] != p.line or doc["lane"] != p.lane or doc["branch"]["name"] != state.BRANCH.format(lane=p.lane, line=p.line):
        raise Refusal("identity-of-line", f"document of {doc['repo']} {doc['line']} {doc['lane']} {doc['branch']['name']}, publish of {p.read.repo} {p.line} {p.lane}")
    if not re.fullmatch(r"[0-9a-f]{40}", doc["dev"]["sha"]):
        raise Refusal("dev-anchor", f"dev sha {doc['dev']['sha'][:60]!r} is not a commit sha")


def dev_tip(p: Publish) -> str:
    """The sha of the dev branch now: the policy is read there and the document's dev sha must be at or behind it."""
    if not (tip := p.read.branch_sha(p.dev_branch)):
        raise InfraError(f"no branch {p.dev_branch}")
    return tip


def read_policy(p: Publish, tip: str) -> policy.Policy:
    """Check 2: the policy of the repo at the dev branch tip ``tip`` (the read credential; ``--policy`` overrides), valid: a kill switch
    or an exclusion committed after the run's dev sha holds."""
    try:
        if p.policy:
            return policy.parse(p.policy.read_text("utf-8"))
        data = p.read.read_file(tip, p.read.limits().policy_path)
        return policy.parse("" if data is None else data.decode())  # no policy file: not opted in
    except (policy.PolicyError, OSError, ValueError) as error:
        raise InfraError(f"policy: {error}") from error


def plan(doc: Mapping) -> list[str]:
    """The operations of ``doc.planned_writes``: one close-pr alone, or at most one branch and one PR write."""
    ops = [w["op"] for w in doc["planned_writes"]]
    if ops == ["close-pr"] and not isinstance(doc["planned_writes"][0].get("number"), int):
        bad("a close-pr without a number")
    if ops != ["close-pr"] and ("close-pr" in ops or len(BRANCH_OPS & set(ops)) > 1 or len(PR_OPS & set(ops)) > 1 or len(ops) != len(set(ops))):
        bad(f"unexpected planned writes {ops}")
    return ops


def bad(why: str):
    raise InfraError(why)


def artifact_files(p: Publish, ops: list[str]) -> None:
    """The bundle is there for a branch write and absent for a close, the body is there for a PR write."""
    have = lambda name: (p.artifact / name).is_file() and not (p.artifact / name).is_symlink()
    if (BRANCH_OPS & set(ops) and not have(job.BUNDLE)) or (PR_OPS & set(ops) and not have(job.BODY)):
        bad("the artifact lacks stack.bundle or pr-body.md for the planned writes")
    if ops == ["close-pr"] and (p.artifact / job.BUNDLE).exists():
        bad("a close-pr with a stack.bundle")


def scrub(p: Publish, text: str | None) -> str | None:
    """``text`` without the credentials of the two forge sides."""
    return p.write.redact(p.read.redact(text))


def finish(p: Publish, doc: Mapping | None, codes=(), *, refusal: Refusal | None = None, error: str | None = None, note: str | None = None,
           writes: Sequence[Mapping] | None = None) -> dict:
    """``publish.json``: what was done, from ``p.writes``, ``p.branch`` and ``p.pr`` (``writes`` only for a dry run's planned writes);
    written last, on every exit."""
    d = doc or {}
    b = d.get("branch") or {}
    out = {"schema": SCHEMA, "repo": p.read.repo, "line": d.get("line"), "lane": p.lane, "codes": list(dict.fromkeys([*d.get("codes", []), *codes, *p.codes])),
           "branch": {"name": b.get("name"), "action": "noop", "prev_sha": b.get("prev_sha"), "head_sha": b.get("head_sha"), **p.branch},
           "pr": {"number": (d.get("pr") or {}).get("number"), "url": (d.get("pr") or {}).get("url"), "action": "none", **p.pr},
           "writes": list(p.writes if writes is None else writes), "refusal": refusal and {"rule": refusal.rule, "detail": scrub(p, refusal.detail[:500])},
           "error": scrub(p, error and error[:500]), **({"note": scrub(p, note[:500])} if note else {})}
    p.output.write_text(json.dumps(out, indent=2) + "\n", "utf-8")
    return out


def run(p: Publish) -> dict:
    """Verify and publish the artifact; returns ``publish.json``. A ``Refusal`` is ``line: verify-failed`` (exit 0), anything else that goes
    wrong is ``failed`` (exit 1, an unexpected exception included); writes done before (none for a refusal) are listed."""
    doc = None
    try:
        doc = load(p)
        identity(p, doc)
        tip = dev_tip(p)
        pol = read_policy(p, tip)
        ops = plan(doc)
        if not pol.enabled:  # the kill switch (or no policy: not opted in): quiet, as in ``run``
            return finish(p, doc, note="policy missing or not enabled: repo not touched")
        if ops and ops != ["close-pr"] and pol.lines.get(doc["line"], policy.LinePolicy()).exclude:
            raise Refusal("policy", f"the policy excludes {doc['line']}, the document plans {ops}")
        if "failed" in doc["codes"] or doc.get("error"):
            bad(doc.get("error") or "the run failed")
        artifact_files(p, ops)
        return proceed(p, doc, pol, ops, tip)
    except Refusal as refusal:
        return finish(p, doc, ["line: verify-failed"], refusal=refusal)
    except Conflict as conflict:
        return finish(p, doc, ["line: write-conflict"], note=str(conflict))
    except (InfraError, ForgeError) as error:
        return finish(p, doc, ["failed"], error=str(error))
    except Exception as error:  # a defect publish did not foresee (a hostile version, a malformed reply): failed, never a crash
        return finish(p, doc, ["failed"], error=f"{type(error).__name__}: {error}")


def proceed(p: Publish, doc: Mapping, pol: policy.Policy, ops: list[str], tip: str) -> dict:
    """Verification, dry run, the reads of step 2, then the window-exit close or the bundle path."""
    if p.dry_run or pol.dry_run:  # only the policy and the flag decide, never ``doc.dry_run``; verify is read-only, a refusal is a refusal
        with tempfile.TemporaryDirectory(prefix="sca-publish-", ignore_cleanup_errors=True) as tmp:
            check_bundle(p, doc, pol, Path(tmp))
        return finish(p, doc, ["dry-run"], writes=doc["planned_writes"])
    if not ops:
        return finish(p, doc)
    if not p.can_write:  # the document said dry run, the policy at the tip does not: no write with any other credential
        raise InfraError("no write credential: the document is a dry run, the policy at the dev tip is not")
    line = doc["line"]
    if BRANCH_OPS & set(ops):
        if p.read.branch_tip(f"release-{line}") != doc["base"]["sha"]:
            return finish(p, doc, ["line: base-moved"])
    anchor(p, doc, tip)
    if ops == ["close-pr"]:
        return close_pr(p, doc, pol)
    if BRANCH_OPS & set(ops):
        p.write.prepare()  # what a branch write needs besides the credential, read before the checks of the plan
    return publish_bundle(p, doc, pol, ops)


def anchor(p: Publish, doc: Mapping, tip: str) -> None:
    """The dev sha is on the dev branch: the tip is ``identical`` to it or ``ahead`` (the branch tip is at or past it)."""
    try:
        status = p.read.relation(doc["dev"]["sha"], tip)
    except NotFound as error:
        status = str(error)
    if status not in (IDENTICAL, AHEAD):
        raise Refusal("dev-anchor", f"{doc['dev']['sha']} is {status} against {p.dev_branch}")


def pause(p: Publish) -> None:
    if p.wrote:
        p.sleep(PAUSE)
    p.wrote = True


def paced(p: Publish) -> Callable[[], None]:
    """The pause the verbs of the writer call before each mutating call."""
    return lambda: pause(p)


def ours(p: Publish, pr: Pr, line: str, lane: str | None = None) -> bool:
    """``pr`` (``Forge.get_pr``) is the backport PR of ``lane`` (default: this one) of ``line``: from ``sca-backport/<lane>/release-X.Y`` of this repo into
    ``release-X.Y``."""
    if ok := pr.head == state.BRANCH.format(lane=lane or p.lane, line=line) and pr.base == f"release-{line}" and pr.same_repo:
        p.write.admit(pr)  # the guard lets the writes of a PR number through only for a PR that passed here (or that it saw created)
    return ok


def window_exit(p: Publish, pol: policy.Policy, line: str) -> str | None:
    """The line code of a window exit as ``evaluate`` derives it now (the window of the repo's branches and tags, then the policy at the dev
    tip), or None for a line in the window."""
    return "line: outside-window" if line not in evaluate.survey(p.read)[2] else pol.line_code(line, p.now.date())


def close_pr(p: Publish, doc: Mapping, pol: policy.Policy) -> dict:
    """The window exit (10.3): close the open PR the plan names, after a comment built here from the line code. The target is the newest PR
    of the line (``state.newest_pr``), open, on ``sca-backport/release-X.Y`` into ``release-X.Y``, with the plan's number; the branch stays.
    The line code must be the one the repo state gives now (``window-exit`` refusal otherwise)."""
    (op,), line = doc["planned_writes"], doc["line"]
    pr = state.newest_pr(p.read, line, p.lane)
    if pr is None or pr.number != op["number"]:
        bad(f"the newest PR of {line} is {pr and pr.number}, the plan closes {op['number']}")
    p.pr = {"number": pr.number, "url": pr.url or None}
    if pr.state != "open":
        return finish(p, doc)
    if not ours(p, p.read.get_pr(pr.number), line):
        bad(f"PR {pr.number} is not the backport PR of {line}")
    if not (code := next((c for c in doc["codes"] if c in CLOSING), None)):
        bad("no line code names why the PR closes")
    if (now := window_exit(p, pol, line)) != code:
        raise Refusal("window-exit", f"the document closes PR {pr.number} for {code}, the repo state now gives {now or 'a line in the window'}")
    text = f"Closed by the security backport: {code}. Release line {line} {CLOSING[code]}; the branch {doc['branch']['name']} is kept."
    if text not in p.read.own_comments(pr.number):
        p.write.comment(pr.number, text, paced(p))  # once: a rerun after a failed close finds it
        p.writes.append({"op": "comment", "number": pr.number, "code": code})
    p.write.update_pr(pr.number, paced(p), close=True)
    p.writes.append({"op": "close-pr", "number": pr.number})
    p.pr["action"] = "closed"
    relink_sibling(p, None)
    return finish(p, doc)


def check_bundle(p: Publish, doc: Mapping, pol: policy.Policy, tmp: Path) -> tuple[Git | None, Verified | None]:
    """The scratch clone and the verification of the bundle (10.1), when the artifact has one; reads only."""
    if not (p.artifact / job.BUNDLE).is_file():
        return None, None
    if p.clone is None:
        bad("no scratch clone to verify the bundle in")
    g = p.clone(tmp / "repo")
    base, dev = doc["base"]["sha"], doc["dev"]["sha"]
    g.have(base, dev)
    tip = bundle.unpack(g, p.artifact / job.BUNDLE, base, dev_sha=dev)
    return g, verify.verify(g, doc, verify.read(g, base, tip), dev_sha=dev, policy=pol, age=hygiene.Age(p.registry, p.min_age_days, p.now),
                         protected=p.read.limits().protected_paths, app=p.read.identity())


def publish_bundle(p: Publish, doc: Mapping, pol: policy.Policy, ops: list[str]) -> dict:
    """Steps 4 to 7: verify the bundle (when there is one), read the PR and re-render its body, decide and write the branch, write the PR. Every
    read and check comes before the first write. An open PR labelled ``state.HOLD`` gets no branch write, whatever the plan says (10.3)."""
    codes = []
    with tempfile.TemporaryDirectory(prefix="sca-publish-", ignore_cleanup_errors=True) as tmp:
        g, verified = check_bundle(p, doc, pol, Path(tmp))
        pr = target(p, doc, ops)
        body = rendered(p, doc, pr) if PR_OPS & set(ops) else None
        if doc["pr"]["label"] not in (None, job.label("critical"), job.label("routine")):
            bad(f"not a priority label: {doc['pr']['label']!r}")
        newest = state.newest_pr(p.read, doc["line"], p.lane) if BRANCH_OPS & set(ops) else None
        held = bool(pr and state.HOLD in pr.labels) or bool(newest and newest.state == "open" and state.HOLD in newest.labels)
        if held:
            codes.append("line: held")
        elif BRANCH_OPS & set(ops):
            write_branch(p, g, doc, verified)
        else:
            p.branch = {"action": doc["branch"]["action"]}
        if body is not None:
            write_pr(p, doc, body, pr, held)
            if p.pr.get("action") == "created":
                relink_sibling(p, p.pr["number"])
    return finish(p, doc, codes)


def target(p: Publish, doc: Mapping, ops: list[str]) -> Pr | None:
    """The open backport PR of the line (``Forge.get_pr``), or None when a new one is due. An update needs the planned PR open; a create
    finds an open one when it was already made (a rerun, a parallel instance) and updates that one instead (4.2)."""
    if not PR_OPS & set(ops):
        return None
    line, planned = doc["line"], next(w.get("number") for w in doc["planned_writes"] if w["op"] in PR_OPS)
    pr = state.newest_pr(p.read, line, p.lane)
    if pr is None or pr.state != "open":
        if "update-pr" in ops:
            raise Conflict("state", f"the planned PR {planned} is not open any more")
        return None
    if "update-pr" in ops and pr.number != planned:
        raise Conflict("state", f"the open PR of {line} is {pr.number}, the plan updates {planned}")
    pr = p.read.get_pr(pr.number)
    if not ours(p, pr, line):
        bad(f"PR {pr.number} is not the backport PR of {line}")
    return pr


def kept(doc: Mapping) -> Sequence[str] | None:
    """The marker fields a body keeps from the PR's own marker, as ``run`` renders it: a branch that is not rewritten (``blocked``, ``line:
    held``: ``render.KEEP``); None for a full body."""
    return render.KEEP if doc["branch"]["action"] == "blocked" or "line: held" in doc["codes"] else None


def rendered(p: Publish, doc: Mapping, pr: Pr | None) -> str:
    """Step 5: the body ``publish`` writes is its own render of the document; it must equal ``pr-body.md``, stay under the limit and carry the
    marker the document implies."""
    fields, keep, cap = kept(doc), None, p.read.limits().body_cap
    if fields is None:
        text = render.body(doc, p.read)
    elif pr is None:
        bad("a body that keeps the PR's marker, without an open PR")
    else:
        keep = pr.marker
        text = render.patch(pr.body or "", doc, keep, p.read, fields)
    path = p.artifact / job.BODY
    neutral = lambda body: render.relink(body, p.read, None)  # noqa: E731  the link to the other lane's PR is read from the forge below, not from the artifact
    if path.stat().st_size > 4 * cap or neutral(path.read_text("utf-8")) != neutral(text):
        bad(f"{job.BODY} is not the body the document renders to")
    text = render.relink(text, p.read, sibling(p))
    implied = {"hash": doc["need"]["hash"], "base_sha": doc["base"]["sha"]}
    implied |= {k: getattr(keep, k) for k in (fields or ()) if keep and k in implied}
    marker = state.parse_marker(text)
    if len(text) >= cap or marker is None or {k: getattr(marker, k) for k in implied} != implied:
        bad("the body is over the limit or its marker is not the document's")
    return text


def sibling(p: Publish) -> int | None:
    """The number of the other lane's open PR of the line (10.3)."""
    pr = state.newest_pr(p.read, p.line, next(x for x in policy.LANES if x != p.lane))
    return pr.number if pr and pr.state == "open" else None


def relink_sibling(p: Publish, number: int | None) -> None:
    """The link of the other PR is best effort: this lane's own write is done, a failure of the other PR's refresh is a code, not a failure (10.3)."""
    try:
        refresh_sibling(p, number)
    except (ForgeError, InfraError):
        p.codes.append("pr: sibling-refresh-failed")


def refresh_sibling(p: Publish, number: int | None) -> None:
    """After this lane's PR was created (``number``) or closed (None) the other lane's open PR links to it: its body only, the marker, the branch and
    the labels as they were (10.3)."""
    other = next(x for x in policy.LANES if x != p.lane)
    pr = state.newest_pr(p.read, p.line, other)
    if pr is None or pr.state != "open":
        return
    if not ours(p, pr := p.read.get_pr(pr.number), p.line, other):
        bad(f"PR {pr.number} is not the backport PR of {p.line} {other}")
    if (text := render.relink(pr.body or "", p.read, number)) != pr.body:
        p.write.update_pr(pr.number, paced(p), body=text)
        p.writes.append({"op": "update-pr", "number": pr.number, "sibling": number})


def above(p: Publish, base: str, cur: str) -> tuple[str, list[str] | None]:
    """``(tree of cur, messages of base..cur oldest first)``; the messages are None unless the branch runs linear from ``base`` to ``cur``."""
    tree = p.read.commit_tree(cur)
    if cur == base:
        return tree, []
    listed = p.read.commits_above(base, cur)
    chain = [base, *(c.sha for c in listed)]
    linear = bool(listed) and chain[-1] == cur and all(c.parents == (prev,) for prev, c in zip(chain, listed))
    return tree, [c.message for c in listed] if linear else None


def rerun(p: Publish, doc: Mapping, verified: Verified, cur: str) -> bool:
    """The rerun rule (4.2): the branch already holds the verified stack: its tip tree is the verified tip tree and the stack ids of
    ``release-X.Y..tip`` are ``doc.stack``. Content only: shas are never compared (a signed commit gets a new sha each time)."""
    tree, messages = above(p, verified.base, cur)
    return messages is not None and tree == verified.commits[-1].tree and reconcile.stack_of(messages) == list(doc["stack"])


def write_branch(p: Publish, g: Git, doc: Mapping, verified: Verified) -> None:
    """Step 6: the branch decision on the current ref ``cur`` (the rerun rule first), then ``ForgeWriter.write_branch``. ``created``: no ref yet;
    ``updated``: the branch commits are the bundle's first ``k`` (stack ids per commit) and ``tree(cur)`` is the tree of bundle commit ``k``: the
    rest is appended on ``cur`` (fast-forward); ``rebuilt``: all commits on Base, forced. Both under the lease ``cur``. A lost race re-reads the
    ref: the rerun rule, else ``Conflict``. Sets ``p.branch``, records the ref write."""
    name, prev, planned = doc["branch"]["name"], doc["branch"]["prev_sha"], doc["branch"]["action"]
    cur, commits = p.read.branch_sha(name), verified.commits
    if cur and rerun(p, doc, verified, cur):
        p.branch = {"action": "noop", "prev_sha": cur, "head_sha": cur}
        return
    if cur is None and (planned != "created" or prev is not None) or cur is not None and (planned == "created" or cur != prev):
        raise Conflict("state", f"the branch is at {cur}, the plan ({planned}) was made on {prev}")
    start, parent = 0, verified.base
    if cur:
        tree, messages = above(p, verified.base, cur)
        k = len(messages) if messages is not None else -1
        ids = [state.stack_ids(c.message) for c in commits]
        if 0 <= k < len(commits) and [state.stack_ids(m) for m in messages] == ids[:k] and tree == (commits[k - 1].tree if k else g("rev-parse", f"{verified.base}^{{tree}}")):
            start, parent = k, cur
    action = "created" if cur is None else "updated" if parent == cur else "rebuilt"
    try:
        tip = p.write.write_branch(name, cur, parent, g, commits[start:], paced(p))
    except Conflict as error:
        now = p.read.branch_sha(name)
        if now and rerun(p, doc, verified, now):
            p.branch = {"action": "noop", "prev_sha": now, "head_sha": now}
            return
        raise Conflict("state", f"the branch moved to {now} during the write") from error
    p.writes.append({"op": "create-branch" if cur is None else "update-branch", "mode": action, "commits": len(commits) - start, "prev_sha": cur, "head_sha": tip})
    p.branch = {"action": action, "prev_sha": cur, "head_sha": tip}


def write_pr(p: Publish, doc: Mapping, body: str, pr: Pr | None, held: bool = False) -> None:
    """Step 7: a new draft PR with the priority label, or the open one updated: its body when it differs, the priority label swapped (the
    other priority label removed); a branch that is not rewritten (``blocked``, held by the document or by the PR's label) gets its body
    only. Never ``hold``, ``draft`` or ``state``. Sets ``p.pr``, records each write."""
    line, label = doc["line"], doc["pr"]["label"]
    if pr is None:
        try:
            made = p.write.create_draft_pr(doc["branch"]["name"], f"release-{line}", TITLES[p.lane].format(line=line, dev=p.dev_branch), body, paced(p))
        except Conflict as error:  # made meanwhile (4.2): update that one
            if error.kind != "exists":
                raise
            pr = target(p, {**doc, "planned_writes": [{"op": "create-pr"}]}, ["create-pr"])
            if pr is None:
                raise InfraError("the host says the PR exists, none is open") from error
        else:
            p.pr = {"number": made.number, "url": made.url or None, "action": "created"}
            p.writes.append({"op": "create-pr", "number": made.number, "labels": []})
            if label:
                p.write.set_label(made.number, label, True, paced(p))
                p.writes[-1]["labels"] = [label]
            return
    n, start = pr.number, len(p.writes)
    p.pr = {"number": n, "url": pr.url or None, "action": "none"}  # a rerun finds it done
    if pr.body != body:
        p.write.update_pr(n, paced(p), body=body)
        p.writes.append({"op": "update-pr", "number": n})
    if label and not (held or doc["branch"]["action"] == "blocked" or "line: held" in doc["codes"]):
        other = job.label("routine" if label == job.label("critical") else "critical")
        if label not in pr.labels:
            p.write.set_label(n, label, True, paced(p))
            p.writes.append({"op": "label", "number": n, "add": label})
        if other in pr.labels:
            p.write.set_label(n, other, False, paced(p))
            p.writes.append({"op": "label", "number": n, "remove": other})
    if len(p.writes) > start:
        p.pr["action"] = "updated"
