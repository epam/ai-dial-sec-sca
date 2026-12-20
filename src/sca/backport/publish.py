"""``sca backport publish``: the only write path. Git runs here through ``PublishGit`` only. ``run`` publishes one lane of a line (``p.lane``,
the directory of that lane in the artifact; the caller runs the lanes one after the other, deps first, and a failure of one leaves the other
written). It checks the artifact and the repo state
(section 2 of the M6 spec: schema, identity of repo, line and lane, policy at the dev branch tip, base moved, dev anchor), then closes a PR that
left the window or verifies the bundle, re-renders the body, decides and writes the branch (blobs, trees, commits, then the one ref call under a
lease) and writes the PR; every refusal and failure writes nothing reachable (``publish.json`` says why)."""

from __future__ import annotations

import base64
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
from urllib.parse import quote

from . import bundle, evaluate, gitrepo, hygiene, job, policy, reconcile, render, state, verify
from .ghapi import GitHub, GitHubError
from .gitrepo import Git
from .registry import Registry
from .verify import Identity, InfraError, Refusal, Verified

SCHEMAS = Path(__file__).resolve().parents[3] / "schema"
SCHEMA = 2  # of publish.json
MAX_DOC = 8 << 20  # bytes of backport.json read
PAUSE = 1.0  # seconds between two mutating calls (secondary rate limits)
BRANCH_OPS, PR_OPS = {"create-branch", "update-branch"}, {"create-pr", "update-pr"}
TITLES = {"deps": "chore(deps): security backport release-{line} from {dev}", "image": "chore(deps): security backport release-{line} base images"}
UPDATE_REFS = "mutation($input:UpdateRefsInput!){updateRefs(input:$input){clientMutationId}}"
STALE = re.compile(r"Expected [0-9a-f]{40} but ref \S+ is \S+")  # the fake's stale ``beforeOid`` message (O3: real GitHub's is recorded in the pilot)
CLOSING = {"line: outside-window": "is no longer in the backport window", "line: eol": "is past its end of life", "line: excluded": "is excluded by the repo policy"}

# no hooks, no fsmonitor, every received object checked, no transport unless a call allows one; ``gitrepo.CONFIG`` (of ``run``) stays as is
CONFIG = [*gitrepo.CONFIG, "-c", "core.hooksPath=", "-c", "core.fsmonitor=false", "-c", "transfer.fsckObjects=true", "-c", "protocol.allow=never",
          "-c", "core.useReplaceRefs=false"]


def environment() -> dict[str, str]:
    """The caller's environment without any ``GIT_*`` variable (config, alternates, index, dirs) or token; no global or system config."""
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_") and "TOKEN" not in k.upper()}
    return {**clean, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


class PublishGit(Git):
    """The scratch clone of ``publish``: plumbing only, no checkout. ``token`` (the read token) goes as an HTTP header into the one call that
    passes ``auth=True``; ``allow`` names the one transport (``file`` or ``https``) a call may use."""

    def __init__(self, path: Path | str, token: str | None = None) -> None:
        super().__init__(path)
        self.token = token

    def raw(self, *args: str, input: bytes | None = None, check: bool = True, allow: str | None = None, auth: bool = False,
            cwd: Path | None = None) -> subprocess.CompletedProcess:
        config = [*CONFIG, *(["-c", f"protocol.{allow}.allow=always"] if allow else [])]
        env = {**environment(), **(gitrepo.auth(self.token) if auth else {})}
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
    def clone(cls, url: str, path: Path | str, token: str | None = None) -> PublishGit:
        """A clone without checkout over ``https`` (with the read token) or of a local path (the test seam)."""
        g = cls(path, token)
        done = g.raw("clone", "-q", "--no-checkout", str(url), str(path), check=False, allow="https" if str(url).startswith("https://") else "file",
                     auth=True, cwd=Path(path).parent)
        if done.returncode:
            raise InfraError(f"git clone failed: {done.stderr.decode('utf-8', 'replace')[-300:]}")
        gitrepo.neutral_attributes(path)
        return g


@dataclass
class Publish:
    """One publish of the lane ``lane`` of the line ``line``. ``read`` (the workflow token) makes every read, ``write`` (the App token) every write; ``registry``
    (anonymous) gives the release times and poms of the hold re-check. ``writes``, ``branch`` and ``pr`` collect what was written, so that
    ``publish.json`` lists it on every exit."""
    read: GitHub
    write: GitHub
    repo: str
    artifact: Path
    app: Identity
    output: Path
    line: str
    lane: str
    clone: Callable[[Path], Git] | None = None
    sleep: Callable[[float], None] = time.sleep
    dev_branch: str = "development"
    dry_run: bool = False
    can_write: bool = True  # False: no App token (the action mints none when the document says dry run); a write is then an infra error
    policy: Path | None = None  # a local policy file instead of the one at the dev branch tip
    registry: Any = field(default_factory=Registry)
    min_age_days: int = 3
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    wrote: bool = False
    writes: list[dict] = field(default_factory=list)
    branch: dict = field(default_factory=dict)
    pr: dict = field(default_factory=dict)
    codes: list[str] = field(default_factory=list)  # codes set on the way that are no failure (``pr: sibling-refresh-failed``)


class Conflict(Exception):
    """The branch or the PR is not in the state the plan was made on (normative 10.2): ``line: write-conflict``, nothing (more) written."""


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
    if doc["repo"] != p.repo or doc["line"] != p.line or doc["lane"] != p.lane or doc["branch"]["name"] != state.BRANCH.format(lane=p.lane, line=p.line):
        raise Refusal("identity-of-line", f"document of {doc['repo']} {doc['line']} {doc['lane']} {doc['branch']['name']}, publish of {p.repo} {p.line} {p.lane}")
    if not re.fullmatch(r"[0-9a-f]{40}", doc["dev"]["sha"]):
        raise Refusal("dev-anchor", f"dev sha {doc['dev']['sha'][:60]!r} is not a commit sha")


def dev_tip(p: Publish) -> str:
    """The sha of the dev branch now: the policy is read there and the document's dev sha must be at or behind it."""
    if not (tip := ref(p, p.dev_branch)):
        raise InfraError(f"no branch {p.dev_branch}")
    return tip


def read_policy(p: Publish, tip: str) -> policy.Policy:
    """Check 2: the policy of the repo at the dev branch tip ``tip`` (contents API, read client; ``--policy`` overrides), valid: a kill switch
    or an exclusion committed after the run's dev sha holds."""
    try:
        if p.policy:
            return policy.parse(p.policy.read_text("utf-8"))
        try:
            text = base64.b64decode(p.read.get(f"repos/{p.repo}/contents/{policy.PATH}?ref={tip}")["content"]).decode()
        except GitHubError as error:
            if error.status != 404:
                raise
            text = ""  # no policy file: not opted in
        return policy.parse(text)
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
    """``text`` without the tokens of the two clients (as given and as the git header carries them)."""
    for client in (p.read, p.write):
        if token := getattr(client, "headers", {}).get("Authorization", "").partition(" ")[2]:
            text = text and text.replace(token, "***").replace(base64.b64encode(f"x-access-token:{token}".encode()).decode(), "***")
    return text


def finish(p: Publish, doc: Mapping | None, codes=(), *, refusal: Refusal | None = None, error: str | None = None, note: str | None = None,
           writes: Sequence[Mapping] | None = None) -> dict:
    """``publish.json``: what was done, from ``p.writes``, ``p.branch`` and ``p.pr`` (``writes`` only for a dry run's planned writes);
    written last, on every exit."""
    d = doc or {}
    b = d.get("branch") or {}
    out = {"schema": SCHEMA, "repo": p.repo, "line": d.get("line"), "lane": p.lane, "codes": list(dict.fromkeys([*d.get("codes", []), *codes, *p.codes])),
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
    except (InfraError, GitHubError) as error:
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
    if not p.can_write:  # the document said dry run, the policy at the tip does not: no write with any other token
        raise InfraError("no App token: the document is a dry run, the policy at the dev tip is not")
    line = doc["line"]
    if BRANCH_OPS & set(ops) and p.read.get(f"repos/{p.repo}/git/ref/heads/release-{line}")["object"]["sha"] != doc["base"]["sha"]:
        return finish(p, doc, ["line: base-moved"])
    anchor(p, doc, tip)
    if ops == ["close-pr"]:
        return close_pr(p, doc, pol)
    repo_id = p.read.graphql("query($owner:String!,$name:String!){repository(owner:$owner,name:$name){id}}",
                             dict(zip(("owner", "name"), p.repo.split("/"))))["repository"]["id"] if BRANCH_OPS & set(ops) else None
    return publish_bundle(p, doc, pol, ops, repo_id)


def anchor(p: Publish, doc: Mapping, tip: str) -> None:
    """The dev sha is on the dev branch: ``compare/<dev sha>...<tip>`` is ``identical`` or ``ahead`` (the branch tip is at or past it)."""
    try:
        status = p.read.get(f"repos/{p.repo}/compare/{doc['dev']['sha']}...{tip}?per_page=1")["status"]
    except GitHubError as error:
        if error.status not in (404, 422):
            raise
        status = f"unknown to GitHub ({error.status})"
    if status not in ("identical", "ahead"):
        raise Refusal("dev-anchor", f"{doc['dev']['sha']} is {status} against {p.dev_branch}")


def pause(p: Publish) -> None:
    if p.wrote:
        p.sleep(PAUSE)
    p.wrote = True


def mutate(p: Publish, method: str, path: str, payload: Any) -> Any:
    """A write call: the App client, a pause after the first."""
    pause(p)
    return p.write.request(method, path, payload)


def ours(p: Publish, raw: Mapping, line: str, lane: str | None = None) -> bool:
    """``raw`` (``GET pulls/{n}``) is the backport PR of ``lane`` (default: this one) of ``line``: from ``sca-backport/<lane>/release-X.Y`` of this repo into
    ``release-X.Y``."""
    return raw["head"]["ref"] == state.BRANCH.format(lane=lane or p.lane, line=line) and raw["base"]["ref"] == f"release-{line}" and (raw["head"].get("repo") or {}).get("full_name") == p.repo


def window_exit(p: Publish, pol: policy.Policy, line: str) -> str | None:
    """The line code of a window exit as ``evaluate`` derives it now (the window of the repo's branches and tags, then the policy at the dev
    tip), or None for a line in the window."""
    return "line: outside-window" if line not in evaluate.survey(p.read, p.repo)[2] else pol.line_code(line, p.now.date())


def close_pr(p: Publish, doc: Mapping, pol: policy.Policy) -> dict:
    """The window exit (10.3): close the open PR the plan names, after a comment built here from the line code. The target is the newest PR
    of the line (``state.newest_pr``), open, on ``sca-backport/release-X.Y`` into ``release-X.Y``, with the plan's number; the branch stays.
    The line code must be the one the repo state gives now (``window-exit`` refusal otherwise)."""
    (op,), line = doc["planned_writes"], doc["line"]
    pr = state.newest_pr(p.read, p.repo, line, p.lane)
    if pr is None or pr.number != op["number"]:
        bad(f"the newest PR of {line} is {pr and pr.number}, the plan closes {op['number']}")
    p.pr = {"number": pr.number, "url": pr.url or None}
    if pr.state != "open":
        return finish(p, doc)
    if not ours(p, p.read.get(f"repos/{p.repo}/pulls/{pr.number}"), line):
        bad(f"PR {pr.number} is not the backport PR of {line}")
    if not (code := next((c for c in doc["codes"] if c in CLOSING), None)):
        bad("no line code names why the PR closes")
    if (now := window_exit(p, pol, line)) != code:
        raise Refusal("window-exit", f"the document closes PR {pr.number} for {code}, the repo state now gives {now or 'a line in the window'}")
    base, text = f"repos/{p.repo}", f"Closed by the security backport: {code}. Release line {line} {CLOSING[code]}; the branch {doc['branch']['name']} is kept."
    if not any(c.get("body") == text and (c.get("user") or {}).get("login") == f"{p.app.slug}[bot]" for c in p.read.pages(f"{base}/issues/{pr.number}/comments")):
        mutate(p, "POST", f"{base}/issues/{pr.number}/comments", {"body": text})  # once: a rerun after a failed close finds it
        p.writes.append({"op": "comment", "number": pr.number, "code": code})
    mutate(p, "PATCH", f"{base}/pulls/{pr.number}", {"state": "closed"})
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
    return g, verify.verify(g, doc, verify.read(g, base, tip), dev_sha=dev, policy=pol, age=hygiene.Age(p.registry, p.min_age_days, p.now), app=p.app)


def publish_bundle(p: Publish, doc: Mapping, pol: policy.Policy, ops: list[str], repo_id: str | None) -> dict:
    """Steps 4 to 7: verify the bundle (when there is one), read the PR and re-render its body, decide and write the branch, write the PR. Every
    read and check comes before the first write. An open PR labelled ``state.HOLD`` gets no branch write, whatever the plan says (10.3)."""
    codes = []
    with tempfile.TemporaryDirectory(prefix="sca-publish-", ignore_cleanup_errors=True) as tmp:
        g, verified = check_bundle(p, doc, pol, Path(tmp))
        raw = target(p, doc, ops)
        body = rendered(p, doc, raw) if PR_OPS & set(ops) else None
        if doc["pr"]["label"] not in (None, job.label("critical"), job.label("routine")):
            bad(f"not a priority label: {doc['pr']['label']!r}")
        newest = state.newest_pr(p.read, p.repo, doc["line"], p.lane) if BRANCH_OPS & set(ops) else None
        held = bool(raw and state.HOLD in {x["name"] for x in raw.get("labels", [])}) or bool(newest and newest.state == "open" and state.HOLD in newest.labels)
        if held:
            codes.append("line: held")
        elif BRANCH_OPS & set(ops):
            write_branch(p, g, doc, verified, repo_id)
        else:
            p.branch = {"action": doc["branch"]["action"]}
        if body is not None:
            write_pr(p, doc, body, raw, held)
            if p.pr.get("action") == "created":
                relink_sibling(p, p.pr["number"])
    return finish(p, doc, codes)


def target(p: Publish, doc: Mapping, ops: list[str]) -> dict | None:
    """The open backport PR of the line (``GET pulls/{n}``), or None when a new one is due. An update needs the planned PR open; a create
    finds an open one when it was already made (a rerun, a parallel instance) and updates that one instead (4.2)."""
    if not PR_OPS & set(ops):
        return None
    line, planned = doc["line"], next(w.get("number") for w in doc["planned_writes"] if w["op"] in PR_OPS)
    pr = state.newest_pr(p.read, p.repo, line, p.lane)
    if pr is None or pr.state != "open":
        if "update-pr" in ops:
            raise Conflict(f"the planned PR {planned} is not open any more")
        return None
    if "update-pr" in ops and pr.number != planned:
        raise Conflict(f"the open PR of {line} is {pr.number}, the plan updates {planned}")
    raw = p.read.get(f"repos/{p.repo}/pulls/{pr.number}")
    if not ours(p, raw, line):
        bad(f"PR {pr.number} is not the backport PR of {line}")
    return raw


def kept(doc: Mapping) -> Sequence[str] | None:
    """The marker fields a body keeps from the PR's own marker, as ``run`` renders it: a branch that is not rewritten (``blocked``, ``line:
    held``: ``render.KEEP``); None for a full body."""
    return render.KEEP if doc["branch"]["action"] == "blocked" or "line: held" in doc["codes"] else None


def rendered(p: Publish, doc: Mapping, raw: Mapping | None) -> str:
    """Step 5: the body ``publish`` writes is its own render of the document; it must equal ``pr-body.md``, stay under the limit and carry the
    marker the document implies."""
    fields, keep = kept(doc), None
    if fields is None:
        text = render.body(doc)
    elif raw is None:
        bad("a body that keeps the PR's marker, without an open PR")
    else:
        keep = state.parse_marker(raw.get("body"))
        text = render.patch(raw.get("body") or "", doc, keep, fields)
    path = p.artifact / job.BODY
    neutral = lambda body: render.relink(body, p.repo, None)  # noqa: E731  the link to the other lane's PR is read from GitHub below, not from the artifact
    if path.stat().st_size > 4 * render.LIMIT or neutral(path.read_text("utf-8")) != neutral(text):
        bad(f"{job.BODY} is not the body the document renders to")
    text = render.relink(text, p.repo, sibling(p))
    implied = {"hash": doc["need"]["hash"], "base_sha": doc["base"]["sha"]}
    implied |= {k: getattr(keep, k) for k in (fields or ()) if keep and k in implied}
    marker = state.parse_marker(text)
    if len(text) >= render.LIMIT or marker is None or {k: getattr(marker, k) for k in implied} != implied:
        bad("the body is over the limit or its marker is not the document's")
    return text


def sibling(p: Publish) -> int | None:
    """The number of the other lane's open PR of the line (10.3)."""
    pr = state.newest_pr(p.read, p.repo, p.line, next(x for x in policy.LANES if x != p.lane))
    return pr.number if pr and pr.state == "open" else None


def relink_sibling(p: Publish, number: int | None) -> None:
    """The link of the other PR is best effort: this lane's own write is done, a failure of the other PR's refresh is a code, not a failure (10.3)."""
    try:
        refresh_sibling(p, number)
    except (GitHubError, InfraError):
        p.codes.append("pr: sibling-refresh-failed")


def refresh_sibling(p: Publish, number: int | None) -> None:
    """After this lane's PR was created (``number``) or closed (None) the other lane's open PR links to it: its body only, the marker, the branch and
    the labels as they were (10.3)."""
    other = next(x for x in policy.LANES if x != p.lane)
    pr = state.newest_pr(p.read, p.repo, p.line, other)
    if pr is None or pr.state != "open":
        return
    if not ours(p, raw := p.read.get(f"repos/{p.repo}/pulls/{pr.number}"), p.line, other):
        bad(f"PR {pr.number} is not the backport PR of {p.line} {other}")
    if (text := render.relink(raw.get("body") or "", p.repo, number)) != raw.get("body"):
        mutate(p, "PATCH", f"repos/{p.repo}/pulls/{pr.number}", {"body": text})
        p.writes.append({"op": "update-pr", "number": pr.number, "sibling": number})


def ref(p: Publish, name: str) -> str | None:
    try:
        return p.read.get(f"repos/{p.repo}/git/ref/heads/{name}")["object"]["sha"]
    except GitHubError as error:
        if error.status != 404:
            raise
        return None


def above(p: Publish, base: str, cur: str) -> tuple[str, list[str] | None]:
    """``(tree of cur, messages of base..cur oldest first)``; the messages are None unless the branch runs linear from ``base`` to ``cur``."""
    tree = p.read.get(f"repos/{p.repo}/git/commits/{cur}")["tree"]["sha"]
    if cur == base:
        return tree, []
    listed = list(p.read.pages(f"repos/{p.repo}/compare/{base}...{cur}?per_page=100", "commits"))
    chain = [base, *(c["sha"] for c in listed)]
    linear = bool(listed) and chain[-1] == cur and all([x["sha"] for x in c["parents"]] == [prev] for prev, c in zip(chain, listed))
    return tree, [c["commit"]["message"] for c in listed] if linear else None


def rerun(p: Publish, doc: Mapping, verified: Verified, cur: str) -> bool:
    """The rerun rule (4.2): the branch already holds the verified stack: its tip tree is the verified tip tree and the stack ids of
    ``release-X.Y..tip`` are ``doc.stack``. Content only: shas are never compared (a signed API commit gets a new sha each time)."""
    tree, messages = above(p, verified.base, cur)
    return messages is not None and tree == verified.commits[-1].tree and reconcile.stack_of(messages) == list(doc["stack"])


def stale_lease(error: GitHubError) -> bool:
    """The one place that knows the answer of ``updateRefs`` to a stale ``beforeOid`` (O3); any other error is a failure."""
    return error.status == 200 and any(isinstance(e, dict) and STALE.fullmatch(str(e.get("message", ""))) for e in error.errors)


def ref_exists(error: GitHubError) -> bool:
    return error.status == 422 and "Reference already exists" in str(error)


def write_branch(p: Publish, g: Git, doc: Mapping, verified: Verified, repo_id: str | None) -> None:
    """Step 6: the branch decision on the current ref ``cur`` (the rerun rule first), then the objects and the one ref call. ``created``: no
    ref yet, ``POST git/refs``; ``updated``: the branch commits are the bundle's first ``k`` (stack ids per commit) and ``tree(cur)`` is the
    tree of bundle commit ``k``: the rest is appended on ``cur`` (fast-forward); ``rebuilt``: all commits on Base, ``force``. Both under the
    lease ``beforeOid`` = ``cur``. A lost race re-reads the ref: the rerun rule, else ``Conflict``. Sets ``p.branch``, records the ref write."""
    name, prev, planned = doc["branch"]["name"], doc["branch"]["prev_sha"], doc["branch"]["action"]
    cur, commits = ref(p, name), verified.commits
    if cur and rerun(p, doc, verified, cur):
        p.branch = {"action": "noop", "prev_sha": cur, "head_sha": cur}
        return
    if cur is None and (planned != "created" or prev is not None) or cur is not None and (planned == "created" or cur != prev):
        raise Conflict(f"the branch is at {cur}, the plan ({planned}) was made on {prev}")
    start, parent = 0, verified.base
    if cur:
        tree, messages = above(p, verified.base, cur)
        k = len(messages) if messages is not None else -1
        ids = [state.stack_ids(c.message) for c in commits]
        if 0 <= k < len(commits) and [state.stack_ids(m) for m in messages] == ids[:k] and tree == (commits[k - 1].tree if k else g("rev-parse", f"{verified.base}^{{tree}}")):
            start, parent = k, cur
    action = "created" if cur is None else "updated" if parent == cur else "rebuilt"
    tip = write_commits(p, g, commits[start:], parent, commits[start - 1].tree if start else g("rev-parse", f"{verified.base}^{{tree}}"))
    try:
        if cur is None:
            mutate(p, "POST", f"repos/{p.repo}/git/refs", {"ref": f"refs/heads/{name}", "sha": tip})
        else:
            pause(p)
            p.write.graphql(UPDATE_REFS, {"input": {"repositoryId": repo_id, "refUpdates": [
                {"name": f"refs/heads/{name}", "beforeOid": cur, "afterOid": tip, "force": action == "rebuilt"}]}})
    except GitHubError as error:
        if not (ref_exists(error) if cur is None else stale_lease(error)):
            raise
        now = ref(p, name)
        if now and rerun(p, doc, verified, now):
            p.branch = {"action": "noop", "prev_sha": now, "head_sha": now}
            return
        raise Conflict(f"the branch moved to {now} during the write") from error
    p.writes.append({"op": "create-branch" if cur is None else "update-branch", "mode": action, "commits": len(commits) - start, "prev_sha": cur, "head_sha": tip})
    p.branch = {"action": action, "prev_sha": cur, "head_sha": tip}


def write_commits(p: Publish, g: Git, commits: Sequence[verify.Commit], parent: str, tree: str) -> str:
    """The verified commits recreated through the API on ``parent`` (whose tree is ``tree``): each blob an entry changes to that this run has
    not uploaded yet, the tree on the parent's (a self-check against the bundle tree, ``InfraError`` before any ref write), the commit with
    the App as author and committer and the bundle commit's dates and message. Returns the new tip."""
    name, email = p.app.author[:-1].split(" <")
    made: set[str] = set()
    for c in commits:
        for e in c.entries:
            if e.new and e.new != e.old and e.new not in made:
                data = g.raw("cat-file", "blob", e.new).stdout
                if mutate(p, "POST", f"repos/{p.repo}/git/blobs", {"content": base64.b64encode(data).decode(), "encoding": "base64"})["sha"] != e.new:
                    raise InfraError(f"self-check: the blob of {e.path} did not keep its id {e.new}")
                made.add(e.new)
        items = [{"path": e.path, "mode": e.mode, "type": "blob", "sha": e.new} for e in c.entries]
        if (got := mutate(p, "POST", f"repos/{p.repo}/git/trees", {"base_tree": tree, "tree": items})["sha"]) != c.tree:
            raise InfraError(f"self-check: the tree of {c.sha} came out as {got}, the bundle has {c.tree}")
        parent = mutate(p, "POST", f"repos/{p.repo}/git/commits", {"message": c.message, "tree": c.tree, "parents": [parent],
                        "author": {"name": name, "email": email, "date": c.author_date}, "committer": {"name": name, "email": email, "date": c.committer_date}})["sha"]
        tree = c.tree
    return parent


def write_pr(p: Publish, doc: Mapping, body: str, raw: Mapping | None, held: bool = False) -> None:
    """Step 7: a new draft PR with the priority label, or the open one updated: its body when it differs, the priority label swapped (the
    other priority label removed); a branch that is not rewritten (``blocked``, held by the document or by the PR's label) gets its body
    only. Never ``hold``, ``draft`` or ``state``. Sets ``p.pr``, records each write."""
    line, label = doc["line"], doc["pr"]["label"]
    if raw is None:
        try:
            made = mutate(p, "POST", f"repos/{p.repo}/pulls", {"title": TITLES[p.lane].format(line=line, dev=p.dev_branch), "head": doc["branch"]["name"],
                                                               "base": f"release-{line}", "body": body, "draft": True})
        except GitHubError as error:  # made meanwhile (4.2): update that one
            if not (error.status == 422 and any("already exists" in str(e.get("message", "")) for e in error.errors if isinstance(e, dict))):
                raise
            raw = target(p, {**doc, "planned_writes": [{"op": "create-pr"}]}, ["create-pr"])
            if raw is None:
                raise InfraError("GitHub says the PR exists, none is open") from error
        else:
            p.pr = {"number": made["number"], "url": made.get("html_url"), "action": "created"}
            p.writes.append({"op": "create-pr", "number": made["number"], "labels": []})
            if label:
                mutate(p, "POST", f"repos/{p.repo}/issues/{made['number']}/labels", {"labels": [label]})
                p.writes[-1]["labels"] = [label]
            return
    n, start = raw["number"], len(p.writes)
    p.pr = {"number": n, "url": raw.get("html_url"), "action": "none"}  # a rerun finds it done
    if raw.get("body") != body:
        mutate(p, "PATCH", f"repos/{p.repo}/pulls/{n}", {"body": body})
        p.writes.append({"op": "update-pr", "number": n})
    have = {x["name"] for x in raw.get("labels", [])}
    if label and not (held or doc["branch"]["action"] == "blocked" or "line: held" in doc["codes"]):
        other = job.label("routine" if label == job.label("critical") else "critical")
        if label not in have:
            mutate(p, "POST", f"repos/{p.repo}/issues/{n}/labels", {"labels": [label]})
            p.writes.append({"op": "label", "number": n, "add": label})
        if other in have:
            mutate(p, "DELETE", f"repos/{p.repo}/issues/{n}/labels/{quote(other, safe='')}", None)
            p.writes.append({"op": "label", "number": n, "remove": other})
    if len(p.writes) > start:
        p.pr["action"] = "updated"
