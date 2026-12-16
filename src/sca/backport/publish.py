"""``sca backport publish``: the only write path. Git runs here through ``PublishGit`` only. ``run`` checks the artifact and the repo state
(section 2 of the M6 spec: schema, identity of repo and line, policy at the anchored dev sha, base moved, dev anchor), then closes a PR that
left the window or hands the bundle to the branch and PR writes; every refusal and failure writes nothing (``publish.json`` says why)."""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import gitrepo, job, policy, state
from .ghapi import GitHub, GitHubError
from .gitrepo import Git
from .verify import Identity, InfraError, Refusal

SCHEMAS = Path(__file__).resolve().parents[3] / "schema"
SCHEMA = 1  # of publish.json
MAX_DOC = 8 << 20  # bytes of backport.json read
PAUSE = 1.0  # seconds between two mutating calls (secondary rate limits)
BRANCH_OPS, PR_OPS = {"create-branch", "update-branch"}, {"create-pr", "update-pr"}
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
        return g


@dataclass
class Publish:
    """One publish. ``read`` (the workflow token) makes every read, ``write`` (the App token) every write; ``line`` is checked when given."""
    read: GitHub
    write: GitHub
    repo: str
    artifact: Path
    app: Identity
    output: Path
    line: str = ""
    clone: Callable[[Path], Git] | None = None
    sleep: Callable[[float], None] = time.sleep
    dev_branch: str = "development"
    dry_run: bool = False
    policy: Path | None = None  # a local policy file instead of the one at ``doc.dev.sha``
    wrote: bool = False


def exit_code(out: Mapping) -> int:
    return 1 if "failed" in out["codes"] else 0


def invalid(value: Any, schema: Mapping, where: str = "$") -> list[str]:
    """The violations of the JSON Schema subset the engine's schemas use (type, enum, const, pattern, minimum, maxItems, items, required,
    properties, additionalProperties, anyOf); stdlib only, so ``publish`` can check ``backport.json`` without ``jsonschema``."""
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
    if isinstance(value, str) and "pattern" in schema and not re.search(schema["pattern"], value):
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
    """Check 1 (identity): the document is of this repo and line, its branch is the line's backport branch, its dev sha is a sha."""
    if doc["repo"] != p.repo or (p.line and doc["line"] != p.line) or doc["branch"]["name"] != state.BRANCH.format(line=doc["line"]):
        raise Refusal("identity-of-line", f"document of {doc['repo']} {doc['line']} {doc['branch']['name']}, publish of {p.repo} {p.line or 'any line'}")
    if not re.fullmatch(r"[0-9a-f]{40}", doc["dev"]["sha"]):
        raise Refusal("dev-anchor", f"dev sha {doc['dev']['sha'][:60]!r} is not a commit sha")


def read_policy(p: Publish, doc: Mapping) -> policy.Policy:
    """Check 2: the policy of the repo at ``doc.dev.sha`` (contents API, read client; ``--policy`` overrides), valid."""
    try:
        if p.policy:
            return policy.parse(p.policy.read_text("utf-8"))
        try:
            text = base64.b64decode(p.read.get(f"repos/{p.repo}/contents/{policy.PATH}?ref={doc['dev']['sha']}")["content"]).decode()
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
    if ops == ["close-pr"]:
        return ops if isinstance(doc["planned_writes"][0].get("number"), int) else bad("a close-pr without a number")
    if "close-pr" in ops or len(BRANCH_OPS & set(ops)) > 1 or len(PR_OPS & set(ops)) > 1 or len(ops) != len(set(ops)):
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


def finish(p: Publish, doc: Mapping | None, codes=(), *, pr: Mapping | None = None, writes=(), refusal=None, error=None, branch: Mapping | None = None) -> dict:
    """``publish.json``: what was done (nothing unless ``writes`` or ``branch``/``pr`` say so); written last."""
    d = doc or {}
    b = d.get("branch") or {}
    out = {"schema": SCHEMA, "repo": p.repo, "line": d.get("line"), "codes": list(dict.fromkeys([*d.get("codes", []), *codes])),
           "branch": {"name": b.get("name"), "action": "noop", "prev_sha": b.get("prev_sha"), "head_sha": b.get("head_sha"), **(branch or {})},
           "pr": {"number": (d.get("pr") or {}).get("number"), "url": (d.get("pr") or {}).get("url"), "action": "none", **(pr or {})},
           "writes": list(writes), "refusal": refusal, "error": error}
    p.output.write_text(json.dumps(out, indent=2) + "\n", "utf-8")
    return out


def run(p: Publish) -> dict:
    """Verify and publish the artifact; returns ``publish.json``. A ``Refusal`` is ``line: verify-failed`` (exit 0), anything else that goes
    wrong is ``failed`` (exit 1); both write nothing to GitHub."""
    doc = None
    try:
        doc = load(p)
        identity(p, doc)
        pol = read_policy(p, doc)
        ops = plan(doc)
        if not pol.enabled or (ops != ["close-pr"] and pol.lines.get(doc["line"], policy.LinePolicy()).exclude):
            bad("the policy is not enabled or excludes the line")
        if "failed" in doc["codes"] or doc.get("error"):
            bad(doc.get("error") or "the run failed")
        artifact_files(p, ops)
        return proceed(p, doc, pol, ops)
    except Refusal as refusal:
        return finish(p, doc, ["line: verify-failed"], refusal={"rule": refusal.rule, "detail": refusal.detail[:500]})
    except (InfraError, GitHubError) as error:
        return finish(p, doc, ["failed"], error=str(error)[:500])


def proceed(p: Publish, doc: Mapping, pol: policy.Policy, ops: list[str]) -> dict:
    """Dry run, the reads of step 2, then the window-exit close or the bundle path."""
    if p.dry_run or pol.dry_run:  # only the policy and the flag decide, never ``doc.dry_run``
        return finish(p, doc, ["dry-run"], writes=doc["planned_writes"])
    if not ops:
        return finish(p, doc)
    line = doc["line"]
    if BRANCH_OPS & set(ops) and p.read.get(f"repos/{p.repo}/git/ref/heads/release-{line}")["object"]["sha"] != doc["base"]["sha"]:
        return finish(p, doc, ["line: base-moved"])
    anchor(p, doc)
    if ops == ["close-pr"]:
        return close_pr(p, doc)
    repo_id = p.read.graphql("query($owner:String!,$name:String!){repository(owner:$owner,name:$name){id}}",
                             dict(zip(("owner", "name"), p.repo.split("/"))))["repository"]["id"] if BRANCH_OPS & set(ops) else None
    return publish_bundle(p, doc, pol, ops, repo_id)


def anchor(p: Publish, doc: Mapping) -> None:
    """The dev sha is on the dev branch: ``compare/<dev sha>...<dev branch>`` is ``identical`` or ``ahead`` (the branch is at or past it)."""
    try:
        status = p.read.get(f"repos/{p.repo}/compare/{doc['dev']['sha']}...{p.dev_branch}?per_page=1")["status"]
    except GitHubError as error:
        if error.status not in (404, 422):
            raise
        status = f"unknown to GitHub ({error.status})"
    if status not in ("identical", "ahead"):
        raise Refusal("dev-anchor", f"{doc['dev']['sha']} is {status} against {p.dev_branch}")


def mutate(p: Publish, method: str, path: str, payload: Any) -> Any:
    """A write call: the App client, a pause after the first."""
    if p.wrote:
        p.sleep(PAUSE)
    p.wrote = True
    return p.write.request(method, path, payload)


def close_pr(p: Publish, doc: Mapping) -> dict:
    """The window exit (10.3): close the open PR the plan names, after a comment built here from the line code. The target is the newest PR
    of the line (``state.newest_pr``), open, on ``sca-backport/release-X.Y`` into ``release-X.Y``, with the plan's number; the branch stays."""
    (op,), line = doc["planned_writes"], doc["line"]
    pr = state.newest_pr(p.read, p.repo, line)
    if pr is None or pr.number != op["number"]:
        bad(f"the newest PR of {line} is {pr and pr.number}, the plan closes {op['number']}")
    info = {"number": pr.number, "url": pr.url or None}
    if pr.state != "open":
        return finish(p, doc, pr={**info, "action": "none"})
    raw = p.read.get(f"repos/{p.repo}/pulls/{pr.number}")
    if raw["head"]["ref"] != state.BRANCH.format(line=line) or raw["base"]["ref"] != f"release-{line}" or raw["head"].get("repo", {}).get("full_name", p.repo) != p.repo:
        bad(f"PR {pr.number} is not the backport PR of {line}")
    if not (code := next((c for c in doc["codes"] if c in CLOSING), None)):
        bad("no line code names why the PR closes")
    base = f"repos/{p.repo}"
    mutate(p, "POST", f"{base}/issues/{pr.number}/comments",
           {"body": f"Closed by the security backport: {code}. Release line {line} {CLOSING[code]}; the branch {doc['branch']['name']} is kept."})
    mutate(p, "PATCH", f"{base}/pulls/{pr.number}", {"state": "closed"})
    return finish(p, doc, pr={**info, "action": "closed"}, writes=[{"op": "comment", "number": pr.number, "code": code}, {"op": "close-pr", "number": pr.number}])


def publish_bundle(p: Publish, doc: Mapping, pol: policy.Policy, ops: list[str], repo_id: str | None) -> dict:
    """Seam of step 7: unpack and verify the bundle, re-render the body, decide the branch write, write branch and PR."""
    raise NotImplementedError("the bundle path follows in step 7 of M6")
