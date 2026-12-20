"""The GitLab adapter of the Forge port: REST v4 reads, the merge request writes with the write token, the branch write by a push under a lease. The reads of
commits and trees are the host-neutral ``LocalGit`` on the clone. Everything that names GitLab lives here (and in ``glapi``, ``gitlab_ci``, ``gitlab_push``)."""

from __future__ import annotations

import base64
import os
import re
import tempfile
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from urllib.parse import quote

from .. import findings
from ..state import parse_marker
from . import gitlab_ci, gitlab_push
from .glapi import GitLab, GitLabError
from .localgit import LocalGit
from .port import Ci, Commit, Conflict, Identity, Limits, Objects, Pr, Setup, Tree

READ_TOKEN, WRITE_TOKEN = "SCA_GITLAB_READ_TOKEN", "SCA_GITLAB_WRITE_TOKEN"
CREDENTIALS = f"reads with {READ_TOKEN}, writes with {WRITE_TOKEN}, which a dry run does not need"
IDENTITY = re.compile(r"[^<>]+ <[^<>\s]+@[^<>\s]+>")
DRAFT = "Draft: "
PROTECTED, POLICY = (".gitlab-ci.yml", ".gitlab/"), ".gitlab/sca-backport.toml"


def auth(token: str | None, server: str) -> dict[str, str]:
    """The environment of one git call that sends ``token`` as an HTTP header (never in the URL, the argv or the repo's config), scoped to the GitLab
    ``server`` (``http.<server>/.extraheader``) so that git and git-lfs never send it to another host."""
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"http.{server.rstrip('/')}/.extraheader",
            "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic " + base64.b64encode(f"oauth2:{token}".encode()).decode()} if token else {}


def redacted(token: str | None, text: str | None) -> str | None:
    """``text`` without ``token`` (as given and as the git header carries it)."""
    if token and text:
        text = text.replace(token, "***").replace(base64.b64encode(f"oauth2:{token}".encode()).decode(), "***")
    return text


class GitLabLinks:
    def __init__(self, forge: GitLabForge) -> None:
        self.forge = forge

    def pr_url(self, number: int) -> str:
        return f"{self.forge.project()['web_url']}/-/merge_requests/{number}"

    def commit_url(self, sha: str) -> str:
        return f"{self.forge.project()['web_url']}/-/commit/{sha}"

    def rerun(self, line: str) -> str:
        return f"Run a new pipeline of the backport (CI/CD, Pipelines, Run pipeline) with the variable `SCA_BACKPORT_LINE` = `{line}`."


def pr_of(raw: Mapping) -> Pr:
    """The merge request of a ``merge_requests`` answer; ``body`` is the description as stored, the marker its last line."""
    body, merged = raw.get("description"), raw["state"] == "merged"
    return Pr(raw["iid"], "open" if raw["state"] in ("opened", "locked") else "closed", merged, frozenset(raw.get("labels") or ()), parse_marker(body), raw.get("sha"),
              (raw.get("merge_commit_sha") or raw.get("squash_commit_sha") or raw.get("sha")) if merged else None, raw.get("web_url", ""), body,
              raw["source_branch"], raw["target_branch"], raw["source_project_id"] == raw["target_project_id"], bool(raw.get("draft")))


class GitLabForge:
    """The reads. ``project`` is the id or the path of the project, ``identity`` the ``Name <email>`` of the commits of the engine (own commits and the
    commits written have it as author and committer), ``bot`` the user of the write token (its notes are the engine's own); ``token`` goes to git as a
    header; ``scan_ref`` and ``scan_job`` name the pipeline ref and the job whose artifact is the report."""

    def __init__(self, gl: GitLab, project: str, identity: str, bot: str | None = None, token: str | None = None, clone_url: str | None = None,
                 scan_ref: str = "sca-daily", scan_job: str = "sca-scan") -> None:
        self.gl, self.repo, self.who, self.bot, self.token, self.clone_url = gl, project, identity, bot, token, clone_url
        self.path, self.scan, self.info = f"projects/{quote(project, safe='')}", (scan_ref, scan_job), None
        self.server = re.sub(r"/api/v4$", "", gl.api)
        self.links, self.local = GitLabLinks(self), LocalGit(self)

    def project(self) -> dict:
        """The project as the host gives it (read once): its web URL, clone URL and CI configuration path."""
        if self.info is None:
            self.info = self.gl.get(self.path)
        return self.info

    # facts
    def identity(self) -> Identity:
        return Identity(self.who)

    def limits(self) -> Limits:
        config = self.project().get("ci_config_path")
        return Limits(60000, (*PROTECTED, *([config] if config else [])), POLICY)

    def remote(self) -> tuple[str, Mapping[str, str]]:
        return self.clone_url or self.project()["http_url_to_repo"], auth(self.token, self.server)

    def redact(self, text: str | None) -> str | None:
        return redacted(self.token, text)

    # repo reads
    def branch_sha(self, name: str) -> str | None:
        try:
            return self.branch_tip(name)
        except GitLabError as error:
            if error.status != 404:
                raise
            return None

    def branch_tip(self, name: str) -> str:
        return self.gl.get(f"{self.path}/repository/branches/{quote(name, safe='')}")["commit"]["id"]

    def list_branches(self, prefix: str) -> dict[str, str]:
        found = self.gl.pages(f"{self.path}/repository/branches?search={quote('^' + prefix, safe='')}")
        return {b["name"]: b["commit"]["id"] for b in found if b["name"].startswith(prefix)}

    def list_tags(self) -> list[str]:
        return [t["name"] for t in self.gl.pages(f"{self.path}/repository/tags")]

    def read_file(self, ref: str, path: str, required: bool = False) -> bytes | None:
        try:
            return self.gl.raw(f"{self.path}/repository/files/{quote(path, safe='')}/raw?ref={quote(ref, safe='')}")
        except GitLabError as error:
            if required or error.status != 404:
                raise
            return None

    def list_tree(self, ref: str) -> Tree:
        return self.local.list_tree(ref)

    def read_blob(self, sha: str) -> bytes:
        return self.local.read_blob(sha)

    def commit_tree(self, sha: str) -> str:
        return self.local.commit_tree(sha)

    def commits_above(self, base: str, head: str) -> list[Commit]:
        return self.local.commits_above(base, head)

    def relation(self, a: str, b: str) -> str:
        return self.local.relation(a, b)

    # merge requests
    def pr_of_branch(self, head: str) -> Pr | None:
        found = [pr_of(raw) for raw in self.gl.pages(f"{self.path}/merge_requests?source_branch={quote(head, safe='')}&state=all")]
        return max((pr for pr in found if pr.same_repo), key=lambda pr: pr.number, default=None)

    def open_pr_heads(self) -> list[str]:
        return [raw["source_branch"] for raw in self.gl.pages(f"{self.path}/merge_requests?state=opened")]

    def get_pr(self, number: int) -> Pr:
        return pr_of(self.gl.get(f"{self.path}/merge_requests/{number}"))

    def own_comments(self, number: int) -> list[str]:
        return [n["body"] for n in self.gl.pages(f"{self.path}/merge_requests/{number}/notes?sort=asc") if not n.get("system") and (n.get("author") or {}).get("username") == self.bot]

    # CI and findings
    def ci_states(self, base_branch: str, pr: Pr, base_sha: str) -> tuple[Ci, Ci]:
        """The head pipeline of the merge request (not a pipeline matched by the sha: a merged results pipeline carries the sha of the merge ref; one of an
        older head, or none, is pending) and the latest pipeline of Base."""
        head = gitlab_ci.head_of(self.gl.get(f"{self.path}/merge_requests/{pr.number}"), pr.head_sha)
        return gitlab_ci.read(self.gl, self.path, head, pr.head_sha), gitlab_ci.read(self.gl, self.path, gitlab_ci.of_commit(self.gl, self.path, base_sha), base_sha)

    def scan_findings(self, max_age, now: datetime) -> findings.Findings:
        return gitlab_ci.scan(self.gl, self.path, *self.scan, max_age, now)


class GitLabWriter:
    """The writes, with the write token: the merge request verbs of the REST API and the branch by a push under a lease; ``read`` gives the identity and the remote."""

    def __init__(self, gl: GitLab, read: GitLabForge, token: str | None = None) -> None:
        self.gl, self.read, self.token = gl, read, token

    def prepare(self) -> None:
        """The project (its clone URL), read with the read credential before the checks of the plan."""
        self.read.project()

    def redact(self, text: str | None) -> str | None:
        return redacted(self.token, self.read.redact(text))

    def call(self, pause: Callable[[], None], method: str, path: str, payload: dict) -> dict:
        pause()
        return self.gl.request(method, f"{self.read.path}/{path}", payload)

    def write_branch(self, name: str, prev: str | None, parent: str, source: Objects, commits: Sequence, pause: Callable[[], None]) -> str:
        """The verified commits rebuilt by plumbing on ``parent`` in a fresh repo (author and committer = the identity, the dates and messages of the
        bundle), then one push of ``<tip>:refs/heads/<name>`` under ``--force-with-lease=<ref>:<prev or empty>`` (forced when the tip does not descend from
        ``prev``): the host checks the old tip. The answer is settled, never retried. Returns the tip."""
        url, _ = self.read.remote()
        ref = f"refs/heads/{name}"
        with tempfile.TemporaryDirectory(prefix="sca-push-", ignore_cleanup_errors=True) as repo:
            tip = gitlab_push.stack(repo, source.path, parent, commits, self.read.who)
            pause()
            done = gitlab_push.run(repo, "push", "--porcelain", "--no-follow-tags", f"--force-with-lease={ref}:{prev or ''}", url, f"{tip}:{ref}",
                                   env=auth(self.token, self.read.server), allow=("https",) if url.startswith("https://") else ("file",))
        gitlab_push.settled(done, ref, prev, self.redact)
        return tip

    def create_draft_pr(self, head: str, base: str, title: str, body: str, pause: Callable[[], None]) -> Pr:
        try:
            made = self.call(pause, "POST", "merge_requests", {"source_branch": head, "target_branch": base, "title": DRAFT + title, "description": body})
        except GitLabError as error:
            if error.status == 409:
                raise Conflict("exists", str(error)) from error
            raise
        return Pr(made["iid"], "open", False, frozenset(), None, None, url=made.get("web_url") or "", head=head, base=base, draft=bool(made.get("draft")))

    def update_pr(self, number: int, pause: Callable[[], None], *, body: str | None = None, close: bool = False) -> None:
        self.call(pause, "PUT", f"merge_requests/{number}", {"state_event": "close"} if close else {"description": body})

    def set_label(self, number: int, name: str, present: bool, pause: Callable[[], None]) -> None:
        self.call(pause, "PUT", f"merge_requests/{number}", {"add_labels" if present else "remove_labels": name})

    def comment(self, number: int, text: str, pause: Callable[[], None]) -> None:
        self.call(pause, "POST", f"merge_requests/{number}/notes", {"body": text})


def add_arguments(parser, publish: bool = False) -> None:
    """The arguments of this adapter: the API base (``--repo`` is the project id or path), the identity of the commits, the scan pipeline."""
    group = parser.add_argument_group("gitlab", CREDENTIALS if publish else None)
    group.add_argument("--gitlab-api", help="the API base, https://<host>/api/v4 (CI_API_V4_URL); --repo is the project id or path")
    group.add_argument("--commit-identity", help="`Name <email>`: the author and committer of the commits the backport writes, and so of those it recognises as its own")
    group.add_argument("--gitlab-scan-ref", default="sca-daily", help="the ref of the pipelines whose scan job gives the findings")
    group.add_argument("--gitlab-scan-job", default="sca-scan", help="the name of the scan job (its artifact report.json is the findings)")
    if publish:
        group.add_argument("--gitlab-bot", help="the username of the user of the write token: its merge request notes are the backport's own")


def reader(args, publish: bool = False) -> GitLabForge:
    """The read side from the CLI inputs and the environment; ``Setup`` (text, short text for the outputs) when a credential or an input is missing."""
    token = os.environ.get(READ_TOKEN)
    if not token:
        raise Setup(f"no read token, set {READ_TOKEN}", f"no {READ_TOKEN}")
    if not args.gitlab_api:
        raise Setup("no API base, give --gitlab-api", "no gitlab api")
    if not (args.commit_identity and IDENTITY.fullmatch(args.commit_identity)):
        raise Setup("no commit identity, give --commit-identity 'Name <email>'", "no commit identity")
    if publish and not args.gitlab_bot:
        raise Setup("no bot user, give --gitlab-bot", "no gitlab bot")
    return GitLabForge(GitLab(token, args.gitlab_api), args.repo, args.commit_identity, getattr(args, "gitlab_bot", None), token, getattr(args, "clone_url", None),
                       args.gitlab_scan_ref, args.gitlab_scan_job)


def writer(read: GitLabForge) -> tuple[GitLabWriter, bool]:
    """The write side with the write token and whether there is one (a dry run needs none: a lane that must write then fails)."""
    token = os.environ.get(WRITE_TOKEN)
    return GitLabWriter(GitLab(token or "", read.gl.api), read, token), bool(token)
