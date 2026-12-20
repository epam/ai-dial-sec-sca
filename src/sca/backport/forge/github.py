"""The GitHub adapter of the Forge port: the REST and GraphQL paths, the raw JSON shapes, the App identity and the Git Data API writes. Everything
that names GitHub lives here (and in ``ghapi`` and ``github_ci``)."""

from __future__ import annotations

import base64
import os
import re
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from urllib.parse import quote

from .. import findings
from ..state import parse_marker
from . import github_ci
from .ghapi import GitHub, GitHubError
from .port import (Ci, Commit, Objects, Conflict, ForgeError, Identity, Limits, NotFound, Pr, Setup, Tree)

CREDENTIALS = "reads with GITHUB_TOKEN, writes with SCA_APP_TOKEN, which a dry run does not need"
UPDATE_REFS = "mutation($input:UpdateRefsInput!){updateRefs(input:$input){clientMutationId}}"
REPOSITORY_ID = "query($owner:String!,$name:String!){repository(owner:$owner,name:$name){id}}"
STALE = re.compile(r"Expected [0-9a-f]{40} but ref \S+ is \S+")  # the fake's stale ``beforeOid`` message (O3: real GitHub's is recorded in the pilot)
LIMITS = Limits(60000, (".github/",), ".github/sca-backport.toml")


def auth(token: str | None) -> dict[str, str]:
    """The environment of one git call that sends ``token`` as an HTTP header (never in the URL, the argv or the repo's config). The header is scoped
    to the GitHub server (``http.<server>/.extraheader``, as ``actions/checkout`` does; the server is ``GITHUB_SERVER_URL``, ``https://github.com``
    by default), so that git and git-lfs never send it to another host: a ``lfs.url`` of the repo's ``.lfsconfig`` or a redirect to a storage host."""
    scope = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/") + "/"
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"http.{scope}.extraheader",
            "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic " + base64.b64encode(f"x-access-token:{token}".encode()).decode()} if token else {}


def bot(slug: str, user_id: int) -> Identity:
    """The identity of the commits of the App ``slug`` (RK4): ``<slug>[bot]`` with its noreply email."""
    return Identity(f"{slug}[bot] <{user_id}+{slug}[bot]@users.noreply.github.com>")


def redacted(gh: GitHub, text: str | None) -> str | None:
    """``text`` without the token of ``gh`` (as given and as the git header carries it)."""
    if token := gh.headers.get("Authorization", "").partition(" ")[2]:
        text = text and text.replace(token, "***").replace(base64.b64encode(f"x-access-token:{token}".encode()).decode(), "***")
    return text


class GitHubLinks:
    def __init__(self, repo: str) -> None:
        self.repo = repo

    def pr_url(self, number: int) -> str:
        return f"https://github.com/{self.repo}/pull/{number}"

    def commit_url(self, sha: str) -> str:
        return f"https://github.com/{self.repo}/commit/{sha}"

    def rerun(self, line: str) -> str:
        return f"Dispatch the `SCA backport` workflow with `lines` = `{line}` and `force`."


def stale_lease(error: GitHubError) -> bool:
    """A GraphQL ``updateRefs`` that lost the lease (``beforeOid`` is no longer the tip)."""
    return error.status == 200 and any(isinstance(e, dict) and STALE.fullmatch(str(e.get("message", ""))) for e in error.errors)


def pr_of(raw: Mapping, repo: str, strict: bool = False) -> Pr:
    """The PR of a ``pulls`` answer; ``body`` is the text as stored, the marker its last line. ``strict`` (``get_pr``, the answer of one PR): the
    branches are read as the answer gives them, a malformed one is a ``KeyError``, a failure of the run."""
    body, head, base = raw.get("body"), raw["head"], raw.get("base") or {}
    ref, base_ref = (head["ref"], raw["base"]["ref"]) if strict else (head.get("ref") or "", base.get("ref") or "")
    return Pr(raw["number"], raw["state"], bool(raw.get("merged_at")), frozenset(l["name"] for l in raw.get("labels", ())), parse_marker(body), head.get("sha"),
              raw.get("merge_commit_sha"), raw.get("html_url", ""), body,
              ref, base_ref, (head.get("repo") or {}).get("full_name") == repo, bool(raw.get("draft")))


class GitHubForge:
    """The reads. ``slug`` and ``user_id`` name the App whose commits and comments are the engine's own (``user_id`` is read from GitHub when absent);
    ``token`` goes to git as a header; ``scan_*`` name the workflow, its artifact and the branch of the scan that gives the findings."""

    def __init__(self, gh: GitHub, repo: str, slug: str | None = None, user_id: int | None = None, token: str | None = None, clone_url: str | None = None,
                 scan_workflow: str = "sca-scan.yml", scan_artifact: str = "sca-report", scan_branch: str = "development") -> None:
        self.gh, self.repo, self.slug, self.user_id, self.token = gh, repo, slug, user_id, token
        self.url = clone_url or f"https://github.com/{repo}.git"
        self.scan = (scan_workflow, scan_artifact, scan_branch)
        self.links = GitHubLinks(repo)

    # facts
    def identity(self) -> Identity:
        if self.user_id is None:
            try:
                self.user_id = self.gh.get(f"users/{quote(self.slug + '[bot]', safe='')}")["id"]
            except GitHubError as error:
                raise ForgeError(f"the user id of {self.slug}[bot]: {error}") from error
        return bot(self.slug, self.user_id)

    def limits(self) -> Limits:
        return LIMITS

    def remote(self) -> tuple[str, Mapping[str, str]]:
        return self.url, auth(self.token)

    def redact(self, text: str | None) -> str | None:
        return redacted(self.gh, text)

    # repo reads
    def branch_sha(self, name: str) -> str | None:
        try:
            return self.gh.get(f"repos/{self.repo}/git/ref/heads/{name}")["object"]["sha"]
        except GitHubError as error:
            if error.status != 404:
                raise
            return None

    def branch_tip(self, name: str) -> str:
        return self.gh.get(f"repos/{self.repo}/git/ref/heads/{name}")["object"]["sha"]

    def list_branches(self, prefix: str) -> dict[str, str]:
        return {r["ref"].removeprefix("refs/heads/"): r["object"]["sha"] for r in self.gh.pages(f"repos/{self.repo}/git/matching-refs/heads/{prefix}")}

    def list_tags(self) -> list[str]:
        return [r["ref"].removeprefix("refs/tags/") for r in self.gh.pages(f"repos/{self.repo}/git/matching-refs/tags/")]

    def read_file(self, ref: str, path: str, required: bool = False) -> bytes | None:
        try:
            return base64.b64decode(self.gh.get(f"repos/{self.repo}/contents/{quote(path)}?ref={ref}")["content"])
        except GitHubError as error:
            if required or error.status != 404:
                raise
            return None

    def list_tree(self, ref: str) -> Tree:
        tree = self.gh.get(f"repos/{self.repo}/git/trees/{ref}?recursive=1")
        return Tree(tuple((e["path"], e.get("sha")) for e in tree["tree"] if e["type"] == "blob"), bool(tree.get("truncated")))

    def read_blob(self, sha: str) -> bytes:
        return base64.b64decode(self.gh.get(f"repos/{self.repo}/git/blobs/{sha}")["content"])

    def commit_tree(self, sha: str) -> str:
        return self.gh.get(f"repos/{self.repo}/git/commits/{sha}")["tree"]["sha"]

    def commits_above(self, base: str, head: str) -> list[Commit]:
        login = f"{self.slug}[bot]" if self.slug is not None else None
        return [Commit(c["sha"], tuple(p["sha"] for p in c["parents"]), c["commit"]["message"], login is not None and (c.get("author") or {}).get("login") == login)
                for c in self.gh.pages(f"repos/{self.repo}/compare/{base}...{head}?per_page=100", "commits")]

    def relation(self, a: str, b: str) -> str:
        try:
            return self.gh.get(f"repos/{self.repo}/compare/{a}...{b}?per_page=1")["status"]
        except GitHubError as error:
            if error.status in (404, 422):
                raise NotFound(f"unknown to GitHub ({error.status})") from error
            raise

    # PRs
    def pr_of_branch(self, head: str) -> Pr | None:
        found = list(self.gh.pages(f"repos/{self.repo}/pulls?state=all&head={self.repo.split('/')[0]}:{head}&per_page=100"))
        return pr_of(max(found, key=lambda raw: raw["number"]), self.repo) if found else None

    def open_pr_heads(self) -> list[str]:
        return [raw["head"]["ref"] for raw in self.gh.pages(f"repos/{self.repo}/pulls?state=open&per_page=100")]

    def get_pr(self, number: int) -> Pr:
        return pr_of(self.gh.get(f"repos/{self.repo}/pulls/{number}"), self.repo, strict=True)

    def own_comments(self, number: int) -> list[str]:
        return [c.get("body") for c in self.gh.pages(f"repos/{self.repo}/issues/{number}/comments") if (c.get("user") or {}).get("login") == f"{self.slug}[bot]"]

    # CI and findings
    def ci_states(self, base_branch: str, pr: Pr, base_sha: str) -> tuple[Ci, Ci]:
        names = github_ci.required(self.gh, self.repo, base_branch)
        return github_ci.read(self.gh, self.repo, names, pr.head_sha), github_ci.read(self.gh, self.repo, names, base_sha)

    def scan_findings(self, max_age, now: datetime) -> findings.Findings:
        """The latest successful run of the scan workflow on the scan branch that is not a pull request run. A repo without the workflow (404 there) is
        ``missing`` (own scan); any other error raises."""
        workflow, artifact, branch = self.scan
        try:
            answer = self.gh.get(f"repos/{self.repo}/actions/workflows/{workflow}/runs?status=success&branch={branch}&per_page=20")
        except GitHubError as error:
            if error.status != 404:
                raise
            return findings.Findings(findings.MISSING)
        runs = [r for r in answer["workflow_runs"] if not r.get("event", "").startswith("pull_request")]
        if not runs:
            return findings.Findings(findings.MISSING)
        run = runs[0]
        if now - datetime.fromisoformat(run["updated_at"]) > max_age:
            return findings.Findings(findings.STALE, run["id"])
        found = [a for a in self.gh.get(f"repos/{self.repo}/actions/runs/{run['id']}/artifacts?name={artifact}")["artifacts"] if not a["expired"]]
        if not found:
            return findings.Findings(findings.MISSING, run["id"])
        return findings.from_archive(self.gh.send("GET", found[0]["archive_download_url"]).body, run["id"])


class GitHubWriter:
    """The writes, with the App token: the Git Data API (blob, tree, commit: GitHub signs them) and one ref call; ``read`` gives the identity."""

    def __init__(self, gh: GitHub, read: GitHubForge) -> None:
        self.gh, self.read, self.repo = gh, read, read.repo
        self.node: str | None = None

    def prepare(self) -> None:
        """The node id of the repository, which the ref update of a branch write needs; read with the read credential, before the checks of the plan."""
        owner, name = self.repo.split("/")
        self.node = self.read.gh.graphql(REPOSITORY_ID, {"owner": owner, "name": name})["repository"]["id"]

    def redact(self, text: str | None) -> str | None:
        return redacted(self.gh, text)

    def call(self, pause: Callable[[], None], method: str, path: str, payload) -> dict | None:
        pause()
        return self.gh.request(method, f"repos/{self.repo}/{path}", payload)

    def write_branch(self, name: str, prev: str | None, parent: str, source: Objects, commits: Sequence, pause: Callable[[], None]) -> str:
        """The verified commits recreated through the API on ``parent`` (whose tree is that of the parent of the first commit): each blob an entry
        changes to that this run has not uploaded yet (read from ``source``), the tree on the parent's (a self-check against the bundle tree before any ref write), the commit with the App as author
        and committer and the bundle commit's dates and message; then ``POST git/refs`` (``prev`` None) or ``updateRefs`` under the lease ``beforeOid``
        = ``prev`` (forced when the tip does not descend from ``prev``). Returns the new tip."""
        who, email = self.read.identity().author[:-1].split(" <")
        made: set[str] = set()
        tree, tip = source.tree_of(commits[0].parents[0]) if commits else None, parent
        for c in commits:
            for e in c.entries:
                if e.new and e.new != e.old and e.new not in made:
                    if self.call(pause, "POST", "git/blobs", {"content": base64.b64encode(source.blob(e.new)).decode(), "encoding": "base64"})["sha"] != e.new:
                        raise ForgeError(f"self-check: the blob of {e.path} did not keep its id {e.new}")
                    made.add(e.new)
            items = [{"path": e.path, "mode": e.mode, "type": "blob", "sha": e.new} for e in c.entries]
            if (got := self.call(pause, "POST", "git/trees", {"base_tree": tree, "tree": items})["sha"]) != c.tree:
                raise ForgeError(f"self-check: the tree of {c.sha} came out as {got}, the bundle has {c.tree}")
            tip = self.call(pause, "POST", "git/commits", {"message": c.message, "tree": c.tree, "parents": [tip],
                            "author": {"name": who, "email": email, "date": c.author_date}, "committer": {"name": who, "email": email, "date": c.committer_date}})["sha"]
            tree = c.tree
        try:
            if prev is None:
                self.call(pause, "POST", "git/refs", {"ref": f"refs/heads/{name}", "sha": tip})
            else:
                pause()
                self.gh.graphql(UPDATE_REFS, {"input": {"repositoryId": self.node, "refUpdates": [
                    {"name": f"refs/heads/{name}", "beforeOid": prev, "afterOid": tip, "force": parent != prev}]}})
        except GitHubError as error:
            if prev is None and error.status == 422 and "Reference already exists" in str(error):
                raise Conflict("exists", str(error)) from error
            if prev is not None and stale_lease(error):
                raise Conflict("lease", str(error)) from error
            raise
        return tip

    def create_draft_pr(self, head: str, base: str, title: str, body: str, pause: Callable[[], None]) -> Pr:
        try:
            made = self.call(pause, "POST", "pulls", {"title": title, "head": head, "base": base, "body": body, "draft": True})
        except GitHubError as error:
            if error.status == 422 and any("already exists" in str(e.get("message", "")) for e in error.errors if isinstance(e, dict)):
                raise Conflict("exists", str(error)) from error
            raise
        return Pr(made["number"], "open", False, frozenset(), None, None, url=made.get("html_url") or "", head=head, base=base, draft=bool(made.get("draft")))

    def update_pr(self, number: int, pause: Callable[[], None], *, body: str | None = None, close: bool = False) -> None:
        self.call(pause, "PATCH", f"pulls/{number}", {"state": "closed"} if close else {"body": body})

    def set_label(self, number: int, name: str, present: bool, pause: Callable[[], None]) -> None:
        if present:
            self.call(pause, "POST", f"issues/{number}/labels", {"labels": [name]})
        else:
            self.call(pause, "DELETE", f"issues/{number}/labels/{quote(name, safe='')}", None)

    def comment(self, number: int, text: str, pause: Callable[[], None]) -> None:
        self.call(pause, "POST", f"issues/{number}/comments", {"body": text})


def add_arguments(parser, publish: bool = False) -> None:
    """The arguments of this adapter: the App whose commits are the engine's own (``--app-slug``, with ``--app-user-id`` on a publish)."""
    group = parser.add_argument_group("github", CREDENTIALS if publish else None)
    group.add_argument("--app-slug", help="the write identity: " + ("the published commits are authored by it" if publish else "its commits are the backport's own"))
    if publish:
        group.add_argument("--app-user-id", type=int, help="the id of the write identity (its noreply email); default: read from the host with the read credential")


def reader(args, publish: bool = False) -> GitHubForge:
    """The read side from the CLI inputs and the environment; ``Setup`` (text, short text for the outputs) when a credential or the repo is missing."""
    token = os.environ.get("GITHUB_TOKEN") if publish else os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        raise Setup("set GITHUB_TOKEN (reads)" if publish else "no token, set GH_TOKEN or GITHUB_TOKEN", "no GITHUB_TOKEN")
    if not args.repo:
        raise Setup("no repo, give --repo", "no repo")
    if publish and not args.app_slug:
        raise Setup("no App, give --app-slug", "no app slug")
    return GitHubForge(GitHub(token), args.repo, getattr(args, "app_slug", None), getattr(args, "app_user_id", None), token, None if publish else getattr(args, "clone_url", None),
                       getattr(args, "scan_workflow", "sca-scan.yml"), getattr(args, "scan_artifact", "sca-report"), getattr(args, "dev_branch", "development"))


def writer(read: GitHubForge) -> tuple[GitHubWriter, bool]:
    """The write side with the App token and whether there is one (a dry run mints none: a lane that must write then fails)."""
    app = os.environ.get("SCA_APP_TOKEN")
    return GitHubWriter(GitHub(app or ""), read), bool(app)
