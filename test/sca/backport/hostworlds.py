"""The host worlds of the ``Sim``: everything a scenario does to or reads from the host goes through one of these. ``GitHubWorld`` wraps ``FakeGitHub`` behind the real
GitHub adapter (its wire is recorded and checked as before); ``PortWorld`` wraps ``FakeForge``, which is the port itself (another host's identity, protected paths and
policy path); ``GitLabWorld`` wraps ``FakeGitLab`` and the local origin repo (the push target) behind the GitLab adapter. A host is a class here, nothing else. ``Recording`` and ``trusted`` are the port-level record of the writes of ``publish`` and the trust
allow-list over it, the same on every world."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from urllib.parse import unquote

from fakeforge import FakeForge
from fakegitlab import PROJECT, FakeGitLab
from fakes import FakeGitHub
from worlds import BOT, REPO, TODAY, forge_of, writer_of

from sca.backport import state
from sca.backport.forge.github import LIMITS as GITHUB_LIMITS
from sca.backport.forge.github import pr_of
from sca.backport.forge.glapi import GitLab
from sca.backport.forge.gitlab import POLICY as GITLAB_POLICY
from sca.backport.forge.gitlab import GitLabForge, GitLabWriter
from sca.backport.forge.gitlab import pr_of as mr_of

READ, APP = "read-token", "app-token"  # the workflow token (reads) and the App token (writes) of ``publish``
LANES = ("deps", "image")
BRANCHES = {lane: f"sca-backport/{lane}/release-1.2" for lane in LANES}
NAMES = {lane: f"heads/{branch}" for lane, branch in BRANCHES.items()}  # as ``FakeGitHub`` names the refs
BRANCH = re.compile(r"sca-backport/(?:deps|image)/release-\d+\.\d+")
ALLOWED = r"^(?:POST git/(?:blobs|trees|commits|refs)|POST pulls|PATCH pulls/\d+|POST issues/\d+/labels|DELETE issues/\d+/labels/[^/]+|POST issues/\d+/comments)$"  # the REST writes of publish
READ_QUERY = r"^query\(\$owner:String!,\$name:String!\)\{repository\(owner:\$owner,name:\$name\)\{id\}\}$"


def allowed(fake: FakeGitHub, start: int = 0, hold: str = state.HOLD) -> None:
    """The call allow-list of ``publish`` over ``fake.calls[start:]``: GETs and the ``repository{id}`` query with the workflow token; every
    other call with the App token, only the REST writes of ``ALLOWED`` and GraphQL ``updateRefs``, and on their payloads: a PR is created as a
    draft from ``sca-backport/*`` into ``release-*``, ``PATCH pulls/{n}`` carries ``body``, ``title`` or ``state`` = ``closed`` only, the hold label is
    never written, refs are ``refs/heads/sca-backport/*`` only (never a release branch, never a delete)."""
    for (method, url), token, load in list(zip(fake.calls, fake.tokens, fake.payloads))[start:]:
        what = (method, url)
        rel = url.split("/repos/" + REPO + "/")[-1].split("?")[0]
        if url.endswith("/graphql"):
            assert method == "POST", what
            query = load["query"]
            if "updateRefs" in query:
                assert token == APP and query.startswith("mutation(") and "deleteRef" not in query, what
                assert all(u["name"].startswith("refs/heads/sca-backport/") for u in load["variables"]["input"]["refUpdates"]), load
            else:
                assert token == READ and re.fullmatch(READ_QUERY, query), what
            continue
        if method == "GET":
            assert token == READ, what
            continue
        assert token == APP and re.search(ALLOWED, f"{method} {rel}"), what
        if rel == "git/refs":
            assert load["ref"].startswith("refs/heads/sca-backport/"), load
        elif rel == "pulls":
            assert load["draft"] is True and load["base"].startswith("release-") and load["head"].startswith("sca-backport/"), load
        elif method == "PATCH":
            assert set(load) <= {"body", "title", "state"} and load.get("state", "closed") == "closed", load
        elif rel == "git/trees":
            assert not any(str(item["path"]).startswith(GITHUB_LIMITS.protected_paths) for item in load["tree"]), load  # no commit touches the workflows
        elif rel == "git/commits":
            assert load["author"]["name"].endswith("[bot]") and load["author"]["email"].endswith("[bot]@users.noreply.github.com"), load
        elif rel.endswith("/labels"):
            assert hold not in load["labels"], load
        elif method == "DELETE":
            assert unquote(rel.rsplit("/", 1)[-1]) != hold, what


# the port-level record --------------------------------------------------------------------------------------------------------------------
@dataclass
class Write:
    """One verb of ``ForgeWriter`` as ``publish`` called it: ``target`` is the branch (a branch write, a PR creation) or the PR number; ``info`` the rest
    (``tip`` of a branch write and ``number`` of a created PR only once the host answered)."""
    verb: str
    target: str | int
    info: dict = field(default_factory=dict)

    @property
    def forced(self) -> bool:
        """A branch write that moves an existing branch to a tip that does not descend from its old one."""
        return self.verb == "write_branch" and self.info["prev"] is not None and self.info["parent"] != self.info["prev"]


class Recording:
    """The writer handed to ``publish`` behind a record of every verb (``log``), whatever the host."""

    def __init__(self, inner, log: list[Write]) -> None:
        self.inner, self.log = inner, log

    def redact(self, text):
        return self.inner.redact(text)

    def prepare(self):
        self.inner.prepare()

    def write_branch(self, name, prev, parent, source, commits, pause):
        self.log.append(w := Write("write_branch", name, {"prev": prev, "parent": parent, "commits": len(commits), "paths": [e.path for c in commits for e in c.entries]}))
        w.info["tip"] = self.inner.write_branch(name, prev, parent, source, commits, pause)
        return w.info["tip"]

    def create_draft_pr(self, head, base, title, body, pause):
        self.log.append(w := Write("create_draft_pr", head, {"base": base}))
        made = self.inner.create_draft_pr(head, base, title, body, pause)
        w.info["number"] = made.number
        return made

    def update_pr(self, number, pause, *, body=None, close=False):
        self.log.append(Write("update_pr", number, {"body": body is not None, "close": close}))
        self.inner.update_pr(number, pause, body=body, close=close)

    def set_label(self, number, name, present, pause):
        self.log.append(Write("set_label", number, {"name": name, "present": present}))
        self.inner.set_label(number, name, present, pause)

    def comment(self, number, text, pause):
        self.log.append(Write("comment", number))
        self.inner.comment(number, text, pause)


def trusted(log: list[Write], prs: list, protected: tuple[str, ...]) -> None:
    """The trust allow-list at the port, over the writes of one publish and the PRs of the host after it: a branch is written only as
    ``sca-backport/<lane>/<release branch>`` and no written commit touches a ``protected`` path; a PR is created as a draft, from such a branch into a release branch; the other PR verbs
    touch a PR that was created in this run or is a backport PR of the host, never the hold label, a close carries no body."""
    created, backport = set(), {p.number for p in prs if BRANCH.fullmatch(p.head) and p.base.startswith("release-")}
    for w in log:
        if w.verb == "write_branch":
            assert BRANCH.fullmatch(w.target), w
            assert not [p for p in w.info["paths"] if p.lower().startswith(protected)], w
        elif w.verb == "create_draft_pr":
            assert BRANCH.fullmatch(w.target) and w.info["base"].startswith("release-"), w
            if "number" in w.info:  # the host answered
                created.add(w.info["number"])
                assert next(p for p in prs if p.number == w.info["number"]).draft, w
        else:
            assert w.target in created | backport, w
            if w.verb == "set_label":
                assert w.info["name"].startswith("sca-backport:") and w.info["name"] != state.HOLD, w
            if w.verb == "update_pr":
                assert w.info["body"] != w.info["close"], w


# mirroring the local origin ---------------------------------------------------------------------------------------------------------------
def git_bytes(origin, *args: str, input: bytes | None = None) -> bytes:
    return subprocess.run(["git", *args], cwd=origin.path, input=input, capture_output=True, check=True).stdout


def load_objects(origin, trees: dict, blobs: dict) -> None:
    """Every tree and blob of the local repo not yet in ``trees`` and ``blobs`` (``git/trees`` of ``publish`` builds on them, as on GitHub)."""
    listed = git_bytes(origin, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)").decode().split("\n")
    want = [sha for sha, kind in (x.split() for x in listed if x) if kind in ("tree", "blob") and sha not in trees and sha not in blobs]
    out, i = git_bytes(origin, "cat-file", "--batch", input="".join(f"{s}\n" for s in want).encode()), 0
    for sha in want:
        end = out.index(b"\n", i)
        kind, size = out[i:end].split(b" ")[1:3]
        data, i = out[end + 1:end + 1 + int(size)], end + 2 + int(size)
        if kind == b"blob":
            blobs[sha] = data
            continue
        entries, j = [], 0
        while j < len(data):
            nul = data.index(b"\0", j)
            mode, _, name = data[j:nul].decode().partition(" ")
            entries.append((mode, name, data[nul + 1:nul + 21].hex()))
            j = nul + 21
        trees[sha] = entries


def local_commits(origin, now):
    """Every commit of the local repo: ``(sha, parents, tree, message, author name, changed files, date)``."""
    for sha in origin.git("rev-list", "--all").split():
        parents, tree = origin.git("show", "-s", "--format=%P", sha).split(), origin.git("rev-parse", f"{sha}^{{tree}}")
        files = origin.git("diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", *([] if parents else ["--root"]), sha).split()
        yield sha, parents, tree, origin.git("show", "-s", "--format=%B", sha), origin.git("show", "-s", "--format=%an", sha), files, (now - timedelta(hours=1)).isoformat()


def local_heads(origin) -> dict[str, str]:
    return dict(ref.split() for ref in origin.git("for-each-ref", "--format=%(refname:short) %(objectname)", "refs/heads").splitlines())


# the worlds -------------------------------------------------------------------------------------------------------------------------------
class GitHubWorld:
    """``FakeGitHub`` behind the GitHub adapter: the host as the wire shows it, the wire checked on every publish."""
    name = "github"
    own = BOT  # the author and committer of the commits of the run
    args = {"forge": "github", "scan_workflow": "sca-scan.yml", "scan_artifact": "sca-report", "app_slug": "app", "app_user_id": 42}

    def __init__(self, dockerfile: str) -> None:
        self.fake = FakeGitHub(REPO)
        self.fake.logins[APP] = BOT
        self.fake.tree_paths, self.fake.contents[GITHUB_LIMITS.policy_path] = ["package.json", "package-lock.json", "Dockerfile"], f'enabled = true\nschedule = "{TODAY}"\n'
        self.fake.contents["Dockerfile"] = dockerfile

    # reads
    @property
    def commits(self) -> dict:
        return self.fake.commits

    def tip(self, branch: str) -> str | None:
        return self.fake.refs.get(f"heads/{branch}")

    def prs(self) -> list:
        return [pr_of(raw, REPO) for raw in self.fake.prs]

    def comments(self, number: int) -> list[str]:
        return self.fake.comments.get(number, [])

    def authors(self, sha: str) -> tuple[str, str] | None:
        """(author, committer) of a commit the run wrote, None for one that came from the local repo."""
        c = self.fake.commits[sha]
        return (c["author"]["name"], c["committer"]["name"]) if c.get("committer") else None

    # the forge of a run
    def forge(self, clone_url: str | None = None):
        return forge_of(self.fake, clone_url=clone_url)

    def sides(self, args):
        read = forge_of(self.fake, READ, sleep=lambda s: None, user_id=args.app_user_id, slug=args.app_slug)
        return read, writer_of(read, self.fake, APP, lambda s: None)

    def mark(self) -> int:
        return len(self.fake.calls)

    def clean(self, mark: int) -> bool:
        """Nothing but GETs reached the host since ``mark``."""
        return {m for m, _ in self.fake.calls[mark:]} == {"GET"}

    def check_wire(self, mark: int, writes: list[Write]) -> None:
        """The wire allow-list over the calls since ``mark``, and the lease and force of the last ref move as the port record says."""
        allowed(self.fake, mark)
        if moved := [w for w in writes if w.verb == "write_branch" and w.info.get("tip") and w.info["prev"] is not None]:
            update = self.fake.ref_updates[-1]
            assert (update["force"], update["beforeOid"]) == (moved[-1].forced, moved[-1].info["prev"]), update

    # what the world holds
    def set_report(self, report: dict, updated) -> None:
        self.fake.runs = [{"id": 7, "conclusion": "success", "updated_at": updated.isoformat()}]
        self.fake.run_artifacts[7] = [{"name": "sca-report", "files": {"report.json": json.dumps(report)}}]

    def add_policy(self, text: str) -> None:
        self.fake.contents[GITHUB_LIMITS.policy_path] += text

    def load(self, origin, now, mine: set[str]) -> None:
        """Mirror every commit and branch of the local repo with the same shas (the commits above Base carry the bot login)."""
        load_objects(origin, self.fake.trees, self.fake.blobs)
        for sha, parents, tree, message, name, files, date in local_commits(origin, now):
            made = self.fake.commits.get(sha, {})
            login = BOT if sha in mine else name
            self.fake.commits[sha] = ({**made, "login": login, "files": files, "date": date} if "committer" in made else  # made by publish
                                      {"tree": tree, "parents": parents, "message": message, "login": login, "files": files, "date": date,
                                       "author": {"name": name, "email": f"{name}@example.com", "date": date}})
        for name, sha in local_heads(origin).items():
            self.fake.refs[f"heads/{name}"] = sha

    def set_head(self, branch: str, tip: str | None) -> None:
        """The open PRs of ``branch`` follow its tip."""
        for pr in self.fake.prs:
            if pr["state"] == "open" and pr["head"]["ref"] == branch and tip:
                pr["head"]["sha"] = tip

    # what the owners and the CI do
    def set_ci(self, conclusion: str | None, lane: str | None, base_sha: str) -> None:
        """A required check ``ci`` with ``conclusion`` on the heads of the PRs of ``lane`` (None: both lanes; the others are green); no conclusion: green everywhere."""
        self.fake.protection["release-1.2"] = ["ci"]
        green = {"name": "ci", "status": "completed", "conclusion": "success"}
        self.fake.check_runs[base_sha] = [green]
        for pr in self.fake.prs:
            mine = lane is None or pr["head"]["ref"].split("/")[1] == lane
            self.fake.check_runs[pr["head"]["sha"]] = [{**green, "conclusion": conclusion}] if conclusion and mine else [green]

    def edit_pr(self, number: int, *, state=None, body=None, labels=None, merged_at=None) -> None:
        """A person edits PR ``number``: ``merged_at`` = the sha Base moved to when it was merged."""
        pr = self.fake.prs[number - 1]
        if merged_at:
            pr.update({"state": "closed", "merged_at": "2026-12-14T00:00:00Z", "merge_commit_sha": merged_at})
        pr.update({k: v for k, v in (("state", state), ("body", body)) if v is not None})
        if labels is not None:
            pr["labels"] = [{"name": n} for n in labels]

    def tag(self, name: str, sha: str) -> None:
        self.fake.refs[f"tags/{name}"] = sha

    # faults
    def before_branch_write(self, action) -> None:
        """``action`` runs between the commits and the ref call of the next branch write."""
        self.fake.before("graphql", lambda: self.fake.before("graphql", action))

    def before_base_read(self, branch: str, action) -> None:
        self.fake.before(f"git/ref/heads/{branch}", action)

    def fail_branch_read(self) -> None:
        self.fake.inject("git/ref/heads/sca-backport", 500)


class PortWorld:
    """``FakeForge`` as the host: no wire, another host's identity, protected paths and policy path."""
    name = "port"
    args = {"forge": "fake"}

    def __init__(self, dockerfile: str) -> None:
        self.forge_ = FakeForge(REPO)
        self.own = self.forge_.identity().author.split(" <")[0]
        self.forge_.files[self.forge_.limits().policy_path] = f'enabled = true\nschedule = "{TODAY}"\n'.encode()

    @property
    def commits(self) -> dict:
        return self.forge_.commits

    def tip(self, branch: str) -> str | None:
        return self.forge_.branches.get(branch)

    def prs(self) -> list:
        return [self.forge_.pr(n) for n in sorted(self.forge_.prs)]

    def comments(self, number: int) -> list[str]:
        return self.forge_.comments.get(number, [])

    def authors(self, sha: str) -> tuple[str, str] | None:
        c = self.forge_.commits[sha]
        return (c["author"]["name"], c["committer"]["name"]) if c.get("committer") else None

    def forge(self, clone_url: str | None = None):
        self.forge_.url = clone_url or self.forge_.url
        return self.forge_

    def sides(self, args):
        return self.forge_, self.forge_

    def mark(self) -> int:
        return len(self.forge_.writes)

    def clean(self, mark: int) -> bool:
        return len(self.forge_.writes) == mark

    def check_wire(self, mark: int, writes: list[Write]) -> None:
        """No wire; the writes that took effect are the ones the record says."""
        assert [w[0] for w in self.forge_.writes[mark:]] == [w.verb for w in writes if w.verb != "write_branch" or w.info.get("tip")]

    def set_report(self, report: dict, updated) -> None:
        self.forge_.report, self.forge_.report_at = report, updated

    def add_policy(self, text: str) -> None:
        self.forge_.files[self.forge_.limits().policy_path] += text.encode()

    def load(self, origin, now, mine: set[str]) -> None:
        load_objects(origin, self.forge_.trees, self.forge_.blobs)
        for sha, parents, tree, message, _, _, _ in local_commits(origin, now):
            if "committer" not in self.forge_.commits.get(sha, {}):  # a commit written here keeps its author and committer
                self.forge_.commits[sha] = {"parents": tuple(parents), "tree": tree, "message": message, "own": sha in mine}
        self.forge_.branches.update(local_heads(origin))

    def set_head(self, branch: str, tip: str | None) -> None:
        for pr in self.forge_.prs.values():
            if pr["state"] == "open" and pr["head"] == branch and tip:
                pr["head_sha"] = tip

    def set_ci(self, conclusion: str | None, lane: str | None, base_sha: str) -> None:
        self.forge_.red.pop(base_sha, None)
        for pr in self.forge_.prs.values():
            if conclusion and (lane is None or pr["head"].split("/")[1] == lane):
                self.forge_.red[pr["head_sha"]] = ({"name": "ci"},)
            else:
                self.forge_.red.pop(pr["head_sha"], None)

    def edit_pr(self, number: int, *, state=None, body=None, labels=None, merged_at=None) -> None:
        pr = self.forge_.prs[number]
        if merged_at:
            pr.update({"state": "closed", "merged": True, "merge_sha": merged_at})
        pr.update({k: v for k, v in (("state", state), ("body", body)) if v is not None})
        if labels is not None:
            pr["labels"] = set(labels)

    def tag(self, name: str, sha: str) -> None:
        self.forge_.tags[name] = sha

    def before_branch_write(self, action) -> None:
        self.forge_.before_write.append(action)

    def before_base_read(self, branch: str, action) -> None:
        self.forge_.hooks[branch] = action

    def fail_branch_read(self) -> None:
        self.forge_.failures = 1


# GitLab ---------------------------------------------------------------------------------------------------------------------------------
GL_READ, GL_WRITE = "gl-read-token", "gl-write-token"
GL_ALLOWED = r"^(?:POST merge_requests|PUT merge_requests/\d+|POST merge_requests/\d+/notes)$"  # the REST writes of publish; the branch is a push


def gitlab_allowed(fake: FakeGitLab, start: int = 0, hold: str = state.HOLD) -> None:
    """The call allow-list of ``publish`` over ``fake.calls[start:]``: GETs with the read token; every other call with the write token, only the REST writes of
    ``GL_ALLOWED`` and on their payloads: an MR is created as a draft (``Draft: `` title) from ``sca-backport/*`` into ``release-*``, ``PUT merge_requests/{n}``
    carries ``description``, ``state_event`` = ``close`` or one label, never a ``title``, never the hold label."""
    prefix = f"/api/v4/projects/{PROJECT.replace('/', '%2F')}/"
    for (method, url), token, load in list(zip(fake.calls, fake.tokens, fake.payloads))[start:]:
        what = (method, url)
        rel = url.split(prefix)[-1].split("?")[0]
        if method == "GET":
            assert token == GL_READ, what
            continue
        assert token == GL_WRITE and re.search(GL_ALLOWED, f"{method} {rel}"), what
        if rel == "merge_requests":
            assert load["title"].startswith("Draft: ") and load["target_branch"].startswith("release-") and load["source_branch"].startswith("sca-backport/"), load
        elif method == "PUT":
            assert set(load) <= {"description", "state_event", "add_labels", "remove_labels"} and load.get("state_event", "close") == "close", load
            assert hold not in (load.get("add_labels"), load.get("remove_labels")), load
        elif rel.endswith("/notes"):
            assert set(load) == {"body"}, load


class Hooked:
    """The writer of the world: the actions of ``before_branch_write`` run between the commits and the push (at the pause before it)."""

    def __init__(self, inner, actions: list) -> None:
        self.inner, self.actions = inner, actions

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def write_branch(self, name, prev, parent, source, commits, pause):
        def late():
            while self.actions:
                self.actions.pop(0)()
            pause()
        return self.inner.write_branch(name, prev, parent, source, commits, late)


class GitLabWorld:
    """``FakeGitLab`` and the local origin repo behind the GitLab adapter: reads by REST and by git on the clone, the branch by a real push into the origin, the wire and
    the refs checked on every publish. The origin is the host's repo, so nothing is mirrored."""
    name = "gitlab"
    own = "Backport Bot"  # the author and committer of the commits of the run
    identity = f"{own} <backport-bot@gitlab.example.com>"
    args = {"forge": "gitlab", "gitlab_api": "https://gitlab.example.com/api/v4", "commit_identity": identity, "gitlab_scan_ref": "sca-daily", "gitlab_scan_job": "sca-scan",
            "gitlab_bot": "backport-bot"}

    def __init__(self, dockerfile: str) -> None:
        self.fake = FakeGitLab(PROJECT)
        self.fake.files[GITLAB_POLICY] = f'enabled = true\nschedule = "{TODAY}"\n'.encode()
        self.fake.auto_green = True
        self.origin, self.before_write, self.before = None, [], {}

    # reads
    @property
    def commits(self) -> dict:
        return {}  # the commits of a push are in the origin already

    def tip(self, branch: str) -> str | None:
        return self.fake.refs().get(branch)

    def prs(self) -> list:
        return [mr_of(self.fake.mr(i)) for i in sorted(self.fake.mrs)]

    def comments(self, number: int) -> list[str]:
        return [n["body"] for n in self.fake.notes.get(number, [])]

    def authors(self, sha: str) -> tuple[str, str] | None:
        author, committer = self.fake.git("show", "-s", "--format=%an|%cn", sha).split("|")
        return (author, committer) if committer == self.own else None

    # the forge of a run
    def forge(self, clone_url: str | None = None):
        return GitLabForge(GitLab(GL_READ, self.args["gitlab_api"], self.fake), PROJECT, self.identity, "backport-bot", GL_READ, clone_url)

    def sides(self, args):
        read = GitLabForge(GitLab(GL_READ, args.gitlab_api, self.fake, sleep=lambda s: None), PROJECT, self.identity, args.gitlab_bot, GL_READ, str(self.origin.path))
        return read, Hooked(GitLabWriter(GitLab(GL_WRITE, args.gitlab_api, self.fake, sleep=lambda s: None), read, GL_WRITE), self.before_write)

    def pushes(self) -> list[tuple[str | None, str, str]]:
        """Every ref update the origin accepted (its pre-receive hook logs them): ``(old tip or None, new tip, ref)``."""
        lines = self.log.read_text().splitlines() if self.log.exists() else []
        return [(None if (old := f[0]) == "0" * 40 else old, f[1], f[2]) for f in map(str.split, lines)]

    def mark(self) -> int:
        self.marked = len(self.pushes())
        return len(self.fake.calls)

    def clean(self, mark: int) -> bool:
        """Nothing but GETs reached the host since ``mark``, and nothing was pushed."""
        return {m for m, _ in self.fake.calls[mark:]} == {"GET"} and len(self.pushes()) == self.marked

    def check_wire(self, mark: int, writes: list[Write]) -> None:
        """The wire allow-list since ``mark``; the origin took exactly the branch writes of the record, each under the lease it names (its old tip) and forced as the record says,
        and only ``sca-backport/*`` branches."""
        gitlab_allowed(self.fake, mark)
        took = self.pushes()[self.marked:]
        moved = [w for w in writes if w.verb == "write_branch" and w.info.get("tip")]
        assert took == [(w.info["prev"], w.info["tip"], f"refs/heads/{w.target}") for w in moved], (took, writes)
        for old, new, ref in took:
            assert BRANCH.fullmatch(ref.removeprefix("refs/heads/")), ref
            if old:
                forced = subprocess.run(["git", "-C", str(self.origin.path), "merge-base", "--is-ancestor", old, new], capture_output=True).returncode != 0
                assert forced == next(w.forced for w in moved if w.target == ref.removeprefix("refs/heads/")), (old, new)

    # what the world holds
    def set_report(self, report: dict, updated) -> None:
        self.fake.pipelines[7] = {"status": "success", "sha": "0" * 40, "ref": "sca-daily", "updated_at": updated.isoformat(), "jobs": [{"id": 70, "name": "sca-scan", "status": "success", "allow_failure": True}]}
        self.fake.artifacts[70] = {"report.json": json.dumps(report)}

    def add_policy(self, text: str) -> None:
        self.fake.files[GITLAB_POLICY] += text.encode()

    def load(self, origin, now, mine: set[str]) -> None:
        """Nothing is mirrored; the origin is the repo of the host (it serves blob-less fetches of any commit)."""
        self.origin, self.fake.origin = origin, origin
        self.log = Path(origin.path) / ".git" / "pushes.log"
        hook = Path(origin.path) / ".git" / "hooks" / "pre-receive"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(f'#!/bin/sh\ncat >> "{self.log}"\n')
        hook.chmod(0o755)
        origin.git("config", "uploadpack.allowFilter", "true")
        origin.git("config", "uploadpack.allowAnySHA1InWant", "true")

    def set_head(self, branch: str, tip: str | None) -> None:
        """The open MRs of ``branch`` follow its tip (the fake reads it live)."""

    # what the owners and the CI do
    def set_ci(self, conclusion: str | None, lane: str | None, base_sha: str) -> None:
        """A failed job ``ci`` (and a failed job that may fail) on the head pipelines of the MRs of ``lane`` (None: both lanes; the others are green); no conclusion: green everywhere."""
        self.fake.pipelines = {i: p for i, p in self.fake.pipelines.items() if p.get("ref")}
        ok = lambda: [{"name": "ci", "status": "success", "allow_failure": False}]  # noqa: E731
        bad = lambda: [{"name": "ci", "status": "failed", "allow_failure": False}, {"name": "lint", "status": "failed", "allow_failure": True}]  # noqa: E731
        self.fake.pipelines[100] = {"status": "success", "sha": base_sha, "jobs": ok()}
        for iid, raw in self.fake.mrs.items():
            mine = lane is None or raw["source_branch"].split("/")[1] == lane
            red = bool(conclusion) and mine
            self.fake.pipelines[100 + iid] = {"status": "failed" if red else "success", "sha": self.fake.mr(iid)["sha"], "jobs": bad() if red else ok()}

    def edit_pr(self, number: int, *, state=None, body=None, labels=None, merged_at=None) -> None:
        """A person edits MR ``number``: ``merged_at`` = the sha Base moved to when it was merged."""
        raw = self.fake.mrs[number]
        if merged_at:
            raw.update({"state": "merged", "merge_commit_sha": merged_at})
        raw.update({k: v for k, v in (("state", {"closed": "closed"}.get(state)), ("description", body)) if v is not None})
        if labels is not None:
            raw["labels"] = list(labels)

    def tag(self, name: str, sha: str) -> None:
        self.origin.git("update-ref", f"refs/tags/{name}", sha)

    # faults
    def before_branch_write(self, action) -> None:
        self.before_write.append(action)

    def before_base_read(self, branch: str, action) -> None:
        self.fake.before(f"repository/branches/{branch}", action)

    def fail_branch_read(self) -> None:
        self.fake.inject("repository/branches/sca-backport", 500)


WORLDS = {"github": GitHubWorld, "port": PortWorld, "gitlab": GitLabWorld}
