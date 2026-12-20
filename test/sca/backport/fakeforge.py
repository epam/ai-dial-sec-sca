"""``FakeForge``: the Forge and ForgeWriter ports in memory, no wire. Branches, tags, git objects (commits with git's ids, trees, blobs), files, PRs, labels,
comments and CI records are dicts; every write verb that took effect appends to ``writes``. It shares nothing with GitHub: its identity, its protected paths
and its policy path are another host's, so that a scenario that passes on it holds for core, not for one adapter."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from fakes import git_id, git_time

from sca.backport import findings, state
from sca.backport.forge import AHEAD, BEHIND, DIVERGED, GREEN, IDENTICAL, RED, Ci, Commit, Conflict, ForgeError, Identity, Limits, NotFound, Pr, Tree

REGULAR = ("100644", "100755")
TREE_MODE = "40000"  # a directory entry in a git tree object


class FakeLinks:
    def __init__(self, repo: str) -> None:
        self.repo = repo

    def pr_url(self, number: int) -> str:
        return f"https://forge.example/{self.repo}/merge_requests/{number}"

    def commit_url(self, sha: str) -> str:
        return f"https://forge.example/{self.repo}/-/commit/{sha}"

    def rerun(self, line: str) -> str:
        return f"Run the backport pipeline with `lines` = `{line}` and `force`."


class FakeForge:
    def __init__(self, repo: str = "example/repo", author: str = "backport-bot <backport-bot@forge.example>",
                 limits: Limits = Limits(60000, (".forge-ci/",), ".forge-ci/sca-backport.toml")) -> None:
        self.repo, self.links, self.author, self.fixed = repo, FakeLinks(repo), author, limits
        self.url = "https://forge.example/repo.git"  # where a clone comes from (a test sets a local path)
        self.branches: dict[str, str] = {}
        self.tags: dict[str, str] = {}
        self.files: dict[str, bytes] = {}  # path -> bytes at every ref, over the trees (the policy file)
        self.commits: dict[str, dict] = {}  # sha -> {parents, tree, message, own[, author, committer]}; the last two only on commits written here
        self.trees: dict[str, list[tuple[str, str, str]]] = {}  # id -> [(mode, name, id)]
        self.blobs: dict[str, bytes] = {}
        self.prs: dict[int, dict] = {}
        self.comments: dict[int, list[str]] = {}
        self.writes: list[tuple] = []
        self.draft_answer = True  # what the host says of the draft flag of a PR just created
        self.report: dict | None = None  # the report of the latest scan, ``report_at`` its moment
        self.report_at = None
        self.red: dict[str, tuple[dict, ...]] = {}  # sha -> the failed checks of its CI record (absent: green)
        self.hooks: dict[str, Callable[[], None]] = {}  # branch name -> action, once, before its next read
        self.before_write: list[Callable[[], None]] = []  # actions, once each, before the next branch write
        self.failures = 0  # how many of the next reads of a branch of the backport fail

    # facts
    def identity(self) -> Identity:
        return Identity(self.author)

    def limits(self) -> Limits:
        return self.fixed

    def remote(self):
        return self.url, {}

    def redact(self, text):
        return text

    # repo reads
    def touched(self, name):
        if self.failures and name.startswith("sca-backport"):
            self.failures -= 1
            raise ForgeError("HTTP 500: injected")
        if action := self.hooks.pop(name, None):
            action()

    def branch_sha(self, name):
        self.touched(name)
        return self.branches.get(name)

    def branch_tip(self, name):
        self.touched(name)
        if name not in self.branches:
            raise NotFound(f"no branch {name}")
        return self.branches[name]

    def list_branches(self, prefix):
        return {n: s for n, s in self.branches.items() if n.startswith(prefix)}

    def list_tags(self):
        return list(self.tags)

    def resolve(self, ref):
        return self.branches.get(ref) or self.tags.get(ref) or ref

    def flat(self, tree):
        out = {}
        for mode, name, sha in self.trees[tree]:
            out |= {f"{name}/{p}": e for p, e in self.flat(sha).items()} if mode == TREE_MODE else {name: (mode, sha)}
        return out

    def read_file(self, ref, path, required=False):
        if path in self.files:
            return self.files[path]
        entry = self.flat(self.commit_tree(ref)).get(path)
        if entry is None and required:
            raise NotFound(f"no {path} at {ref}")
        return None if entry is None else self.blobs[entry[1]]

    def list_tree(self, ref):
        return Tree(tuple((p, sha) for p, (mode, sha) in self.flat(self.commit_tree(ref)).items() if mode in REGULAR), False)

    def read_blob(self, sha):
        if sha not in self.blobs:
            raise NotFound(f"no blob {sha}")
        return self.blobs[sha]

    def commit_tree(self, sha):
        return self.commit(self.resolve(sha))["tree"]

    def commit(self, sha):
        if sha not in self.commits:
            raise NotFound(f"unknown to the fake ({sha})")
        return self.commits[sha]

    def ancestors(self, sha):
        seen, queue = [], [sha]
        while queue:
            if (c := queue.pop(0)) not in seen:
                seen.append(c)
                queue += self.commit(c)["parents"]
        return seen

    def commits_above(self, base, head):
        known = set(self.ancestors(self.resolve(base)))
        return [Commit(s, tuple((c := self.commit(s))["parents"]), c["message"], c["own"]) for s in reversed(self.ancestors(self.resolve(head))) if s not in known]

    def relation(self, a, b):
        a, b = self.resolve(a), self.resolve(b)
        if a == b:
            return IDENTICAL
        if a in self.ancestors(b):
            return AHEAD
        return BEHIND if b in self.ancestors(a) else DIVERGED

    # PRs
    def pr(self, number):
        d = self.prs[number]
        return Pr(number, d["state"], d["merged"], frozenset(d["labels"]), state.parse_marker(d["body"]), d.get("head_sha"), d.get("merge_sha"),
                  self.links.pr_url(number), d["body"], d["head"], d["base"], True, d["draft"])

    def pr_of_branch(self, head):
        numbers = [n for n, d in self.prs.items() if d["head"] == head]
        return self.pr(max(numbers)) if numbers else None

    def open_pr_heads(self):
        return [d["head"] for d in self.prs.values() if d["state"] == "open"]

    def get_pr(self, number):
        return self.pr(number)

    def own_comments(self, number):
        return list(self.comments.get(number, []))

    def ci_states(self, base_branch, pr, base_sha):
        return tuple(Ci(RED if (failed := self.red.get(sha)) else GREEN, sha, failed or ()) for sha in (pr.head_sha, base_sha))

    def scan_findings(self, max_age, now):
        if self.report is None:
            return findings.Findings(findings.MISSING)
        if now - self.report_at > max_age:
            return findings.Findings(findings.STALE, 7)
        return findings.Findings(findings.OK if findings.readable(self.report) else findings.MISSING, 7, self.report)

    # writes
    def prepare(self):
        pass

    def write_branch(self, name, prev, parent, source, commits: Sequence, pause):
        pause()
        while self.before_write:
            self.before_write.pop(0)()
        cur = self.branches.get(name)
        if prev is None and cur is not None:
            raise Conflict("exists", name)
        if prev is not None and cur != prev:
            raise Conflict("lease", f"{name} is at {cur}, not {prev}")
        who, email = self.author[:-1].split(" <")
        last = parent
        for c in commits:
            author, committer = ({"name": who, "email": email, "date": date} for date in (c.author_date, c.committer_date))
            lines = [f"tree {c.tree}", f"parent {last}", *(f"{k} {who} <{email}> {git_time(x['date'])}" for k, x in (("author", author), ("committer", committer)))]
            made = git_id("commit", ("\n".join(lines) + "\n\n" + c.message).encode())
            self.commits[made] = {"parents": (last,), "tree": c.tree, "message": c.message, "own": True, "author": author, "committer": committer}
            last = made
        self.branches[name] = last
        self.writes.append(("write_branch", name, prev, last, len(commits)))
        return last

    def create_draft_pr(self, head, base, title, body, pause):
        pause()
        if any(d["head"] == head and d["state"] == "open" for d in self.prs.values()):
            raise Conflict("exists", head)
        number = len(self.prs) + 1
        self.prs[number] = {"state": "open", "merged": False, "labels": set(), "body": body, "head": head, "base": base, "draft": True, "title": title, "head_sha": self.branches.get(head)}
        self.writes.append(("create_draft_pr", head, base))
        return Pr(number, "open", False, frozenset(), None, None, url=self.links.pr_url(number), head=head, base=base, draft=self.draft_answer)

    def update_pr(self, number, pause, *, body=None, close=False):
        pause()
        if close:
            self.prs[number]["state"] = "closed"
        else:
            self.prs[number]["body"] = body
        self.writes.append(("update_pr", number, "close" if close else "body"))

    def set_label(self, number, name, present, pause):
        pause()
        self.prs[number]["labels"].add(name) if present else self.prs[number]["labels"].discard(name)
        self.writes.append(("set_label", number, name, present))

    def comment(self, number, text, pause):
        pause()
        self.comments.setdefault(number, []).append(text)
        self.writes.append(("comment", number))
