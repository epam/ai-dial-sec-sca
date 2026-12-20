"""``FakeForge``: the Forge and ForgeWriter ports in memory, no wire. Branches, commits, files, PRs, labels and comments are dicts; every write verb
appends to ``writes``."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence

from sca.backport import state
from sca.backport.forge import AHEAD, BEHIND, DIVERGED, IDENTICAL, Ci, Commit, Conflict, Identity, Limits, NotFound, Pr, Tree
from sca.backport.forge.github import GitHubLinks


class FakeForge:
    def __init__(self, repo: str = "example/repo", author: str = "app[bot] <42+app[bot]@users.noreply.github.com>") -> None:
        self.repo, self.links, self.author = repo, GitHubLinks(repo), author
        self.branches: dict[str, str] = {}
        self.tags: list[str] = []
        self.files: dict[str, bytes] = {}  # path -> bytes at every ref
        self.commits: dict[str, dict] = {}  # sha -> {parents, tree, message, own}
        self.prs: dict[int, dict] = {}
        self.comments: dict[int, list[str]] = {}
        self.writes: list[tuple] = []
        self.draft_answer = True  # what the host says of the draft flag of a PR just created

    # facts
    def identity(self) -> Identity:
        return Identity(self.author)

    def limits(self) -> Limits:
        return Limits(60000, (".github/",), ".github/sca-backport.toml")

    def remote(self):
        return "https://example.invalid/repo.git", {}

    def redact(self, text):
        return text

    # repo reads
    def branch_sha(self, name):
        return self.branches.get(name)

    def branch_tip(self, name):
        if name not in self.branches:
            raise NotFound(f"no branch {name}")
        return self.branches[name]

    def list_branches(self, prefix):
        return {n: s for n, s in self.branches.items() if n.startswith(prefix)}

    def list_tags(self):
        return list(self.tags)

    def read_file(self, ref, path, required=False):
        return self.files.get(path)

    def list_tree(self, ref):
        return Tree(tuple((p, hashlib.sha1(b).hexdigest()) for p, b in self.files.items()), False)

    def read_blob(self, sha):
        return next(b for b in self.files.values() if hashlib.sha1(b).hexdigest() == sha)

    def commit_tree(self, sha):
        return self.commit(sha)["tree"]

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
        chain = []
        while head != base:
            c = self.commit(head)
            chain.append(Commit(head, tuple(c["parents"]), c["message"], c["own"]))
            head = c["parents"][0]
        return chain[::-1]

    def relation(self, a, b):
        if a == b:
            return IDENTICAL
        if a in self.ancestors(b):
            return AHEAD
        return BEHIND if b in self.ancestors(a) else DIVERGED

    # PRs
    def pr(self, number):
        d = self.prs[number]
        text = d["body"]
        return Pr(number, d["state"], d["merged"], frozenset(d["labels"]), state.parse_marker(text), self.branches.get(d["head"]), url=f"https://example.invalid/pull/{number}",
                  body=text, head=d["head"], base=d["base"], draft=d["draft"])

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
        return Ci("green", pr.head_sha), Ci("green", base_sha)

    def scan_findings(self, max_age, now):
        return None

    # writes
    def prepare(self):
        pass

    def write_branch(self, name, prev, parent, source, commits: Sequence, pause):
        pause()
        cur = self.branches.get(name)
        if prev is None and cur is not None:
            raise Conflict("exists", name)
        if prev is not None and cur != prev:
            raise Conflict("lease", f"{name} is at {cur}, not {prev}")
        last = parent
        for c in commits:
            made = hashlib.sha1(f"{last}\n{c.tree}\n{c.message}".encode()).hexdigest()
            self.commits[made] = {"parents": (last,), "tree": c.tree, "message": c.message, "own": True}
            last = made
        self.branches[name] = last
        self.writes.append(("write_branch", name, prev, last, len(commits)))
        return last

    def create_draft_pr(self, head, base, title, body, pause):
        pause()
        if any(d["head"] == head and d["state"] == "open" for d in self.prs.values()):
            raise Conflict("exists", head)
        number = len(self.prs) + 1
        self.prs[number] = {"state": "open", "merged": False, "labels": set(), "body": body, "head": head, "base": base, "draft": True, "title": title}
        self.writes.append(("create_draft_pr", head, base))
        return Pr(number, "open", False, frozenset(), None, None, url=f"https://example.invalid/pull/{number}", head=head, base=base, draft=self.draft_answer)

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
