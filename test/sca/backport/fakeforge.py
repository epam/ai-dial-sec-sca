"""``FakeForge``: the Forge and ForgeWriter ports in memory, no wire. Branches, commits, files, PRs, labels and comments are dicts; every write verb
appends to ``writes``. ``Guard`` wraps any writer and asserts the trust invariants at the port, before the call."""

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

    # facts
    def identity(self) -> Identity:
        return Identity(self.author)

    def limits(self) -> Limits:
        return Limits(60000, (".github/",), ".github/sca-backport.toml")

    def remote(self):
        return "https://example.invalid/repo.git", {}

    def redact(self, text):
        return text

    def write_handle(self):
        return None

    # repo reads
    def branch_sha(self, name):
        return self.branches.get(name)

    def list_branches(self, prefix):
        return {n: s for n, s in self.branches.items() if n.startswith(prefix)}

    def list_tags(self):
        return list(self.tags)

    def read_file(self, ref, path):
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
        text = f"{d['body'].rstrip()}\n\n{d['marker']}\n" if d["marker"] else d["body"]
        return Pr(number, d["state"], d["merged"], frozenset(d["labels"]), state.parse_marker(text), self.branches.get(d["head"]), url=f"https://example.invalid/pull/{number}",
                  body=d["body"], marker_line=d["marker"], head=d["head"], base=d["base"], draft=d["draft"])

    def pr_of_branch(self, head):
        numbers = [n for n, d in self.prs.items() if d["head"] == head]
        return self.pr(max(numbers)) if numbers else None

    def open_pr_heads(self):
        return [d["head"] for d in self.prs.values() if d["state"] == "open"]

    def get_pr(self, number):
        return self.pr(number)

    def own_comments(self, number):
        return list(self.comments.get(number, []))

    def ci_states(self, branch, shas):
        return [Ci("green", sha) for sha in shas]

    def scan_findings(self, max_age, now):
        return None

    # writes
    def write_branch(self, name, prev, parent, parent_tree, commits: Sequence, blob: Callable[[str], bytes], pause, handle=None):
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

    def create_draft_pr(self, head, base, title, body, marker, pause):
        pause()
        if any(d["head"] == head and d["state"] == "open" for d in self.prs.values()):
            raise Conflict("exists", head)
        number = len(self.prs) + 1
        self.prs[number] = {"state": "open", "merged": False, "labels": set(), "body": body, "marker": marker, "head": head, "base": base, "draft": True, "title": title}
        self.writes.append(("create_draft_pr", head, base))
        return Pr(number, "open", False, frozenset(), None, None, url=f"https://example.invalid/pull/{number}")

    def update_pr(self, number, pause, *, body=None, marker=None, close=False):
        pause()
        if close:
            self.prs[number]["state"] = "closed"
        else:
            self.prs[number]["body"], self.prs[number]["marker"] = body, marker
        self.writes.append(("update_pr", number, "close" if close else "body"))

    def set_label(self, number, name, present, pause):
        pause()
        self.prs[number]["labels"].add(name) if present else self.prs[number]["labels"].discard(name)
        self.writes.append(("set_label", number, name, present))

    def comment(self, number, text, pause):
        pause()
        self.comments.setdefault(number, []).append(text)
        self.writes.append(("comment", number))


class Guard:
    """A writer that asserts, before each verb, what ``publish`` may do whatever the host: writes only to ``sca-backport/**`` branches, a PR
    from such a branch into a ``release-*`` branch (a PR is always a draft: no verb has another form), no write of the hold label, no path of
    the protected set, and no verb to delete, merge or mark ready."""

    FORBIDDEN = ("delete_branch", "delete_ref", "merge_pr", "merge", "ready", "mark_ready", "reopen_pr", "push")

    def __init__(self, inner, protected: Sequence[str] = (".github/",)) -> None:
        self.inner, self.protected, self.calls = inner, tuple(protected), []
        assert not [n for n in self.FORBIDDEN if hasattr(inner, n)], "the writer has a verb the engine never uses"

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def write_branch(self, name, prev, parent, parent_tree, commits, blob, pause, handle=None):
        assert name.startswith(state.PREFIX), name
        assert not any(e.path.lower().startswith(tuple(p.lower() for p in self.protected)) for c in commits for e in c.entries), "a protected path"
        self.calls.append(("write_branch", name))
        return self.inner.write_branch(name, prev, parent, parent_tree, commits, blob, pause, handle)

    def create_draft_pr(self, head, base, title, body, marker, pause):
        assert head.startswith(state.PREFIX) and base.startswith("release-"), (head, base)
        self.calls.append(("create_draft_pr", head))
        return self.inner.create_draft_pr(head, base, title, body, marker, pause)

    def update_pr(self, number, pause, *, body=None, marker=None, close=False):
        assert not (close and (body is not None or marker is not None)), "a close carries nothing else"
        self.calls.append(("update_pr", number))
        return self.inner.update_pr(number, pause, body=body, marker=marker, close=close)

    def set_label(self, number, name, present, pause):
        assert name != state.HOLD and name.startswith(state.PREFIX.rstrip("/") + ":"), name
        self.calls.append(("set_label", number, name))
        return self.inner.set_label(number, name, present, pause)

    def comment(self, number, text, pause):
        self.calls.append(("comment", number))
        return self.inner.comment(number, text, pause)
