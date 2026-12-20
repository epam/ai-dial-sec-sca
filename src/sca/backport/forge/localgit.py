"""The host-neutral reads of the repo through git, for the adapters of hosts whose API is not the place to read commits and trees (``list_tree``,
``read_blob``, ``commit_tree``, ``commits_above``, ``relation``). A bare scratch repo fetches what it is asked for (commits and trees, no blobs) from the
``Forge.remote()`` of the host: the credential goes in the environment of the call only, never in a file or a URL."""

from __future__ import annotations

import re
import shutil
import tempfile
import weakref
from typing import Any

from ..gitrepo import Git, hardened
from .port import AHEAD, BEHIND, DIVERGED, IDENTICAL, Commit, ForgeError, NotFound, Tree

SHA = re.compile(r"[0-9a-f]{40}")
REGULAR = ("100644", "100755")
UNKNOWN = ("couldn't find remote ref", "not our ref", "unadvertised object")  # what a fetch says of a ref the host does not have
FIELDS = "%H%x1f%P%x1f%an <%ae>%x1f%cn <%ce>%x1f%B"


class LocalGit:
    """``forge`` gives ``remote()`` (the url and the environment of a call that authenticates) and ``identity()`` (the author of the engine's own commits)."""

    def __init__(self, forge: Any) -> None:
        self.forge, self.g = forge, None

    def git(self, *args: str, input: bytes | None = None, check: bool = True) -> bytes:
        """One call in the scratch repo (made on the first one); every call carries the credential, since a blob is fetched when it is first read."""
        url, auth = self.forge.remote()
        if self.g is None:
            self.g = Git(tempfile.mkdtemp(prefix="sca-reads-"), protected=())
            weakref.finalize(self.g, shutil.rmtree, self.g.path, ignore_errors=True)
            self.g("init", "-q", "--bare")
            self.g("remote", "add", "origin", url)
        done = hardened(self.g.path, *args, input=input, env=auth, allow=("https", "file"))
        if done.returncode and check:
            error = done.stderr.decode("utf-8", "replace")[-300:]
            raise (NotFound if any(text in error for text in UNKNOWN) else ForgeError)(f"git {' '.join(args[:2])}: {error}")
        return done.stdout if not done.returncode else b""

    def commit(self, ref: str) -> str:
        """The sha of the commit a sha, a branch or a tag names, fetched (a branch moves: it is fetched every time; a sha once)."""
        if not (SHA.fullmatch(ref) and self.has(ref)):
            self.git("fetch", "-q", "--no-tags", "--filter=blob:none", "origin", ref)
            ref = "FETCH_HEAD"
        return self.git("rev-parse", "--verify", f"{ref}^{{commit}}").decode().strip()

    def has(self, sha: str) -> bool:
        return self.g is not None and hardened(self.g.path, "cat-file", "-e", f"{sha}^{{commit}}").returncode == 0

    def list_tree(self, ref: str) -> Tree:
        out = self.git("ls-tree", "-r", "-z", "--full-tree", self.commit(ref)).decode("utf-8", "surrogateescape")
        files = []
        for entry in filter(None, out.split("\0")):
            info, path = entry.split("\t", 1)
            mode, _, sha = info.split(" ")
            if mode in REGULAR:
                files.append((path, sha))
        return Tree(tuple(files), False)

    def read_blob(self, sha: str) -> bytes:
        return self.git("cat-file", "blob", sha)

    def commit_tree(self, sha: str) -> str:
        return self.git("rev-parse", "--verify", f"{self.commit(sha)}^{{tree}}").decode().strip()

    def commits_above(self, base: str, head: str) -> list[Commit]:
        me = self.forge.identity().author
        out = self.git("log", "--reverse", "--topo-order", "-z", f"--format={FIELDS}", f"{self.commit(base)}..{self.commit(head)}").decode("utf-8", "replace")
        commits = []
        for record in filter(None, out.split("\0")):
            sha, parents, author, committer, message = record.split("\x1f", 4)
            commits.append(Commit(sha, tuple(parents.split()), message, author == me and committer == me))
        return commits

    def relation(self, a: str, b: str) -> str:
        a, b = self.commit(a), self.commit(b)
        ancestor = lambda x, y: hardened(self.g.path, "merge-base", "--is-ancestor", x, y).returncode == 0  # noqa: E731
        return IDENTICAL if a == b else AHEAD if ancestor(a, b) else BEHIND if ancestor(b, a) else DIVERGED
