"""A working clone driven by real ``git``: first-parent walks, patch-ids, trailers."""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
import weakref
from collections.abc import Callable
from pathlib import Path

from .candidates import named

ENV = {**os.environ, "GIT_COMMITTER_NAME": "sca-backport", "GIT_COMMITTER_EMAIL": "sca-backport@users.noreply.github.com",
       "GIT_TERMINAL_PROMPT": "0", "GIT_EDITOR": "true"}
# no background gc or maintenance in the throwaway clones: a detached ``gc --auto`` still writing the pack dir breaks the removal of the clone
CONFIG = ["-c", "core.autocrlf=false", "-c", "core.quotepath=false", "-c", "commit.gpgsign=false", "-c", "core.safecrlf=false", "-c", "gc.auto=0",
          "-c", "maintenance.auto=false"]


class GitError(RuntimeError):
    """A ``git`` call failed."""


class Git:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def raw(self, *args: str, input: bytes | None = None, check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        done = subprocess.run(["git", *CONFIG, *args], cwd=self.path, env={**ENV, **(env or {})}, input=input, capture_output=True, check=False)
        if check and done.returncode:
            raise GitError(f"git {' '.join(args)}: {done.stderr.decode('utf-8', 'replace')[-500:]}")
        return done

    def __call__(self, *args: str) -> str:
        return self.raw(*args).stdout.decode("utf-8", "replace").strip()

    def lines(self, *args: str) -> list[str]:
        out = self(*args)
        return out.split("\n") if out else []  # newline only: a path may hold U+0085, U+2028 or U+2029, which ``splitlines`` would cut

    def show(self, rev: str, path: str) -> str:
        """The text of ``path`` at ``rev``; empty when the file does not exist there."""
        done = self.raw("show", f"{rev}:{path}", check=False)
        return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else ""


def auth(token: str | None) -> dict[str, str]:
    """The environment of one git call that sends ``token`` as an HTTP header (never in the URL, the argv or the repo's config). The header is scoped
    to the GitHub server (``http.<server>/.extraheader``, as ``actions/checkout`` does; the server is ``GITHUB_SERVER_URL``, ``https://github.com``
    by default), so that git and git-lfs never send it to another host: a ``lfs.url`` of the repo's ``.lfsconfig`` or a redirect to a storage host."""
    scope = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/") + "/"
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"http.{scope}.extraheader",
            "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic " + base64.b64encode(f"x-access-token:{token}".encode()).decode()} if token else {}


def neutral_attributes(path: Path | str) -> None:
    """No conversion of the working tree (eol, text, ident, filters such as lfs, working-tree-encoding) and no merge driver of the repo's own
    ``.gitattributes`` (``!merge``: unspecified, the default text merge; ``-merge`` would mean binary): ``info/attributes`` wins over the tree's
    files, and ``merge-tree`` and ``cherry-pick`` read it as well (git 2.40)."""
    info = Path(path) / ".git" / "info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "attributes").write_bytes(b"* -text -eol -ident -filter -working-tree-encoding !merge\n")


def clone(url: str, path: Path | str, token: str | None = None) -> Git:
    """A full clone without checkout (Base and Dev are fetched by the caller's refs), set up so that no attribute or ``core.autocrlf`` converts a file. The ``token`` goes into the environment of this one
    call as an HTTP header, never into the URL or the repo's config."""
    done = subprocess.run(["git", *CONFIG, "clone", "-q", "--no-checkout", str(url), str(path)], env={**ENV, **auth(token)}, check=False, capture_output=True)
    if done.returncode:
        raise GitError(f"git clone failed: {done.stderr.decode('utf-8', 'replace')[-300:]}")
    neutral_attributes(path)
    g = Git(path)
    g("config", "core.autocrlf", "false")
    return g


def partial(url: str, token: str | None = None) -> Callable[..., Git]:
    """A bare repo of ``url`` in a scratch directory (removed with it) that fetches the commits and trees (no blobs) of the shas
    it is given (kept as refs, so that a later fetch negotiates and sends only what is new) and returns the repo. The ``token`` goes into the environment of the fetch only, as in ``clone``."""
    g = Git(tempfile.mkdtemp(prefix="sca-plan-"))
    weakref.finalize(g, shutil.rmtree, g.path, ignore_errors=True)
    g("init", "-q", "--bare")
    g("remote", "add", "origin", url)

    def fetch(*shas: str) -> Git:
        g.raw("fetch", "-q", "--filter=blob:none", "--no-tags", "--no-write-fetch-head", "origin", *(f"{sha}:refs/sca/{sha}" for sha in shas), env=auth(token))
        return g

    return fetch


DIFF = ("diff-tree", "-p", "-r", "--no-renames", "--no-color", "--no-ext-diff")  # plumbing: no user diff config applies


def patch_id(g: Git, old: str, new: str) -> str | None:
    out = g.raw("patch-id", "--stable", input=g.raw(*DIFF, old, new).stdout).stdout.decode().split()
    return out[0] if out else None


def base_history(g: Git, merge_base: str, base: str) -> tuple[set[str], set[str]]:
    """The patch-ids of the commits in ``merge_base..base`` and the dev shas their messages name in a pick trailer."""
    commits = g.lines("rev-list", "--no-merges", f"{merge_base}..{base}")
    log = g.raw(*DIFF, "--stdin", input="".join(f"{c}\n" for c in commits).encode()).stdout
    ids = {line.split()[0] for line in g.raw("patch-id", "--stable", input=log).stdout.decode().splitlines() if line.strip()}
    return ids, named([g("log", "--format=%B", f"{merge_base}..{base}")])
