"""A working clone driven by real ``git``: first-parent walks, patch-ids, trailers."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import weakref
from collections.abc import Callable, Mapping
from pathlib import Path

from .candidates import named

NAME, EMAIL = "sca-backport", "sca-backport@users.noreply.github.com"
AUTHOR = f"{NAME} <{EMAIL}>"  # the identity of the scratch commits (bumps, images): they live in the bundle only, ``publish`` re-derives every commit with ``Forge.identity()``; the value stays because ``verify.AUTHORS`` must accept the bundles of older engines
ENV = {**os.environ, "GIT_COMMITTER_NAME": NAME, "GIT_COMMITTER_EMAIL": EMAIL,
       "GIT_TERMINAL_PROMPT": "0", "GIT_EDITOR": "true"}
# no background gc or maintenance in the throwaway clones: a detached ``gc --auto`` still writing the pack dir breaks the removal of the clone
CONFIG = ["-c", "core.autocrlf=false", "-c", "core.quotepath=false", "-c", "commit.gpgsign=false", "-c", "core.safecrlf=false", "-c", "gc.auto=0",
          "-c", "maintenance.auto=false"]


# no hooks, no fsmonitor, every received object checked, no transport unless a call allows one; ``CONFIG`` stays as is
HARDENED = [*CONFIG, "-c", "core.hooksPath=", "-c", "core.fsmonitor=false", "-c", "transfer.fsckObjects=true", "-c", "protocol.allow=never",
            "-c", "core.useReplaceRefs=false"]


def environment() -> dict[str, str]:
    """The caller's environment without any ``GIT_*`` variable (config, alternates, index, dirs) or token; no global or system config."""
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_") and "TOKEN" not in k.upper()}
    return {**clean, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


def hardened(cwd: Path | str, *args: str, input: bytes | None = None, env: Mapping[str, str] | None = None, allow: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    """One git call with ``HARDENED`` (no hooks, no system or global config, no transport but ``allow``) and ``environment()`` plus ``env``."""
    config = [*HARDENED, *(a for scheme in allow for a in ("-c", f"protocol.{scheme}.allow=always"))]
    return subprocess.run(["git", *config, *args], cwd=cwd, env={**environment(), **(env or {})}, input=input, capture_output=True, check=False)


class GitError(RuntimeError):
    """A ``git`` call failed."""


class Git:
    """A scratch repo. ``protected``: the paths of the host's CI definitions (``Forge.limits``), which no dependency file of the backport is under."""

    def __init__(self, path: Path | str, *, protected: tuple[str, ...]) -> None:
        self.path, self.protected = Path(path), tuple(protected)

    def raw(self, *args: str, input: bytes | None = None, check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        done = subprocess.run(["git", *CONFIG, *args], cwd=self.path, env={**ENV, **(env or {})}, input=input, capture_output=True, check=False)
        if check and done.returncode:
            raise GitError(f"git {' '.join(args)}: {done.stderr.decode('utf-8', 'replace')[-500:]}")
        return done

    def __call__(self, *args: str) -> str:
        return self.raw(*args).stdout.decode("utf-8", "replace").strip()

    def blob(self, sha: str) -> bytes:
        return self.raw("cat-file", "blob", sha).stdout

    def tree_of(self, rev: str) -> str:
        return self("rev-parse", f"{rev}^{{tree}}")

    def lines(self, *args: str) -> list[str]:
        out = self(*args)
        return out.split("\n") if out else []  # newline only: a path may hold U+0085, U+2028 or U+2029, which ``splitlines`` would cut

    def show(self, rev: str, path: str) -> str:
        """The text of ``path`` at ``rev``; empty when the file does not exist there."""
        done = self.raw("show", f"{rev}:{path}", check=False)
        return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else ""


def neutral_attributes(path: Path | str) -> None:
    """No conversion of the working tree (eol, text, ident, filters such as lfs, working-tree-encoding) and no merge driver of the repo's own
    ``.gitattributes`` (``!merge``: unspecified, the default text merge; ``-merge`` would mean binary): ``info/attributes`` wins over the tree's
    files, and ``merge-tree`` and ``cherry-pick`` read it as well (git 2.40)."""
    info = Path(path) / ".git" / "info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "attributes").write_bytes(b"* -text -eol -ident -filter -working-tree-encoding !merge\n")


def clone(url: str, path: Path | str, auth: Mapping[str, str] | None = None, *, protected: tuple[str, ...]) -> Git:
    """A full clone without checkout (Base and Dev are fetched by the caller's refs), set up so that no attribute or ``core.autocrlf`` converts a file. ``auth`` (``Forge.remote``) is the environment of this one
    call that sends the credential as an HTTP header, never in the URL or the repo's config."""
    done = subprocess.run(["git", *CONFIG, "clone", "-q", "--no-checkout", str(url), str(path)], env={**ENV, **(auth or {})}, check=False, capture_output=True)
    if done.returncode:
        raise GitError(f"git clone failed: {done.stderr.decode('utf-8', 'replace')[-300:]}")
    neutral_attributes(path)
    g = Git(path, protected=protected)
    g("config", "core.autocrlf", "false")
    return g


def partial(url: str, auth: Mapping[str, str] | None = None, *, protected: tuple[str, ...]) -> Callable[..., Git]:
    """A bare repo of ``url`` in a scratch directory (removed with it) that fetches the commits and trees (no blobs) of the shas
    it is given (kept as refs, so that a later fetch negotiates and sends only what is new) and returns the repo. ``auth`` goes into the environment of the fetch only, as in ``clone``."""
    g = Git(tempfile.mkdtemp(prefix="sca-plan-"), protected=protected)
    weakref.finalize(g, shutil.rmtree, g.path, ignore_errors=True)
    g("init", "-q", "--bare")
    g("remote", "add", "origin", url)

    def fetch(*shas: str) -> Git:
        g.raw("fetch", "-q", "--filter=blob:none", "--no-tags", "--no-write-fetch-head", "origin", *(f"{sha}:refs/sca/{sha}" for sha in shas), env=auth or {})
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
