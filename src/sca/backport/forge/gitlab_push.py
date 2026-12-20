"""The branch write of the GitLab adapter: the commits built with git plumbing from the verified trees in a fresh repo that holds only the verified
objects (no clone, no config, no hooks), and the settling of the answer of the push."""

from __future__ import annotations

import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from ..gitrepo import HARDENED, environment
from .port import Conflict, ForgeError

LOST = ("(stale info)", "(fetch first)")  # what git says of a lease that does not hold: the branch is not at the tip the lease names


def run(cwd: Path | str, *args: str, input: bytes | None = None, env: Mapping[str, str] | None = None, allow: str | None = None) -> subprocess.CompletedProcess:
    """One git call with the hardened configuration (no hooks, no system or global config, no transport but ``allow``) and the environment of ``environment()``."""
    config = [*HARDENED, *(["-c", f"protocol.{allow}.allow=always"] if allow else [])]
    return subprocess.run(["git", *config, *args], cwd=cwd, env={**environment(), **(env or {})}, input=input, capture_output=True, check=False)


def checked(done: subprocess.CompletedProcess, what: str) -> bytes:
    if done.returncode:
        raise ForgeError(f"git {what}: {done.stderr.decode('utf-8', 'replace')[-300:]}")
    return done.stdout


def stack(repo: Path | str, source: Path | str, parent: str, commits: Sequence[Any], identity: str) -> str:
    """In the fresh bare ``repo`` (shallow at ``parent``): ``parent`` with its trees and the new objects of the trees of ``commits`` (from ``source``, which holds the verified
    objects), then the commits on ``parent`` by plumbing, author and committer = ``identity`` (``Name <email>``), the dates and messages of ``commits``.
    Returns the tip."""
    who, email = identity[:-1].split(" <")
    checked(run(repo, "init", "-q", "--bare", "--template="), "init")
    wanted = [*checked(run(source, "rev-list", "--objects", *(c.tree for c in commits), "--not", parent), "rev-list").splitlines(),
              *checked(run(source, "rev-list", "--objects", "--filter=blob:none", "-1", parent), "rev-list").splitlines()]
    pack = checked(run(source, "pack-objects", "--stdout", "-q", input=b"".join(line.split(b" ")[0] + b"\n" for line in wanted)), "pack-objects")
    checked(run(repo, "unpack-objects", "-q", input=pack), "unpack-objects")
    (Path(repo) / "shallow").write_text(parent + "\n")  # the history below ``parent`` is not here, and the host has it: the push walks no further
    tip = parent
    for c in commits:
        dates = {f"GIT_{k}_DATE": d for k, d in (("AUTHOR", c.author_date), ("COMMITTER", c.committer_date)) if d}
        env = {**{f"GIT_{k}_{f}": v for k in ("AUTHOR", "COMMITTER") for f, v in (("NAME", who), ("EMAIL", email))}, **dates}
        tip = checked(run(repo, "commit-tree", c.tree, "-p", tip, "-F", "-", input=c.message.encode(), env=env), "commit-tree").decode().strip()
    return tip


def settled(done: subprocess.CompletedProcess, ref: str, prev: str | None, redact) -> None:
    """The answer of the push (``--porcelain``: ``<flag> TAB <from>:<to> TAB <summary> (<reason>)``): a lost lease is ``Conflict("lease")`` (``"exists"`` for a
    branch that was to be created), any other rejection or failure a ``ForgeError``."""
    for line in done.stdout.decode("utf-8", "replace").splitlines():
        flag, _, rest = line.partition("\t")
        if flag == "!" and f":{ref}\t" in rest:
            if any(text in rest for text in LOST):
                raise Conflict("lease" if prev else "exists", redact(rest))
            raise ForgeError(f"push rejected: {redact(rest)}")
    if done.returncode:
        raise ForgeError(f"push failed: {redact(done.stderr.decode('utf-8', 'replace')[-300:])}")
