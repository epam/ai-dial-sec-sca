"""The Forge port: what the backport needs from the host of the repo (reads, the write verbs of ``publish``, the facts of the host). Core code
speaks only this; every host difference is a verb or a fact here, never a flag or a branch in core. The trust invariants (writes only to
``sca-backport/**``, draft PRs, no merge, no delete) are asserted in core before any verb of ``ForgeWriter`` is called."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol


class ForgeError(Exception):
    """A failed call of the host (the answer, a transport failure, a rate limit that did not clear)."""


class NotFound(ForgeError):
    """The object does not exist (a branch, a file, a PR)."""


class Setup(ForgeError):
    """A credential or the repo id is missing: a usage error, not a failure of the host. ``short`` is the text of the outputs file."""

    def __init__(self, message: str, short: str | None = None) -> None:
        super().__init__(message)
        self.short = short or message


class Conflict(ForgeError):
    """A write lost a race or the state is not the one the plan was made on. ``kind``: ``lease`` (the branch moved), ``exists`` (the branch or the
    PR is already there), ``state`` (a check of the caller on the repo state)."""

    def __init__(self, kind: str, message: str = "") -> None:
        super().__init__(message or kind)
        self.kind = kind


@dataclass(frozen=True)
class Identity:
    """The identity of the commits the engine writes: ``Name <email>``."""
    author: str


@dataclass(frozen=True)
class Limits:
    body_cap: int  # characters of a PR body
    protected_paths: tuple[str, ...]  # no commit of the engine touches a path under these prefixes (the CI definitions of the host)
    policy_path: str  # the policy file of the repo


class Links(Protocol):
    def pr_url(self, number: int) -> str: ...
    def commit_url(self, sha: str) -> str: ...
    def rerun(self, line: str) -> str:
        """The sentence of the PR body that says how to run the backport of ``line`` again on demand."""


@dataclass(frozen=True)
class Commit:
    """A commit of a branch as the host lists it; ``own``: written by the identity of the engine (the trailer check stays in core)."""
    sha: str
    parents: tuple[str, ...]
    message: str
    own: bool


@dataclass(frozen=True)
class Pr:
    number: int
    state: str  # open or closed
    merged: bool
    labels: frozenset[str]
    marker: Any  # ``state.Marker`` or None: parsed from the marker the host stores (None: missing or invalid)
    head_sha: str | None
    merge_sha: str | None = None
    url: str = ""
    body: str | None = ""  # the text as stored, byte for byte (the marker is its last line); None: the host holds none
    head: str = ""  # the head branch
    base: str = ""  # the base branch
    same_repo: bool = True  # the head branch is in this repo (not a fork)
    draft: bool = False


@dataclass(frozen=True)
class Ci:
    state: str  # green, red, pending
    sha: str
    failed: tuple[dict, ...] = ()  # per failed counted check ``{"name", "step"}``; ``step`` only when the host gives it


@dataclass(frozen=True)
class Tree:
    files: tuple[tuple[str, str], ...]  # (path, blob sha) of the regular files
    truncated: bool


GREEN, RED, PENDING = "green", "red", "pending"
IDENTICAL, AHEAD, BEHIND, DIVERGED = "identical", "ahead", "behind", "diverged"  # ``Forge.relation``


class Objects(Protocol):
    """The verified scratch repo a branch is written from (``path``: where it is, for an adapter that writes with git)."""
    path: Path
    def blob(self, sha: str) -> bytes: ...
    def tree_of(self, rev: str) -> str: ...


class Forge(Protocol):
    """Read-only; every job holds one. ``repo`` is the opaque id the documents carry."""
    repo: str
    links: Links

    def identity(self) -> Identity: ...
    def limits(self) -> Limits: ...
    def remote(self) -> tuple[str, Mapping[str, str]]:
        """``(clone url, environment of a git call that authenticates a fetch)``."""
    def redact(self, text: str | None) -> str | None:
        """``text`` without the credentials of this forge."""

    def branch_sha(self, name: str) -> str | None: ...
    def branch_tip(self, name: str) -> str:
        """The tip of a branch that must be there: the error of the host (a ``ForgeError``) when it is not."""
    def list_branches(self, prefix: str) -> dict[str, str]: ...
    def list_tags(self) -> list[str]: ...
    def read_file(self, ref: str, path: str, required: bool = False) -> bytes | None:
        """The file at ``ref``; None when it is not there, or with ``required`` the error of the host (a ``ForgeError``)."""
    def list_tree(self, ref: str) -> Tree: ...
    def read_blob(self, sha: str) -> bytes: ...
    def commit_tree(self, sha: str) -> str: ...
    def commits_above(self, base: str, head: str) -> list[Commit]:
        """The commits of ``head`` above ``base``, oldest first."""
    def relation(self, a: str, b: str) -> str:
        """``b`` against ``a``: ``identical``, ``ahead`` (b descends from a), ``behind`` (b is an ancestor of a) or ``diverged``; ``NotFound`` for a commit
        the host does not know."""

    def pr_of_branch(self, head: str) -> Pr | None:
        """The newest PR of the head branch, open, closed or merged."""
    def open_pr_heads(self) -> list[str]: ...
    def get_pr(self, number: int) -> Pr: ...
    def own_comments(self, number: int) -> list[str]:
        """The texts of the comments of the PR written by the identity of the engine."""

    def ci_states(self, base_branch: str, pr: Pr, base_sha: str) -> tuple[Ci, Ci]:
        """The CI record of the head of ``pr`` and of ``base_sha`` over the checks the base branch requires."""
    def scan_findings(self, max_age: Any, now: Any) -> Any:
        """The report of the latest scan (``findings.Findings``): missing, stale (with the run id) or the report."""


class ForgeWriter(Protocol):
    """The write verbs, held by ``publish`` only. ``pause()`` is called before every mutating call of a verb (the pace of the writes)."""

    def redact(self, text: str | None) -> str | None:
        """``text`` without the write credential."""

    def prepare(self) -> None:
        """What a branch write needs besides the credential, read (with the read credential) before the checks of the plan."""

    def write_branch(self, name: str, prev: str | None, parent: str, source: Objects, commits: Sequence[Any], pause: Callable[[], None]) -> str:
        """Create (``prev`` None) or move the branch ``name`` to a new tip: ``commits`` (verified, oldest first, their objects in ``source``) on ``parent``.
        The old tip is a lease (``Conflict("lease")``; ``Conflict("exists")`` when a created branch is already there); a tip that does not descend
        from ``prev`` moves the branch by force. Returns the tip."""
    def create_draft_pr(self, head: str, base: str, title: str, body: str, pause: Callable[[], None]) -> Pr:
        """``Conflict("exists")`` when the PR is already there."""
    def update_pr(self, number: int, pause: Callable[[], None], *, body: str | None = None, close: bool = False) -> None: ...
    def set_label(self, number: int, name: str, present: bool, pause: Callable[[], None]) -> None: ...
    def comment(self, number: int, text: str, pause: Callable[[], None]) -> None: ...
