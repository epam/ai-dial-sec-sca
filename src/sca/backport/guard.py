"""The trust invariants, enforced at the port for every host: ``publish`` writes through ``Guarded``, which raises ``InfraError`` before a call that would
break one. Branches: only ``sca-backport/<lane>/release-<line>`` of this publish, no path under the protected set (the CI definitions of the host) in a
written tree. PRs: a draft from that branch into ``release-<line>``, closed (never merged, marked ready or deleted: the port has no such verb), no ``hold``
label write, only labels of the backport. Nothing else of the writer is reachable."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from . import state
from .policy import LANES
from .forge import ForgeWriter, Objects, Pr
from .verify import InfraError


def refuse(rule: str) -> None:
    raise InfraError(f"trust invariant: {rule}")


class Guarded:
    def __init__(self, inner: ForgeWriter, protected: Sequence[str], line: str, lane: str) -> None:
        self._inner, self.protected, self.branch, self.base = inner, tuple(p.lower() for p in protected), state.BRANCH.format(lane=lane, line=line), f"release-{line}"
        self.branches = {state.BRANCH.format(lane=other, line=line) for other in LANES}
        self.numbers: set[int] = set()

    def admit(self, pr: Pr) -> None:
        """``pr`` (as the forge reads it) is a backport PR of the line: from one of its lane branches of this repo into its release branch."""
        if pr.head not in self.branches or pr.base != self.base or not pr.same_repo:
            refuse(f"PR {pr.number} is not a backport PR of the line")
        self.numbers.add(pr.number)

    def known(self, number: int) -> None:
        if number not in self.numbers:
            refuse(f"a write to PR {number}, which is not a backport PR of the line")

    def redact(self, text: str | None) -> str | None:
        return self._inner.redact(text)

    def prepare(self) -> None:
        self._inner.prepare()

    def write_branch(self, name: str, prev: str | None, parent: str, source: Objects, commits: Sequence[Any], pause: Callable[[], None]) -> str:
        if name != self.branch:
            refuse(f"a branch write to {name}, not {self.branch}")
        if any(e.path.lower().startswith(self.protected) for c in commits for e in c.entries):
            refuse("a written tree touches a protected path")
        return self._inner.write_branch(name, prev, parent, source, commits, pause)

    def create_draft_pr(self, head: str, base: str, title: str, body: str, pause: Callable[[], None]) -> Pr:
        if head != self.branch or base != self.base:
            refuse(f"a PR from {head} into {base}, not {self.branch} into {self.base}")
        made = self._inner.create_draft_pr(head, base, title, body, pause)
        if not made.draft:
            refuse(f"the PR {made.number} came out as no draft")
        self.numbers.add(made.number)
        return made

    def update_pr(self, number: int, pause: Callable[[], None], *, body: str | None = None, close: bool = False) -> None:
        self.known(number)
        if close and body is not None:
            refuse("a close carries no body")
        self._inner.update_pr(number, pause, body=body, close=close)

    def set_label(self, number: int, name: str, present: bool, pause: Callable[[], None]) -> None:
        self.known(number)
        if name == state.HOLD or not name.startswith("sca-backport:"):
            refuse(f"a write of the label {name}")
        self._inner.set_label(number, name, present, pause)

    def comment(self, number: int, text: str, pause: Callable[[], None]) -> None:
        self.known(number)
        self._inner.comment(number, text, pause)
