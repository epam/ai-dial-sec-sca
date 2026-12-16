"""Verification of the stack bundle before anything is written (the data layer and the checks follow in later steps)."""

from __future__ import annotations


class Refusal(Exception):
    """The artifact is defective (``line: verify-failed``); ``rule`` is the slug of the refused rule. Not a frozen dataclass: a frozen
    exception cannot carry a traceback."""

    def __init__(self, rule: str, detail: str = "") -> None:
        super().__init__(f"{rule}: {detail}" if detail else rule)
        self.rule, self.detail = rule, detail


class InfraError(Exception):
    """A clone, fetch, GitHub or self-check failure: a retry, not a defect of the artifact (``failed``, exit 1)."""
