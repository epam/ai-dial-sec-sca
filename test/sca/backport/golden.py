"""The golden wire log: every request the engine makes to ``FakeGitHub`` (method, URL, the token that sent it, the JSON payload), normalised and
compared with a recorded file. A refactor that keeps the behaviour keeps this log byte for byte. ``SCA_GOLDEN=record`` writes the files."""

from __future__ import annotations

import difflib
import json
import os
import re
from collections.abc import Callable, Iterable
from pathlib import Path

DIR = Path(__file__).parent / "data" / "golden"
HEX = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40})(?![0-9a-f])")
SHORT = re.compile(r"(?<![0-9a-zA-Z<])[0-9a-f]{12}(?![0-9a-zA-Z>])")  # the short sha of a commit link in a PR body
MOMENT = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?")


def normalise(text: str) -> str:
    """Object ids (the commits of a run carry the clock of the run) and timestamps are each one name."""
    text = HEX.sub(lambda m: "<hash>" if len(m[0]) == 64 else "<sha>", MOMENT.sub("<time>", text))
    return SHORT.sub("<short>", text)


def entry(method: str, url: str, token: str, payload: object) -> str:
    line = {"method": method, "url": url, "token": token, "payload": payload}
    return normalise(json.dumps(line, sort_keys=True, separators=(",", ":")))


def wire(fakes: Iterable) -> list[str]:
    """One line per request of every fake, in order; a fake starts a new block."""
    lines: list[str] = []
    for n, fake in enumerate(fakes):
        lines.append(f"# fake {n}")
        lines += [entry(m, u, t, p) for (m, u), t, p in zip(fake.calls, fake.tokens, fake.payloads)]
    return lines


def recording() -> bool:
    return os.environ.get("SCA_GOLDEN") == "record"


def check(path: Path, lines: list[str]) -> None:
    text = "\n".join(lines) + "\n"
    if recording():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, "utf-8", newline="\n")
        return
    assert path.exists(), f"no golden wire log {path.name}: record it with SCA_GOLDEN=record"
    want = path.read_text("utf-8")
    if text != want:
        if actual := os.environ.get("SCA_GOLDEN_ACTUAL"):
            Path(actual).mkdir(parents=True, exist_ok=True)
            (Path(actual) / path.name).write_text(text, "utf-8", newline="\n")
        old, new = want.splitlines(), text.splitlines()
        diff = list(difflib.unified_diff(old, new, "golden", "actual", n=0, lineterm=""))
        pair = next(((a, b) for a, b in zip(old, new) if a != b), None)
        if pair:
            at = next(i for i, (x, y) in enumerate(zip(pair[0], pair[1])) if x != y) if pair[0][: min(map(len, pair))] != pair[1][: min(map(len, pair))] else min(map(len, pair))
            diff = [f"first difference at char {at}: golden ...{pair[0][max(0, at - 160):at + 260]!r} actual ...{pair[1][max(0, at - 160):at + 260]!r}"]
        raise AssertionError(f"the wire log differs from {path.name}:\n" + "\n".join(spot(line) for line in diff[:16]))


def spot(line: str) -> str:
    return line[:200]


def name_of(node: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", node)[:150]
