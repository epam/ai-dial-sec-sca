"""The state a run writes to the PR (RK4): the marker, the last line of the body, and ``pr-body.md`` rendered from ``backport.json``.
The body stays under ``LIMIT`` characters: the Leftovers table (and, last, the fix tables) are cut with ``N more, see backport.json``."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence

from .state import MARKER, Marker

LIMIT = 60000
KEPT = 20  # leftovers kept in the marker
TIERS = {0: "full", 2: "dependencies only", 3: "image only", 4: "stopped (ci: red-final)"}
SECTION = re.compile(r"^## .*$", re.MULTILINE)


def marker(doc: Mapping, keep: Marker | None = None) -> str:
    """The marker line of ``doc``. ``keep``: the branch is not rewritten (a human commit, tier 4): the old ``hash``, ``tier_key``,
    ``level``, ``fixable_ids``, ``base_sha`` and ``held`` stay, only ``codes`` and ``leftovers`` are refreshed."""
    items = [{"id": x["id"], "reason": x["reason"]} for x in doc["leftovers"]]
    m = {"v": 2, "hash": doc["need"]["hash"], "tier_key": doc["need"]["tier_key"], "base_sha": doc["base"]["sha"], "findings_source": doc["findings_source"],
         "level": doc["level"], "codes": doc["codes"], "leftovers": items[:KEPT], "leftovers_more": max(0, len(items) - KEPT),
         "fixable_ids": doc["need"]["fixable_ids"], "held": doc["held"]}
    if keep:
        m |= {k: getattr(keep, k) for k in ("hash", "tier_key", "base_sha", "level", "fixable_ids", "held")}
    return f"<!-- sca-backport: {json.dumps(m, sort_keys=True, separators=(',', ':'))} -->"


def short(text: object, size: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= size else text[: size - 3] + "..."


def cell(text: object) -> str:
    """One table cell: one line, no pipe."""
    return " ".join(str(text).split()).replace("|", "\\|")


def table(head: Sequence[str], rows: Sequence[Sequence[object]], room: int) -> str:
    """A table of at most ``room`` characters; the rows that do not fit are replaced by ``N more, see backport.json``."""
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    used, shown = sum(len(x) + 1 for x in lines), 0
    for row in rows:
        line = "| " + " | ".join(cell(c) for c in row) + " |"
        if used + len(line) + 1 > room - 40:
            break
        lines.append(line)
        used += len(line) + 1
        shown += 1
    if shown < len(rows):
        lines += ["", f"{len(rows) - shown} more, see backport.json"]
    return "\n".join(lines)


def fixes(doc: Mapping) -> tuple[list[list[str]], list[list[str]], int]:
    """The rows of the dependency and image tables and the count of applied picks that close no id."""
    repo, deps, ids = doc["repo"], doc["lanes"]["deps"], {}
    for item in deps["closed"]:
        for stack_id in item["stack"]:
            ids.setdefault(stack_id, []).append(item["id"])
    rows, linked = [], set()
    for p in deps["picks"]:
        key = f"{p['sha']}:{p['pick']}"
        if p["commit"] and key in ids:
            rows.append([short(p["subject"], 80), p["pick"], ", ".join(ids[key]), f"[{p['sha'][:12]}](https://github.com/{repo}/commit/{p['sha']})"])
            linked.add(key)
    for b in deps["bumps"]:
        key = f"{b['package']}@{b['from']}>{b['to']}"
        if b["commit"] and key in ids:
            rows.append([b["package"], f"{b['from']} -> {b['to']}", ", ".join(ids[key]), "bump"])
    pure = sum(1 for p in deps["picks"] if p["commit"] and f"{p['sha']}:{p['pick']}" not in ids)
    expected = {}
    for item in doc["lanes"]["image"]["expected"]:
        for stack_id in item["stack"]:
            expected.setdefault(stack_id, []).append(item["id"])
    return rows, [[s.partition("@")[0], "@" + s.partition("@")[2][:19], ", ".join(i), "image"] for s, i in expected.items()], pure


def body(doc: Mapping) -> str:
    """``pr-body.md`` (RK4): Summary, Security fixes, Leftovers, Verification, How to rerun, then the marker."""
    deps, image, pure = fixes(doc)
    pred, ci = doc["prediction"], doc["ci"]
    head = [
        "## Summary", "",
        f"- Tier: {doc['level']} ({TIERS[doc['level']]})",
        f"- Triggers: {', '.join(doc['triggers']) or 'none'}",
        f"- Priority: {doc['priority']}",
        f"- Findings: {doc['findings_source']}",
        *([f"- Codes: {', '.join(c for c in doc['codes'] if c.startswith(('line:', 'ci:', 'demoted', 'pr:', 'dry-run')))}"]
          if any(c.startswith(('line:', 'ci:', 'demoted', 'pr:', 'dry-run')) for c in doc["codes"]) else []),
        "", "## Security fixes", "",
    ]
    tail = [
        "## Verification", "",
        f"- Prediction: {pred['scanner']}" if pred["scanner"].startswith("unavailable")
        else f"- Prediction ({pred['scanner']}): {len(set(pred['before_ids']) - set(pred['after_ids']))} of {len(pred['before_ids'])} fixable ids closed",
        f"- PR CI: {ci['state'] or 'not read yet'}", "",
        "## How to rerun", "",
        f"Dispatch the `SCA backport` workflow with `lines` = `{doc['line']}` and `force`. The label `sca-backport:hold` snoozes the line.", "",
        marker(doc),
    ]
    fixed = ["### Dependencies", "", table(["package or commit", "change", "ids closed", "source"], deps, 20000) if deps else "No dependency ids closed.",
             *(["", f"Applied picks that close no listed id: {pure}."] if pure else []),
             "", "### Image (expected ids, the daily report verifies)", "",
             table(["image", "digest", "ids expected", "lane"], image, 10000) if image else "No image ids expected.", ""]
    before = "\n".join(head + fixed + ["## Leftovers", ""]) + "\n"
    after = "\n" + "\n".join(tail)
    rows = [[x["id"], x["package"], x["reason"], short(x.get("note", ""), 120)] for x in doc["leftovers"]]
    middle = table(["id", "package", "reason", "note"], rows, LIMIT - len(before) - len(after) - 100) if rows else "None."
    return before + middle + "\n" + after + "\n"


def patch(old: str, doc: Mapping, keep: Marker | None) -> str:
    """The body of a PR whose branch is not rewritten: the old one with the Leftovers section and the marker replaced."""
    rows = [[x["id"], x["package"], x["reason"], short(x.get("note", ""), 120)] for x in doc["leftovers"]]
    section = "## Leftovers\n\n" + (table(["id", "package", "reason", "note"], rows, 30000) if rows else "None.") + "\n\n"
    text = re.sub(r"^- Tier: .*$", f"- Tier: {doc['level']} ({TIERS[doc['level']]})", MARKER.sub("", old.rstrip()).rstrip() + "\n", flags=re.MULTILINE)
    found = [m for m in SECTION.finditer(text) if m[0] == "## Leftovers"]
    if found:
        end = next((m.start() for m in SECTION.finditer(text) if m.start() > found[0].start()), len(text))
        text = text[: found[0].start()] + section + text[end:]
    else:
        text += "\n" + section
    return text.rstrip() + "\n\n" + marker(doc, keep) + "\n"


def row(doc: Mapping) -> list[str]:
    """One row of the job summary from a ``backport.json``: line, trigger or code, tier, PR and branch action, ids closed and expected, leftovers."""
    ended = not doc["lanes"]["deps"]["picks"] and not doc["stack"]
    what = ", ".join(doc["triggers"]) if doc["triggers"] else next((c for c in doc["codes"] if c.startswith(("skip", "line", "pr", "noop", "failed"))), "none")
    return [doc["line"], what, str(doc["level"]) if not ended or doc["triggers"] else "-", f"{doc['pr']['action']} / {doc['branch']['action']}",
            str(len(doc["lanes"]["deps"]["closed"])), str(len(doc["lanes"]["image"]["expected"])), str(len(doc["leftovers"])),
            ", ".join(c for c in doc["codes"] if c.startswith(("line:", "ci:", "demoted", "pr:", "dry-run", "failed")))]


def summary(docs: Sequence[Mapping]) -> str:
    """The job summary: one row per line."""
    rows = [row(d) for d in sorted(docs, key=lambda d: (d["repo"], tuple(map(int, d["line"].split(".")))))]
    return "## Security backport\n\n" + table(["line", "trigger or code", "tier", "PR / branch", "closed", "expected", "leftovers", "line codes"], rows, 10 ** 6) + "\n"
