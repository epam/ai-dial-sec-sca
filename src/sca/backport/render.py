"""The state a run writes to the PR (RK4): the marker, the last line of the body, and ``pr-body.md`` rendered from ``backport.json``.
The body stays under the cap of the forge (``Forge.limits``): the Leftovers table (and, last, the fix tables) are cut with ``N more, see backport.json``."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence

from .forge import Forge
from .state import MARKER, MARKER_LIMIT, Marker

KEPT = 20  # leftovers kept in the marker
SECTION = re.compile(r"^## .*$", re.MULTILINE)
SIBLING = re.compile(r"^- Other PR: .*$", re.MULTILINE)
WHICH = {"deps": "dependencies", "image": "base images"}

KEEP = ("hash", "base_sha", "fixable_ids", "held", "ids")


def marker(doc: Mapping, keep: Marker | None = None, fields: Sequence[str] = KEEP) -> str:
    """The marker line of ``doc``. ``keep``: the branch is not rewritten (a human commit, a held lane): the old ``fields`` stay (by
    default the ``hash``, ``fixable_ids``, ``base_sha``, ``held`` and ``ids``), only ``codes`` and ``leftovers`` are refreshed.
    ``<``, ``>`` and ``&`` are escaped in the JSON so that nothing in it can close the comment or make markup. ValueError when it is too big."""
    items = [{"id": x["id"], "reason": x["reason"]} for x in doc["leftovers"]]
    lanes = doc["lanes"]
    ids = sorted({x["id"] for x in lanes["deps"]["closed"]} if "deps" in lanes else {x["id"] for x in lanes["image"]["expected"]})
    m = {"v": 4, "lane": doc["lane"], "hash": doc["need"]["hash"], "base_sha": doc["base"]["sha"], "findings_source": doc["findings_source"],
         "codes": doc["codes"], "leftovers": items[:KEPT], "leftovers_more": max(0, len(items) - KEPT), "fixable_ids": doc["need"]["fixable_ids"], "ids": ids}
    if doc["lane"] == "deps":
        m["held"] = doc["held"]
    if keep:
        m |= {k: getattr(keep, k) for k in fields if k != "held" or doc["lane"] == "deps"}
    text = json.dumps(m, sort_keys=True, separators=(",", ":")).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    if len(text) > MARKER_LIMIT:
        raise ValueError(f"the PR marker is {len(text)} characters, over the limit of {MARKER_LIMIT}: too many fixable ids to keep it")
    return f"<!-- sca-backport: {text} -->"


def short(text: object, size: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= size else text[: size - 3] + "..."


def code(text: object) -> str:
    """Untrusted text as a code span, fenced with more backticks than any run in it: no mention, link, HTML or comment comes out of it."""
    text = " ".join(str(text).split())
    fence = "`" * (max((len(r) for r in re.findall(r"`+", text)), default=0) + 1)
    return f"{fence} {text} {fence}" if text.startswith("`") or text.endswith("`") else f"{fence}{text}{fence}"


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


def fixes(doc: Mapping, forge: Forge) -> tuple[list[list[str]], int]:
    """The rows of the lane's table of fixes (dependencies: package or commit, change, ids closed, source; image: image, digest, ids expected, lane)
    and, for the deps lane, the count of applied picks that close no id."""
    lane = doc["lanes"]
    if "image" in lane:
        expected: dict[str, list[str]] = {}
        for item in lane["image"]["expected"]:
            for stack_id in item["stack"]:
                expected.setdefault(stack_id, []).append(item["id"])
        return [[code(s.partition("@")[0]), code("@" + s.partition("@")[2][:19]), ", ".join(map(code, i)), "image"] for s, i in expected.items()], 0
    deps, ids, whole = lane["deps"], {}, []
    for item in deps["closed"]:
        if item.get("credit") == "stack":  # no step could be credited: the ids belong to the stack as a whole
            whole.append(item["id"])
            continue
        for stack_id in item["stack"]:
            ids.setdefault(stack_id, []).append(item["id"])
    rows = []
    for p in deps["picks"]:
        key = f"{p['sha']}:{p['pick']}"
        if p["commit"] and key in ids:
            rows.append([code(short(p["subject"], 80)), p["pick"], ", ".join(map(code, ids[key])), f"[{p['sha'][:12]}]({forge.links.commit_url(p['sha'])})"])
    for b in deps["bumps"]:
        key = f"{b['package']}@{b['from']}>{b['to']}"
        if b["commit"] and key in ids:
            rows.append([code(b["package"]), code(f"{b['from']} -> {b['to']}"), ", ".join(map(code, ids[key])), "bump" + (f", moves {', '.join(map(code, b['moves']))}" if b.get("moves") else "")])
    if whole:
        rows.append(["the deps commits", "", ", ".join(map(code, whole)), "whole deps stack"])
    return rows, sum(1 for p in deps["picks"] if p["commit"] and f"{p['sha']}:{p['pick']}" not in ids and not whole)


def where(x: Mapping) -> str:
    """The places of a ``partial: still-resolved`` leftover, as ``path: version``."""
    return "; ".join(f"{w['path']}: {w['version']}" for w in x.get("where", ()))


def leftover_rows(doc: Mapping) -> list[list[str]]:
    return [[code(x["id"]), code(x["package"]), x["reason"], code(short(x["note"], 120)) if x.get("note") else "", code(short(where(x), 200)) if x.get("where") else ""]
            for x in doc["leftovers"]]


BOILERPLATE = ("gradle-failure:", "::error::", "BUILD FAILED", "* Try", "* Get more help", "> Run with", "FAILURE:")


def cause_of(detail: str) -> str:
    """The one line that says why a Gradle resolution failed, from the output tail (stderr first, then stdout with the Gradle log and the class line):
    the line after ``* What went wrong:``, else the last line that is not boilerplate (the class line, ``::error::``, ``BUILD FAILED``, Gradle's hints)."""
    lines = [x.strip() for x in detail.splitlines()]
    if "* What went wrong:" in lines:
        return next((x for x in lines[lines.index("* What went wrong:") + 1:] if x), "")
    return next((x for x in reversed(lines) if x and not x.startswith(BOILERPLATE)), "")


def link(forge: Forge, number: int | None) -> str:
    """The Summary line that links the other lane's open PR of the line (``pr.sibling``, 10.3)."""
    return f"- Other PR: [#{number}]({forge.links.pr_url(number)})" if number else "- Other PR: none"


def relink(text: str, forge: Forge, number: int | None) -> str:
    """``text`` (a body) with the sibling line of ``number``: body only, the marker and everything else are as they were."""
    return SIBLING.sub(lambda _: link(forge, number), text, count=1)


def split(text: str) -> tuple[str, str]:
    """``(body, marker)`` of a rendered text: the marker is its last line; the body ends with one newline. The forge stores the two as it can."""
    *rest, last = text.rstrip().splitlines()
    return "\n".join(rest).rstrip() + "\n", last


def ci_line(ci: Mapping) -> str:
    """The Verification line of the CI record (RD18): the state of the PR head and of Base, the failed checks with the first failed step of a job."""
    failed = ", ".join(code(f["name"] + (f" (step: {f['step']})" if f.get("step") else "")) for f in ci.get("failed", ()))
    return f"- PR CI at this run: {ci['state'] or 'not read yet'}" + (f", Base: {ci['base_state']}" if ci.get("base_state") else "") + (f", failed: {failed}" if failed else "")


def body(doc: Mapping, forge: Forge) -> str:
    """``pr-body.md`` (RK4): Summary, Security fixes, Leftovers, Verification, How to rerun, then the marker."""
    lane, rows_, pure = doc["lane"], *fixes(doc, forge)
    ci, cap = doc["ci"], forge.limits().body_cap
    codes = [c for c in doc["codes"] if c.startswith(("line:", "ci:", "pr:", "dry-run", "findings:"))]
    head = [
        "## Summary", "",
        f"- Lane: {lane}",
        f"- Triggers: {', '.join(doc['triggers']) or 'none'}",
        f"- Priority: {doc['priority']}",
        f"- Findings: {doc['findings_source']}",
        *([f"- Codes: {', '.join(codes)}"] if codes else []),
        link(forge, doc["pr"].get("sibling")),
        "", "## Security fixes", "",
    ]
    line = marker(doc)
    if lane == "deps":
        pred, runs = doc["prediction"], doc["resolution"]
        unknown = [c for c in doc["closure"] if "unpredicted" in c]
        apart = [c for c in doc["closure"] if c["crosscheck"] in ("trivy-open", "trivy-closed")][:20]  # the list is capped, the full one is in backport.json
        failed, blind = sorted({r["failure"] for r in runs if r["failure"]}), sum(not r["used_for_scans"] for r in runs)
        cause = next((c for r in runs if r["failure"] and r.get("detail") and (c := short(cause_of(r["detail"]), 120))), "")
        disputes = [c["id"] + " (" + c["crosscheck"] + ")" for c in apart]
        checks = [
            f"- Prediction: {pred['scanner']}" if pred["scanner"].startswith("unavailable")
            else f"- Closure by resolved versions: {len(doc['lanes']['deps']['closed'])} of {len(doc['closure'])} fixable ids closed"
                 + (f", {len(unknown)} unpredicted" if unknown else ""),
            *([f"- Gradle resolution: {len(runs)} runs, failed: {', '.join(failed) or 'none'}{f' ({code(cause)})' if cause else ''}; {blind} trees scanned without the generated lockfiles"] if failed or blind else []),
            *([f"- Trivy cross-check ({pred['scanner']}) disagrees: {', '.join(disputes)}"] if apart else []),
        ]
        fixed = [table(["package or commit", "change", "ids closed", "source"], rows_, 20000) if rows_ else "No dependency ids closed.",
                 *(["", f"Applied picks that close no listed id: {pure}."] if pure else [])]
    else:
        checks = ["- Expected ids: the daily report verifies them after the rebuild"]
        fixed = [table(["image", "digest", "ids expected", "lane"], rows_, 10000) if rows_ else "No image ids expected."]
    tail = [
        "## Verification", "", *checks, ci_line(ci), "",
        "## How to rerun", "",
        f"{forge.links.rerun(doc['line'])} The label `sca-backport:hold` snoozes this PR's lane.", "",
        line,
    ]
    before = "\n".join(head + fixed + ["", "## Leftovers", ""]) + "\n"
    after = "\n" + "\n".join(tail)
    rows = leftover_rows(doc)
    middle = table(["id", "package", "reason", "note", "where"], rows, cap - len(before) - len(after) - 100) if rows else "None."
    return capped(before + middle + "\n" + after + "\n", cap)


def capped(text: str, cap: int) -> str:
    if len(text) > cap:
        raise ValueError(f"the PR body is {len(text)} characters, over the limit of {cap}, and nothing is left to cut")
    return text


def patch(old: str, doc: Mapping, keep: Marker | None, forge: Forge, fields: Sequence[str] = KEEP) -> str:
    """The body of a PR whose branch is not rewritten: the old one with the Leftovers section and the marker replaced."""
    line = marker(doc, keep, fields)
    text = MARKER.sub("", old.rstrip()).rstrip() + "\n"
    found = [m for m in SECTION.finditer(text) if m[0] == "## Leftovers"]
    start = found[0].start() if found else len(text)
    end = next((m.start() for m in SECTION.finditer(text) if m.start() > start), len(text)) if found else len(text)
    rows = leftover_rows(doc)
    room = forge.limits().body_cap - len(text[:start]) - len(text[end:]) - len(line) - 20
    section = "## Leftovers\n\n" + (table(["id", "package", "reason", "note", "where"], rows, room) if rows else "None.") + "\n\n"
    return capped((text[:start] + section + text[end:]).rstrip() + "\n\n" + line + "\n", forge.limits().body_cap)


def row(doc: Mapping) -> list[str]:
    """One row of the job summary from a ``backport.json``: line, lane, triggers, all codes in recorded order, PR and branch action, ids closed and expected, leftovers."""
    lane = doc["lanes"].get("deps") or doc["lanes"].get("image") or {}
    return [doc["line"], doc.get("lane", "-"), ", ".join(doc["triggers"]) or "-", ", ".join(doc["codes"]) or "-", f"{doc['pr']['action']} / {doc['branch']['action']}",
            str(len(lane.get("closed", ()))), str(len(lane.get("expected", ()))), str(len(doc["leftovers"]))]


def summary(docs: Sequence[Mapping]) -> str:
    """The job summary: one row per line and lane."""
    rows = [row(d) for d in sorted(docs, key=lambda d: (d["repo"], tuple(map(int, d["line"].split("."))), d.get("lane", "")))]
    return "## Security backport\n\n" + table(["line", "lane", "triggers", "codes", "PR / branch", "closed", "expected", "leftovers"], rows, 10 ** 6) + "\n"
