"""The marker and ``pr-body.md`` (RK4): the golden body, the 60000-character cap with the ``N more`` rule, the marker round trip, the patched body of a
branch that is not rewritten, and the job summary."""

import json
import re
from pathlib import Path

import pytest
from sim import check

from sca.lib import schemas
from sca.backport import render, state
from sca.backport.forge.github import GitHubForge
from sca.backport.state import parse_marker

FORGE = GitHubForge(None, "example/repo")
LIMIT = FORGE.limits().body_cap


def rbody(doc):
    return render.body(doc, FORGE)


def rpatch(old, doc, keep, fields=render.KEEP):
    return render.patch(old, doc, keep, FORGE, fields)

GOLDEN = Path(__file__).parent / "data" / "pr-body.golden.md"
SHA = "a" * 40


def document(**over):
    doc = {
        "schema": 4, "lane": "deps", "repo": "example/repo", "line": "1.2", "base": {"ref": "release-1.2", "sha": "b" * 40}, "dev": {"ref": "development", "sha": "c" * 40},
        "triggers": ["fixable", "dev-commit"], "priority": "critical",
        "need": {"base_sha": "b" * 40, "fixable_ids": ["CVE-2020-1", "CVE-2020-2", "GHSA-x"], "candidates": [SHA], "policy": {}, "hash": "1" * 64},
        "stack": [f"{SHA}:part", "lodash@4.17.15>4.17.21"], "findings_source": "artifact:7",
        "lanes": {"deps": {"picks": [{"sha": SHA, "patch_id": "p", "subject": "chore: bump deps | with a pipe", "status": "picked", "code": "picked: part", "files": ["package.json"],
                                      "pick": "part", "closes": ["CVE-2020-1"], "commit": "d" * 40, "detail": []},
                                     {"sha": "e" * 40, "patch_id": "q", "subject": "bump other", "status": "picked", "code": "picked: full", "files": ["package.json"],
                                      "pick": "full", "closes": [], "commit": "f" * 40, "detail": []}],
                           "bumps": [{"package": "lodash", "from": "4.17.15", "to": "4.17.21", "ecosystem": "npm", "closes": ["GHSA-x"], "code": None, "commit": "9" * 40}],
                           "closed": [{"id": "CVE-2020-1", "stack": [f"{SHA}:part"]}, {"id": "GHSA-x", "stack": ["lodash@4.17.15>4.17.21"]}]}},
        "leftovers": [{"id": "CVE-2020-3", "package": "minimist", "reason": "major-only"}, {"id": "CVE-2020-4", "package": "other", "reason": "hold: min-age", "note": "until 2026-12-20"}],
        "held": [{"sha": "e" * 40, "until": "2026-12-20"}], "lockfiles": [],
        "prediction": {"scanner": "trivy v0.76.2", "before_ids": ["CVE-2020-1", "GHSA-x"], "after_ids": []},
        "closure": [{"id": "CVE-2020-1", "crosscheck": "agree"}, {"id": "GHSA-x", "crosscheck": "trivy-open"}, {"id": "CVE-2020-5", "crosscheck": "n/a", "unpredicted": "unpredicted: rate-limit"}],
        "resolution": [{"sha": "a" * 40, "seconds": 3.0, "lockfiles": 0, "failure": "unpredicted: rate-limit", "detail": "log\nHTTP status code 429", "reused": False, "used_for_scans": False}],
        "ci": {"state": "red", "head_sha": "d" * 40, "base_state": "green", "failed": [{"name": "build", "step": "Test"}, {"name": "lint"}]}, "codes": ["picked: prerequisite", "picked: part"],
        "branch": {"name": "sca-backport/deps/release-1.2", "action": "created", "prev_sha": None, "head_sha": "d" * 40},
        "pr": {"number": None, "url": None, "action": "created", "label": "sca-backport:critical", "sibling": 8}, "skipped_inputs": [], "dry_run": False, "planned_writes": [],
    }
    return doc | over


def test_the_body_matches_the_golden_file():
    body = rbody(document())
    if not GOLDEN.exists():  # regenerate by deleting the file
        GOLDEN.write_text(body, encoding="utf-8", newline="\n")
    assert body == GOLDEN.read_text(encoding="utf-8")
    assert "docs/" not in body and "ai-workdir" not in body


def test_the_marker_is_the_last_line_and_round_trips_through_the_parser_and_the_schema():
    doc = document()
    line = rbody(doc).rstrip().splitlines()[-1]
    marker = parse_marker(rbody(doc))
    assert marker and (marker.hash, marker.fixable_ids) == ("1" * 64, ["CVE-2020-1", "CVE-2020-2", "GHSA-x"])
    assert marker.held == [{"sha": "e" * 40, "until": "2026-12-20"}] and [x["id"] for x in marker.leftovers] == ["CVE-2020-3", "CVE-2020-4"]
    check("backport-marker", json.loads(line.removeprefix("<!-- sca-backport: ").removesuffix(" -->")))


def test_at_most_20_leftovers_are_kept_in_the_marker_and_the_rest_is_counted():
    many = [{"id": f"CVE-2020-{i:04}", "package": "p", "reason": "no-fix"} for i in range(45)]
    marker = parse_marker(rbody(document(leftovers=many)))
    assert len(marker.leftovers) == 20 and marker.leftovers_more == 25


def test_the_body_stays_under_60000_characters_and_the_leftovers_are_cut_with_n_more():
    many = [{"id": f"CVE-2020-{i:05}", "package": "package-" + "x" * 40, "reason": "hold: build-logic", "note": "n" * 200} for i in range(2000)]
    body = rbody(document(leftovers=many))
    assert len(body) < LIMIT and parse_marker(body)
    shown = len(re.findall(r"\| `CVE-2020-\d{5}` \|", body))
    assert 0 < shown < 2000 and f"{2000 - shown} more, see backport.json" in body
    assert rbody(document(leftovers=many[:5])).count("| `CVE-2020-0") == 5 and " more, see backport.json" not in rbody(document(leftovers=many[:5]))


def test_the_fix_tables_are_cut_too_when_they_alone_would_pass_the_limit():
    picks = [{"sha": f"{i:040x}", "patch_id": "p", "subject": "s" * 200, "status": "picked", "code": "picked: full", "files": [], "pick": "full", "closes": [f"CVE-{i}"], "commit": "d" * 40, "detail": []}
             for i in range(1000)]
    doc = document()
    doc["lanes"]["deps"] = {"picks": picks, "bumps": [], "closed": [{"id": f"CVE-{i}", "stack": [f"{i:040x}:full"]} for i in range(1000)]}
    body = rbody(doc)
    assert len(body) < LIMIT and "more, see backport.json" in body


def test_a_body_whose_branch_is_not_rewritten_keeps_the_fixes_and_gets_new_leftovers_and_marker():
    old = rbody(document())
    new = document(leftovers=[{"id": "CVE-9", "package": "p", "reason": "blocked"}], codes=["line: human-commit"])
    body = rpatch(old, new, None)
    assert body.count("## Leftovers") == 1 and "| `CVE-9` | `p` | blocked |" in body and "CVE-2020-3" not in body
    assert "## Security fixes" in body and "lodash" in body and "- Level" not in body and body.count("<!-- sca-backport:") == 1
    kept = rpatch(old, new, parse_marker(old))  # blocked: the marker keeps hash, fixable_ids, base_sha, held
    assert parse_marker(kept).hash == "1" * 64 and parse_marker(kept).leftovers == [{"id": "CVE-9", "reason": "blocked"}]


def image(**over):
    """The document of the image lane of the same line."""
    stack = f"Dockerfile@sha256:{'3' * 64}"
    doc = document(lane="image", triggers=["fixable", "digest"], stack=[stack], held=[], prediction=None, closure=[], resolution=[], lockfiles=[],
                   lanes={"image": {"commits": [{"path": "Dockerfile", "stack": [stack], "commit": None}], "expected": [{"id": "CVE-2020-2", "stack": [stack]}]}},
                   branch={"name": "sca-backport/image/release-1.2", "action": "created", "prev_sha": None, "head_sha": "d" * 40},
                   pr={"number": None, "url": None, "action": "created", "label": "sca-backport:critical", "sibling": 7},
                   need={"base_sha": "b" * 40, "base_digests": {}, "fixable_ids": ["CVE-2020-2"], "policy": {}, "hash": "6" * 64})
    return doc | over


def test_the_image_lane_body_and_marker_have_no_held_list_and_name_the_sibling():
    doc = image()
    body = rbody(doc)
    assert "- Lane: image" in body and "No image ids expected." not in body and "- Other PR: " in body
    marker = parse_marker(body)
    assert marker and marker.lane == "image" and marker.held == [] and "held" not in body.splitlines()[-1]
    check("backport-marker", json.loads(body.rstrip().splitlines()[-1].removeprefix("<!-- sca-backport: ").removesuffix(" -->")))


def test_the_sibling_line_is_relinked_without_touching_the_rest():
    body = rbody(document())
    assert "- Other PR: " in body and "#8" in body
    moved = render.relink(body, FORGE, 9)
    assert "pull/9" in moved and "pull/8" not in moved and moved.replace("pull/9", "pull/8").replace("#9", "#8") == body
    assert "pull/" not in render.relink(body, FORGE, None).split("Other PR")[1].splitlines()[0]


def test_the_summary_has_one_row_per_line_and_lane():
    text = render.summary([document(), document(line="1.3", triggers=[], codes=["skip: unchanged"], stack=[], lanes={"deps": {"picks": [], "bumps": [], "closed": []}}), image()])
    rows = [r for r in text.splitlines() if r.startswith("| 1.")]
    assert len(rows) == 3 and "| 1.2 | deps |" in rows[0] and "| 1.2 | image |" in rows[1] and "| 1.3 | deps |" in rows[2]
    assert "fixable, dev-commit" in rows[0] and "fixable, digest" in rows[1] and "skip: unchanged" in rows[2]


def test_a_summary_row_shows_the_triggers_and_every_code_in_recorded_order_and_a_dash_for_none():
    r = render.row(document(triggers=["on-demand"], codes=["dry-run", "noop", "skip: no-closure"]))
    assert r[2:4] == ["on-demand", "dry-run, noop, skip: no-closure"]
    assert render.row(document(triggers=[], codes=[]))[2:4] == ["-", "-"]


def test_a_dry_run_row_marks_the_pr_and_branch_actions_as_planned_and_a_live_row_does_not():
    live = render.row(document())[4]
    assert not live.startswith("planned") and render.row(document(dry_run=True, planned_writes=[{"op": "create-pr"}]))[4] == "planned: " + live
    assert render.row(document(dry_run=True, planned_writes=[]))[4] == live and render.row(document(planned_writes=[{"op": "create-pr"}]))[4] == live


def test_the_summary_command_reads_backport_files_and_the_evaluate_entries_of_lines_that_ended_there(tmp_path, capsys):
    from sca.cli import main

    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "backport.json").write_text(json.dumps(document()))  # one file per lane directory; this is the deps lane of 1.2
    (tmp_path / "evaluate.json").write_text(json.dumps({"repo": "example/repo", "lines": [
        {"line": "1.2", "lane": "deps", "code": None, "effect": "run", "triggers": ["fixable"], "codes": []},
        {"line": "1.3", "lane": "image", "code": "skip: not-scheduled", "effect": "none", "triggers": [], "codes": ["skip: not-scheduled"]}]}))
    assert main(["backport", "summary", str(tmp_path)]) == 0
    rows = [r for r in capsys.readouterr().out.splitlines() if r.startswith("| 1.")]
    assert len(rows) == 2 and "created / created" in rows[0] and "skip: not-scheduled" in rows[1]


def test_untrusted_text_cannot_make_mentions_links_html_comments_or_break_out_of_a_code_span():
    evil = ["@user", "<img src=x onerror=1>", "<!-- sca-backport: {} -->", "[x](https://evil)", "a`b``c", "`edge`", "x | y\nz"]
    doc = document(leftovers=[{"id": f"CVE-{i}", "package": e, "reason": "no-fix", "note": e} for i, e in enumerate(evil)])
    doc["lanes"]["deps"]["picks"][0]["subject"] = "\n".join(evil)
    doc["lanes"]["deps"]["bumps"][0]["package"] = "@user"
    body = rbody(doc)
    assert state.parse_marker(body) and state.parse_marker(body).hash == doc["need"]["hash"]
    for line in (l for l in body.splitlines() if l.startswith("| ") and any(e[:5] in l for e in evil)):
        cells = re.split(r"(?<!\\)\|", line)  # outside a code span nothing of the evil text may stand
        stripped = re.sub(r"\]\(https://github\.com/example/\S+?\)", "", line)
        stripped = re.sub(r"(`+)[^`].*?\1(?!`)|(`+) .*? \2(?!`)", "", stripped)
        assert not re.search(r"@user|<img|<!--|\]\(", stripped), (line, cells)


def valid_marker():
    return json.loads(render.marker(document()).removeprefix("<!-- sca-backport: ").removesuffix(" -->"))


def wrap(m, raw=None):
    return f"x\n\n<!-- sca-backport: {raw or json.dumps(m)} -->\n"


def test_the_marker_json_escapes_angle_brackets_and_ampersands():
    line = render.marker(document(codes=["picked: full"], need={**document()["need"], "fixable_ids": ["CVE-1"]}))
    assert "<" not in line[4:-4] and ">" not in line[4:-4] and "&" not in line
    assert "\\u003c" not in line or json.loads(line[len("<!-- sca-backport: "):-4])


def test_the_marker_carries_the_sorted_ids_of_the_lane_and_an_old_marker_without_ids_parses():
    line = render.marker(document())
    m = json.loads(line.removeprefix("<!-- sca-backport: ").removesuffix(" -->"))
    assert m["ids"] == ["CVE-2020-1", "GHSA-x"] and parse_marker(line).ids == ["CVE-2020-1", "GHSA-x"]
    check("backport-marker", m)
    image_doc = image()
    assert parse_marker(render.marker(image_doc)).ids == ["CVE-2020-2"]
    empty = document(lanes={"deps": {**document()["lanes"]["deps"], "closed": []}})
    assert parse_marker(render.marker(empty)).ids == []
    del m["ids"]
    old = parse_marker("<!-- sca-backport: " + json.dumps(m) + " -->")
    assert old and old.ids == [] and old.hash == "1" * 64
    check("backport-marker", m)


def test_ids_stay_out_of_the_need_and_a_kept_marker_keeps_them():
    a, b = document(), document(lanes={"deps": {**document()["lanes"]["deps"], "closed": []}})
    assert a["need"] == b["need"] and a["need"]["hash"] == b["need"]["hash"]
    old = parse_marker(render.marker(a))
    assert parse_marker(rpatch(rbody(a), b, old)).ids == ["CVE-2020-1", "GHSA-x"]


TAMPER = [
    ("reason", lambda m: m["leftovers"].append({"id": "CVE-1", "reason": "see [x](y)"})),
    ("code", lambda m: m["codes"].append("<img>")),
    ("code type", lambda m: m["codes"].append(5)),
    ("id", lambda m: m["fixable_ids"].append("CVE-1 @user")),
    ("leftover id", lambda m: m["leftovers"].append({"id": "<b>", "reason": "no-fix"})),
    ("base sha", lambda m: m.update(base_sha="main")),
    ("held sha", lambda m: m["held"].append({"sha": "x y", "until": "2026-12-20"})),
    ("held date", lambda m: m["held"].append({"sha": "a" * 40, "until": "20261220"})),
    ("held date 2", lambda m: m["held"].append({"sha": "a" * 40, "until": "2026-13-40"})),
    ("source", lambda m: m.update(findings_source="elsewhere")),
    ("id in ids", lambda m: m["ids"].append("CVE-1 @user")),
    ("ids type", lambda m: m.update(ids="CVE-1")),
    ("ids null", lambda m: m.update(ids=None)),
    ("extra key", lambda m: m.update(extra=1)),
    ("old version", lambda m: m.update(v=3)),
    ("level", lambda m: m.update(level="full")),
    ("unknown lane", lambda m: m.update(lane="both")),
    ("key parts", lambda m: m.update(key_parts={"base_sha": "a" * 64})),
    ("extra leftover key", lambda m: m["leftovers"].append({"id": "CVE-1", "reason": "no-fix", "x": 1})),
    ("too many leftovers", lambda m: m.update(leftovers=[{"id": f"CVE-{i}", "reason": "no-fix"} for i in range(21)])),
]


@pytest.mark.parametrize("name, tamper", TAMPER)
def test_a_tampered_marker_is_lost(name, tamper):
    m = valid_marker()
    assert parse_marker(wrap(m)) is not None
    tamper(m)
    assert parse_marker(wrap(m)) is None, name


def test_an_oversized_marker_is_lost_and_rendering_one_fails():
    m = valid_marker()
    m["fixable_ids"] = [f"CVE-2020-{i:06}" for i in range(4000)]
    assert parse_marker(wrap(m)) is None
    with pytest.raises(ValueError, match="marker"):
        render.marker(document(need={**document()["need"], "fixable_ids": m["fixable_ids"]}))


def test_the_cap_includes_the_marker_and_a_body_with_no_room_fails():
    ids = [f"CVE-2020-{i:06}" for i in range(1500)]  # about 25000 characters of marker
    doc = document(need={**document()["need"], "fixable_ids": ids}, leftovers=[{"id": f"CVE-9-{i:05}", "package": "p" * 30, "reason": "no-fix"} for i in range(900)])
    body = rbody(doc)
    assert len(body) < LIMIT and parse_marker(body)
    assert len(rpatch(body, doc, None)) < LIMIT
    big = document(need={**document()["need"], "fixable_ids": ids * 2})
    with pytest.raises(ValueError):
        rbody(big)


def test_a_bump_links_only_the_ids_the_closure_closed_and_the_others_stay_leftovers_with_where():
    from sca.backport import result
    from sca.backport.account import Accounting
    from sca.backport.bumps import Bump, Bumps

    bump = Bump("lodash", "npm", "4.17.15", "4.17.21", ["CVE-1", "CVE-2"], new_sha="b" * 40)
    acct = Accounting({"CVE-1": ("lodash@4.17.15>4.17.21",)}, {}, {"CVE-2": "partial: still-resolved"}, where={"CVE-2": [{"path": "b/package-lock.json", "module": "b", "version": "4.17.15"}]})
    lane = result.deps_lane(None, None, Bumps([bump]), acct)
    assert lane["bumps"][0]["closes"] == ["CVE-1"]
    left = result.leftovers(acct, [])
    assert left == [{"id": "CVE-2", "package": "", "reason": "partial: still-resolved", "where": [{"path": "b/package-lock.json", "module": "b", "version": "4.17.15"}]}]


def test_the_coordinates_a_shared_position_moves_reach_the_record_the_schema_and_the_pr_body():
    import jsonschema

    from sca.backport import result
    from sca.backport.account import Accounting
    from sca.backport.bumps import Bump, Bumps

    bumps = Bumps([Bump("g:a", "java", "1.0", "1.2", ["CVE-1"], new_sha="b" * 40, moves=["g:a", "g:b"]), Bump("g:c", "java", "1.0", "1.1", ["CVE-2"], new_sha="c" * 40)])
    lane = result.deps_lane(None, None, bumps, Accounting({"CVE-1": ("g:a@1.0>1.2",), "CVE-2": ("g:c@1.0>1.1",)}, {}, {}, credit={"CVE-1": "coordinate", "CVE-2": "coordinate"}))
    assert [b["moves"] for b in lane["bumps"]] == [["g:a", "g:b"], []]
    schema = schemas.load("backport")
    item = schema["properties"]["lanes"]["properties"]["deps"]["properties"]["bumps"]["items"]
    validator = jsonschema.Draft202012Validator(item)
    assert not list(validator.iter_errors(lane["bumps"][0])) and list(validator.iter_errors({**lane["bumps"][0], "moves": [1]}))
    doc = document()
    doc["lanes"]["deps"] = lane
    rows, _ = render.fixes(doc, FORGE)
    assert [r[3] for r in rows] == ["bump, moves `g:a`, `g:b`", "bump"]


def test_ids_no_step_could_be_credited_with_are_one_row_of_the_whole_deps_stack_not_repeated_on_every_step():
    doc = document()
    doc["lanes"]["deps"]["closed"] = [{"id": "CVE-2020-1", "stack": [f"{SHA}:part"], "credit": "versions"},
                                      {"id": "GHSA-x", "stack": [f"{SHA}:part", "lodash@4.17.15>4.17.21"], "credit": "stack"}]
    rows, pure = render.fixes(doc, FORGE)
    assert [(r[2], r[3]) for r in rows if r[3] == "whole deps stack"] == [("`GHSA-x`", "whole deps stack")] and "`GHSA-x`" not in rows[0][2] and pure == 0
