import json
from datetime import date

from worlds import World, vuln

from sca.backport import need
from sca.backport.findings import Record
from sca.backport.state import parse_marker

SHA = "a" * 40


def test_hashes_are_stable_under_key_and_list_order_and_see_every_part_of_the_lane():
    base = {"base_sha": SHA, "base_digests": {"a": "1", "b": "2"}, "fixable_ids": ["CVE-2", "CVE-1"], "candidates": ["y", "x"], "policy": {"p": 1, "q": [1]}}
    for lane, parts in (("deps", ("base_sha", "fixable_ids", "candidates", "policy")), ("image", ("base_sha", "base_digests", "fixable_ids", "policy"))):
        one = need.need(lane, **base)
        two = need.need(lane, **{**base, "base_digests": {"b": "2", "a": "1"}, "fixable_ids": ["CVE-1", "CVE-2"], "candidates": ["x", "y"], "policy": {"q": [1], "p": 1}})
        assert one == two and len(one["hash"]) == 64 and one["fixable_ids"] == ["CVE-1", "CVE-2"] and set(one) == {*parts, "hash"}
        for key, other in [("base_sha", "b" * 40), ("base_digests", {}), ("fixable_ids", []), ("candidates", []), ("policy", {})]:
            changed = need.need(lane, **{**base, key: other})["hash"] != one["hash"]
            assert changed == (key in parts)  # a part the lane does not have does not change its hash
    assert need.digest({"b": 1, "a": 2}) == need.digest({"a": 2, "b": 1})


def test_level_key_has_no_candidates_or_policy_and_a_part_per_value():
    deps = need.key_values("deps", SHA, {"i": "d"}, ["CVE-1"])
    image = need.key_values("image", SHA, {"i": "d"}, ["CVE-1"])
    assert set(deps) == {"base_sha", "fixable_ids"} and set(image) == {"base_sha", "base_digests", "fixable_ids"}
    parts = need.key_parts(image)
    assert all(len(v) == 64 for v in parts.values())
    for other, part in [(need.key_values("image", "b" * 40, {"i": "d"}, ["CVE-1"]), "base_sha"), (need.key_values("image", SHA, {"i": "e"}, ["CVE-1"]), "base_digests"),
                        (need.key_values("image", SHA, {"i": "d"}, ["CVE-2"]), "fixable_ids")]:
        assert [k for k in parts if parts[k] != need.key_parts(other)[k]] == [part]
        assert need.level_key(need.key_parts(other)) != need.level_key(parts)


def test_a_new_dev_commit_or_policy_change_alone_does_not_change_the_level_key():
    w = World()
    first = w.run()["1.2"]
    w.dev_commit()  # a new candidate: the need hash changes, the level key does not
    second = w.run()["1.2"]
    assert first.need["candidates"] != second.need["candidates"] and first.need["hash"] != second.need["hash"]
    assert first.level_key == second.level_key and first.key_parts == second.key_parts
    third = w.run("[demotion.deps]\ngrace_hours = 5\n")["1.2"]
    assert third.need["hash"] != second.need["hash"] and third.level_key == second.level_key  # the lane's policy is hashed


def test_the_image_lane_ignores_the_language_ids_and_the_deps_lane_the_os_ids():
    w = World()
    first = w.run()["1.2"], w.run(lane="image")["1.2"]
    w.set_report(("1.2.3", [vuln("CVE-1"), vuln("OS-1", cls="os", fixed="1")]))
    second = w.run()["1.2"], w.run(lane="image")["1.2"]
    assert first[0].level_key == second[0].level_key and first[0].need["hash"] == second[0].need["hash"]
    assert first[1].level_key != second[1].level_key and second[1].need["fixable_ids"] == ["OS-1"]


def test_priority():
    rec = lambda cls, sev, fixable=True: Record("x", "p", cls, sev, False, fixable)
    assert need.priority([rec("lang", "CRITICAL")], "deps") == "critical"
    assert need.priority([rec("os", "CRITICAL"), rec("lang", "HIGH")], "deps") == "routine"
    assert need.priority([rec("os", "CRITICAL"), rec("lang", "HIGH")], "image") == "critical"
    assert need.priority([rec("lang", "CRITICAL", fixable=False), rec("lang", "HIGH")], "deps") == "routine"


def marker(lane="deps", **over):
    m = {"v": 3, "lane": lane, "hash": "0" * 64, "level_key": "0" * 64, "key_parts": dict.fromkeys(("base_sha", "fixable_ids") if lane == "deps" else ("base_sha", "base_digests", "fixable_ids"), "0" * 64),
         "base_sha": SHA, "findings_source": "artifact", "level": "full", "level_since": "2026-12-14", "codes": [], "leftovers": [], "leftovers_more": 0, "fixable_ids": ["A"],
         **({"held": [{"sha": "c" * 40, "until": "2026-12-14"}]} if lane == "deps" else {}), **over}
    return parse_marker(f"<!-- sca-backport: {json.dumps(m)} -->")


def test_triggers_in_order_per_lane():
    today = date(2026, 12, 14)
    kw = {"new_candidate": True, "force": True, "ci_red": True, "restart_after_days": None}
    assert need.triggers("deps", ["A", "B"], marker(), "b" * 40, today, **kw) == ["fixable", "dev-commit", "hold-expired", "base-moved", "ci-red", "on-demand"]
    assert need.triggers("image", ["A", "B"], marker("image"), "b" * 40, today, digest_stale=True, **kw) == ["fixable", "digest", "base-moved", "ci-red", "on-demand"]
    off = {"new_candidate": False, "force": False, "ci_red": False, "restart_after_days": None}
    assert need.triggers("deps", ["A"], None, SHA, today, **off) == ["fixable"]
    assert need.triggers("deps", [], None, SHA, today, **off) == []


def test_restart_after_fires_for_a_stopped_lane_after_its_days():
    today = date(2026, 12, 14)
    off = {"new_candidate": False, "force": False, "ci_red": False}
    stopped = marker(level="stopped", level_since="2026-12-07", held=[])
    assert need.triggers("deps", ["A"], stopped, SHA, today, restart_after_days=7, **off) == ["restart-after"]
    assert need.triggers("deps", ["A"], stopped, SHA, today, restart_after_days=8, **off) == []
    assert need.triggers("deps", ["A"], marker(held=[]), SHA, today, restart_after_days=1, **off) == []  # a full lane does not restart


def test_a_library_id_found_in_an_image_only_belongs_to_the_image_lane_for_ids_and_priority():
    from sca.backport.findings import LineFindings

    only_image = Record("GHSA-1", "npm", "lang", "CRITICAL", False, True, "10.1", in_source=False)
    source = Record("CVE-2", "lodash", "lang", "HIGH", False, True, "4.17.21")
    os_id = Record("CVE-3", "libc", "os", "HIGH", False, True, "1")
    found = LineFindings("1.2.3", (only_image, source, os_id))
    assert found.fixable_for("deps") == ["CVE-2"] and found.fixable_for("image") == ["CVE-3", "GHSA-1"]
    assert need.priority(found.records, "deps") == "routine" and need.priority(found.records, "image") == "critical"


def test_a_blocked_lane_reports_neither_base_moved_nor_restart_after():
    today = date(2026, 12, 14)
    stopped = marker(level="stopped", level_since="2026-12-01", held=[])
    kw = {"new_candidate": False, "force": False, "ci_red": False, "restart_after_days": 7}
    assert need.triggers("deps", ["A"], stopped, "b" * 40, today, **kw) == ["base-moved", "restart-after"]
    assert need.triggers("deps", ["A"], stopped, "b" * 40, today, blocked=True, **kw) == []
