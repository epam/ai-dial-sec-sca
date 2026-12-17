from datetime import date

from worlds import World, vuln

from sca.backport import need
from sca.backport.findings import Record
from sca.backport.state import parse_marker

SHA = "a" * 40


def test_hashes_are_stable_under_key_and_list_order_and_see_every_part():
    base = {"base_sha": SHA, "base_digests": {"a": "1", "b": "2"}, "fixable_ids": ["CVE-2", "CVE-1"], "candidates": ["y", "x"], "policy": {"p": 1, "q": [1]}}
    one = need.need(**base)
    two = need.need(**{**base, "base_digests": {"b": "2", "a": "1"}, "fixable_ids": ["CVE-1", "CVE-2"], "candidates": ["x", "y"], "policy": {"q": [1], "p": 1}})
    assert one == two and len(one["hash"]) == 64 and one["fixable_ids"] == ["CVE-1", "CVE-2"]
    for key, other in [("base_sha", "b" * 40), ("base_digests", {}), ("fixable_ids", []), ("candidates", []), ("policy", {})]:
        assert need.need(**{**base, key: other})["hash"] != one["hash"]
    assert need.digest({"b": 1, "a": 2}) == need.digest({"a": 2, "b": 1})


def test_tier_key_ignores_os_ids_and_the_policy():
    key = need.tier_key(SHA, {}, ["CVE-1"])
    assert key == need.tier_key(SHA, {}, ["CVE-1"]) and key != need.tier_key(SHA, {"i": "d"}, ["CVE-1"])
    w = World()
    first = w.run()["1.2"]
    w.set_report(("1.2.3", [vuln("CVE-1"), vuln("OS-1", cls="os", fixed="1")]))
    second = w.run()["1.2"]
    assert first.tier_key == second.tier_key and first.need["hash"] != second.need["hash"]


def test_priority():
    rec = lambda cls, sev, fixable=True: Record("x", "p", cls, sev, False, fixable)
    assert need.priority([rec("lang", "CRITICAL")]) == "critical"
    assert need.priority([rec("os", "CRITICAL"), rec("lang", "HIGH")]) == "critical"
    assert need.priority([rec("os", "CRITICAL")], own_scan=True) == "routine"
    assert need.priority([rec("lang", "CRITICAL", fixable=False), rec("lang", "HIGH")]) == "routine"


def test_triggers_in_order():
    marker = parse_marker(f'<!-- sca-backport: {{"v":2,"hash":"{"0" * 64}","tier_key":"{"0" * 64}","base_sha":"{SHA}","findings_source":"artifact","level":0,'
                          '"codes":[],"leftovers":[],"leftovers_more":0,"fixable_ids":["A"],"held":[{"sha":"cccccccccccccccccccccccccccccccccccccccc","until":"2026-12-14"}]} -->')
    today = date(2026, 12, 14)
    got = need.triggers(["A", "B"], marker, "b" * 40, today, new_candidate=True, force=True, ci_red=True)
    assert got == ["fixable", "dev-commit", "hold-expired", "base-moved", "ci-red", "on-demand"]
    assert need.triggers(["A"], None, SHA, today, new_candidate=False, force=False, ci_red=False) == ["fixable"]
    assert need.triggers([], None, SHA, today, new_candidate=False, force=False, ci_red=False) == []


def test_a_new_dev_commit_alone_is_not_in_the_tier_key_and_the_parts_name_what_changed():
    w = World()
    first = w.run()["1.2"]
    w.dev_commit()  # a new candidate: the need hash changes, the tier key does not
    second = w.run()["1.2"]
    assert first.need["candidates"] != second.need["candidates"] and first.need["hash"] != second.need["hash"]
    assert first.tier_key == second.tier_key and first.tier_parts == second.tier_parts
    parts = need.tier_parts(SHA, {"i": "d"}, ["CVE-1"])
    assert set(parts) == {"base_sha", "base_digests", "fixable_ids"} and all(len(v) == 12 for v in parts.values())
    for other, part in [(need.tier_parts("b" * 40, {"i": "d"}, ["CVE-1"]), "base_sha"), (need.tier_parts(SHA, {"i": "e"}, ["CVE-1"]), "base_digests"),
                        (need.tier_parts(SHA, {"i": "d"}, ["CVE-2"]), "fixable_ids")]:
        assert [k for k in parts if parts[k] != other[k]] == [part]
