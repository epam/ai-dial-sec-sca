import json

import pytest

from sca.backport import state

GOOD = {"v": 2, "hash": "a" * 64, "tier_key": "b" * 64, "base_sha": "c" * 40, "findings_source": "artifact", "level": 2,
        "codes": ["demoted: T2"], "leftovers": [{"id": "CVE-1", "reason": "major-only"}], "leftovers_more": 3,
        "fixable_ids": ["CVE-1"], "held": [{"sha": "d" * 40, "until": "2026-12-20"}]}


def body(marker, tail=""):
    return f"## Summary\n\ntext\n\n<!-- sca-backport: {json.dumps(marker)} -->{tail}"


def test_a_valid_marker_is_parsed_from_the_last_line():
    m = state.parse_marker(body(GOOD, "\n"))
    assert (m.level, m.fixable_ids, m.leftovers_more, m.held[0]["until"]) == (2, ["CVE-1"], 3, "2026-12-20")


@pytest.mark.parametrize("change", [
    {"v": 1}, {"level": 1}, {"level": True}, {"hash": "xyz"}, {"tier_key": "B" * 64}, {"base_sha": 1}, {"codes": "a"},
    {"fixable_ids": [1]}, {"leftovers": [{"id": "x"}] }, {"leftovers": [{"id": "x", "reason": "y"}] * 21}, {"leftovers_more": -1},
    {"held": [{"sha": "x"}]}, {"held": "no"}, {"held": [{"sha": "x", "until": "2026-13-45"}]}, {"held": [{"sha": "x", "until": 20261220}]},
])
def test_an_invalid_marker_is_none(change):
    assert state.parse_marker(body({**GOOD, **change})) is None


@pytest.mark.parametrize("text", [None, "", "no marker", "<!-- sca-backport: {bad json} -->", "<!-- sca-backport: [1] -->",
                                  body(GOOD) + "\nmore text after the marker"])
def test_a_missing_marker_is_none(text):
    assert state.parse_marker(text) is None


def test_a_missing_field_is_invalid():
    assert state.parse_marker(body({k: v for k, v in GOOD.items() if k != "held"})) is None
