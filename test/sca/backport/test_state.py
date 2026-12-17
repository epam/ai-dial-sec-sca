import json

import pytest

from sca.backport import state

GOOD = {"v": 4, "lane": "deps", "hash": "a" * 64, "base_sha": "c" * 40, "findings_source": "artifact",
        "codes": ["hold: removes-dependency", "picked: prerequisite", "skip: no-closure"], "leftovers": [{"id": "CVE-1", "reason": "major-only"}], "leftovers_more": 3,
        "fixable_ids": ["CVE-1"], "held": [{"sha": "d" * 40, "until": "2026-12-20"}]}
IMAGE = {**{k: v for k, v in GOOD.items() if k != "held"}, "lane": "image"}


def body(marker, tail=""):
    return f"## Summary\n\ntext\n\n<!-- sca-backport: {json.dumps(marker)} -->{tail}"


def test_a_valid_marker_is_parsed_from_the_last_line():
    m = state.parse_marker(body(GOOD, "\n"))
    assert (m.lane, m.fixable_ids, m.leftovers_more, m.held[0]["until"]) == ("deps", ["CVE-1"], 3, "2026-12-20")


def test_an_image_marker_has_no_held():
    m = state.parse_marker(body(IMAGE))
    assert (m.lane, m.held) == ("image", [])
    assert state.parse_marker(body({**IMAGE, "held": []})) is None  # ``held`` is the deps lane's


@pytest.mark.parametrize("old", [{"v": 3}, {"v": 3, "level": "full", "level_key": "b" * 64, "key_parts": {"base_sha": "e" * 64, "fixable_ids": "f" * 64}, "level_since": "2026-12-15"},
                                 {"level": "full"}, {"key_parts": {}}, {"level_key": "b" * 64}, {"level_since": "2026-12-15"}])
def test_a_v3_marker_and_the_level_fields_are_marker_lost(old):
    assert state.parse_marker(body({**GOOD, **old})) is None


@pytest.mark.parametrize("code", ["ci: stale", "ci: red-grace", "ci: red-final", "line: base-red"])
def test_the_ci_reaction_codes_are_gone(code):
    assert not state.known_code(code) and state.parse_marker(body({**GOOD, "codes": [code]})) is None


@pytest.mark.parametrize("change", [
    {"v": 1}, {"v": 2}, {"v": 5}, {"lane": "both"}, {"hash": "xyz"}, {"base_sha": 1}, {"codes": "a"},
    {"fixable_ids": [1]}, {"leftovers": [{"id": "x"}] }, {"leftovers": [{"id": "x", "reason": "y"}] * 21}, {"leftovers_more": -1},
    {"held": [{"sha": "x"}]}, {"held": "no"}, {"held": [{"sha": "x", "until": "2026-13-45"}]}, {"held": [{"sha": "x", "until": 20261220}]},
])
def test_an_invalid_marker_is_none(change):
    assert state.parse_marker(body({**GOOD, **change})) is None


@pytest.mark.parametrize("text", [None, "", "no marker", "<!-- sca-backport: {bad json} -->", "<!-- sca-backport: [1] -->",
                                  body(GOOD) + "\nmore text after the marker"])
def test_a_missing_marker_is_none(text):
    assert state.parse_marker(text) is None


@pytest.mark.parametrize("field", [k for k in GOOD])
def test_a_missing_field_is_invalid(field):
    assert state.parse_marker(body({k: v for k, v in GOOD.items() if k != field})) is None
