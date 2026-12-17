import json

import pytest

from sca.backport import state

PARTS = {"base_sha": "e" * 64, "fixable_ids": "f" * 64}
GOOD = {"v": 3, "lane": "deps", "hash": "a" * 64, "level_key": "b" * 64, "key_parts": PARTS, "base_sha": "c" * 40, "findings_source": "artifact", "level": "stopped",
        "level_since": "2026-12-15", "codes": ["ci: red-final"], "leftovers": [{"id": "CVE-1", "reason": "major-only"}], "leftovers_more": 3,
        "fixable_ids": ["CVE-1"], "held": [{"sha": "d" * 40, "until": "2026-12-20"}]}
IMAGE = {**{k: v for k, v in GOOD.items() if k != "held"}, "lane": "image", "key_parts": {**PARTS, "base_digests": "9" * 64}}


def body(marker, tail=""):
    return f"## Summary\n\ntext\n\n<!-- sca-backport: {json.dumps(marker)} -->{tail}"


def test_a_valid_marker_is_parsed_from_the_last_line():
    m = state.parse_marker(body(GOOD, "\n"))
    assert (m.lane, m.level, m.level_since, m.fixable_ids, m.leftovers_more, m.held[0]["until"]) == ("deps", "stopped", "2026-12-15", ["CVE-1"], 3, "2026-12-20")


def test_an_image_marker_has_its_own_key_parts_and_no_held():
    m = state.parse_marker(body(IMAGE))
    assert (m.lane, m.held, sorted(m.key_parts)) == ("image", [], ["base_digests", "base_sha", "fixable_ids"])
    assert state.parse_marker(body({**IMAGE, "held": []})) is None  # ``held`` is the deps lane's
    assert state.parse_marker(body({**IMAGE, "key_parts": PARTS})) is None  # the parts of the other lane


@pytest.mark.parametrize("change", [
    {"v": 1}, {"v": 2}, {"level": 1}, {"level": "closing-only"}, {"level": "demoted"}, {"level_since": "2026-13-45"}, {"lane": "both"}, {"hash": "xyz"},
    {"level_key": "B" * 64}, {"key_parts": {"base_sha": "e" * 12, "fixable_ids": "f" * 64}}, {"key_parts": {"base_sha": "e" * 64}}, {"base_sha": 1}, {"codes": "a"},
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
