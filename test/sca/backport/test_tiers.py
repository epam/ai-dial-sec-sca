import pytest

from sca.backport import tiers
from sca.backport.picks import Stack


def stack(demote=None):
    return Stack("b", "d", "m", "h", [], demote=demote or {})


@pytest.mark.parametrize("level, deps, image, nxt", [
    (0, True, True, 2), (2, True, True, 3), (3, True, True, 4), (4, True, True, 4),
    (0, False, True, 3),  # no deps content: tier 2 is skipped
    (0, True, False, 2), (2, True, False, 4),  # no image content: tier 3 is skipped
    (0, False, False, 4), (2, False, True, 3),
])
def test_one_step_down_skips_a_tier_with_no_content(level, deps, image, nxt):
    assert tiers.demote(level, deps, image) == nxt


def test_the_ladder_follows_the_spec_table_and_names_its_codes_and_dropped_lanes():
    assert [tiers.codes(n) for n in (0, 2, 3, 4)] == [(), ("demoted: T2",), ("demoted: T3",), ("ci: red-final",)]
    assert [tiers.dropped(n) for n in (0, 2, 3, 4)] == [(), ("image",), ("deps",), ("deps", "image")]


def test_start_keeps_the_marker_tier_until_the_tier_key_changes_and_the_change_wins_over_a_red():
    kw = {"deps": True, "image": True}
    assert tiers.start(None, **kw) == 0
    assert tiers.start(2, **kw) == 2
    assert tiers.start(0, red=True, **kw) == 2
    assert tiers.start(2, red=True, **kw) == 3
    assert tiers.start(3, red=True, key_changed=True, **kw) == 0  # both seen: the change wins, the red is ignored
    assert tiers.start(4, red=True, **kw) == 4  # ci-red is not a trigger at tier 4
    assert tiers.start(4, on_demand=True, **kw) == 0  # on-demand restarts tier 4 at 0
    assert tiers.start(3, on_demand=True, **kw) == 3


def test_a_failed_solver_without_a_lock_only_pick_left_demotes_at_once_only_where_the_deps_lane_runs():
    assert tiers.settle(0, stack({"poetry.lock": "boom"}), True, True) == 2
    assert tiers.settle(2, stack({"poetry.lock": "boom"}), True, True) == 3
    assert tiers.settle(3, stack({"poetry.lock": "boom"}), True, True) == 3
    assert tiers.settle(0, stack(), True, True) == 0
