"""RD17 on the simulated world: one PR per lane of a line (deps, image), each with its own branch, marker, level and triggers, and the sibling link
between them; scenarios of implementation-plan section 4 that touch the PR count (window exit, blocked, hold, grace, restart-after)."""

from datetime import timedelta

import pytest
from sim import NAMES, Sim
from test_scenarios import actions, published, sibling_free, writes
from worlds import vuln

from sca.backport import state


@pytest.fixture
def imaged(tmp_path):
    w = Sim(tmp_path, image_lane=True)
    w.set_findings([w.os_vuln(), vuln("CVE-1", fixed="4.17.21")])
    w.dev("4.17.21")
    return w


def both(w):
    """The run and the real publish of both lanes."""
    w.run()
    w.publish_real()
    return w.docs


def test_each_lane_gets_its_own_branch_pr_and_marker_and_the_prs_name_each_other(imaged):
    docs = both(imaged)
    assert {l: actions(d) for l, d in docs.items()} == {"deps": ("created", "created"), "image": ("created", "created")}
    assert [p["head"]["ref"] for p in imaged.fake.prs] == ["sca-backport/deps/release-1.2", "sca-backport/image/release-1.2"]
    assert {NAMES["deps"], NAMES["image"]} <= set(imaged.fake.refs) and "heads/sca-backport/release-1.2" not in imaged.fake.refs
    deps, image = imaged.marker("deps"), imaged.marker("image")
    assert (deps.lane, image.lane) == ("deps", "image") and deps.fixable_ids == ["CVE-1"] and image.fixable_ids == ["CVE-OS"] and deps.level == image.level == "full"
    assert "pull/2" in imaged.pr("deps")["body"].split("- Other PR:")[1].splitlines()[0] and "pull/1" in imaged.pr("image")["body"].split("- Other PR:")[1].splitlines()[0]
    assert imaged.published["image"]["pr"]["number"] == 2 and imaged.pr("deps")["draft"] and imaged.pr("image")["draft"]


def test_a_rerun_with_nothing_new_writes_nothing_for_either_lane(imaged):
    both(imaged)
    calls = len(imaged.fake.calls)
    imaged.run()
    assert [d["codes"] for d in imaged.docs.values()] == [["skip: no-trigger"], ["skip: no-trigger"]] and writes(imaged, calls) == []


def test_a_line_leaving_the_window_closes_both_prs_once_and_keeps_both_branches(imaged):
    both(imaged)
    for line in ("1.3", "1.4"):
        imaged.origin.git("branch", f"release-{line}", "release-1.2")
    imaged.sync()
    imaged.run()
    assert [(d["codes"], d["pr"]["action"]) for d in imaged.docs.values()] == [(["line: outside-window"], "closed")] * 2
    tips = {l: imaged.fake.refs[NAMES[l]] for l in NAMES}
    imaged.publish_real()
    assert [p["state"] for p in imaged.fake.prs] == ["closed", "closed"] and {l: imaged.fake.refs[NAMES[l]] for l in NAMES} == tips
    assert [len(imaged.fake.comments[n]) for n in (1, 2)] == [1, 1]
    imaged.run()
    assert [d["pr"]["action"] for d in imaged.docs.values()] == ["none", "none"]


def test_an_owner_commit_blocks_its_lane_only(imaged):
    both(imaged)
    before = imaged.marker("image")
    imaged.human("image")
    imaged.set_findings([imaged.os_vuln(), imaged.os_vuln("CVE-OS2"), vuln("CVE-1", fixed="4.17.21")])
    imaged.run()
    image, deps = imaged.docs["image"], imaged.docs["deps"]
    assert "line: human-commit" in image["codes"] and actions(image) == ("blocked", "updated") and image["level"] == before.level
    assert [(x["id"], x["reason"]) for x in image["leftovers"]] == [("CVE-OS2", "blocked")]
    assert deps["codes"] == ["skip: no-trigger"]
    imaged.publish_real()
    assert imaged.marker("image").fixable_ids == before.fixable_ids and imaged.marker("image").hash == before.hash


def test_the_hold_label_of_one_lane_snoozes_that_lane_only(imaged):
    both(imaged)
    imaged.pr("deps")["labels"] = [{"name": state.HOLD}]
    imaged.set_findings([imaged.os_vuln(), imaged.os_vuln("CVE-OS2"), vuln("CVE-1", fixed="4.17.21"), vuln("CVE-2", fixed="4.17.21")])
    imaged.scan_ids = ["CVE-1", "CVE-2"]
    imaged.run()
    assert "line: held" in imaged.docs["deps"]["codes"] and "fixable" in imaged.docs["image"]["triggers"] and imaged.docs["image"]["pr"]["action"] == "updated"
    tip = imaged.fake.refs[NAMES["deps"]]
    imaged.publish_real()
    assert imaged.fake.refs[NAMES["deps"]] == tip and imaged.marker("image").fixable_ids == ["CVE-OS", "CVE-OS2"]


def test_a_red_check_inside_the_grace_is_no_trigger_and_after_restart_after_days_a_stopped_lane_restarts(imaged):
    imaged.fake.contents[".github/sca-backport.toml"] += '[demotion.image]\ngrace_hours = 48\nrestart_after_days = 7\n'
    both(imaged)
    imaged.ci("failure", lane="image")
    imaged.run()
    image = imaged.docs["image"]
    assert "ci-red" not in image["triggers"] and image["level"] == "full"  # a red without a known time inside the grace: the backport waits
    imaged.fake.contents[".github/sca-backport.toml"] = imaged.fake.contents[".github/sca-backport.toml"].replace("grace_hours = 48", "grace_hours = 0")
    imaged.run()
    assert imaged.docs["image"]["triggers"] == ["ci-red"] and imaged.docs["image"]["level"] == "stopped"
    imaged.publish_real()
    assert imaged.marker("image").level == "stopped"
    imaged.now += timedelta(days=7)
    imaged.set_findings([imaged.os_vuln(), vuln("CVE-1", fixed="4.17.21")])
    imaged.run()
    image = imaged.docs["image"]
    assert "restart-after" in image["triggers"] and image["level"] == "full" and image["level_transitions"][0]["cause"] == "restart-after"
