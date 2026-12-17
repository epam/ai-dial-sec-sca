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


def test_7_two_runs_from_one_state_plan_the_same_writes_per_lane_and_a_rerun_of_the_artifact_writes_nothing(imaged):
    imaged.run()
    first = {l: d["planned_writes"] for l, d in imaged.docs.items()}
    old_root = imaged.root
    imaged.run()
    assert {l: d["planned_writes"] for l, d in imaged.docs.items()} == first and all(first.values())
    imaged.publish_real()
    prs, tips, start = [dict(p) for p in imaged.fake.prs], {l: imaged.fake.refs[NAMES[l]] for l in NAMES}, len(imaged.fake.calls)
    imaged.root = old_root  # the same artifact again: the rerun rule per lane, the PRs as they are, no write
    out = imaged.publish_real()
    assert [(r["branch"]["action"], r["pr"]["action"], r["writes"]) for r in imaged.published.values()] == [("noop", "none", [])] * 2 and out["writes"] == []
    assert writes(imaged, start) == [] and imaged.fake.prs == prs and {l: imaged.fake.refs[NAMES[l]] for l in NAMES} == tips


def test_8_base_moving_after_the_run_refuses_the_branch_write_and_the_next_run_rebuilds_both_lanes(imaged):
    both(imaged)
    imaged.dev("4.17.21", "bump other", other="1.1.0")  # a new pick for the deps branch
    imaged.set_findings([imaged.os_vuln(), vuln("CVE-1", fixed="4.17.21")], age=timedelta(hours=1))
    imaged.run()
    start, tips = len(imaged.fake.calls), {l: imaged.fake.refs[NAMES[l]] for l in NAMES}
    imaged.fake.before("git/ref/heads/release-1.2", imaged.hotfix)  # a hotfix lands between the run and its publish
    imaged.publish_real()
    assert ("line: base-moved" in imaged.published["deps"]["codes"], imaged.published["deps"]["writes"]) == (True, [])  # a lane that writes a branch reads Base and refuses
    assert imaged.published["image"]["writes"] == []
    assert {l: imaged.fake.refs[NAMES[l]] for l in NAMES} == tips
    new = imaged.origin.git("rev-parse", "release-1.2")
    imaged.run()
    assert all("base-moved" in d["triggers"] and d["base"]["sha"] == new and d["branch"]["action"] == "rebuilt" for d in imaged.docs.values())
    imaged.publish_real()
    assert {imaged.fake.ancestors(imaged.fake.refs[NAMES[l]])[len(d["stack"])] for l, d in imaged.docs.items()} == {new}
    assert imaged.marker("deps").base_sha == imaged.marker("image").base_sha == new


def test_a_lane_that_fails_leaves_the_other_lane_written(imaged, monkeypatch):
    from sca.backport import job

    def broken(*args, **kwargs):
        raise RuntimeError("registry unreachable")

    monkeypatch.setattr(job, "build_image", broken)
    imaged.run(failed=True)
    assert "failed" in imaged.docs["image"]["codes"] and "registry unreachable" in imaged.docs["image"]["error"] and "failed" not in imaged.docs["deps"]["codes"]
    imaged.publish_real()
    assert imaged.published["deps"]["pr"]["action"] == "created" and NAMES["deps"] in imaged.fake.refs
    assert NAMES["image"] not in imaged.fake.refs and [p["head"]["ref"] for p in imaged.fake.prs] == ["sca-backport/deps/release-1.2"]
    assert imaged.published["image"]["writes"] == [] and "pull/" not in imaged.pr("deps")["body"].split("- Other PR:")[1].splitlines()[0]


def test_the_link_to_a_merged_sibling_is_gone_from_the_body_of_the_lane_that_writes_next(imaged):
    both(imaged)
    assert "pull/1" in imaged.pr("image")["body"].split("- Other PR:")[1].splitlines()[0]
    tip = imaged.fake.refs[NAMES["deps"]]
    imaged.origin.git("branch", "-f", "release-1.2", tip)
    imaged.fake.prs[0].update({"state": "closed", "merged_at": "2026-12-14T00:00:00Z", "merge_commit_sha": tip})
    imaged.sync()
    imaged.set_findings([imaged.os_vuln(), imaged.os_vuln("CVE-OS2"), vuln("CVE-1", fixed="4.17.21")])
    imaged.run()
    assert imaged.docs["image"]["pr"]["action"] == "updated" and imaged.docs["image"]["pr"]["sibling"] is None
    imaged.publish_real()
    body = imaged.pr("image")["body"]
    assert "CVE-OS2" in body and "pull/1" not in body.split("- Other PR:")[1].splitlines()[0] and imaged.marker("image").fixable_ids == ["CVE-OS", "CVE-OS2"]


def test_a_held_pr_whose_marker_is_lost_is_marker_lost_and_its_body_is_left_alone(imaged):
    both(imaged)
    imaged.pr("deps").update({"body": "edited by hand", "labels": [{"name": state.HOLD}]})
    imaged.run()
    deps = imaged.docs["deps"]
    assert "pr: marker-lost" in deps["codes"] and deps["planned_writes"] == [] and deps["pr"]["action"] == "none" and "failed" not in deps["codes"]


def test_a_source_switch_to_the_own_scan_is_no_key_change_in_any_later_run_and_a_stopped_lane_still_reacts_to_red(imaged):
    both(imaged)
    keys = {l: imaged.marker(l).level_key for l in NAMES}
    stale = timedelta(days=3)
    for _ in range(2):  # the artifact is stale: the own scan, twice (the second run reads the marker the first one left)
        imaged.set_findings([imaged.os_vuln(), vuln("CVE-1", fixed="4.17.21")], age=stale)
        imaged.run()
        assert all(d["level_transitions"] == [] and d["need"]["level_key"] == keys[l] for l, d in imaged.docs.items()), {l: d["codes"] for l, d in imaged.docs.items()}
        imaged.publish_real()
        assert {l: imaged.marker(l).level_key for l in NAMES} == keys
    imaged.ci("failure", lane="image")
    imaged.set_findings([imaged.os_vuln(), vuln("CVE-1", fixed="4.17.21")], age=stale)
    imaged.run()
    assert imaged.docs["image"]["level"] in ("stopped", "full") and "ci-red" in imaged.docs["image"]["triggers"]


def test_a_failing_refresh_of_the_other_pr_is_a_code_and_not_a_failure_of_the_lane_that_wrote(imaged):
    imaged.run()
    imaged.fake.inject("pulls/1", 500, 500, 500, 500, 500, 500)  # the deps PR (written first) cannot be read or patched when the image PR is created
    imaged.publish_real()
    image = imaged.published["image"]
    assert "pr: sibling-refresh-failed" in image["codes"] and "failed" not in image["codes"] and image["pr"]["action"] == "created" and image["error"] is None
    assert imaged.published["deps"]["pr"]["action"] == "created" and NAMES["image"] in imaged.fake.refs
