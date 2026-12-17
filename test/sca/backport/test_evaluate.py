"""Steps 1-9 of the evaluation, table-driven on a simulated repo (no network)."""

from datetime import timedelta

import pytest
from worlds import OTHER_DAY, TODAY, World, vuln

from sca.backport import candidates, state
from sca.backport.evaluate import CLOSE_PR, NONE, OWN_SCAN, REFRESH_BODY, RUN
from sca.backport.ghapi import GitHub

ON_DAY = f'schedule = "{TODAY}"'
OFF_DAY = f'schedule = "{OTHER_DAY}"'


def outcome(world, line="1.2", policy=ON_DAY, **kwargs):
    r = world.run(policy, **kwargs)[line]
    return r.code, r.effect


def test_a_plain_line_with_a_fixable_id_runs_on_the_schedule_day():
    result = World().run(ON_DAY)["1.2"]
    assert (result.code, result.effect, result.triggers, result.priority) == (None, RUN, ["fixable"], "routine")
    assert result.findings_source == "artifact" and len(result.need["hash"]) == 64


def test_the_window_is_the_two_newest_lines_and_an_outside_line_with_an_open_pr_is_closed():
    w = World(lines=("1.3", "1.2", "1.1"))
    assert list(w.run(ON_DAY)) == ["1.3", "1.2"]
    w.branch("1.1")
    w.pr("1.1")
    results = w.run(ON_DAY)
    assert list(results) == ["1.3", "1.2", "1.1"]
    assert (results["1.1"].code, results["1.1"].effect) == ("line: outside-window", CLOSE_PR)


@pytest.mark.parametrize(("policy", "code"), [
    ('[lines."1.2"]\neol = 2026-12-13', "line: eol"),
    ('[lines."1.2"]\neol = 2026-12-14', None),  # still in the window on its eol day
    ('[lines."1.2"]\nexclude = true', "line: excluded"),
])
def test_policy_narrows_the_window(policy, code):
    assert World().run(policy)["1.2"].code == code


def test_lines_input_narrows_and_never_extends():
    w = World(lines=("1.3", "1.2", "1.1"))
    results = w.run(ON_DAY, requested=("1.2", "1.1"))
    assert [(line, r.code) for line, r in results.items()] == [("1.3", "line: excluded"), ("1.2", None), ]


def test_an_excluded_line_with_an_open_pr_closes_it():
    w = World()
    w.branch("1.2")
    w.pr("1.2")
    assert outcome(w, policy='[lines."1.2"]\nexclude = true') == ("line: excluded", CLOSE_PR)


def test_a_window_line_known_by_a_tag_only_has_no_branch():
    w = World(lines=("1.3",))
    w.fake.refs["tags/1.2.0"] = w.root
    w.fake.refs["tags/1.2.1-rc.1"] = w.root  # a candidate tag does not make a line
    w.fake.refs["tags/1.1.0-rc.1"] = w.root
    results = w.run(ON_DAY)
    assert list(results) == ["1.3", "1.2"] and results["1.2"].code == "line: no-branch"


def test_hold_label_refreshes_the_body_only():
    w = World()
    w.branch("1.2")
    w.pr("1.2", labels=("sca-backport:hold",))
    assert outcome(w) == ("line: held", REFRESH_BODY)


@pytest.mark.parametrize("body", ["no marker at all", "x\n<!-- sca-backport: {not json} -->", "x\n<!-- sca-backport: {\"v\":1} -->"])
def test_an_open_pr_without_a_valid_marker_is_left_alone(body):
    w = World()
    w.branch("1.2")
    w.pr("1.2", body=body)
    assert outcome(w) == ("pr: marker-lost", NONE)


def test_the_hold_label_wins_over_a_lost_marker():
    w = World()
    w.branch("1.2")
    w.pr("1.2", labels=("sca-backport:hold",))
    assert outcome(w)[0] == "line: held"


@pytest.mark.parametrize(("marker_ids", "force", "code"), [
    (None, False, "pr: closed"),  # marker lost
    (None, True, None),  # until on-demand
    (("CVE-1",), False, "pr: closed"),  # no new fixable id
    (("CVE-9",), False, None),  # a new fixable id: a fresh PR is due
])
def test_a_closed_pr(marker_ids, force, code):
    w = World()
    w.pr("1.2", state="closed", body=w.marker("1.2", marker_ids) if marker_ids else "gone")
    assert outcome(w, force=force)[0] == code


def test_a_merged_pr_is_like_nothing_when_a_trigger_fires():
    w = World()
    w.pr("1.2", state="closed", merged=True, body="gone")
    assert outcome(w) == (None, RUN)


def test_no_trigger_ends_with_skip():
    w = World(vulns=(vuln("CVE-1", fixed="", upgrades=[]),))
    assert outcome(w) == ("skip: no-trigger", NONE)


def test_accepted_ids_and_other_severities_are_not_fixable():
    w = World(vulns=(vuln("CVE-1", accepted={"until": "2099-01-01"}), vuln("CVE-2", severity="LOW"),
                     vuln("CVE-3", fixed="", upgrades=[{"installed": "1", "target": None, "reason": "needs_major"}])))
    assert outcome(w)[0] == "skip: no-trigger"


def test_routine_triggers_wait_for_the_schedule_day():
    w = World()
    assert outcome(w, policy=OFF_DAY) == ("skip: not-scheduled", NONE)
    assert outcome(w, policy=OFF_DAY, force=True) == (None, RUN)


def test_a_critical_id_acts_at_once():
    w = World(vulns=(vuln("CVE-1", severity="CRITICAL"),))
    result = w.run(OFF_DAY)["1.2"]
    assert (result.code, result.effect, result.priority) == (None, RUN, "critical")


def test_a_leftover_dev_commit_with_an_unchanged_hash_skips():
    w = World()
    w.dev_commit(files=["package-lock.json", "src/a.js"])
    w.branch("1.2")  # the branch does not name the dev commit (the lanes dropped it), the hash is the marker's
    w.pr("1.2", body=w.marker("1.2"))
    result = w.run(ON_DAY)["1.2"]
    assert (result.code, result.triggers) == ("skip: unchanged", ["dev-commit"])


@pytest.mark.parametrize(("cap", "value"), [("MAX_COMMITS", 0), ("MAX_FILES", 1), (None, None)])
def test_the_caps_disable_the_skip(monkeypatch, cap, value):
    w = World()
    w.dev_commit(files=["pom.xml", "README.md"])
    if cap:
        monkeypatch.setattr(candidates, cap, value)
    w.branch("1.2")
    w.pr("1.2", body=w.marker("1.2", ids=("CVE-0",)))  # the marker's hash is current, the trigger is a new fixable id
    assert outcome(w) == (("skip: unchanged", NONE) if cap is None else (None, RUN))


def test_a_dev_commit_named_on_the_branch_is_not_new():
    w = World()
    sha = w.dev_commit(files=["build.gradle"])
    w.branch("1.2", message=f"pick\n\n(dependency part of commit {sha})")
    w.pr("1.2", body=w.marker("1.2"))
    assert outcome(w) == ("skip: no-trigger", NONE)


def test_a_new_fixable_id_on_an_open_pr_triggers_and_a_changed_hash_does_not_skip():
    w = World()
    w.branch("1.2")
    w.pr("1.2", body=w.marker("1.2", ids=("CVE-0",), hash="0" * 64))
    result = w.run(ON_DAY)["1.2"]
    assert (result.effect, result.triggers) == (RUN, ["fixable"])


@pytest.mark.parametrize(("over", "trigger"), [
    ({"base_sha": "f" * 40}, "base-moved"),
    ({"held": [{"sha": "b" * 40, "until": "2026-12-14"}]}, "hold-expired"),
])
def test_immediate_and_expiry_triggers_pass_the_schedule_and_the_hash(over, trigger):
    w = World()
    w.branch("1.2")
    w.pr("1.2", body=w.marker("1.2", **over))
    result = w.run(OFF_DAY)["1.2"]
    if trigger == "hold-expired":  # routine: needs the schedule day, then the hash does not skip it
        assert result.code == "skip: not-scheduled"
        result = w.run(ON_DAY)["1.2"]
    assert (result.effect, result.triggers) == (RUN, [trigger])


def test_a_held_pick_not_yet_old_enough_is_no_trigger():
    w = World()
    w.branch("1.2")
    w.pr("1.2", body=w.marker("1.2", held=[{"sha": "b" * 40, "until": "2026-12-15"}]))
    assert outcome(w)[0] == "skip: no-trigger"


def test_on_demand_ignores_the_hash():
    w = World()
    w.branch("1.2")
    w.pr("1.2", body=w.marker("1.2"))
    assert w.run(OFF_DAY, force=True)["1.2"].triggers == ["on-demand"]


def test_the_artifact_missing_a_line_or_stale_needs_the_own_scan():
    w = World(lines=("1.3", "1.2"))
    w.set_report(("1.3.3", [vuln("CVE-1")]))
    assert outcome(w, "1.2") == (None, OWN_SCAN)
    assert outcome(w, "1.3") == (None, RUN)
    w.set_report(("1.3.3", [vuln("CVE-1")]), ("1.2.3", [vuln("CVE-1")]), age=timedelta(hours=49))
    results = w.run(ON_DAY)
    assert {(r.effect, r.findings_source) for r in results.values()} == {(OWN_SCAN, "own-scan")}


def test_findings_in_a_closed_pr_check_need_the_own_scan_too():
    w = World()
    w.pr("1.2", state="closed", body=w.marker("1.2"))
    w.set_report(age=timedelta(hours=60))
    assert outcome(w) == (None, OWN_SCAN)


def test_a_line_the_lines_input_leaves_out_is_never_closed():
    w = World(lines=("1.3", "1.2"))
    w.branch("1.3")
    w.pr("1.3", body=w.marker("1.3"))
    results = w.run(ON_DAY, requested=("1.2",))
    assert (results["1.3"].code, results["1.3"].effect) == ("line: excluded", NONE)
    assert results["1.2"].effect == RUN


def test_one_failing_line_does_not_stop_the_others():
    w = World(lines=("1.3", "1.2"))
    w.fake.inject(f"compare/{w.base['1.3']}", 500)
    results = w.run(ON_DAY)
    assert (results["1.3"].code, results["1.3"].effect) == ("failed", NONE) and "HTTP 500" in results["1.3"].error
    assert results["1.2"].effect == RUN


def test_a_cap_leaves_the_dev_commit_trigger_open(monkeypatch):
    w = World()
    w.dev_commit(files=["pom.xml"])
    monkeypatch.setattr(candidates, "MAX_COMMITS", 0)
    w.branch("1.2")
    w.pr("1.2", body=w.marker("1.2"))  # same ids, current hash
    result = w.run(ON_DAY)["1.2"]
    assert (result.effect, result.triggers) == (RUN, ["dev-commit"])


def test_base_digests_are_per_line():
    w = World(lines=("1.3", "1.2"))
    results = w.run(ON_DAY, lane="image", base_digests={"1.2": {"img": "sha256:a"}})
    assert results["1.2"].need["base_digests"] == {"img": "sha256:a"} and results["1.3"].need["base_digests"] == {}
    assert results["1.2"].level_key != results["1.3"].level_key
    assert "base_digests" not in w.run(ON_DAY, base_digests={"1.2": {"img": "sha256:a"}})["1.2"].need  # the deps lane does not hash it


def test_only_backport_heads_of_a_line_count_as_open_lines():
    w = World()
    for ref in ("sca-backport/deps/release-1.1", "sca-backport/image/release-1.0", "sca-backport/release-1.4", "sca-backport/deps/release-abc", "sca-backport/deps/release-1.2.3", "other/deps/release-1.0"):
        w.fake.prs.append({"number": len(w.fake.prs) + 1, "state": "open", "head": {"ref": ref}})
    assert state.open_lines(GitHub("t", w.fake), "example/repo") == ["1.0", "1.1"]


STALE = {"age": timedelta(hours=60)}


def test_an_unusable_artifact_does_not_bypass_the_schedule():
    w = World()
    moved = w.marker("1.2", base_sha="f" * 40)  # the marker of an open PR whose Base moved: an immediate trigger
    w.set_report(("1.2.3", [vuln("CVE-1")]), **STALE)
    assert outcome(w, policy=OFF_DAY) == ("skip: not-scheduled", NONE)
    assert outcome(w, policy=ON_DAY) == (None, OWN_SCAN)
    assert outcome(w, policy=OFF_DAY, force=True) == (None, OWN_SCAN)  # on-demand is immediate
    w.branch("1.2")
    w.pr("1.2", body=moved)
    assert outcome(w, policy=OFF_DAY) == (None, OWN_SCAN)


def merged_world(tag_after_merge):
    w = World()
    merge = w.fake.add_commit("merge of the backport", [w.base["1.2"]])
    w.fake.refs["tags/1.2.0"] = w.fake.add_commit("release", [merge]) if tag_after_merge else w.base["1.2"]
    w.pr("1.2", state="closed", merged=True, body=w.marker("1.2"), merge_sha=merge)
    return w


def test_a_merged_pr_is_the_baseline_until_the_release_that_contains_it():
    w = merged_world(tag_after_merge=False)  # the newest tag does not contain the merge commit
    assert outcome(w) == ("skip: no-trigger", NONE)
    w = merged_world(tag_after_merge=True)  # released: no baseline, the fixable id is due again
    result = w.run(ON_DAY)["1.2"]
    assert (result.effect, result.triggers) == (RUN, ["fixable"])
    w = merged_world(tag_after_merge=False)
    w.set_report(("1.2.3", [vuln("CVE-1"), vuln("CVE-2")]))  # a new id is a trigger even before the release
    assert w.run(ON_DAY)["1.2"].triggers == ["fixable"]


def test_a_merged_pr_without_a_tag_of_the_line_is_not_released():
    w = merged_world(tag_after_merge=False)
    del w.fake.refs["tags/1.2.0"]
    assert outcome(w) == ("skip: no-trigger", NONE)


def test_the_digest_trigger_fires_for_a_pin_that_differs_from_the_registry_only():
    w = World(vulns=[vuln("CVE-1", fixed="")])  # nothing fixable: the digest alone is the trigger
    key = "docker.io/library/node:20"
    assert w.run(ON_DAY, lane="image", pinned={"1.2": {f"Dockerfile:0={key}": "sha256:a"}}, base_digests={"1.2": {key: "sha256:b"}})["1.2"].triggers == ["digest"]
    assert w.run(ON_DAY, lane="image", pinned={"1.2": {f"Dockerfile:0={key}": "sha256:a"}}, base_digests={"1.2": {key: "sha256:a"}})["1.2"].triggers == []
    assert w.run(ON_DAY, lane="image", pinned={}, base_digests={"1.2": {key: "sha256:b"}})["1.2"].triggers == []  # tag-only: no digest trigger


def test_a_line_has_two_lanes_each_with_its_own_pr_and_a_line_end_closes_both():
    w = World(lines=("1.3", "1.2", "1.1"), vulns=(vuln("CVE-1"), vuln("CVE-2", cls="os", pkg="libc")))
    for lane in ("deps", "image"):
        w.branch("1.1", lane=lane)
        w.pr("1.1", lane=lane)
    results = w.runs(ON_DAY)
    assert [(k, r.code, r.effect) for k, r in results.items() if k[0] == "1.1"] == [(("1.1", "deps"), "line: outside-window", CLOSE_PR), (("1.1", "image"), "line: outside-window", CLOSE_PR)]
    assert results["1.2", "deps"].triggers == ["fixable"] and results["1.2", "image"].triggers == ["fixable"]


def test_the_lanes_answer_for_their_own_class_of_fixable_ids():
    w = World(vulns=(vuln("CVE-1"), vuln("CVE-2", cls="os", pkg="libc")))
    deps, image = w.run(ON_DAY)["1.2"], w.run(ON_DAY, lane="image")["1.2"]
    assert deps.need["fixable_ids"] == ["CVE-1"] and image.need["fixable_ids"] == ["CVE-2"]
    assert "candidates" in deps.need and "base_digests" in image.need and deps.level_key != image.level_key
    assert set(deps.key_parts) == {"base_sha", "fixable_ids"} and set(image.key_parts) == {"base_sha", "base_digests", "fixable_ids"}


def test_a_lane_with_nothing_fixable_of_its_class_skips_while_the_other_runs():
    w = World(vulns=(vuln("CVE-1"),))
    assert w.run(ON_DAY)["1.2"].effect == RUN
    assert w.run(ON_DAY, lane="image")["1.2"].code == "skip: no-trigger"


def test_a_hold_label_on_one_lane_refreshes_that_lane_only():
    w = World(vulns=(vuln("CVE-1"), vuln("CVE-2", cls="os", pkg="libc")))
    for lane in ("deps", "image"):
        w.branch("1.2", lane=lane)
    w.pr("1.2", lane="deps", labels=("sca-backport:hold",))
    w.pr("1.2", lane="image", body=w.marker("1.2", ids=("CVE-2",), lane="image"))
    results = w.runs(ON_DAY)
    assert (results["1.2", "deps"].code, results["1.2", "deps"].effect) == ("line: held", REFRESH_BODY)
    assert results["1.2", "image"].code == "skip: no-trigger"  # nothing changed since its marker


def test_a_closed_pr_of_one_lane_does_not_stop_the_other_lane():
    w = World(vulns=(vuln("CVE-1"), vuln("CVE-2", cls="os", pkg="libc")))
    w.pr("1.2", state="closed", body="gone", lane="deps")
    results = w.runs(ON_DAY)
    assert results["1.2", "deps"].code == "pr: closed" and results["1.2", "image"].code is None


def test_a_stopped_lane_with_an_unchanged_key_and_no_trigger_skips():
    w = World()
    w.branch("1.2")
    w.pr("1.2", body=w.marker("1.2", level="stopped"))
    assert w.run(ON_DAY)["1.2"].code == "skip: no-trigger"


def test_a_failure_of_one_lane_does_not_fail_the_other(monkeypatch):
    from sca.backport import ci
    from sca.backport.ghapi import GitHubError

    w = World(vulns=(vuln("CVE-1"), vuln("CVE-2", cls="os", pkg="libc")))
    for lane in ("deps", "image"):
        w.branch("1.2", lane=lane)
        w.pr("1.2", lane=lane, body=w.marker("1.2", ids=("CVE-1",) if lane == "deps" else ("CVE-2",), lane=lane))
    real = ci.read
    calls = []

    def read(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise GitHubError(500, "boom", "x")
        return real(*args, **kwargs)

    monkeypatch.setattr(ci, "read", read)
    results = w.runs(ON_DAY)
    assert (results["1.2", "deps"].code, results["1.2", "deps"].error is not None) == ("failed", True)
    assert results["1.2", "image"].code != "failed" and results["1.2", "image"].error is None
