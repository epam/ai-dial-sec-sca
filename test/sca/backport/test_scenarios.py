"""The 10 state-machine scenarios of the implementation plan (4), run through ``evaluate``, ``run`` and the real ``publish`` on a simulated
world (local git, ``FakeGitHub``, ``FakeRegistry``), several consecutive runs each. ``Sim.run`` asserts on every run that nothing but GETs
reached GitHub and that ``backport.json`` and the marker validate against the schemas; ``Sim.publish_real`` that ``publish.json`` validates,
every write is on the allow-list with the App token and every read uses the workflow token."""

import json
from datetime import timedelta

import pytest
from sim import ID, NAME, NAMES, READ, Npm, Sim, locked
from worlds import forge_of, vuln

from sca.backport import state
from sca.backport.locks.solver import Locks
from sca.backport.publish import exit_code as publish_exit


@pytest.fixture
def sim(tmp_path):
    return Sim(tmp_path)


@pytest.fixture
def imaged(tmp_path):
    w = Sim(tmp_path, image_lane=True)
    w.set_findings([w.os_vuln(), vuln(ID, fixed="4.17.21")])
    return w


def actions(doc):
    return doc["branch"]["action"], doc["pr"]["action"]


def writes(sim, start):
    """The calls from ``start`` that are no read (``(method, path)``)."""
    return [(m, u.split(f"/repos/{sim.fake.repo}/")[-1].removeprefix("https://api.github.com/")) for (m, u), t in list(zip(sim.fake.calls, sim.fake.tokens))[start:] if m != "GET" and t != READ]


def sibling_free(body):
    """A PR body without its sibling line (the other lane's PR number changes while the lanes are created one after the other)."""
    return "\n".join(l for l in body.splitlines() if not l.startswith("- Other PR:"))


def published(sim, doc, branch=None, pr=None):
    """The real publish of the run's artifact: no refusal, conflict or failure; the actions are the document's unless the content rule says
    otherwise (``branch``, ``pr``); the PR is a draft on the line with its body from ``publish``."""
    start = len(sim.fake.calls)
    out = sim.publish_real(doc)
    assert out["refusal"] is None and out["error"] is None and not {"failed", "line: verify-failed", "line: write-conflict"} & set(out["codes"]), out
    assert (out["branch"]["action"], out["pr"]["action"]) == (branch or doc["branch"]["action"], pr or doc["pr"]["action"]), out
    if out["branch"]["action"] in ("noop", "blocked"):
        assert not any(u.startswith("git/") or u.endswith("graphql") for _, u in writes(sim, start))  # no blob, tree, commit or ref call
    if doc["pr"]["action"] in ("created", "updated"):
        pr = sim.pr()
        assert pr["draft"] is True and sibling_free(pr["body"]) == sibling_free((sim.out / "pr-body.md").read_text()) and pr["base"]["ref"] == "release-1.2"
    if out["branch"]["action"] in ("created", "updated", "rebuilt"):
        commits = sim.fake.ancestors(sim.fake.refs[NAME])[: len(doc["stack"]) * 2]
        mine = [c for c in commits if sim.fake.commits[c].get("committer")]
        assert mine and all(sim.fake.commits[c]["author"]["name"] == sim.fake.commits[c]["committer"]["name"] == "app[bot]" for c in mine)
    return out


def test_1_merge_and_release_a_fresh_branch_only_on_a_new_trigger(sim):
    sim.dev("4.17.21")
    doc = sim.run()
    assert doc["triggers"] == ["fixable", "dev-commit"] and actions(doc) == ("created", "created")
    assert doc["lanes"]["deps"]["closed"][0]["id"] == ID and doc["leftovers"] == []
    assert [w["op"] for w in doc["planned_writes"]] == ["create-branch", "create-pr"]
    start = len(sim.fake.calls)
    out = published(sim, doc)
    assert [w["op"] for w in out["writes"]] == ["create-branch", "create-pr"] and out["pr"]["number"] == 1 and sim.pr()["labels"] == [{"name": doc["pr"]["label"]}]
    assert [m + " " + u for m, u in writes(sim, start)] == ["POST git/blobs", "POST git/blobs", "POST git/trees", "POST git/commits", "POST git/refs", "POST pulls", "POST issues/1/labels"]  # manifest and lock
    calls = len(sim.fake.calls)
    assert sim.marker().fixable_ids == [ID] and sim.run()["codes"] == ["skip: no-trigger"] and writes(sim, calls) == []
    tip = sim.fake.refs[NAME]  # the owners merge: release-1.2 moves to the branch, the PR is merged, the release is not cut yet
    sim.origin.git("branch", "-f", "release-1.2", tip)
    sim.fake.prs[0].update({"state": "closed", "merged_at": "2026-12-14T00:00:00Z", "merge_commit_sha": tip})
    sim.sync()
    doc = sim.run()  # the dev commit is already in Base: nothing to deliver, no new PR
    assert (doc["codes"], actions(doc)) == (["noop", "pending-release", "skip: already-present"], ("noop", "none"))  # fixed in Base, not yet released
    assert state.newest_pr(forge_of(sim.fake), "1.2", "deps").merged
    sim.fake.refs["tags/1.2.1"] = tip  # the release is cut and the next scan no longer has the id
    sim.set_findings([])
    assert sim.run()["codes"] == ["skip: no-trigger"]


def test_2_a_red_image_pr_is_recorded_and_not_rewritten_until_base_moves(imaged):
    imaged.dev("4.17.21")
    deps = imaged.run()
    image = imaged.docs["image"]
    assert [e["id"] for e in image["lanes"]["image"]["expected"]] == ["CVE-OS"]
    assert image["stack"][0].startswith("Dockerfile@sha256:") and len(image["stack"]) == 1 and len(deps["stack"]) == 1
    published(imaged, deps)
    out = imaged.published["image"]
    assert out["pr"]["number"] == 2 and "- Other PR: " in imaged.pr("image")["body"] and "- Other PR: " in imaged.pr("deps")["body"]  # each names its sibling
    imaged.ci("failure", lane="image")
    tip = imaged.fake.refs[NAMES["image"]]
    for _ in range(2):  # several runs: the red is recorded, nothing is rebuilt and nothing is written
        calls = len(imaged.fake.calls)
        deps = imaged.run()
        image = imaged.docs["image"]
        assert image["triggers"] == [] and image["codes"] == ["skip: no-trigger"] and deps["codes"] == ["skip: no-trigger"]
        assert image["ci"] == {"state": "red", "head_sha": tip, "base_state": "green", "failed": [{"name": "ci"}]} and deps["ci"]["state"] == "green"
        assert writes(imaged, calls) == [] and imaged.fake.refs[NAMES["image"]] == tip
    assert imaged.marker("image").hash == image["need"]["hash"]
    imaged.hotfix()  # Base moves: the image PR is rebuilt on ``base-moved`` only, the old red head is no reason
    doc = imaged.run()
    image = imaged.docs["image"]
    assert image["triggers"] == ["base-moved"] and actions(image) == ("rebuilt", "updated") and image["ci"]["state"] == "red"
    published(imaged, doc)
    tip = imaged.fake.refs[NAMES["image"]]
    assert imaged.fake.ancestors(tip)[1] == image["base"]["sha"] and imaged.fake.ref_updates[-1]["force"]  # rebuilt on the new Base


def test_2b_an_on_demand_run_rebuilds_a_red_pr_and_a_red_pr_with_a_new_dev_commit_follows_the_trigger_only(sim):
    sim.dev("4.17.21")
    published(sim, sim.run())
    sim.ci("failure")
    assert sim.run()["codes"] == ["skip: no-trigger"]
    sim.dev("4.17.22", message="more")  # a new candidate: ``dev-commit`` is a trigger, red or not
    doc = sim.run()
    assert doc["triggers"] == ["dev-commit"] and doc["ci"]["state"] == "red" and doc["ci"]["failed"] == [{"name": "ci"}]
    published(sim, doc)
    sim.ci("failure")
    doc = sim.run(force=True)
    assert "on-demand" in doc["triggers"] and doc["ci"]["state"] == "red"


def drop(sim, version="4.17.15", message="drop other"):
    """A dev commit that no longer declares ``other`` (manifest and lock), as the admin-frontend commits did with gray-matter, polished and randomcolor."""
    sim.origin.git("checkout", "-q", "development")
    lock = locked(version)
    packages = json.loads(lock["package-lock.json"])
    del packages["packages"]["node_modules/other"]
    sha = sim.origin.commit(message, {"package.json": json.dumps({"dependencies": {"lodash": version}}) + "\n", **lock, "package-lock.json": json.dumps(packages, indent=2) + "\n"})
    sim.sync()
    return sha


def picks_of(doc):
    return {p["sha"]: p for p in doc["lanes"]["deps"]["picks"]}


def test_3_a_non_closing_candidate_is_not_delivered_and_a_removing_one_least_of_all(sim):
    other = sim.dev("4.17.15", message="bump other", other="1.1.0")  # closes nothing
    removing = drop(sim, message="drop other")  # closes nothing and removes a declaration the line still uses
    doc = sim.run()
    picks = picks_of(doc)
    assert (picks[other]["code"], picks[removing]["code"]) == ("skip: no-closure", "skip: no-closure")
    assert not [s for s in doc["stack"] if s.startswith((other, removing))] and "skip: no-closure" in doc["codes"]
    assert doc["lanes"]["deps"]["closed"][0]["id"] == ID  # the in-major bump of section 6 closes the id
    published(sim, doc)


def test_3_a_closing_pick_that_conflicts_is_retried_once_with_the_non_closing_commit_before_it(sim):
    other = sim.dev("4.17.15", message="bump other", other="1.1.0")
    closing = sim.dev("4.17.21", message="bump lodash", other="1.1.0")  # on one manifest line with ``other``: conflicts on Base unless ``other`` came first
    doc = sim.run()
    picks = picks_of(doc)
    assert (picks[other]["code"], picks[other]["detail"], picks[closing]["code"]) == ("picked: prerequisite", [f"prerequisite of {closing}"], "picked: full")
    assert doc["stack"] == [f"{other}:full", f"{closing}:full"] and picks[other]["closes"] == [] and picks[closing]["closes"] == [ID]
    assert doc["lanes"]["deps"]["closed"] == [{"id": ID, "stack": [f"{closing}:full"], "credit": "versions"}] and doc["leftovers"] == []
    assert {"picked: prerequisite", "picked: full"} <= set(doc["codes"])
    published(sim, doc)
    assert "```" not in sim.pr()["body"] and sim.marker().fixable_ids == [ID]


def test_3_the_stack_is_restored_when_the_closing_pick_still_fails(sim):
    sim.origin.git("checkout", "-q", "release-1.2")
    sim.origin.commit("hotfix lodash", {"package.json": json.dumps({"dependencies": {"lodash": "4.17.16", "other": "1.0.0"}}) + "\n"})
    sim.sync()
    other = sim.dev("4.17.15", message="bump other", other="1.1.0")
    closing = sim.dev("4.17.21", message="bump lodash", other="1.1.0")  # still conflicts on the lodash line of Base after ``other``
    doc = sim.run()
    picks = picks_of(doc)
    assert (picks[other]["code"], picks[closing]["code"]) == ("skip: conflict", "skip: conflict") and picks[other]["commit"] is None  # the prerequisite conflicts on Base too: it keeps its own outcome
    assert not [s for s in doc["stack"] if s.startswith((other, closing))]


def test_3_a_closing_pick_that_removes_a_declaration_is_held_whole(sim):
    removing = drop(sim, "4.17.21", message="bump lodash and drop other")
    doc = sim.run()
    pick = picks_of(doc)[removing]
    assert (pick["code"], pick["detail"], pick["commit"]) == ("hold: removes-dependency", ["other"], None)
    assert "hold: removes-dependency" in doc["codes"] and not [s for s in doc["stack"] if s.startswith(removing)]
    assert doc["lanes"]["deps"]["closed"][0]["id"] == ID  # the bump closes it, the declaration stays
    published(sim, doc)


def test_3_a_prerequisite_that_removes_a_declaration_is_not_applied(sim):
    removing = drop(sim, message="drop other")
    closing = sim.dev("4.17.21", message="bump lodash", other="1.0.0")  # re-declares ``other`` on the one line: conflicts with the drop, needs it first
    doc = sim.run()
    picks = picks_of(doc)
    assert picks[removing]["code"] == "skip: no-closure" and picks[removing]["commit"] is None
    assert picks[closing]["code"] in ("skip: conflict", "hold: new-direct-dep", "picked: full")  # never ``picked: prerequisite`` for the removing commit
    assert picks[removing]["code"] != "picked: prerequisite"


def test_4_an_owner_commit_blocks_the_branch_and_a_new_id_is_a_leftover_blocked(sim):
    sim.dev("4.17.21")
    published(sim, sim.run())
    before = sim.marker()
    sim.human()
    sim.ci("failure")
    sim.scan_ids = [ID, "CVE-2"]
    sim.set_findings([vuln(ID, fixed="4.17.21"), vuln("CVE-2", fixed="4.17.21")])
    for _ in range(2):  # several runs: the same blocked result
        doc = sim.run()
        assert "line: human-commit" in doc["codes"] and actions(doc) == ("blocked", "updated")
        assert [(x["id"], x["reason"]) for x in doc["leftovers"]] == [("CVE-2", "blocked")] and doc["planned_writes"][0]["op"] == "update-pr"
        labels, tip = list(sim.pr()["labels"]), sim.fake.refs[NAME]
        published(sim, doc, pr="updated" if _ == 0 else "none")  # the second run renders the same body: nothing to write
        assert sim.pr()["labels"] == labels and sim.fake.refs[NAME] == tip  # label unchanged, the branch untouched
        kept = sim.marker()
        assert (kept.hash, kept.fixable_ids, kept.base_sha) == (before.hash, before.fixable_ids, before.base_sha)
        assert kept.leftovers == [{"id": "CVE-2", "reason": "blocked"}] and "line: human-commit" in kept.codes
    assert "## Security fixes" in sim.pr()["body"] and "lodash" in sim.pr()["body"]


def test_5_closed_pr_with_a_lost_marker_stays_closed_until_on_demand_and_a_new_id_recreates_the_branch(sim):
    sim.dev("4.17.21")
    published(sim, sim.run())
    sim.fake.prs[0].update({"state": "closed", "body": "closed by hand"})
    assert sim.run()["codes"] == ["pr: closed"]
    doc = sim.run(force=True)  # on-demand: a new PR from Base, the old branch is disposable
    assert "on-demand" in doc["triggers"] and actions(doc) == ("rebuilt", "created") and doc["pr"]["number"] is None
    tip = sim.fake.refs[NAME]
    published(sim, doc, branch="noop")  # the old branch already holds this stack (tree and stack ids): no branch write, a new PR on it
    assert len(sim.fake.prs) == 2 and sim.marker().fixable_ids == [ID] and sim.fake.refs[NAME] == tip
    sim.fake.prs[1]["state"] = "closed"  # closed with its marker
    assert sim.run()["codes"] == ["pr: closed"]
    owner = sim.human()  # a commit on the disposable branch of the closed PR
    sim.scan_ids = [ID, "CVE-2"]
    sim.set_findings([vuln(ID, fixed="4.17.21"), vuln("CVE-2", fixed="4.17.21")])
    doc = sim.run()
    assert "fixable" in doc["triggers"] and actions(doc) == ("rebuilt", "created") and doc["branch"]["prev_sha"] == owner
    out = published(sim, doc)
    assert out["writes"][0]["prev_sha"] == owner and owner not in sim.fake.ancestors(sim.fake.refs[NAME])  # force-moved from Base under the lease
    assert len(sim.fake.prs) == 3 and sim.marker().fixable_ids == [ID, "CVE-2"] and sim.pr()["labels"] == [{"name": "sca-backport:" + doc["priority"]}]


def test_6_a_young_version_is_held_with_its_day_and_the_hold_expiry_appends_the_pick(sim):
    sim.dev("4.17.21")
    published(sim, sim.run())
    sim.registry.released["npm", "other", "1.1.0"] = sim.now - timedelta(days=1)
    held = sim.dev("4.17.22", "bump lodash and other", other="1.1.0")
    sim.fake.prs[0]["labels"] = []
    doc = sim.run(force=True)
    assert doc["held"] == [{"sha": held, "until": (sim.now + timedelta(days=3)).date().isoformat()}] and "hold: min-age" in doc["codes"] and actions(doc) == ("noop", "updated")
    published(sim, doc)
    assert sim.marker().held == doc["held"]
    sim.now += timedelta(days=7)  # the same weekday, the version is old enough
    sim.set_findings([vuln(ID, fixed="4.17.21")])
    doc = sim.run()
    assert "hold-expired" in doc["triggers"] and actions(doc) == ("updated", "updated") and doc["held"] == [] and len(doc["stack"]) == 2
    old = sim.fake.refs[NAME]
    out = published(sim, doc)  # prefix match: the branch commit is the bundle's first, its tree too: the pick is appended on the old tip
    assert sim.fake.commits[sim.fake.refs[NAME]]["parents"] == [old] and sim.fake.ref_updates[-1]["force"] is False and out["writes"][0]["commits"] == 1
    assert sim.marker().held == [] and sim.run()["codes"] == ["skip: no-trigger"]
    # a release time the registry cannot give: held with an unknown day, written as the day after the run, so that the next scheduled run checks again
    sim.dev("4.17.21", "bump other again", other="1.2.0")
    sim.registry.available["npm", "other"].append("1.2.0")
    doc = sim.run(force=True)
    assert [h["until"] for h in doc["held"]] == [(sim.now + timedelta(days=1)).date().isoformat()]
    published(sim, doc)
    sim.now += timedelta(days=7)  # the unknown day is the day after the run: the next scheduled run checks again
    sim.set_findings([vuln(ID, fixed="4.17.21")])
    assert "hold-expired" in sim.run()["triggers"]


def test_6b_a_branch_whose_commits_are_not_the_bundle_prefix_is_rebuilt(sim):
    sim.dev("4.17.21")
    published(sim, sim.run())
    sim.registry.released["npm", "other", "1.1.0"] = sim.now - timedelta(days=30)
    sim.dev("4.17.22", "bump lodash again")
    doc = sim.run()
    assert actions(doc) == ("updated", "updated")
    o = sim.origin  # the branch commit keeps its stack ids but not its tree: no prefix match
    o.git("checkout", "-q", "sca-backport/deps/release-1.2")
    (o.path / "NOTES").write_text("x\n")
    o.git("add", "NOTES")
    o.git("commit", "-q", "--amend", "--no-edit")
    o.git("checkout", "-q", "development")
    sim.sync()
    cur = sim.fake.refs[NAME]
    doc["branch"]["prev_sha"] = doc["planned_writes"][0]["prev_sha"] = cur
    (sim.out / "backport.json").write_text(json.dumps(doc))
    published(sim, doc, branch="rebuilt")
    assert sim.fake.ref_updates[-1]["force"] is True and sim.fake.ref_updates[-1]["beforeOid"] == cur
    assert sim.fake.ancestors(sim.fake.refs[NAME])[2] == doc["base"]["sha"] and cur not in sim.fake.ancestors(sim.fake.refs[NAME])


def test_7_two_runs_from_one_state_plan_the_same_writes_and_the_next_run_sees_the_marker(sim):
    sim.dev("4.17.21")
    first, second = sim.run(), sim.run()
    assert first["planned_writes"] == second["planned_writes"] and first["stack"] == second["stack"] and first["need"]["hash"] == second["need"]["hash"]
    one = sim.root.parent / "out1" / "deps"
    published(sim, second)
    start, tip, pr = len(sim.fake.calls), sim.fake.refs[NAME], dict(sim.pr())
    out = sim.publish_real(artifact=one)  # the same artifact again: the rerun rule (tip tree and stack ids), the PR updated in place, no write
    assert (out["branch"]["action"], out["pr"]["action"], out["writes"]) == ("noop", "none", []) and writes(sim, start) == []
    assert sim.fake.refs[NAME] == tip and sim.fake.prs == [pr]
    third = sim.run()
    assert third["codes"] == ["skip: no-trigger"] and third["planned_writes"] == []


def test_7_a_branch_moved_between_the_commits_and_the_ref_call_is_a_write_conflict_with_no_reachable_write(sim):
    sim.dev("4.17.21")
    published(sim, sim.run())
    sim.dev("4.17.22", "bump lodash again")
    doc = sim.run()
    assert actions(doc) == ("updated", "updated")
    pr, moved = dict(sim.pr()), []
    sim.fake.before("graphql", lambda: sim.fake.before("graphql", lambda: moved.append(sim.human())))  # the repository query, then updateRefs
    start = len(sim.fake.calls)
    out = sim.publish_real(doc)
    assert out["codes"][-1] == "line: write-conflict" and publish_exit(out) == 0 and out["writes"] == [] and (out["branch"]["action"], out["pr"]["action"]) == ("noop", "none")
    assert moved and sim.fake.refs[NAME] == moved[0] and sim.fake.prs == [pr]  # the ref and the PR as the owner left them
    assert {u for _, u in writes(sim, start)} == {"git/blobs", "git/trees", "git/commits", "graphql"}  # orphan objects only, then the refused lease


def test_8_base_moving_after_the_run_rebuilds_on_the_new_base_at_the_next_run(sim):
    sim.dev("4.17.21")
    first = sim.run()
    published(sim, first)
    sim.dev("4.17.22", "bump lodash again")
    late = sim.run()
    start, tip = len(sim.fake.calls), sim.fake.refs[NAME]
    sim.fake.before("git/ref/heads/release-1.2", sim.hotfix)  # a hotfix lands between the run and its publish
    out = sim.publish_real(late)
    assert out["codes"][-1] == "line: base-moved" and out["writes"] == [] and {m for m, _ in sim.fake.calls[start:]} == {"GET"} and sim.fake.refs[NAME] == tip
    new = sim.origin.git("rev-parse", "release-1.2")
    doc = sim.run()
    assert "base-moved" in doc["triggers"] and doc["base"]["sha"] == new and actions(doc) == ("rebuilt", "updated")
    assert f"-{new}" in (sim.out / "stack.bundle").read_bytes()[:400].decode("latin-1")  # the prerequisite of the bundle is the new Base
    assert doc["branch"]["prev_sha"] == sim.fake.refs[NAME]
    published(sim, doc)
    assert sim.fake.ancestors(sim.fake.refs[NAME])[len(doc["stack"])] == new and len(doc["stack"]) == 2
    assert sim.marker().base_sha == new and sim.run()["codes"] == ["skip: no-trigger"]


def test_9_a_line_that_leaves_the_window_gets_its_pr_closed_once_and_keeps_its_branch(sim):
    sim.dev("4.17.21")
    published(sim, sim.run())
    for line in ("1.3", "1.4"):
        sim.origin.git("branch", f"release-{line}", "release-1.2")
    sim.sync()
    doc = sim.run()
    assert doc["codes"] == ["line: outside-window"] and doc["pr"]["action"] == "closed" and doc["branch"]["action"] == "noop"
    assert doc["planned_writes"] == [{"op": "close-pr", "number": 1, "comment": "closed by the security backport: line: outside-window"}]
    tip = sim.fake.refs[NAME]
    published(sim, doc)
    assert sim.fake.prs[0]["state"] == "closed" and sim.fake.refs[NAME] == tip and len(sim.fake.comments[1]) == 1
    again = sim.run()
    assert again["codes"] == ["line: outside-window"] and again["pr"]["action"] == "none" and again["planned_writes"] == []


def test_10_a_stale_artifact_gives_the_own_scan_and_the_switch_keeps_the_digest_trigger(tmp_path):
    sim = Sim(tmp_path, image_lane=True, pinned=True)  # the FROM is pinned to an old digest: the digest trigger of the image lane
    sim.set_findings([sim.os_vuln(), vuln(ID, fixed="4.17.21")])
    sim.dev("4.17.21")
    sim.run()
    first, first_deps = sim.docs["image"], sim.docs["deps"]
    assert "digest" in first["triggers"] and [e["id"] for e in first["lanes"]["image"]["expected"]] == ["CVE-OS"] and first["need"]["base_digests"]
    published(sim, first_deps)
    sim.set_findings([sim.os_vuln(), vuln(ID, fixed="4.17.21")], age=timedelta(days=3))
    sim.run()  # the Dockerfiles of the Base tree are the release images: the digest trigger still fires
    doc, deps = sim.docs["image"], sim.docs["deps"]
    assert doc["findings_source"] == "own-scan" and "digest" in doc["triggers"] 
    assert doc["need"]["base_digests"] == first["need"]["base_digests"] and doc["need"]["base_sha"] == first["need"]["base_sha"]
    assert len(doc["lanes"]["image"]["commits"]) == 1 and doc["lanes"]["image"]["expected"] == [] and doc["stack"] == first["stack"]  # digest only, nothing expected
    assert actions(doc) == ("noop", "updated") and deps["codes"] == ["skip: no-trigger"]  # the deps lane has nothing new
    sim.publish_real()
    assert sim.marker("image").findings_source == "own-scan"


def test_10b_a_stale_artifact_with_nothing_pinned_skips_cleanly(sim):
    sim.dev("4.17.21")
    published(sim, sim.run())
    sim.set_findings([vuln(ID, fixed="4.17.21")], age=timedelta(days=3))
    assert sim.run()["codes"] == ["skip: no-trigger"]


def test_11_the_hold_label_refreshes_the_body_and_the_marker_without_a_push(sim):
    sim.dev("4.17.21")
    published(sim, sim.run())
    before = sim.marker()
    sim.fake.prs[0]["labels"] = [{"name": state.HOLD}]
    doc = sim.run()
    assert doc["codes"] == ["line: held"] and actions(doc) == ("noop", "updated") and doc["planned_writes"] == [{"op": "update-pr", "number": 1, "labels": []}]
    tip = sim.fake.refs[NAME]
    published(sim, doc)
    assert sim.pr()["labels"] == [{"name": state.HOLD}] and sim.fake.refs[NAME] == tip  # the hold label stays, nothing pushed
    kept = sim.marker()
    assert "line: held" in kept.codes and (kept.hash, kept.held, kept.fixable_ids) == (before.hash, before.held, before.fixable_ids)
    assert "## Security fixes" in sim.pr()["body"] and "lodash" in sim.pr()["body"]


def test_a_dry_run_plans_the_writes_and_writes_nothing(sim):
    sim.dev("4.17.21")
    doc = sim.run(dry=True)
    assert doc["dry_run"] and "dry-run" in doc["codes"] and actions(doc) == ("created", "created")
    assert [w["op"] for w in doc["planned_writes"]] == ["create-branch", "create-pr"]
    assert not sim.fake.prs and NAME not in sim.fake.refs and not sim.origin.git("branch", "--list", "sca-backport/*")
    sim.fake.contents[".github/sca-backport.toml"] += "dry_run = true\n"  # the policy makes every run a dry run
    assert sim.run()["dry_run"]


def test_a_failing_line_writes_a_failed_document_and_exits_1(sim):
    from sca.backport import cli, gitrepo, image

    sim.dev("4.17.21")
    clone = lambda dest: gitrepo.clone(str(sim.origin.path), dest)  # noqa: E731
    scan = lambda ref, platform: image.Scanned(frozenset(), frozenset())  # noqa: E731

    def run(runner=sim.trivy, clone=clone, **over):
        args = sim.args(**over)
        code = cli.run_job(args, forge_of(sim.fake, clone_url=str(sim.origin.path)), sim.now, sim.registry, clone, runner, scan)
        return code, json.loads((args.output_dir / "deps" / "backport.json").read_text()), args

    sim.fake.inject("git/ref/heads/sca-backport", 500)
    code, doc, args = run()
    assert code == 1 and doc["codes"] == ["failed"] and "HTTP 500" in doc["error"] and not (args.output_dir / "deps" / "pr-body.md").exists()

    def no_trivy(tree):
        raise FileNotFoundError("trivy")

    code, doc, _ = run(no_trivy)  # the after-scan of the deps lane cannot run: the line fails, nothing is skipped silently
    assert code == 1 and doc["codes"] == ["failed"] and "after-scan cannot run" in doc["error"]
    code, doc, _ = run(clone=lambda dest: gitrepo.clone(str(sim.tmp / "nowhere"), dest))  # a clone that fails is a failed line too
    assert code == 1 and doc["codes"] == ["failed"] and "git clone failed" in doc["error"]
    sim.set_findings([vuln(ID, fixed="4.17.21")], age=timedelta(days=3))  # no findings and no scanner
    assert run(no_trivy)[0] == 1


def test_a_relative_output_dir_works(sim, monkeypatch):
    from pathlib import Path

    from sca.backport import cli, gitrepo, image

    sim.dev("4.17.21")
    monkeypatch.chdir(sim.tmp)
    args = sim.args(output_dir=Path("rel-out"))
    assert cli.run_job(args, forge_of(sim.fake, clone_url=str(sim.origin.path)), sim.now, sim.registry, lambda dest: gitrepo.clone(str(sim.origin.path), dest), sim.trivy,
                       lambda ref, platform: image.Scanned(frozenset(), frozenset()), Locks(Npm(), env={})) == 0
    assert (sim.tmp / "rel-out" / "deps" / "stack.bundle").exists() and json.loads((sim.tmp / "rel-out" / "deps" / "backport.json").read_text())["pr"]["action"] == "created"
