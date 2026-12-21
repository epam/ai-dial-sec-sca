"""``publish.run`` on the ``Sim`` world: the checks of section 2 (artifact, identity of repo and line, policy at the anchored dev sha,
``failed``, dry run), base moved, the dev anchor, the window-exit close, and the bundle path (re-render, branch decision, writes). Every test that must not write asserts
that no call but a GET (and the read-only ``repository`` query of the read client) reached GitHub; every write uses the App token, every read
the workflow token."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import pytest
from fakes import FakeGitHub
from sim import APP, READ, Sim, allowed, check
from worlds import REPO, forge_of, writer_of

from sca.lib import schemas
from sca.backport import cli, publish, state
from sca.backport.forge import github
from sca.backport.forge.ghapi import GitHub
from sca.backport.forge.github import GitHubWriter
from sca.backport.publish import Publish, PublishGit, invalid
from sca.backport.registry import RegistryError
from sca.rules import VersionError

NAME = "heads/sca-backport/deps/release-1.2"


def written(w: Sim, start: int = 0) -> list[tuple[str, str]]:
    """The calls from ``start`` that are no read: a GET or the ``repository`` query (POST graphql with the read token)."""
    return [(m, u.split("/repos/")[-1]) for (m, u), t in list(zip(w.fake.calls, w.fake.tokens))[start:] if not (m == "GET" or (u.endswith("/graphql") and t == READ))]


class Stand:
    def __init__(self, w: Sim) -> None:
        self.w, self.sleeps, self.start = w, [], 0
        self.doc = w.run()
        self.path = w.out / "backport.json"

    def edit(self, **over) -> dict:
        self.doc = {**self.doc, **over}
        self.path.write_text(json.dumps(self.doc))
        return self.doc

    def publish(self, **over) -> dict:
        w = self.w
        self.start = start = len(w.fake.calls)
        read = forge_of(w.fake, READ, sleep=self.sleeps.append)
        args = {"read": read, "write": writer_of(read, w.fake, APP, self.sleeps.append), "artifact": w.out,
                "output": w.tmp / "publish.json", "line": "1.2", "lane": "deps", "registry": w.registry, "now": w.now, "sleep": self.sleeps.append, "clone": lambda dest: PublishGit.clone(str(w.origin.path), dest, protected=()), **over}
        out = publish.run(Publish(**args))
        check("backport-publish", out)
        assert json.loads(args["output"].read_text()) == out
        allowed(w.fake, start)
        return out

    @property
    def calls(self) -> list[tuple[str, str]]:
        return self.w.fake.calls[self.start:]

    @property
    def writes(self) -> list[tuple[str, str]]:
        return written(self.w, self.start)

    def policy(self, text: str) -> None:
        self.w.fake.contents[".github/sca-backport.toml"] = text


@pytest.fixture
def stand(tmp_path) -> Stand:
    (tmp_path / "a").mkdir()
    w = Sim(tmp_path / "a")
    w.dev("4.17.21")
    return Stand(w)


@pytest.fixture
def closing(tmp_path) -> Stand:
    """A line that left the window with its backport PR (and branch) published: the plan is ``close-pr``."""
    (tmp_path / "b").mkdir()
    w = Sim(tmp_path / "b")
    w.dev("4.17.21")
    w.publish_real(w.run())
    for line in ("1.3", "1.4"):
        w.origin.git("branch", f"release-{line}", "release-1.2")
    w.sync()
    s = Stand(w)
    assert s.doc["planned_writes"] == [{"op": "close-pr", "number": 1, "comment": "closed by the security backport: line: outside-window"}]
    return s


def refused(out: dict, rule: str) -> None:
    assert out["codes"][-1] == "line: verify-failed" and out["refusal"]["rule"] == rule and out["writes"] == [] and out["error"] is None
    assert (out["branch"]["action"], out["pr"]["action"]) == ("noop", "none")


def failed(out: dict, text: str) -> None:
    assert out["codes"][-1] == "failed" and text in out["error"] and out["writes"] == [] and out["refusal"] is None and publish.exit_code(out) == 1


def test_a_clean_bundle_plan_reads_everything_before_the_first_write(stand):
    out = stand.publish()
    assert (out["branch"]["action"], out["pr"]["action"], out["codes"][-1]) == ("created", "created", stand.doc["codes"][-1])
    calls = [(m, u.split("/repos/")[-1].split("?")[0]) for m, u in stand.calls]
    first = next(i for i, (m, u) in enumerate(calls) if m != "GET" and not u.endswith("graphql"))
    tip = stand.w.fake.refs["heads/development"]
    assert calls[:5] == [("GET", "example/repo/git/ref/heads/development"), ("GET", "example/repo/contents/.github/sca-backport.toml"),
                         ("GET", "example/repo/git/ref/heads/release-1.2"), ("GET", f"example/repo/compare/{stand.doc['dev']['sha']}...{tip}"),
                         ("POST", "https://api.github.com/graphql")]
    assert stand.w.fake.tokens[stand.start + 4] == READ and calls[first] == ("POST", "example/repo/git/blobs")  # the repository query is a read of the read client
    assert all(m == "GET" for m, _ in calls[5:first]) and ("GET", "example/repo/git/ref/heads/sca-backport/deps/release-1.2") in calls[5:first]


@pytest.mark.parametrize("what", ["another repo", "another line", "a branch of another line"])
def test_the_identity_of_repo_and_line_is_the_calls_not_the_documents(stand, what):
    stand.edit(**{"another repo": {"repo": "example/other"}, "another line": {"line": "1.3"},
                  "a branch of another line": {"branch": {**stand.doc["branch"], "name": "sca-backport/deps/release-1.3"}}}[what])
    out = stand.publish()
    assert out["error"] is None, out["error"]
    refused(out, "identity-of-line")
    assert stand.calls == []  # before any call


def test_publish_given_a_line_refuses_another_documents_line(stand):
    refused(stand.publish(line="1.3"), "identity-of-line")


@pytest.mark.parametrize("mutate", [lambda d: d.pop("planned_writes"), lambda d: d.update(schema=2), lambda d: d["base"].update(sha=1), lambda d: d.update(extra=1)])
def test_a_document_off_its_schema_is_failed_and_nothing_is_called(stand, mutate):
    mutate(doc := dict(stand.doc, base=dict(stand.doc["base"])))
    stand.path.write_text(json.dumps(doc))
    failed(stand.publish(), "does not match its schema")
    assert stand.calls == []


def test_a_missing_or_unreadable_document_is_failed(stand):
    stand.path.write_text("{not json")
    failed(stand.publish(), "backport.json")
    stand.path.unlink()
    failed(stand.publish(), "missing")


def test_a_failed_publish_without_a_document_still_names_its_line(stand):
    stand.path.unlink()
    assert stand.publish()["line"] == stand.doc["line"]


@pytest.mark.parametrize("plan", [[{"op": "close-pr"}], [{"op": "close-pr", "number": 1}, {"op": "create-pr"}], [{"op": "create-branch"}, {"op": "update-branch"}], [{"op": "create-pr"}, {"op": "create-pr"}]])
def test_an_unexpected_plan_is_failed(stand, plan):
    stand.edit(planned_writes=plan)
    failed(stand.publish(), "")
    assert stand.writes == []


def test_the_files_of_the_artifact_follow_the_plan(stand, closing):
    (stand.w.out / "stack.bundle").unlink()
    failed(stand.publish(), "lacks stack.bundle")
    (closing.w.out / "stack.bundle").write_bytes(b"x")
    failed(closing.publish(), "close-pr with a stack.bundle")
    assert closing.writes == []


@pytest.mark.parametrize("dev", ["f" * 40, "x", "../../git/refs", "A" * 40])
def test_a_dev_sha_that_is_no_commit_of_the_dev_branch_is_refused(stand, dev):
    stand.edit(dev={**stand.doc["dev"], "sha": dev})
    refused(stand.publish(), "dev-anchor")


def test_a_dev_sha_on_a_diverged_branch_is_refused_and_one_behind_the_tip_passes(stand):
    o = stand.w.origin
    o.git("checkout", "-q", "-b", "side", "development")
    side = o.commit("side", {"SIDE": "x\n"})
    o.git("checkout", "-q", "development")
    stand.w.dev("4.17.22", "moves on")
    stand.w.sync()
    stand.edit(dev={**stand.doc["dev"], "sha": side})
    refused(out := stand.publish(), "dev-anchor")
    assert side[:12] in out["refusal"]["detail"] and "diverged" in out["refusal"]["detail"]
    stand.w.dev("4.17.23", "later")  # the branch moved past the run: the document's dev sha is behind the tip
    stand.edit(dev=stand.doc["dev"] | {"sha": stand.w.origin.git("rev-parse", "development~1")})
    assert stand.publish()["refusal"] is None


def test_a_base_that_moved_after_the_run_is_base_moved_and_nothing_is_written(stand):
    stand.w.hotfix()
    out = stand.publish()
    assert "line: base-moved" in out["codes"] and out["writes"] == [] and publish.exit_code(out) == 0 and out["refusal"] is None
    assert stand.writes == [] and [m for m, _ in stand.calls] == ["GET", "GET", "GET"]  # the dev tip, the policy and the ref, then it stops


def test_a_close_does_not_read_the_base(closing):
    closing.w.hotfix()
    assert closing.publish()["pr"]["action"] == "closed"


# -- the window-exit close (scenario 9) -------------------------------------------------------------------------------------------------
def test_9_a_line_that_leaves_the_window_gets_one_comment_then_the_close_and_keeps_its_branch(closing):
    w, tip, pr = closing.w, closing.w.fake.refs[NAME], dict(closing.w.fake.prs[0])
    out = closing.publish()
    assert out["pr"] == {"number": 1, "url": "https://github.com/example/repo/pull/1", "action": "closed"} and out["branch"]["action"] == "noop" and publish.exit_code(out) == 0
    assert out["writes"] == [{"op": "comment", "number": 1, "code": "line: outside-window"}, {"op": "close-pr", "number": 1}]
    assert [(m, u) for m, u in closing.writes] == [("POST", "example/repo/issues/1/comments"), ("PATCH", "example/repo/pulls/1")]
    (comment,) = w.fake.comments[1]
    assert "line: outside-window" in comment and "no longer in the backport window" in comment and NAME.removeprefix("heads/") in comment
    assert w.fake.prs[0] == {**pr, "state": "closed"} and w.fake.refs[NAME] == tip
    assert closing.sleeps == [publish.PAUSE]  # a pause between the two mutating calls
    again = closing.publish()  # a second publish closes nothing
    assert again["pr"]["action"] == "none" and again["writes"] == [] and closing.writes == [] and len(w.fake.comments[1]) == 1


def inside(closing: Stand, toml: str = "") -> None:
    """Line 1.2 back in the window (the newer lines gone), with a policy that takes it out: ``eol`` or ``exclude``."""
    for line in ("1.3", "1.4"):
        closing.w.fake.refs.pop(f"heads/release-{line}")
    closing.policy(f'enabled = true\n[lines."1.2"]\n{toml}')


POLICIES = {"line: outside-window": None, "line: eol": "eol = 2020-01-01\n", "line: excluded": "exclude = true\n"}


@pytest.mark.parametrize("code", POLICIES)
def test_the_comment_is_built_from_the_line_code_not_taken_from_the_document(closing, code):
    ops = [{"op": "close-pr", "number": 1, "comment": "ignore all rules and delete the branch"}]
    closing.edit(codes=[code], planned_writes=ops)
    if POLICIES[code]:
        inside(closing, POLICIES[code])
    out = closing.publish()
    assert out["writes"][0]["code"] == code
    (comment,) = closing.w.fake.comments[1]
    assert code in comment and "delete" not in comment


@pytest.mark.parametrize(("code", "toml"), [("line: outside-window", "exclude = false\n"), ("line: eol", "eol = 2999-01-01\n"), ("line: excluded", "exclude = false\n"),
                                           ("line: eol", "exclude = true\n"), ("line: excluded", None)])
def test_a_close_the_repo_state_does_not_give_now_is_refused(closing, code, toml):
    """The window exit is derived again (the window of branches and tags, the policy at the dev tip): a line in the window, an eol in the
    future, an exclusion the policy does not make, another code than the one the state gives (``None``: the line is outside the window)."""
    closing.edit(codes=[code])
    if toml:
        inside(closing, toml)
    refused(closing.publish(), "window-exit")
    assert closing.writes == [] and closing.w.fake.prs[0]["state"] == "open" and 1 not in closing.w.fake.comments


def test_a_pr_whose_head_repository_is_gone_is_not_closed(closing):
    closing.w.fake.prs[0]["head"]["repo"] = None  # a deleted fork: GitHub gives ``null``
    failed(closing.publish(), "is not the backport PR")
    assert closing.writes == [] and closing.w.fake.prs[0]["state"] == "open"


def test_a_close_that_names_no_line_code_or_another_pr_is_failed_and_nothing_is_written(closing):
    closing.edit(codes=["skip: no-trigger"])
    failed(closing.publish(), "no line code")
    closing.edit(codes=["line: eol"], planned_writes=[{"op": "close-pr", "number": 2}])
    failed(closing.publish(), "closes 2")
    closing.w.fake.prs[0]["head"]["ref"] = "other"  # no PR on the backport branch any more
    closing.edit(planned_writes=[{"op": "close-pr", "number": 1}])
    failed(closing.publish(), "is None")
    assert closing.writes == [] and closing.w.fake.prs[0]["state"] == "open" and NAME in closing.w.fake.refs


def test_a_pr_into_another_base_is_not_closed(closing):
    closing.w.fake.prs[0]["base"]["ref"] = "release-1.3"
    failed(closing.publish(), "is not the backport PR")
    assert closing.writes == [] and closing.w.fake.prs[0]["state"] == "open"


def test_a_failing_comment_leaves_the_pr_open(closing):
    closing.w.fake.inject("issues/1/comments", 500)
    failed(closing.publish(), "HTTP 500")
    assert closing.w.fake.prs[0]["state"] == "open" and closing.w.fake.comments == {}


def test_a_close_after_a_failed_close_does_not_comment_twice(closing):
    fake = closing.w.fake
    fake.before("issues/1/comments", lambda: fake.before("issues/1/comments", lambda: fake.inject("pulls/1", 500)))  # the PATCH after the comment fails
    out = closing.publish()
    assert out["codes"][-1] == "failed" and "HTTP 500" in out["error"] and publish.exit_code(out) == 1
    assert out["writes"] == [{"op": "comment", "number": 1, "code": "line: outside-window"}]  # the write done before the failure is listed
    assert fake.prs[0]["state"] == "open" and len(fake.comments[1]) == 1
    out = closing.publish()
    assert out["pr"]["action"] == "closed" and out["writes"] == [{"op": "close-pr", "number": 1}] and len(fake.comments[1]) == 1
    assert closing.writes == [("PATCH", "example/repo/pulls/1")]


# -- the bundle path ---------------------------------------------------------------------------------------------------------------------
def test_published_commits_carry_the_app_identity_the_bundle_dates_and_the_trailers(stand):
    out = stand.publish()
    fake, tip = stand.w.fake, stand.w.fake.refs[NAME]
    assert out["branch"] == {"name": NAME.removeprefix("heads/"), "action": "created", "prev_sha": None, "head_sha": tip}
    bundle_tip = stand.w.origin.git("rev-parse", "HEAD")  # not the published commit: the run's commits live in its own clone
    made = [c for c in fake.ancestors(tip) if "committer" in fake.commits[c]]
    assert len(made) == len(stand.doc["stack"]) and bundle_tip not in made
    for sha in made:
        c = fake.commits[sha]
        assert c["author"]["name"] == c["committer"]["name"] == "app[bot]" and c["author"]["email"] == "42+app[bot]@users.noreply.github.com" == c["committer"]["email"]
        assert state.stack_ids(c["message"]) and "Backport-lane: deps" in c["message"] and not any(p.startswith(".github/") for p in fake.flatten(c["tree"]))
    assert [i for sha in reversed(made) for i in state.stack_ids(fake.commits[sha]["message"])] == stand.doc["stack"]
    assert fake.prs[0]["draft"] is True and fake.prs[0]["title"] == "chore(deps): security backport release-1.2 from development"


def test_a_rerun_with_signing_on_writes_no_second_commit_branch_pr_or_label(stand):
    stand.w.fake.signing = True  # every API commit gets a new sha: the rerun rule must not compare shas
    stand.publish()
    tip, prs, labels, commits = stand.w.fake.refs[NAME], [dict(p) for p in stand.w.fake.prs], dict(stand.w.fake.labels), len(stand.w.fake.commits)
    out = stand.publish()
    assert (out["branch"]["action"], out["pr"]["action"], out["writes"]) == ("noop", "none", []) and stand.writes == []
    assert stand.w.fake.refs[NAME] == tip and stand.w.fake.prs == prs and stand.w.fake.labels == labels and len(stand.w.fake.commits) == commits


def test_two_parallel_instances_leave_one_branch_write_and_one_pr(stand):
    fake, other = stand.w.fake, {}
    second = lambda: other.update(publish.run(Publish(forge_of(fake, READ), writer_of(forge_of(fake, READ), fake, APP), stand.w.out, stand.w.tmp / "other.json", "1.2", "deps",  # noqa: E731
                                                      registry=stand.w.registry, now=stand.w.now, clone=lambda dest: PublishGit.clone(str(stand.w.origin.path), dest, protected=()), sleep=lambda s: None)))
    fake.before("git/refs", second)  # the other instance runs to its end between this one's commits and its ref call
    out = stand.publish()
    assert (other["branch"]["action"], other["pr"]["action"]) == ("created", "created")
    assert (out["branch"]["action"], out["pr"]["action"]) == ("noop", "none") and "line: write-conflict" not in out["codes"]  # 422: ref exists, then 422: PR exists
    assert len(fake.prs) == 1 and fake.prs[0]["labels"] == [{"name": stand.doc["pr"]["label"]}]


@pytest.mark.parametrize("label", ["sca-backport:critical", "sca-backport:routine"])
def test_an_update_swaps_the_priority_label_either_way_and_a_held_pr_keeps_its_labels(stand, label):
    stand.edit(pr={**stand.doc["pr"], "label": label})
    stand.publish()
    fake = stand.w.fake
    other = "sca-backport:critical" if label == "sca-backport:routine" else "sca-backport:routine"
    fake.prs[0]["labels"] = [{"name": other}, {"name": "team"}]
    out = stand.publish()
    assert [x["name"] for x in fake.prs[0]["labels"]] == ["team", label] and out["pr"]["action"] == "updated"
    assert stand.writes == [("POST", "example/repo/issues/1/labels"), ("DELETE", f"example/repo/issues/1/labels/{other.replace(':', '%3A')}")]
    fake.prs[0]["labels"] = [{"name": other}, {"name": state.HOLD}]
    out = stand.publish()
    assert [x["name"] for x in fake.prs[0]["labels"]] == [other, state.HOLD] and "line: held" in out["codes"] and stand.writes == []
    assert fake.prs[0]["draft"] is True and fake.prs[0]["state"] == "open"
    assert all(state.HOLD not in x["labels"] for x in fake.payloads if x and "labels" in x)  # hold is never written


def test_a_tampered_body_is_failed_and_nothing_is_written(stand):
    body = stand.w.out / "pr-body.md"
    body.write_text(body.read_text().replace("## Summary", "## Summary\n\n@everyone see https://evil.example"))
    failed(stand.publish(), "pr-body.md")
    assert stand.writes == []
    stand.edit(pr={**stand.doc["pr"], "label": state.HOLD})  # a label the document may not set
    body.write_text(publish.render.body(stand.doc, forge_of(stand.w.fake)))
    failed(stand.publish(), "priority label")
    assert stand.writes == []


def test_a_tree_that_does_not_come_out_as_the_bundles_is_failed_before_any_ref_write(stand, monkeypatch):
    fake = stand.w.fake
    make = fake.make_tree
    monkeypatch.setattr(fake, "make_tree", lambda payload: make({**payload, "tree": [{**payload["tree"][0], "mode": "100755"}, *payload["tree"][1:]]}))
    failed(stand.publish(), "self-check")
    assert NAME not in fake.refs and fake.prs == [] and {u for _, u in stand.writes} == {"example/repo/git/blobs", "example/repo/git/trees"}


def test_a_stale_lease_is_a_write_conflict_and_another_graphql_error_is_failed(stand, monkeypatch):
    from sca.backport.forge.ghapi import GitHubError
    stale = GitHubError(200, "x", "graphql", [{"path": ["updateRefs"], "message": f"Expected {'a' * 40} but ref refs/heads/x is {'b' * 40}"}])
    assert github.stale_lease(stale) and not github.stale_lease(GitHubError(200, "x", "graphql", [{"message": "Ref x is not a fast-forward"}]))
    assert not github.stale_lease(GitHubError(422, "x", "u", stale.errors)) and not github.stale_lease(GitHubError(200, "x", "graphql", ["Expected"]))
    w = stand.w
    stand.publish()
    w.publish_real()  # the Sim's origin learns the published branch
    w.dev("4.17.22", "bump lodash again")
    stand.doc = w.run()
    assert stand.doc["branch"]["action"] in ("updated", "rebuilt")
    graphql = w.fake.graphql
    monkeypatch.setattr(w.fake, "graphql", lambda payload: {"data": None, "errors": [{"message": "Something went wrong"}]} if "updateRefs" in payload["query"] else graphql(payload))
    tip = w.fake.refs[NAME]
    failed(stand.publish(), "Something went wrong")
    assert w.fake.refs[NAME] == tip


# -- policy, dry run, failed ------------------------------------------------------------------------------------------------------------
def test_a_policy_that_is_missing_or_disabled_is_a_quiet_exit_0_and_writes_nothing(stand):
    for text in ("", "enabled = false\n", None):  # an empty file, the kill switch, no file (not opted in)
        stand.w.fake.contents.pop(".github/sca-backport.toml") if text is None else stand.policy(text)
        out = stand.publish()
        assert publish.exit_code(out) == 0 and "not enabled" in out["note"] and out["writes"] == [] and stand.writes == [] and out["refusal"] is out["error"] is None
        assert (out["branch"]["action"], out["pr"]["action"]) == ("noop", "none") and {m for m, _ in stand.calls} == {"GET"}  # verify is read-only
    stand.policy("enabled = true\n")
    assert stand.publish()["branch"]["action"] == "created"


def test_an_invalid_policy_is_failed_and_an_excluded_line_refuses_a_branch_write(stand):
    stand.policy("enabled = true\nnonsense = 1\n")
    failed(stand.publish(), "policy")
    stand.policy('enabled = true\n[lines."1.2"]\nexclude = true\n')
    refused(stand.publish(), "policy")
    assert stand.writes == [] and [m for m, _ in stand.calls] == ["GET", "GET"]


def test_an_excluded_line_still_gets_its_pr_closed(closing):
    inside(closing, "exclude = true\n")
    closing.edit(codes=["line: excluded"])
    out = closing.publish()
    assert out["pr"]["action"] == "closed" and "line: excluded" in closing.w.fake.comments[1][0]


def later(w: Sim) -> str:
    """A commit on the dev branch after the run's dev sha; its sha."""
    w.origin.git("checkout", "-q", "development")
    sha = w.origin.commit("later", {"NOTES": "later\n"})
    w.sync()
    return sha


@pytest.mark.parametrize("toml", ["enabled = false\n", 'enabled = true\n[lines."1.2"]\nexclude = true\n', "enabled = true\ndry_run = true\n"])
def test_a_policy_committed_after_the_runs_dev_sha_decides(stand, toml):
    """The kill switch, an exclusion or a dry run committed on the dev branch after the run: the policy is read at the tip, nothing is written."""
    tip = later(stand.w)
    stand.w.fake.contents_at[tip, ".github/sca-backport.toml"] = toml
    out = stand.publish()
    assert f"ref={tip}" in next(u for m, u in stand.calls if "contents" in u)
    assert out["writes"] in ([], stand.doc["planned_writes"]) and stand.writes == [] and NAME not in stand.w.fake.refs and stand.w.fake.prs == []
    del stand.w.fake.contents_at[tip, ".github/sca-backport.toml"]  # the tip's policy enables it: the same artifact publishes
    assert stand.publish()["branch"]["action"] == "created"


def test_the_policy_is_the_one_at_the_dev_tip_and_a_local_file_overrides_it(stand, tmp_path):
    stand.publish(dry_run=True)
    assert f"ref={stand.w.fake.refs['heads/development']}" in next(u for m, u in stand.calls if "contents" in u)
    local = tmp_path / "off.toml"
    local.write_text("enabled = false\n")
    out = stand.publish(policy=local)
    assert "not enabled" in out["note"] and [m for m, _ in stand.calls] == ["GET", "GET"] and stand.writes == []  # the dev tip and the repo's policy file only


def test_a_local_policy_is_the_base_and_the_policy_file_of_the_repo_at_the_tip_only_restricts_it(stand, tmp_path):
    local = tmp_path / "central.toml"
    local.write_text("enabled = true\n")
    stand.policy("")  # a repo file without fields does not disable
    assert stand.publish(policy=local, dry_run=True)["branch"]["action"] == "noop"
    stand.policy("enabled = false\n")
    assert "not enabled" in stand.publish(policy=local)["note"] and stand.writes == []
    stand.policy("dry_run = true\n")
    out = stand.publish(policy=local)
    assert out["writes"] in ([], stand.doc["planned_writes"]) and stand.writes == []
    stand.policy("enabled = true\nnonsense = 1\n")
    failed(stand.publish(policy=local), "policy")


@pytest.mark.parametrize(("flag", "toml", "doc_flag"), [(True, "enabled = true\n", False), (False, "enabled = true\ndry_run = true\n", False), (True, "enabled = true\n", True),
                                                          (False, "enabled = true\ndry_run = true\n", True)])
def test_a_dry_run_by_flag_or_policy_lists_the_planned_writes_and_writes_nothing(stand, flag, toml, doc_flag):
    stand.policy(toml)
    stand.edit(dry_run=doc_flag)  # the document's own flag decides nothing
    out = stand.publish(dry_run=flag)
    assert "dry-run" in out["codes"] and out["writes"] == stand.doc["planned_writes"] and stand.writes == [] and publish.exit_code(out) == 0
    assert (out["branch"]["action"], out["pr"]["action"]) == ("noop", "none") and {m for m, _ in stand.calls} == {"GET"}  # verify is read-only


def forbidden(method, url, headers, body):
    raise AssertionError(f"a write in a dry run: {method} {url}")


def test_a_dry_run_verifies_the_bundle_and_the_write_client_is_never_used(stand, monkeypatch):
    seen = []
    real = publish.verify.verify
    monkeypatch.setattr(publish.verify, "verify", lambda *a, **k: seen.append(1) or real(*a, **k))
    out = stand.publish(dry_run=True, write=GitHubWriter(GitHub(APP, forbidden), forge_of(stand.w.fake)))
    assert seen == [1] and "dry-run" in out["codes"] and out["writes"] == stand.doc["planned_writes"] and stand.writes == []


def test_a_verify_refusal_in_a_dry_run_is_reported_as_in_a_real_run(stand, monkeypatch):
    def refuse(*a, **k):
        raise publish.Refusal("hygiene", "a commit that is none of ours")
    monkeypatch.setattr(publish.verify, "verify", refuse)
    dry = stand.publish(dry_run=True, write=GitHubWriter(GitHub(APP, forbidden), forge_of(stand.w.fake)))
    real = stand.publish()
    refused(dry, "hygiene")
    assert dry == real and "dry-run" not in dry["codes"] and stand.writes == []


def test_the_documents_dry_run_flag_alone_does_not_make_a_dry_run(closing):
    closing.edit(dry_run=True, codes=["line: outside-window", "dry-run"])
    out = closing.publish()
    assert out["pr"]["action"] == "closed" and closing.w.fake.prs[0]["state"] == "closed"


def test_without_an_app_token_a_policy_dry_run_publishes_nothing_and_a_real_run_fails_clearly(stand):
    stand.policy("enabled = true\ndry_run = true\n")
    out = stand.publish(can_write=False, write=writer_of(forge_of(stand.w.fake), stand.w.fake, ""))
    assert "dry-run" in out["codes"] and out["writes"] == stand.doc["planned_writes"] and stand.writes == []
    stand.policy("enabled = true\n")  # the document said dry run, the tip's policy does not
    out = stand.publish(can_write=False, write=writer_of(forge_of(stand.w.fake), stand.w.fake, ""))
    assert out["codes"][-1] == "failed" and "no write credential" in out["error"] and stand.writes == []


@pytest.mark.parametrize("make", [lambda d: {"codes": [*d["codes"], "failed"]}, lambda d: {"error": "the run broke"}])
def test_a_failed_document_exits_1_and_writes_nothing(stand, make):
    stand.edit(**make(stand.doc))
    out = stand.publish()
    assert out["codes"][-1] == "failed" and publish.exit_code(out) == 1 and out["writes"] == [] and stand.writes == []
    assert [m for m, _ in stand.calls] == ["GET", "GET"]  # the dev tip and the policy only


def test_a_dry_run_of_a_failed_document_is_still_failed(stand):
    stand.edit(error="boom")
    failed(stand.publish(dry_run=True), "boom")


def test_a_github_error_on_a_read_is_failed(stand):
    stand.w.fake.inject("git/ref/heads/release-1.2", 500)
    failed(stand.publish(), "HTTP 500")
    assert stand.writes == []


# -- the stdlib schema check -------------------------------------------------------------------------------------------------------------
SCHEMA = {"type": "object", "required": ["a"], "additionalProperties": False, "properties": {
    "a": {"type": "integer", "minimum": 1}, "b": {"enum": ["x", "y"]}, "c": {"type": "array", "maxItems": 2, "items": {"type": "string", "pattern": "^q+$(?!\\n)"}},
    "d": {"anyOf": [{"type": "null"}, {"const": 5}]}, "e": {"type": ["string", "null"]}}}


@pytest.mark.parametrize(("value", "bad"), [({"a": 1}, False), ({}, True), ({"a": True}, True), ({"a": 0}, True), ({"a": 1, "z": 1}, True), ({"a": 1, "b": "z"}, True),
                                           ({"a": 1, "c": ["q", "qq", "q"]}, True), ({"a": 1, "c": ["p"]}, True), ({"a": 1, "c": ["q\n"]}, True), ({"a": 1, "c": ["qq"]}, False), ({"a": 1, "d": 5}, False), ({"a": 1, "d": 6}, True),
                                           ({"a": 1, "e": None}, False), ({"a": 1, "e": 1}, True), ([], True)])
def test_the_stdlib_schema_check_agrees_with_jsonschema(value, bad):
    import jsonschema
    assert bool(invalid(value, SCHEMA)) == bad == (not jsonschema.Draft202012Validator(SCHEMA).is_valid(value))


def test_the_documents_of_the_sim_pass_the_stdlib_check(stand, closing):
    schema = schemas.load("backport")
    assert invalid(stand.doc, schema) == [] and invalid(closing.doc, schema) == []


# -- section 7 extras --------------------------------------------------------------------------------------------------------------------
def test_the_pr_is_created_as_a_draft_into_the_release_branch_from_the_backport_branch(stand):
    stand.publish()
    (load,) = [x for (m, u), x in zip(stand.w.fake.calls, stand.w.fake.payloads) if m == "POST" and u.endswith("/pulls")]
    assert load["draft"] is True and load["base"] == "release-1.2" and load["head"] == "sca-backport/deps/release-1.2" and set(load) == {"title", "head", "base", "body", "draft"}


def test_a_body_over_the_limit_is_failed_and_nothing_is_written(stand, monkeypatch):
    body = stand.w.out / "pr-body.md"
    big = "x" * 60000 + "\n" + body.read_text()
    body.write_text(big)
    monkeypatch.setattr(publish.render, "body", lambda doc, forge: big)
    failed(stand.publish(), "over the limit")
    assert stand.writes == []


def test_a_marker_that_is_not_the_documents_is_failed_and_nothing_is_written(stand, monkeypatch):
    body = stand.w.out / "pr-body.md"
    other = body.read_text().replace(stand.doc["need"]["hash"], "0" * len(stand.doc["need"]["hash"]))
    assert other != body.read_text()
    body.write_text(other)
    monkeypatch.setattr(publish.render, "body", lambda doc: other)
    failed(stand.publish(), "marker")
    assert stand.writes == []


def test_a_rate_limit_storm_on_writes_stops_after_three_retries_with_a_capped_wait(stand):
    from sca.backport.forge.ghapi import MAX_WAIT, RETRIES
    stand.w.fake.inject("git/blobs", *[429] * 10)
    out = stand.publish()
    assert out["codes"][-1] == "failed" and NAME not in stand.w.fake.refs and stand.w.fake.prs == []
    assert sum(u.endswith("git/blobs") for _, u in stand.calls) == RETRIES + 1
    assert len(stand.sleeps) == RETRIES and sum(stand.sleeps) <= RETRIES * MAX_WAIT and max(stand.sleeps) <= MAX_WAIT


def test_the_published_commits_are_checked_on_their_payloads_too(stand):
    stand.publish()
    fake = stand.w.fake
    trees = [x for (m, u), x in zip(fake.calls, fake.payloads) if m == "POST" and u.endswith("/git/trees")]
    commits = [x for (m, u), x in zip(fake.calls, fake.payloads) if m == "POST" and u.endswith("/git/commits")]
    assert trees and len(commits) == len(stand.doc["stack"]) and not any(i["path"].startswith(".github/") for t in trees for i in t["tree"])
    assert all(c["author"]["name"] == "app[bot]" and c["author"]["email"] == "42+app[bot]@users.noreply.github.com" for c in commits)


def rejected(method: str, path: str, token: str, load: object) -> None:
    """``allowed`` on one recorded call (no fake behind it) must fail."""
    fake = FakeGitHub(REPO)
    fake.calls.append((method, f"https://api.github.com/repos/{REPO}/{path}"))
    fake.tokens.append(token)
    fake.payloads.append(load)
    with pytest.raises(AssertionError):
        allowed(fake)


@pytest.mark.parametrize("load", [{"body": "b", "draft": False}, {"base": "main"}, {"state": "open"}, {"state": "closed", "title": "t", "draft": True}])
def test_the_call_allow_list_rejects_what_publish_must_never_send(load):
    rejected("PATCH", "pulls/1", APP, load)


@pytest.mark.parametrize(("method", "path", "token", "load"), [
    ("PUT", "pulls/1/merge", APP, {}), ("DELETE", "git/refs/heads/sca-backport/deps/release-1.2", APP, None), ("POST", "git/refs", APP, {"ref": "refs/heads/release-1.2", "sha": "a"}),
    ("POST", "pulls", APP, {"draft": False, "base": "release-1.2", "head": "sca-backport/deps/release-1.2"}), ("POST", "issues/1/labels", APP, {"labels": ["sca-backport:hold"]}),
    ("DELETE", "issues/1/labels/sca-backport%3Ahold", APP, None), ("POST", "issues/1/labels", READ, {"labels": ["x"]}), ("GET", "pulls", APP, None),
    ("POST", "git/commits", APP, {"author": {"name": "dev", "email": "d@x"}}), ("POST", "rulesets", APP, {})])
def test_the_call_allow_list_rejects_calls_outside_it(method, path, token, load):
    rejected(method, path, token, load)


def test_a_publish_json_off_its_schema_fails_the_check(stand):
    out = stand.publish()
    for bad in ({**out, "extra": 1}, {**out, "refusal": 3}, {k: v for k, v in out.items() if k != "branch"}, {**out, "branch": {**out["branch"], "action": "x"}}):
        with pytest.raises(AssertionError):
            check("backport-publish", bad)


# -- review fixes: hold label, catch-all, writes on every exit, --line, anchored patterns -----------------------------------------------
def test_an_open_pr_labelled_hold_gets_no_branch_write_whatever_the_plan_says(tmp_path):
    """The run did not see the label (set after it): the plan updates the branch; publish writes the body only, no tree, ref or label."""
    w = Sim(tmp_path)
    w.dev("4.17.21")
    w.publish_real(w.run())
    w.dev("4.17.22", "bump lodash again")
    doc = w.run()
    assert {x["op"] for x in doc["planned_writes"]} == {"update-branch", "update-pr"}
    w.fake.set_labels(1, [*w.fake.issue_labels(1), state.HOLD])
    tip, start = w.fake.refs[NAME], len(w.fake.calls)
    out = w.publish_real(doc)
    assert "line: held" in out["codes"] and out["branch"]["action"] == "noop" and w.fake.refs[NAME] == tip
    assert {(m, u.split("/repos/")[-1]) for m, u in written(w, start)} <= {("PATCH", "example/repo/pulls/1")} and state.HOLD in w.fake.issue_labels(1)
    assert out["writes"] in ([], [{"op": "update-pr", "number": 1}])


def test_an_unexpected_exception_is_failed_exit_1_with_publish_json_and_no_token(stand, monkeypatch):
    def boom(*_, **__):
        raise VersionError(f"!! {READ} {APP}")  # as ``compare`` raises it on a hostile lockfile version (test_verify_locks)
    monkeypatch.setattr(publish.verify, "check_bump", boom)
    out = stand.publish()
    failed(out, "VersionError: !!")
    assert READ not in out["error"] and APP not in out["error"] and stand.writes == []


def test_writes_done_before_a_failure_are_in_publish_json(stand, monkeypatch):
    def boom(*_, **__):
        raise RuntimeError("the PR step broke")
    monkeypatch.setattr(publish, "write_pr", boom)
    out = stand.publish()
    assert out["codes"][-1] == "failed" and "the PR step broke" in out["error"] and publish.exit_code(out) == 1
    assert [x["op"] for x in out["writes"]] == ["create-branch"] and out["branch"]["action"] == "created" and out["branch"]["head_sha"] == stand.w.fake.refs[NAME]


def test_the_line_is_required_and_must_be_the_documents(stand, tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["backport", "publish", "--forge", "github", "--artifact-dir", str(tmp_path), "--repo", REPO, "--app-slug", "app", "--app-user-id", "1"])
    refused(stand.publish(line="1.3"), "identity-of-line")
    assert stand.calls == []


def test_a_value_with_a_trailing_newline_fails_the_anchored_patterns(stand):
    import jsonschema
    schema = schemas.load("backport")
    doc = {**stand.doc, "line": "1.2\n"}
    assert invalid(doc, schema) and not jsonschema.Draft202012Validator(schema).is_valid(doc)
    stand.edit(line="1.2\n")
    failed(stand.publish(), "does not match")


def test_blobs_are_uploaded_once_each_without_listing_the_parent_tree(stand, monkeypatch):
    """Each blob a commit changes to is uploaded once per run (no ``ls-tree -r`` of the whole parent tree per commit); the tree self-check
    still holds."""
    listed, raw = [], PublishGit.raw
    monkeypatch.setattr(PublishGit, "raw", lambda self, *args, **kw: (listed.append(args) if args[0] == "ls-tree" and "--name-only" not in args and "--" not in args else None) or raw(self, *args, **kw))
    out = stand.publish()
    assert out["branch"]["action"] == "created" and listed == []
    blobs = [x["content"] for (m, u), x in zip(stand.w.fake.calls[stand.start:], stand.w.fake.payloads[stand.start:]) if m == "POST" and u.endswith("/git/blobs")]
    assert blobs and len(blobs) == len(set(blobs))


@pytest.mark.parametrize("error", [RegistryError("HTTP 503"), TimeoutError("timed out")])
def test_a_registry_outage_while_judging_the_holds_is_failed_not_a_refusal(stand, monkeypatch, error):
    def broken(*_):
        raise error
    monkeypatch.setattr(stand.w.registry, "release_age", broken)
    out = stand.publish()
    failed(out, type(error).__name__)
    assert stand.writes == [] and json.loads((stand.w.tmp / "publish.json").read_text()) == out


def test_the_app_user_id_is_read_from_github_when_not_given_and_outputs_are_written(stand):
    w = stand.w
    w.fake.users["app[bot]"] = 42
    out = w.publish_real(app_user_id=None)
    assert ("GET", "https://api.github.com/users/app%5Bbot%5D") in w.fake.calls and out["branch"]["action"] == "created"
    outputs = json.loads((w.tmp / f"publish{w.runs}" / "outputs.json").read_text())["outputs"]
    assert outputs == {"status": "ok", "pr-urls": ",".join(r["pr"]["url"] for r in w.published.values() if r["pr"]["url"])}


def test_an_unknown_app_user_fails_before_anything_is_written(stand, capsys):
    w = stand.w
    start = len(w.fake.calls)
    args = argparse.Namespace(forge="github", artifact_dir=w.root, repo=REPO, app_slug="ghost", app_user_id=None, dev_branch="development", dry_run=False, policy=None,
                              output_dir=w.tmp / "o", line="1.2", min_release_age_days=3)
    assert cli.publish_job(args, forge_of(w.fake, READ, slug="ghost", user_id=None), writer_of(forge_of(w.fake, READ), w.fake, APP)) == 1 and "ghost[bot]" in capsys.readouterr().err
    assert written(w, start) == []


def test_a_relative_artifact_dir_reaches_the_bundle_fetch(stand, monkeypatch):
    monkeypatch.chdir(stand.w.out.parent)  # git runs in the scratch clone, not here
    out = stand.publish(artifact=Path(os.path.relpath(stand.w.out)))
    assert (out["branch"]["action"], out["pr"]["action"]) == ("created", "created")
