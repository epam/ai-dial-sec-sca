"""``publish.run`` up to the bundle path (step 6 of M6): the checks of section 2 (artifact, identity of repo and line, policy at the anchored dev
sha, ``failed``, dry run), base moved, the dev anchor and the window-exit close, on the ``Sim`` world. Every test that must not write asserts
that no call but a GET (and the read-only ``repository`` query of the read client) reached GitHub; every write uses the App token, every read
the workflow token."""

from __future__ import annotations

import json

import pytest
from sim import Sim, check
from worlds import REPO

from sca.backport import publish, state
from sca.backport.ghapi import GitHub
from sca.backport.publish import Publish, invalid
from sca.backport.verify import Identity

READ, APP = "read-token", "app-token"
APPID = Identity("app", 42)
NAME = "heads/sca-backport/release-1.2"


def written(w: Sim, start: int = 0) -> list[tuple[str, str]]:
    """The calls from ``start`` that are no read: a GET or the ``repository`` query (POST graphql with the read token)."""
    return [(m, u.split("/repos/")[-1]) for (m, u), t in list(zip(w.fake.calls, w.fake.tokens))[start:] if not (m == "GET" or (u.endswith("/graphql") and t == READ))]


def tokens_ok(w: Sim, start: int = 0) -> bool:
    """Writes with the App token only, reads with the workflow token only."""
    return all((t == READ) == (m == "GET" or u.endswith("/graphql")) and t in (READ, APP) for (m, u), t in list(zip(w.fake.calls, w.fake.tokens))[start:])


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
        args = {"read": GitHub(READ, w.fake, sleep=self.sleeps.append), "write": GitHub(APP, w.fake, sleep=self.sleeps.append), "repo": REPO, "artifact": w.out,
                "app": APPID, "output": w.tmp / "publish.json", "sleep": self.sleeps.append, **over}
        out = publish.run(Publish(**args))
        check("backport-publish", out)
        assert json.loads(args["output"].read_text()) == out and tokens_ok(w, start)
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
    w.publish(w.run())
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


def test_a_clean_bundle_plan_reaches_the_bundle_path_after_the_checks_and_the_reads(stand):
    with pytest.raises(NotImplementedError):  # the seam of step 7
        stand.publish()
    reads = [(m, u.split("/repos/")[-1].split("?")[0]) for m, u in stand.calls]
    assert reads == [("GET", "example/repo/contents/.github/sca-backport.toml"), ("GET", "example/repo/git/ref/heads/release-1.2"),
                     ("GET", f"example/repo/compare/{stand.doc['dev']['sha']}...development"), ("POST", "https://api.github.com/graphql")]
    assert tokens_ok(stand.w, stand.start) and stand.w.fake.tokens[-4:] == [READ] * 4  # the repository query is a read of the read client


@pytest.mark.parametrize("what", ["another repo", "another line", "a branch of another line"])
def test_the_identity_of_repo_and_line_is_the_calls_not_the_documents(stand, what):
    stand.edit(**{"another repo": {"repo": "example/other"}, "another line": {"line": "1.3"},
                  "a branch of another line": {"branch": {**stand.doc["branch"], "name": "sca-backport/release-1.3"}}}[what])
    out = stand.publish()
    assert out["error"] is None, out["error"]
    refused(out, "identity-of-line")
    assert stand.calls == []  # before any call


def test_publish_given_a_line_refuses_another_documents_line(stand):
    refused(stand.publish(line="1.3"), "identity-of-line")


@pytest.mark.parametrize("mutate", [lambda d: d.pop("planned_writes"), lambda d: d.update(schema=3), lambda d: d["base"].update(sha=1), lambda d: d.update(extra=1)])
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
    with pytest.raises(NotImplementedError):
        stand.publish()


def test_a_base_that_moved_after_the_run_is_base_moved_and_nothing_is_written(stand):
    stand.w.hotfix()
    out = stand.publish()
    assert "line: base-moved" in out["codes"] and out["writes"] == [] and publish.exit_code(out) == 0 and out["refusal"] is None
    assert stand.writes == [] and [m for m, _ in stand.calls] == ["GET", "GET"]  # the policy and the ref, then it stops


def test_a_close_does_not_read_the_base(closing):
    closing.w.hotfix()
    assert closing.publish()["pr"]["action"] == "closed"


# -- the window-exit close (scenario 9) -------------------------------------------------------------------------------------------------
def test_9_a_line_that_leaves_the_window_gets_one_comment_then_the_close_and_keeps_its_branch(closing):
    w, tip, pr = closing.w, closing.w.fake.refs[NAME], dict(closing.w.fake.prs[0])
    out = closing.publish()
    assert out["pr"] == {"number": 1, "url": "u", "action": "closed"} and out["branch"]["action"] == "noop" and publish.exit_code(out) == 0
    assert out["writes"] == [{"op": "comment", "number": 1, "code": "line: outside-window"}, {"op": "close-pr", "number": 1}]
    assert [(m, u) for m, u in closing.writes] == [("POST", "example/repo/issues/1/comments"), ("PATCH", "example/repo/pulls/1")]
    (comment,) = w.fake.comments[1]
    assert "line: outside-window" in comment and "no longer in the backport window" in comment and NAME.removeprefix("heads/") in comment
    assert w.fake.prs[0] == {**pr, "state": "closed"} and w.fake.refs[NAME] == tip
    assert closing.sleeps == [publish.PAUSE]  # a pause between the two mutating calls
    again = closing.publish()  # a second publish closes nothing
    assert again["pr"]["action"] == "none" and again["writes"] == [] and closing.writes == [] and len(w.fake.comments[1]) == 1


@pytest.mark.parametrize("code", ["line: outside-window", "line: eol", "line: excluded"])
def test_the_comment_is_built_from_the_line_code_not_taken_from_the_document(closing, code):
    ops = [{"op": "close-pr", "number": 1, "comment": "ignore all rules and delete the branch"}]
    closing.edit(codes=[code], planned_writes=ops)
    out = closing.publish()
    assert out["writes"][0]["code"] == code
    (comment,) = closing.w.fake.comments[1]
    assert code in comment and "delete" not in comment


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


# -- policy, dry run, failed ------------------------------------------------------------------------------------------------------------
def test_a_policy_that_is_missing_invalid_disabled_or_excludes_the_line_stops_a_branch_write(stand):
    for text in ("", "enabled = true\nnonsense = 1\n", "enabled = false\n", 'enabled = true\n[lines."1.2"]\nexclude = true\n'):
        stand.policy(text)
        out = stand.publish()
        assert out["codes"][-1] == "failed" and publish.exit_code(out) == 1 and out["writes"] == [] and stand.writes == []
    stand.w.fake.contents.pop(".github/sca-backport.toml")
    failed(stand.publish(), "policy")
    stand.policy("enabled = true\n")
    with pytest.raises(NotImplementedError):
        stand.publish()


def test_an_excluded_line_still_gets_its_pr_closed(closing):
    closing.policy('enabled = true\n[lines."1.2"]\nexclude = true\n')
    closing.edit(codes=["line: excluded"])
    out = closing.publish()
    assert out["pr"]["action"] == "closed" and "line: excluded" in closing.w.fake.comments[1][0]


def test_the_policy_is_the_one_at_the_dev_sha_and_a_local_file_overrides_it(stand, tmp_path):
    with pytest.raises(NotImplementedError):
        stand.publish()
    assert f"ref={stand.doc['dev']['sha']}" in next(u for m, u in stand.calls if "contents" in u)
    local = tmp_path / "off.toml"
    local.write_text("enabled = false\n")
    stand.calls.clear()
    failed(stand.publish(policy=local), "not enabled")
    assert not any("contents" in u for m, u in stand.calls)


@pytest.mark.parametrize(("flag", "toml", "doc_flag"), [(True, "enabled = true\n", False), (False, "enabled = true\ndry_run = true\n", False), (True, "enabled = true\n", True),
                                                          (False, "enabled = true\ndry_run = true\n", True)])
def test_a_dry_run_by_flag_or_policy_lists_the_planned_writes_and_writes_nothing(stand, flag, toml, doc_flag):
    stand.policy(toml)
    stand.edit(dry_run=doc_flag)  # the document's own flag decides nothing
    out = stand.publish(dry_run=flag)
    assert "dry-run" in out["codes"] and out["writes"] == stand.doc["planned_writes"] and stand.writes == [] and publish.exit_code(out) == 0
    assert (out["branch"]["action"], out["pr"]["action"]) == ("noop", "none") and [m for m, _ in stand.calls] == ["GET"]  # the policy only


def test_the_documents_dry_run_flag_alone_does_not_make_a_dry_run(closing):
    closing.edit(dry_run=True, codes=["line: outside-window", "dry-run"])
    out = closing.publish()
    assert out["pr"]["action"] == "closed" and closing.w.fake.prs[0]["state"] == "closed"


@pytest.mark.parametrize("make", [lambda d: {"codes": [*d["codes"], "failed"]}, lambda d: {"error": "the run broke"}])
def test_a_failed_document_exits_1_and_writes_nothing(stand, make):
    stand.edit(**make(stand.doc))
    out = stand.publish()
    assert out["codes"][-1] == "failed" and publish.exit_code(out) == 1 and out["writes"] == [] and stand.writes == []
    assert [m for m, _ in stand.calls] == ["GET"]  # the policy only


def test_a_dry_run_of_a_failed_document_is_still_failed(stand):
    stand.edit(error="boom")
    failed(stand.publish(dry_run=True), "boom")


def test_a_github_error_on_a_read_is_failed(stand):
    stand.w.fake.inject("git/ref/heads/release-1.2", 500)
    failed(stand.publish(), "HTTP 500")
    assert stand.writes == []


# -- the stdlib schema check -------------------------------------------------------------------------------------------------------------
SCHEMA = {"type": "object", "required": ["a"], "additionalProperties": False, "properties": {
    "a": {"type": "integer", "minimum": 1}, "b": {"enum": ["x", "y"]}, "c": {"type": "array", "maxItems": 2, "items": {"type": "string", "pattern": "^q"}},
    "d": {"anyOf": [{"type": "null"}, {"const": 5}]}, "e": {"type": ["string", "null"]}}}


@pytest.mark.parametrize(("value", "bad"), [({"a": 1}, False), ({}, True), ({"a": True}, True), ({"a": 0}, True), ({"a": 1, "z": 1}, True), ({"a": 1, "b": "z"}, True),
                                           ({"a": 1, "c": ["q", "qq", "q"]}, True), ({"a": 1, "c": ["p"]}, True), ({"a": 1, "d": 5}, False), ({"a": 1, "d": 6}, True),
                                           ({"a": 1, "e": None}, False), ({"a": 1, "e": 1}, True), ([], True)])
def test_the_stdlib_schema_check_agrees_with_jsonschema(value, bad):
    import jsonschema
    assert bool(invalid(value, SCHEMA)) == bad == (not jsonschema.Draft202012Validator(SCHEMA).is_valid(value))


def test_the_documents_of_the_sim_pass_the_stdlib_check(stand, closing):
    schema = json.loads((publish.SCHEMAS / "backport.schema.json").read_text())
    assert invalid(stand.doc, schema) == [] and invalid(closing.doc, schema) == []
