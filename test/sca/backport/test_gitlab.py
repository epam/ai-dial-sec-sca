"""The GitLab adapter on its own: the wire of the merge request verbs, the push of a branch (plumbing commits, lease, settled answer), the CI record, the findings,
the facts, and the transport's retries. The scenarios run on it in ``test_scenarios`` (``GitLabWorld``)."""

import json
import os
import subprocess
import time
from datetime import UTC, datetime, timedelta
from email.utils import formatdate
from types import SimpleNamespace

import pytest
from conftest import GitRepo
from fakegitlab import PROJECT, WEB, FakeGitLab
from hostworlds import GL_READ, GL_WRITE, gitlab_allowed
from worlds import NOW, report, vuln

from sca.backport import gitrepo, state
from sca.backport.forge import AHEAD, BEHIND, DIVERGED, IDENTICAL, Conflict, ForgeError, NotFound, Setup
from sca.backport.forge import gitlab, gitlab_push
from sca.backport.forge.glapi import MAX_WAIT, RETRIES, GitLab, GitLabError, Response, wait_of
from sca.backport.guard import Guarded
from sca.backport.verify import InfraError

API = "https://gitlab.example.com/api/v4"
IDENT = "Backport Bot <backport-bot@gitlab.example.com>"
NOPAUSE = lambda: None  # noqa: E731
BRANCH = "sca-backport/deps/release-1.2"


class Stand:
    """A project: the origin repo (``main`` with a base commit), a bare copy of it the writer pushes to, the wire fake, both sides of the adapter."""

    def __init__(self, tmp_path, token="write-secret"):
        (tmp_path / "origin").mkdir()
        self.origin = GitRepo(tmp_path / "origin")
        self.base = self.origin.commit("base", {"a.txt": "1\n", "dir/b.json": "{}\n"})
        self.origin.git("config", "uploadpack.allowFilter", "true")
        self.origin.git("config", "uploadpack.allowAnySHA1InWant", "true")
        self.bare = tmp_path / "bare.git"
        subprocess.run(["git", "clone", "-q", "--bare", str(self.origin.path), str(self.bare)], check=True, capture_output=True)
        self.fake = FakeGitLab(PROJECT, self.origin)
        self.sleeps = []
        self.read = gitlab.GitLabForge(GitLab(GL_READ, API, self.fake, sleep=self.sleeps.append), PROJECT, IDENT, "backport-bot", GL_READ, str(self.origin.path))
        self.token = token
        self.write = gitlab.GitLabWriter(GitLab(GL_WRITE, API, self.fake, sleep=self.sleeps.append), self.read, token)
        self.pushing = gitlab.GitLabForge(self.read.gl, PROJECT, IDENT, "backport-bot", token, str(self.bare))  # the remote of the push is the bare copy
        self.pusher = gitlab.GitLabWriter(self.write.gl, self.pushing, token)

    def bump(self, text="2\n"):
        """A commit on top of base in the origin (the verified objects) as the writer is given it, and the parent it goes on."""
        sha = self.origin.commit("bump", {"a.txt": text})
        tree = self.origin.git("rev-parse", f"{sha}^{{tree}}")
        self.origin.git("reset", "-q", "--hard", self.base)
        return SimpleNamespace(tree=tree, message="bump\n\nStack: x\n", author_date="2026-01-02T03:04:05+02:00", committer_date="2026-01-02T03:04:06+02:00",
                               entries=(SimpleNamespace(path="a.txt"),))

    def push(self, commit, prev=None, parent=None):
        return self.pusher.write_branch(BRANCH, prev, parent or self.base, SimpleNamespace(path=self.origin.path), [commit], NOPAUSE)

    def remote(self, *args):
        return subprocess.run(["git", "-C", str(self.bare), *args], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def stand(tmp_path):
    return Stand(tmp_path)


# the branch write ---------------------------------------------------------------------------------------------------------------------------
def test_a_branch_is_pushed_as_plumbing_commits_by_the_identity_with_the_dates_and_message_of_the_bundle(stand):
    tip = stand.push(stand.bump())
    assert stand.remote("rev-parse", f"refs/heads/{BRANCH}") == tip
    assert stand.remote("show", "-s", "--format=%an|%ae|%cn|%ce|%aI|%cI|%P", tip) == f"Backport Bot|backport-bot@gitlab.example.com|Backport Bot|backport-bot@gitlab.example.com|2026-01-02T03:04:05+02:00|2026-01-02T03:04:06+02:00|{stand.base}"
    assert stand.remote("show", "-s", "--format=%B", tip) == "bump\n\nStack: x"
    assert not stand.fake.calls  # no REST call for a branch


def test_the_lease_holds_for_the_tip_it_names_and_moves_the_branch(stand):
    first = stand.push(stand.bump())
    second = stand.push(stand.bump("3\n"), prev=first, parent=stand.base)  # a rebuild on Base: not a descendant of the old tip, so forced
    assert stand.remote("rev-parse", f"refs/heads/{BRANCH}") == second != first


def test_a_lost_lease_is_a_conflict_and_a_created_branch_that_is_there_is_one_that_exists(stand):
    first = stand.push(stand.bump())
    with pytest.raises(Conflict) as error:
        stand.push(stand.bump("3\n"), prev=stand.base)  # the branch is at ``first``, the lease names another tip
    assert error.value.kind == "lease"
    with pytest.raises(Conflict) as error:
        stand.push(stand.bump("3\n"))  # created: the ref must not exist
    assert error.value.kind == "exists"
    assert stand.remote("rev-parse", f"refs/heads/{BRANCH}") == first


def test_a_rejection_other_than_a_lost_lease_is_an_error_and_a_push_is_never_retried(stand, monkeypatch):
    hook = stand.bare / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\necho 'declined by the push rules' >&2\nexit 1\n")
    hook.chmod(0o755)
    pushes = []
    real = gitlab_push.run
    monkeypatch.setattr(gitlab_push, "run", lambda cwd, *args, **kw: (pushes.append(args) if args[0] == "push" else None, real(cwd, *args, **kw))[1])
    with pytest.raises(ForgeError, match="push rejected") as error:
        stand.push(stand.bump())
    assert not isinstance(error.value, Conflict) and len(pushes) == 1


def done(stdout="", rc=0, stderr=""):
    return subprocess.CompletedProcess([], rc, stdout.encode(), stderr.encode())


REF = "refs/heads/sca-backport/deps/release-1.2"


@pytest.mark.parametrize(("out", "prev", "kind"), [
    (f"To x\n!\t{'a' * 40}:{REF}\t[rejected] (stale info)\nDone\n", "b" * 40, "lease"),
    (f"To x\n!\t{'a' * 40}:{REF}\t[rejected] (fetch first)\nDone\n", "b" * 40, "lease"),
    (f"To x\n!\t{'a' * 40}:{REF}\t[rejected] (stale info)\nDone\n", None, "exists"),
])
def test_the_porcelain_answer_of_a_lost_lease(out, prev, kind):
    with pytest.raises(Conflict) as error:
        gitlab_push.settled(done(out, 1), REF, prev, str)
    assert error.value.kind == kind


@pytest.mark.parametrize("out", [f"!\t{'a' * 40}:{REF}\t[remote rejected] (pre-receive hook declined)\n", f"!\t{'a' * 40}:{REF}\t[rejected] (non-fast-forward)\n"])
def test_the_porcelain_answer_of_any_other_rejection_is_an_error(out):
    with pytest.raises(ForgeError, match="rejected") as error:
        gitlab_push.settled(done(out, 1), REF, "b" * 40, str)
    assert not isinstance(error.value, Conflict)


def test_the_porcelain_answer_of_a_taken_ref_and_of_a_failure_without_one():
    gitlab_push.settled(done(f"To x\n*\t{'a' * 40}:{REF}\t[new branch]\nDone\n"), REF, None, str)
    gitlab_push.settled(done(f"To x\n \t{'a' * 40}:{REF}\t{'b' * 7}..{'a' * 7}\nDone\n"), REF, "b" * 40, str)
    with pytest.raises(ForgeError, match="push failed: fatal: unable to access") as error:
        gitlab_push.settled(done("", 128, "fatal: unable to access"), REF, None, str)
    assert not isinstance(error.value, Conflict)
    with pytest.raises(ForgeError) as error:  # a rejection of another ref is no answer for this one
        gitlab_push.settled(done(f"!\t{'a' * 40}:refs/heads/other\t[rejected] (stale info)\n", 1, "boom"), REF, None, str)
    assert not isinstance(error.value, Conflict)


def test_the_push_is_one_hardened_call_with_the_credential_in_its_environment_only(stand, monkeypatch):
    calls = []
    real = gitlab_push.run
    monkeypatch.setattr(gitlab_push, "run", lambda cwd, *args, **kw: (calls.append((args, kw)), real(cwd, *args, **kw))[1])
    commit = stand.bump()
    monkeypatch.setenv("GIT_DIR", "/nonexistent")  # a variable of the caller does not reach git (environment())
    monkeypatch.setenv("SOME_TOKEN", "leak")
    tip = stand.push(commit)
    pushes = [(args, kw) for args, kw in calls if args[0] == "push"]
    assert len(pushes) == 1
    args, kw = pushes[0]
    assert args[:3] == ("push", "--porcelain", "--no-follow-tags") and args[3] == f"--force-with-lease={REF}:" and args[4] == str(stand.bare) and args[5:] == (f"{tip}:{REF}",)
    assert kw["env"]["GIT_CONFIG_KEY_0"] == "http.https://gitlab.example.com/.extraheader" and "oauth2:write-secret" not in " ".join(args)
    assert [kw.get("env") for args, kw in calls if args[0] != "push" and kw.get("env", {}).get("GIT_CONFIG_COUNT")] == []  # the header is on the push only
    assert kw["allow"] == ("file",)  # the one transport of this url


def test_the_environment_of_every_call_has_no_config_hooks_or_tokens(monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("SOME_TOKEN", "leak")
    env = gitrepo.environment()
    assert "GIT_CONFIG_COUNT" not in env and "SOME_TOKEN" not in env and env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_CONFIG_GLOBAL"] and env["GIT_TERMINAL_PROMPT"] == "0"
    assert "core.hooksPath=" in gitrepo.HARDENED and "protocol.allow=never" in gitrepo.HARDENED


def test_the_fresh_repo_holds_only_the_verified_objects_and_stops_at_the_parent(stand):
    commit = stand.bump()
    stand.origin.commit("noise", {"unrelated.txt": "x\n"})
    repo = stand.bare.parent / "fresh.git"
    repo.mkdir()
    tip = gitlab_push.stack(repo, stand.origin.path, stand.base, [commit], IDENT)
    objects = subprocess.run(["git", "-C", str(repo), "cat-file", "--batch-all-objects", "--batch-check"], capture_output=True, text=True).stdout
    assert tip in objects and commit.tree in objects and "blob" in objects
    assert (repo / "shallow").read_text().strip() == stand.base and not list((repo / "hooks").glob("*"))
    assert stand.origin.git("rev-parse", "HEAD") not in objects  # a commit that is not part of the write is not there


# the merge request verbs -------------------------------------------------------------------------------------------------------------------
def test_a_draft_mr_is_created_with_the_draft_title_and_the_answer_is_checked_by_the_guard(stand):
    made = stand.write.create_draft_pr(BRANCH, "release-1.2", "chore: x", "body\n", NOPAUSE)
    assert made.draft and made.number == 1 and stand.fake.payloads[-1]["title"] == "Draft: chore: x" and made.url == f"{WEB}/-/merge_requests/1"
    with pytest.raises(Conflict) as error:
        stand.write.create_draft_pr(BRANCH, "release-1.2", "chore: x", "body\n", NOPAUSE)  # 409: another open MR for the source branch
    assert error.value.kind == "exists"
    stand.fake.mrs.clear()
    stand.fake.honours_draft = False  # a host that ignores the prefix: the MR comes back no draft
    with pytest.raises(InfraError, match="no draft"):
        Guarded(stand.write, gitlab.PROTECTED, "1.2", "deps").create_draft_pr(BRANCH, "release-1.2", "chore: x", "body\n", NOPAUSE)


def test_an_update_never_sends_a_title_and_a_close_is_a_state_event(stand):
    n = stand.write.create_draft_pr(BRANCH, "release-1.2", "t", "b\n", NOPAUSE).number
    stand.write.update_pr(n, NOPAUSE, body="new\n")
    stand.write.set_label(n, "sca-backport:routine", True, NOPAUSE)
    stand.write.set_label(n, "sca-backport:routine", False, NOPAUSE)
    stand.write.comment(n, "hello", NOPAUSE)
    stand.write.update_pr(n, NOPAUSE, close=True)
    puts = [p for (m, _), p in zip(stand.fake.calls, stand.fake.payloads) if m == "PUT"]
    assert puts == [{"description": "new\n"}, {"add_labels": "sca-backport:routine"}, {"remove_labels": "sca-backport:routine"}, {"state_event": "close"}]
    assert stand.fake.mrs[n]["state"] == "closed" and stand.fake.mrs[n]["title"] == "Draft: t" and stand.fake.notes[n][0]["body"] == "hello"
    gitlab_allowed(stand.fake)  # the writes of this test are the allowed ones, with the write token


@pytest.mark.parametrize(("method", "path", "token", "load"), [
    ("PUT", "merge_requests/1", GL_WRITE, {"title": "Ready"}), ("PUT", "merge_requests/1", GL_WRITE, {"state_event": "reopen"}), ("PUT", "merge_requests/1/merge", GL_WRITE, {}),
    ("DELETE", "repository/branches/x", GL_WRITE, None), ("POST", "merge_requests", GL_WRITE, {"title": "t", "source_branch": "sca-backport/x", "target_branch": "release-1.2"}),
    ("POST", "merge_requests", GL_READ, {"title": "Draft: t", "source_branch": "sca-backport/x", "target_branch": "release-1.2"}), ("GET", "merge_requests", GL_WRITE, None),
    ("PUT", "merge_requests/1", GL_WRITE, {"add_labels": state.HOLD}), ("POST", "projects", GL_WRITE, {}),
    ("POST", "merge_requests", GL_WRITE, {"title": "Draft: t", "source_branch": "feature/x", "target_branch": "release-1.2"})])
def test_the_gitlab_wire_allow_list_rejects_what_publish_must_never_send(method, path, token, load):
    fake = FakeGitLab()
    fake.calls.append((method, f"{API}/projects/example%2Frepo/{path}"))
    fake.tokens.append(token)
    fake.payloads.append(load)
    with pytest.raises(AssertionError):
        gitlab_allowed(fake)


# reads ---------------------------------------------------------------------------------------------------------------------------------
def test_pr_reads_map_the_states_the_draft_the_marker_and_the_merge(stand):
    raw = {"iid": 3, "state": "merged", "draft": True, "description": "body\n", "labels": ["sca-backport:routine"], "sha": "a" * 40, "merge_commit_sha": "b" * 40, "squash_commit_sha": None,
           "source_branch": BRANCH, "target_branch": "release-1.2", "source_project_id": 42, "target_project_id": 42, "web_url": f"{WEB}/-/merge_requests/3"}
    pr = gitlab.pr_of(raw)
    assert (pr.number, pr.state, pr.merged, pr.draft, pr.merge_sha, pr.labels, pr.head, pr.base, pr.same_repo, pr.body, pr.marker) == (
        3, "closed", True, True, "b" * 40, frozenset({"sca-backport:routine"}), BRANCH, "release-1.2", True, "body\n", None)
    assert gitlab.pr_of({**raw, "state": "opened"}).state == "open" and gitlab.pr_of({**raw, "state": "opened"}).merge_sha is None
    assert gitlab.pr_of({**raw, "merge_commit_sha": None, "squash_commit_sha": "c" * 40}).merge_sha == "c" * 40
    assert gitlab.pr_of({**raw, "merge_commit_sha": None}).merge_sha == "a" * 40  # a fast-forward merge: the head is the merge
    assert not gitlab.pr_of({**raw, "source_project_id": 7}).same_repo and gitlab.pr_of({**raw, "description": None}).body is None


def test_the_marker_is_the_last_line_of_the_description_and_a_fork_mr_is_not_ours(stand):
    body = "text\n\n<!-- sca-backport: " + json.dumps({"v": 4, "lane": "deps", "hash": "f" * 64, "base_sha": "b" * 40, "findings_source": "artifact", "codes": [], "leftovers": [],
                                                       "leftovers_more": 0, "fixable_ids": [], "held": []}) + " -->"
    stand.fake.mrs[1] = {"iid": 1, "state": "closed", "draft": True, "description": body, "labels": [], "sha": "a" * 40, "source_branch": BRANCH, "target_branch": "release-1.2",
                         "source_project_id": 42, "target_project_id": 42, "web_url": "u"}
    stand.fake.mrs[2] = {**stand.fake.mrs[1], "iid": 2, "state": "opened", "source_project_id": 9}  # a fork with the same branch name
    stand.fake.mrs[3] = {**stand.fake.mrs[1], "iid": 3, "state": "opened", "description": "no marker"}
    assert stand.read.pr_of_branch(BRANCH).number == 3 and stand.read.pr_of_branch(BRANCH).marker is None and stand.read.get_pr(1).marker.lane == "deps"
    assert stand.read.pr_of_branch("nope") is None and stand.read.open_pr_heads() == [BRANCH, BRANCH]


def test_own_comments_are_the_notes_of_the_bot_user_only(stand):
    stand.fake.notes[1] = [{"body": "mine", "system": False, "author": {"username": "backport-bot"}}, {"body": "theirs", "system": False, "author": {"username": "owner"}},
                           {"body": "system", "system": True, "author": {"username": "backport-bot"}}]
    assert stand.read.own_comments(1) == ["mine"]


def test_the_facts_of_the_host(stand):
    assert stand.read.identity().author == IDENT and stand.read.limits().body_cap == 60000 and stand.read.limits().policy_path == ".gitlab/sca-backport.toml"
    assert stand.read.limits().protected_paths == (".gitlab-ci.yml", ".gitlab/")
    stand.fake.ci_config_path = "ci/pipeline.yml"
    fresh = gitlab.GitLabForge(stand.read.gl, PROJECT, IDENT)
    assert fresh.limits().protected_paths == (".gitlab-ci.yml", ".gitlab/", "ci/pipeline.yml")  # the project's own CI configuration path joins the protected set
    assert stand.read.links.pr_url(5) == f"{WEB}/-/merge_requests/5" and stand.read.links.commit_url("a" * 40) == f"{WEB}/-/commit/{'a' * 40}"
    assert "`SCA_BACKPORT_LINE` = `1.2`" in stand.read.links.rerun("1.2")
    assert stand.read.redact("x write-secret y") == "x write-secret y" and stand.pusher.redact("x write-secret y") == "x *** y"


def test_the_project_file_branch_and_tag_reads(stand):
    stand.origin.git("branch", "release-1.2")
    stand.origin.git("tag", "1.2.0")
    assert stand.read.branch_sha("release-1.2") == stand.base and stand.read.branch_sha("nope") is None and stand.read.branch_tip("release-1.2") == stand.base
    with pytest.raises(GitLabError):
        stand.read.branch_tip("nope")
    assert stand.read.list_branches("release-") == {"release-1.2": stand.base} and stand.read.list_tags() == ["1.2.0"]
    assert stand.read.read_file(stand.base, "dir/b.json") == b"{}\n" and stand.read.read_file(stand.base, "nope.txt") is None
    with pytest.raises(GitLabError):
        stand.read.read_file(stand.base, "nope.txt", required=True)


# the reads of git ----------------------------------------------------------------------------------------------------------------------------
def commit_as(origin, message, files, author, committer):
    """A commit of the origin with the given author and committer names (``name <name@gitlab.example.com>``)."""
    for name, text in files.items():
        (origin.path / name).write_text(text)
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": author, "GIT_AUTHOR_EMAIL": "backport-bot@gitlab.example.com", "GIT_COMMITTER_NAME": committer,
           "GIT_COMMITTER_EMAIL": "backport-bot@gitlab.example.com"}
    subprocess.run(["git", "-C", str(origin.path), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(origin.path), "commit", "-q", "-m", message], check=True, env=env)
    return origin.git("rev-parse", "HEAD")


def test_the_clone_reads_run_hardened_without_the_write_token_or_config(stand, monkeypatch):
    from sca.backport.forge import localgit
    calls = []
    real = localgit.hardened
    monkeypatch.setattr(localgit, "hardened", lambda cwd, *a, **kw: (calls.append((a, kw)), real(cwd, *a, **kw))[1])
    monkeypatch.setenv("SCA_GITLAB_WRITE_TOKEN", "leak")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/leak")
    stand.read.commit_tree(stand.base)
    assert calls and all(kw["allow"] == ("https", "file") for _, kw in calls)
    env = gitrepo.environment()
    assert "SCA_GITLAB_WRITE_TOKEN" not in env and env["GIT_CONFIG_GLOBAL"] != "/leak" and env["GIT_CONFIG_NOSYSTEM"] == "1"


def test_the_reads_of_the_clone(stand):
    origin = stand.origin
    mine = commit_as(origin, "author only", {"a.txt": "2\n"}, "Backport Bot", "Dev")
    both = commit_as(origin, "both\n\nStack: 1", {"c.txt": "3\n"}, "Backport Bot", "Backport Bot")
    assert [(c.sha, c.own, c.parents, c.message.strip()) for c in stand.read.commits_above(stand.base, both)] == [
        (mine, False, (stand.base,), "author only"), (both, True, (mine,), "both\n\nStack: 1")]  # oldest first; own = author AND committer
    assert stand.read.commits_above(both, both) == []
    assert stand.read.commit_tree(both) == origin.git("rev-parse", f"{both}^{{tree}}")
    tree = stand.read.list_tree(both)
    files = dict(tree.files)
    assert set(files) == {"a.txt", "c.txt", "dir/b.json"} and not tree.truncated and stand.read.read_blob(files["c.txt"]) == b"3\n"


def test_the_relation_of_two_commits_and_an_unknown_one(stand):
    origin = stand.origin
    first = origin.commit("one", {"a.txt": "2\n"})
    origin.git("checkout", "-q", "-b", "other", stand.base)
    other = origin.commit("other", {"o.txt": "x\n"})
    origin.git("tag", "t1", first)
    r = stand.read
    assert (r.relation(first, first), r.relation(stand.base, first), r.relation(first, stand.base), r.relation(first, other), r.relation("t1", first)) == (IDENTICAL, AHEAD, BEHIND, DIVERGED, IDENTICAL)
    with pytest.raises(NotFound):
        r.relation(first, "f" * 40)
    with pytest.raises(NotFound):
        r.commits_above(stand.base, "f" * 40)


# CI -----------------------------------------------------------------------------------------------------------------------------------
def pipeline(status, jobs=(), sha="a" * 40, **extra):
    return {"status": status, "sha": sha, "jobs": [{"name": n, "status": s, "allow_failure": af} for n, s, af in jobs], **extra}


def mr(stand, sha="a" * 40):
    stand.fake.mrs[1] = {"iid": 1, "state": "opened", "draft": True, "description": "", "labels": [], "sha": sha, "source_branch": BRANCH, "target_branch": "release-1.2",
                         "source_project_id": 42, "target_project_id": 42, "web_url": "u"}
    return stand.read.get_pr(1)


@pytest.mark.parametrize(("status", "jobs", "state", "failed"), [
    ("success", [("build", "success", False)], "green", ()),
    ("failed", [("build", "failed", False), ("lint", "failed", True), ("test", "failed", False), ("ok", "success", False)], "red", ({"name": "build"}, {"name": "test"})),
    ("running", [("build", "failed", False)], "red", ({"name": "build"},)),  # a job that may not fail failed: red while the pipeline runs
    ("running", [("build", "running", False), ("lint", "failed", True)], "pending", ()),  # a failed job that may fail does not count
    ("success", [("lint", "failed", True)], "green", ()),
    ("pending", [], "pending", ()), ("created", [], "pending", ()), ("manual", [], "pending", ()), ("canceled", [], "pending", ()), ("skipped", [], "green", ()),
    ("failed", [], "red", ()),  # failed with no job (a broken configuration)
])
def test_the_ci_record_of_a_pipeline(stand, status, jobs, state, failed):
    pr = mr(stand)
    stand.fake.pipelines[1] = pipeline(status, jobs)
    stand.fake.pipelines[2] = pipeline("success", [("b", "success", False)], sha="b" * 40)
    head, base = stand.read.ci_states("release-1.2", pr, "b" * 40)
    assert (head.state, head.sha, head.failed) == (state, "a" * 40, failed) and (base.state, base.sha, base.failed) == ("green", "b" * 40, ())


def test_the_head_is_the_pipeline_of_the_mr_not_one_matched_by_the_sha(stand):
    pr = mr(stand)
    stand.fake.pipelines[1] = pipeline("success", [("build", "success", False)])  # a pipeline of the same sha (a branch pipeline) that is green
    stand.fake.pipelines[2] = pipeline("failed", [("build", "failed", False)], sha="m" * 40, mr_ref="refs/merge-requests/1/merge")  # merged results: the sha of the merge ref
    stand.fake.head_pipelines[1] = 2
    head, _ = stand.read.ci_states("release-1.2", pr, "b" * 40)
    assert (head.state, head.sha, head.failed) == ("red", "a" * 40, ({"name": "build"},))


@pytest.mark.parametrize("ref", ["refs/merge-requests/1/head", "refs/merge-requests/2/merge", "refs/heads/x"])
def test_a_head_pipeline_of_an_older_head_is_pending_and_only_a_merged_results_ref_of_this_mr_is_accepted(stand, ref):
    pr = mr(stand)
    stand.fake.pipelines[2] = pipeline("failed", [("build", "failed", False)], sha="o" * 40, mr_ref=ref)
    stand.fake.head_pipelines[1] = 2
    head, _ = stand.read.ci_states("release-1.2", pr, "b" * 40)
    assert (head.state, head.sha, head.failed) == ("pending", "a" * 40, ())
    stand.fake.pipelines[2]["mr_ref"] = "refs/merge-requests/1/train"
    assert stand.read.ci_states("release-1.2", pr, "b" * 40)[0].state == "red"


def test_no_pipeline_is_pending_for_the_head_and_for_base(stand):
    head, base = stand.read.ci_states("release-1.2", mr(stand), "b" * 40)
    assert (head.state, base.state, head.failed, base.failed) == ("pending", "pending", (), ())


def test_the_base_is_the_latest_pipeline_of_its_sha(stand):
    stand.fake.pipelines[1] = pipeline("failed", [("build", "failed", False)], sha="b" * 40)
    stand.fake.pipelines[2] = pipeline("success", [("build", "success", False)], sha="b" * 40)
    assert stand.read.ci_states("release-1.2", mr(stand), "b" * 40)[1].state == "green"


# findings -----------------------------------------------------------------------------------------------------------------------------------
def scan(stand, **over):
    stand.fake.pipelines[7] = {"status": "success", "sha": "0" * 40, "ref": "sca-daily", "updated_at": (NOW - timedelta(hours=1)).isoformat(),
                               "jobs": [{"id": 70, "name": "sca-scan", "status": "success", "allow_failure": True}], **over}
    stand.fake.artifacts[70] = {"report.json": json.dumps(report(("1.2.3", [vuln("CVE-1")])))}
    return lambda hours=48: stand.read.scan_findings(timedelta(hours=hours), NOW)


def test_findings_are_the_report_of_the_scan_job_of_the_newest_successful_pipeline_of_the_ref(stand):
    found = scan(stand)()
    assert (found.state, found.run_id) == ("ok", 7) and found.report["versions"][0]["ref"] == "1.2.3"
    assert (found.state, found.run_id) == ("ok", 7) and any("ref=sca-daily&status=success" in u for _, u in stand.fake.calls)


def test_no_pipeline_on_the_ref_is_missing_an_old_one_is_stale_with_its_run_id(stand):
    assert stand.read.scan_findings(timedelta(hours=48), NOW).state == "missing"
    find = scan(stand)
    assert find(0).state == "stale" and find(0).run_id == 7 and find(48).state == "ok"
    stand.fake.pipelines[8] = {**stand.fake.pipelines[7], "status": "failed"}  # a newer one that failed is not the newest successful
    assert find().run_id == 7


def test_a_newer_pipeline_without_the_scan_job_does_not_hide_an_older_good_scan(stand):
    find = scan(stand)
    stand.fake.pipelines[9] = {**stand.fake.pipelines[7], "jobs": [{"id": 90, "name": "other", "status": "success", "allow_failure": False}]}
    found = find()
    assert (found.state, found.run_id) == ("ok", 7)
    stand.fake.pipelines[7]["updated_at"] = (NOW - timedelta(hours=60)).isoformat()  # the good one is old; the newer (without the job) is fresh
    found = find()
    assert (found.state, found.run_id) == ("stale", 7)
    stand.fake.pipelines[7]["jobs"][0]["name"] = "gone"
    found = find()
    assert (found.state, found.run_id) == ("missing", 9)  # none has the job: missing, named by the newest


@pytest.mark.parametrize("change", ["no job", "job failed", "no file", "damaged", "wrong schema"])
def test_a_scan_pipeline_without_a_usable_report_is_missing_with_its_run_id(stand, change):
    scan(stand)
    jobs = stand.fake.pipelines[7]["jobs"]
    if change == "no job":
        jobs[0]["name"] = "other"
    elif change == "job failed":
        jobs[0]["status"] = "failed"
    elif change == "no file":
        stand.fake.artifacts[70] = {}
    elif change == "damaged":
        stand.fake.artifacts[70] = {"report.json": "not json"}
    else:
        stand.fake.artifacts[70] = {"report.json": json.dumps(report(schema=3))}
    found = stand.read.scan_findings(timedelta(hours=48), NOW)
    assert (found.state, found.run_id) == ("missing", 7)


def test_an_error_of_the_host_other_than_not_found_is_raised_not_missing(stand):
    scan(stand)
    stand.fake.inject("/artifacts/", 500)
    with pytest.raises(GitLabError, match="500"):
        stand.read.scan_findings(timedelta(hours=48), NOW)


# setup -------------------------------------------------------------------------------------------------------------------------------------
def args(**over):
    return SimpleNamespace(**{"repo": PROJECT, "gitlab_api": API, "commit_identity": IDENT, "gitlab_scan_ref": "sca-daily", "gitlab_scan_job": "sca-scan", "gitlab_bot": "backport-bot",
                              "clone_url": None, **over})


def test_the_inputs_and_credentials_of_the_adapter(monkeypatch):
    monkeypatch.delenv(gitlab.READ_TOKEN, raising=False)
    monkeypatch.delenv(gitlab.WRITE_TOKEN, raising=False)
    with pytest.raises(Setup, match=gitlab.READ_TOKEN) as error:
        gitlab.reader(args())
    assert error.value.short == f"no {gitlab.READ_TOKEN}"
    monkeypatch.setenv(gitlab.READ_TOKEN, "r")
    for bad in ({"gitlab_api": None}, {"commit_identity": None}, {"commit_identity": "no email"}, {"commit_identity": "<a@b>"}):
        with pytest.raises(Setup):
            gitlab.reader(args(**bad))
    with pytest.raises(Setup, match="bot"):
        gitlab.reader(args(gitlab_bot=None), publish=True)
    read = gitlab.reader(args())
    assert read.repo == PROJECT and read.identity().author == IDENT and read.server == "https://gitlab.example.com" and read.gl.headers["PRIVATE-TOKEN"] == "r"
    write, can = gitlab.writer(read)
    assert not can
    monkeypatch.setenv(gitlab.WRITE_TOKEN, "w")
    write, can = gitlab.writer(read)
    assert can and write.gl.headers["PRIVATE-TOKEN"] == "w" and write.read is read


def test_the_adapter_registers_its_own_arguments_without_a_clash_and_the_cli_selects_it():
    from sca.backport import cli
    for job in ("evaluate", "run", "publish"):
        parsed = cli.argparse.ArgumentParser()
        cli.add_forge(parsed, publish=job == "publish")
        got = parsed.parse_args(["--forge", "gitlab", "--repo", "7", "--gitlab-api", API, "--commit-identity", IDENT])
        assert (got.forge, got.repo, got.gitlab_api, got.gitlab_scan_ref, got.gitlab_scan_job) == ("gitlab", "7", API, "sca-daily", "sca-scan")
    assert sorted(cli.ADAPTERS) == ["github", "gitlab"]


def test_a_job_without_the_gitlab_credential_or_input_stops_with_its_short_text(tmp_path, monkeypatch):
    from sca.backport import cli
    monkeypatch.delenv(gitlab.READ_TOKEN, raising=False)
    common = ["--forge", "gitlab", "--repo", "7", "--gitlab-api", API, "--commit-identity", IDENT]
    assert cli.main(["evaluate", *common, "--output-dir", str(tmp_path / "e")]) == 2
    assert json.loads((tmp_path / "e" / "outputs.json").read_text())["status"] == "error"
    assert cli.main(["publish", *common, "--artifact-dir", str(tmp_path), "--line", "1.2", "--output-dir", str(tmp_path / "p")]) == 2
    assert json.loads((tmp_path / "p" / "outputs.json").read_text())["message"] == f"no {gitlab.READ_TOKEN}"
    monkeypatch.setenv(gitlab.READ_TOKEN, "r")
    assert cli.main(["publish", *common, "--artifact-dir", str(tmp_path), "--line", "1.2", "--output-dir", str(tmp_path / "q")]) == 2
    assert json.loads((tmp_path / "q" / "outputs.json").read_text())["message"] == "no gitlab bot"


# the transport -----------------------------------------------------------------------------------------------------------------------------
def client(*answers):
    sleeps, seen = [], []
    queue = iter(answers)
    return GitLab("secret", API, lambda *a: (seen.append(a), next(queue))[1], sleep=sleeps.append), sleeps, seen


def test_a_429_is_retried_with_retry_after_then_the_ratelimit_reset_then_the_backoff():
    api, sleeps, _ = client(Response(429, b"{}", {"retry-after": "7"}), Response(429, b"{}", {"ratelimit-reset": str(time.time() + 30)}), Response(429, b"{}"), Response(200, b'{"ok": 1}'))
    assert api.get("x") == {"ok": 1}
    assert sleeps[0] == 7.0 and 0 < sleeps[1] <= 30 and sleeps[2] == 180  # 60 s times the third retry


def test_a_403_is_retried_only_as_a_rate_limit():
    api, sleeps, _ = client(Response(403, b'{"message": "no"}'))
    with pytest.raises(GitLabError, match="403") as error:
        api.get("x")
    assert error.value.status == 403 and not sleeps
    api, sleeps, _ = client(Response(403, b"{}", {"ratelimit-remaining": "0", "ratelimit-reset": str(time.time() + 5)}), Response(200, b"{}"))
    api.get("x")
    assert len(sleeps) == 1


def test_the_retries_stop_after_three_and_a_wait_over_the_cap_is_not_taken():
    api, sleeps, seen = client(*[Response(429, b"{}", {"retry-after": "1"})] * 5)
    with pytest.raises(GitLabError, match="429"):
        api.get("x")
    assert len(seen) == RETRIES + 1 and len(sleeps) == RETRIES
    api, sleeps, seen = client(Response(429, b"{}", {"retry-after": str(MAX_WAIT + 1)}))
    with pytest.raises(GitLabError, match="429"):
        api.get("x")
    assert not sleeps and len(seen) == 1
    api, sleeps, _ = client(Response(429, b"{}", {"retry-after": str(MAX_WAIT)}), Response(200, b"{}"))
    api.get("x")
    assert sleeps == [float(MAX_WAIT)]
    assert wait_of(Response(429, b"{}", {"retry-after": formatdate(time.time() + 20, usegmt=True)}), 0, time.time()) == pytest.approx(20, abs=2)


def test_pagination_follows_the_link_header_and_never_leaves_the_api():
    first = Response(200, b"[1, 2]", {"link": f'<{API}/x?page=2&per_page=100>; rel="next"'})
    api, _, seen = client(first, Response(200, b"[3]"))
    assert list(api.pages("x")) == [1, 2, 3] and seen[0][1].endswith("x?per_page=100") and seen[0][2]["PRIVATE-TOKEN"] == "secret"
    api, _, _ = client(Response(200, b"[1]", {"link": '<https://evil.example/x>; rel="next"'}))
    with pytest.raises(GitLabError, match="leaves the API"):
        list(api.pages("x"))
    proxied = Response(200, b"[1]", {"link": '<http://internal:8080/api/v4/x?page=2&per_page=100>; rel="next"'})  # the host and scheme as the server sees itself
    api, _, seen = client(proxied, Response(200, b"[2]"))
    assert list(api.pages("x")) == [1, 2] and seen[1][1] == f"{API}/x?page=2&per_page=100"
    api, _, _ = client(Response(200, b"[1]", {"link": f'<{API}/x?per_page=100>; rel="next"'}))
    with pytest.raises(GitLabError, match="does not end"):
        list(api.pages("x"))


def test_an_error_is_the_status_and_the_message_and_a_redirect_goes_without_the_token():
    api, _, _ = client(Response(409, b'{"message": ["Another open merge request already exists"]}'))
    with pytest.raises(GitLabError, match="already exists") as error:
        api.request("POST", "x", {})
    assert error.value.status == 409
    api, _, seen = client(Response(302, b"", {"location": "https://storage.example/file"}), Response(200, b"data"))
    assert api.raw("jobs/1/artifacts/report.json") == b"data" and seen[1][1] == "https://storage.example/file" and "PRIVATE-TOKEN" not in seen[1][2]
    assert client(Response(200, b""))[0].request("PUT", "x", {"a": 1}) is None


def test_the_dates_of_a_scan_pipeline_are_read_with_their_z(stand):
    scan(stand, updated_at="2026-12-14T11:30:00.512Z")
    assert stand.read.scan_findings(timedelta(hours=1), datetime(2026, 12, 14, 12, tzinfo=UTC)).state == "ok"
