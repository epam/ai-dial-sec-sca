"""The branch state table (10.2) and the PR lifecycle (10.3) as pure decisions."""

import pytest

from sca.backport import reconcile
from sca.backport.state import Marker, Pr

BASE, OTHER = "b" * 40, "c" * 40
A, B, C = "a" * 40 + ":full", "d" * 40 + ":part", "lodash@1>2"


def commit(ids, login="app[bot]", parent=BASE):
    trailers = "".join(f"(cherry picked from commit {i[:40]})\n" if i.endswith(":full") else f"Backport-Bump: {i}\n" for i in ids)
    return {"commit": {"message": f"x\n\n{trailers}"}, "author": {"login": login}, "parents": [{"sha": parent}]}


def pr(state="open", base=BASE):
    marker = Marker("deps", "1" * 64, "2" * 64, {"base_sha": "3" * 64, "fixable_ids": "4" * 64}, base, "artifact", "full", "2026-12-14", [], [], 0, [], [])
    return Pr(1, state, False, frozenset(), marker, "h")


TABLE = [  # (stack, pr, tip, commits, branch, pr action, code)
    ([A], pr(), "t", [commit([A])], "noop", "updated", None),  # stack ids equal: no tree write, body refreshed
    ([A, C], pr(), "t", [commit([A])], "updated", "updated", None),  # the branch is a prefix: append
    ([A, B], pr(), "t", [commit([A, C])], "rebuilt", "updated", None),  # a pick must go
    ([A], pr(), "t", [commit([A, C])], "rebuilt", "updated", None),  # the computed stack is shorter
    ([A], pr(base=OTHER), "t", [commit([A])], "rebuilt", "updated", None),  # Base moved (the marker)
    ([A], pr(), "t", [commit([A], parent=OTHER)], "rebuilt", "updated", None),  # Base moved (the parent of the first commit)
    ([A], pr(), "t", [commit([A]), commit([], login="owner")], "blocked", "updated", None),  # a commit of another author
    ([A], pr(), "t", [commit([A], login="another-bot[bot]")], "blocked", "updated", None),
    ([A], pr(), None, [], "created", "updated", None),  # the branch is gone under an open PR
    ([A], None, None, [], "created", "created", None),  # something to deliver, nothing there
    ([A], pr("closed"), "t", [commit([], login="owner")], "rebuilt", "created", None),  # closed or merged: the branch is disposable, authors ignored
    ([A], None, "t", [commit([A]), commit([], login="owner")], "blocked", "none", None),  # no PR, a branch with a commit of another author
    ([A], None, "t", [commit([A])], "rebuilt", "created", None),
    ([], pr(), "t", [commit([A])], "noop", "none", "pr: stale"),  # nothing new to deliver, an open PR is left alone
    ([], None, None, [], "noop", "none", "noop"),
    ([], pr("closed"), "t", [], "noop", "none", "noop"),
]


@pytest.mark.parametrize("stack, pull, tip, commits, branch, action, code", TABLE)
def test_the_branch_and_pr_action(stack, pull, tip, commits, branch, action, code):
    assert reconcile.decide(stack, pull, tip, commits, BASE, "app") == reconcile.Plan(branch, action, code)


def test_the_stack_ids_of_the_branch_come_from_the_trailers_in_order():
    assert reconcile.on_branch([commit([A, C]), commit([B])]) == [A, C, B]


def test_an_image_id_that_two_from_lines_share_counts_once():
    message = f"x\n\nBackport-Image: Dockerfile@sha256:{'1' * 64}\nBackport-Image: Dockerfile@sha256:{'1' * 64}\nBackport-lane: image\n"
    assert reconcile.stack_of([message, message]) == [f"Dockerfile@sha256:{'1' * 64}"]
