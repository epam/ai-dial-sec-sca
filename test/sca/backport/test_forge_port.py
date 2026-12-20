"""The port, host-independent: the verbs of ``GitHubForge``/``GitHubWriter`` are the ones of the protocols, ``FakeForge`` keeps the contract of the
write verbs, and ``Guard`` (the trust invariants at the port) refuses what ``publish`` must never ask of any host."""

import inspect
from types import SimpleNamespace

import pytest
from fakeforge import FakeForge

from sca.backport import state
from sca.backport.guard import Guarded
from sca.backport.verify import InfraError
from sca.backport.forge import Conflict, Forge, ForgeWriter
from sca.backport.forge.github import GitHubForge, GitHubWriter

NOW = lambda: None  # noqa: E731 - the pause of a verb


def verbs(proto):
    return {n: tuple(inspect.signature(f).parameters) for n, f in vars(proto).items() if callable(f) and not n.startswith("_")}


@pytest.mark.parametrize(("proto", "impls"), [(Forge, (GitHubForge, FakeForge)), (ForgeWriter, (GitHubWriter, FakeForge))])
def test_the_adapters_have_the_verbs_of_the_port_with_its_parameters(proto, impls):
    for name, params in verbs(proto).items():
        for impl in impls:
            assert tuple(inspect.signature(getattr(impl, name)).parameters) == params, (impl.__name__, name)


def commit(tree="t1", path="package.json", message="bump"):
    return SimpleNamespace(tree=tree, message=message, entries=(SimpleNamespace(path=path),))


def stand():
    f = FakeForge()
    f.branches["release-1.2"] = f.root = "r" * 40
    f.commits[f.root] = {"parents": (), "tree": "t0", "message": "root", "own": False}
    return f, Guarded(f, (".github/",), "1.2", "deps")


def test_a_branch_is_created_once_and_moves_only_from_its_old_tip():
    f, w = stand()
    tip = w.write_branch("sca-backport/deps/release-1.2", None, f.root, "t0", [commit()], None, NOW)
    assert [c.message for c in f.commits_above(f.root, tip)] == ["bump"] and f.relation(f.root, tip) == "ahead"
    with pytest.raises(Conflict) as e:
        w.write_branch("sca-backport/deps/release-1.2", None, f.root, "t0", [commit()], None, NOW)
    assert e.value.kind == "exists"
    with pytest.raises(Conflict) as e:
        w.write_branch("sca-backport/deps/release-1.2", f.root, f.root, "t0", [commit()], None, NOW)
    assert e.value.kind == "lease"


def test_a_pr_is_a_draft_with_its_marker_and_a_second_for_the_head_is_refused():
    f, w = stand()
    w.write_branch("sca-backport/deps/release-1.2", None, f.root, "t0", [commit()], None, NOW)
    pr = w.create_draft_pr("sca-backport/deps/release-1.2", "release-1.2", "t", "body\n", NOW)
    assert f.get_pr(pr.number).draft and f.pr_of_branch("sca-backport/deps/release-1.2").body == "body\n"
    with pytest.raises(Conflict):
        w.create_draft_pr("sca-backport/deps/release-1.2", "release-1.2", "t", "body\n", NOW)
    w.update_pr(pr.number, NOW, close=True)
    assert f.get_pr(pr.number).state == "closed"


@pytest.mark.parametrize("call", [
    lambda w, f: w.write_branch("release-1.2", f.root, f.root, "t0", [commit()], None, NOW),
    lambda w, f: w.write_branch("development", None, f.root, "t0", [commit()], None, NOW),
    lambda w, f: w.write_branch("sca-backport/deps/release-1.2", None, f.root, "t0", [commit(path=".github/workflows/ci.yml")], None, NOW),
    lambda w, f: w.write_branch("sca-backport/deps/release-1.2", None, f.root, "t0", [commit(path=".GitHub/workflows/ci.yml")], None, NOW),
    lambda w, f: w.create_draft_pr("sca-backport/deps/release-1.2", "main", "t", "b", NOW),
    lambda w, f: w.create_draft_pr("feature/x", "release-1.2", "t", "b", NOW),
    lambda w, f: w.set_label(1, state.HOLD, True, NOW),
    lambda w, f: w.set_label(1, "bug", True, NOW),
    lambda w, f: w.update_pr(1, NOW, body="b", close=True),
])
def test_the_trust_invariants_refuse_at_the_port_before_any_write(call):
    f, w = stand()
    with pytest.raises(InfraError):
        call(w, f)
    assert not f.writes


def test_the_writer_has_no_verb_to_delete_merge_or_mark_ready():
    f, _ = stand()
    assert not [n for n in ("delete_branch", "delete_ref", "merge_pr", "merge", "ready", "mark_ready", "reopen_pr", "push") if hasattr(GitHubWriter, n) or hasattr(f, n) or hasattr(Guarded, n)]
