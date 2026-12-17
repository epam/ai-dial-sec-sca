"""Accounting (9): every in-scope id is closed, expected or a leftover with exactly one reason of section 11."""

import itertools

import pytest

from sca.backport.account import account, ordered
from sca.backport.bumps import Bump, Bumps
from sca.backport.findings import Record
from sca.backport.picks import Pick

ID_CODES = {"accepted", "blocked", "no-fix", "major-only", "version-unparsable", "dropped-by-demotion", "not-applied", "pending-release", "no-direct-path",
            "bump: unsupported-ecosystem", "image-unfixed", "hold: min-age", "hold: new-id", "hold: new-direct-dep", "hold: build-logic", "hold: new-source",
            "hold: unsupported-lock", "hold: pm-config", "hold: wrapper", "image: unsupported-build", "image: no-dockerfile", "image: private-registry", "image: not-predicted"}


def rec(id_, pkg="lodash", cls="lang", fixed="2.0.0", accepted=False, severity="HIGH", **kw):
    return Record(id_, pkg, cls, severity, accepted, bool(fixed) and not accepted, fixed, **kw)


def pick(sha, code="picked: full", closes=(), **kw):
    p = Pick(sha, "s", ["package.json"], code, new_sha=sha if code.startswith("picked") else None, closes=list(closes), **kw)
    return p


def test_each_id_gets_one_reason_by_the_rules_of_its_state():
    records = [rec("CVE-1"), rec("CVE-2", pkg="a"), rec("CVE-3", pkg="b"), rec("CVE-4", fixed=""), rec("CVE-5", accepted=True), rec("CVE-6", pkg="c"),
               rec("CVE-7", pkg="d"), rec("CVE-8", pkg="e"), rec("CVE-9", pkg="f"), rec("CVE-10", pkg="os", cls="os"), rec("CVE-11", pkg="g"),
               rec("CVE-12", pkg="h", installed=("1.0.0",), upgrades=(("1.0.0", None, "needs_major"),))]
    picks = [pick("p1", closes=["CVE-1"]), pick("p2", "hold: min-age", held_ids=["CVE-2"]), pick("p3", "hold: major", held_ids=["CVE-3"]),
             pick("p4", "skip: lock", not_applied=["CVE-6"]), pick("p5", "revert: solver", not_applied=["CVE-7"])]
    bumps = Bumps([Bump("e", "npm", "1", "2", ["CVE-8"], new_sha="b1")], {"CVE-9": "pending-release", "CVE-12": "major-only"})
    out = account(records, closed={"CVE-1", "CVE-8"}, picks=picks, bumps=bumps, expected={}, image={"CVE-10": "image: private-registry"}, blocked={"CVE-11"})
    assert out.closed == {"CVE-1": ("p1:full",), "CVE-8": ("e@1>2",)}
    assert out.leftovers == {"CVE-2": "hold: min-age", "CVE-3": "major-only", "CVE-4": "no-fix", "CVE-5": "accepted", "CVE-6": "not-applied", "CVE-7": "not-applied",
                             "CVE-9": "pending-release", "CVE-10": "image: private-registry", "CVE-11": "blocked", "CVE-12": "major-only"}


def test_a_demotion_drops_the_fixable_ids_of_its_lane_and_the_expected_image_ids_are_linked():
    records = [rec("CVE-1"), rec("CVE-2", cls="os", pkg="libc"), rec("CVE-3", fixed=""), rec("GHSA-x", cls="os", pkg="zlib")]
    out = account(records, dropped=("deps",), expected={"CVE-2": ("Dockerfile@sha256:a",)})
    assert out.leftovers == {"CVE-1": "dropped-by-demotion", "CVE-3": "no-fix", "GHSA-x": "image-unfixed"} and out.expected == {"CVE-2": ("Dockerfile@sha256:a",)}
    assert account(records, dropped=("image",)).leftovers["CVE-2"] == "dropped-by-demotion"


def test_a_closed_id_with_no_pick_or_bump_of_its_own_is_linked_to_every_landed_deps_commit_never_to_nothing():
    lock = pick("p1", lock_only=True)
    bumped = Bump("e", "npm", "1", "2", ["CVE-9"], new_sha="b1")
    out = account([rec("CVE-1")], closed={"CVE-1"}, picks=[lock, pick("p2", "hold: major")], bumps=Bumps([bumped]))
    assert out.closed == {"CVE-1": ("p1:full", "e@1>2")}


def test_a_held_lock_only_pick_keeps_its_code_and_day_for_a_transitive_id_a_bump_that_was_tried_has_the_last_word():
    held = pick("p1", "hold: min-age", held_ids=["CVE-1", "CVE-2"], until="2026-12-17")
    out = account([rec("CVE-1", "dep"), rec("CVE-2", "other")], picks=[held], bumps=Bumps([], {"CVE-1": "no-direct-path", "CVE-2": "no-direct-path"}))
    assert out.leftovers == {"CVE-1": "hold: min-age", "CVE-2": "hold: min-age"} and out.until == {"CVE-1": "2026-12-17", "CVE-2": "2026-12-17"}
    tried = Bump("other", "npm", "1", "2", ["CVE-2"], code="hold: new-source", until="2026-12-20")
    out = account([rec("CVE-1", "dep"), rec("CVE-2", "other")], picks=[held], bumps=Bumps([tried], {"CVE-2": "hold: new-source"}))
    assert out.leftovers == {"CVE-1": "hold: min-age", "CVE-2": "hold: new-source"} and out.until["CVE-2"] == "2026-12-20"


def test_an_id_with_a_language_and_an_os_record_is_a_language_id_and_bump_details_are_carried():
    out = account([rec("CVE-1", cls="os", pkg="libc"), rec("CVE-1", pkg="lodash")], bumps=Bumps([], {"CVE-1": "bump: unsupported-ecosystem"}, {"CVE-1": "a version literal in a build file"}))
    assert out.leftovers == {"CVE-1": "bump: unsupported-ecosystem"} and out.details == {"CVE-1": "a version literal in a build file"}
    assert account([rec("CVE-1", cls="os", pkg="libc"), rec("CVE-1", pkg="lodash")], closed={"CVE-1"}, picks=[pick("p1", closes=["CVE-1"])]).closed == {"CVE-1": ("p1:full",)}


def test_the_new_id_lane_drop_holds_every_pick_and_bump_so_their_ids_are_leftovers_hold_new_id():
    held = Bump("a", "npm", "1", "2", ["CVE-2"], code="hold: new-id")
    out = account([rec("CVE-1"), rec("CVE-2", pkg="a")], picks=[pick("p1", "hold: new-id", held_ids=["CVE-1"])], bumps=Bumps([held], {"CVE-2": "hold: new-id"}))
    assert out.leftovers == {"CVE-1": "hold: new-id", "CVE-2": "hold: new-id"}


def test_cve_ids_come_first():
    assert ordered(["GHSA-b", "CVE-2", "MAL-1", "CVE-1"]) == ["CVE-1", "CVE-2", "GHSA-b", "MAL-1"]


def oracle(cls, fixed, accepted, state, lane):
    """The expected outcome of the two ids of the grid (CVE-1: may be accepted, may have a pick; CVE-2: plain, may have a bump), written
    from the spec rules and not from the code: ``closed``, ``expected`` or the reason code."""
    lang = cls == "lang"

    def outcome(first):
        fixable = bool(fixed) and not (first and accepted)
        if lang and fixable and state in (0, 3):
            return "closed"
        if not lang and first and fixable and state == 0:
            return "expected"
        if first and accepted:
            return "accepted"
        if not fixable:
            return "no-fix"
        if lane == ("deps" if lang else "image"):
            return "dropped-by-demotion"
        if not lang:
            return "image-unfixed"
        if first:
            return {1: "hold: new-source", 2: "not-applied"}.get(state, "no-direct-path")
        return "pending-release" if state == 4 else "no-direct-path"

    return outcome(True), outcome(False)


@pytest.mark.parametrize("cls, fixed, accepted, state, lane", list(itertools.product(("lang", "os"), ("2.0.0", ""), (False, True), range(6), ("", "deps", "image"))))
def test_invariant_every_in_scope_id_is_closed_expected_or_has_exactly_one_known_reason(cls, fixed, accepted, state, lane):
    """Grid: class x fix x acceptance x deps state (picked, held, not applied, bumped, bump leftover, nothing) x dropped lane, against an oracle."""
    records = [rec("CVE-1", cls=cls, fixed=fixed, accepted=accepted), rec("CVE-2", pkg="a", cls=cls, fixed=fixed)]
    picks = [[pick("p", closes=["CVE-1"])], [pick("p", "hold: new-source", held_ids=["CVE-1"])], [pick("p", "skip: lock", not_applied=["CVE-1"])], [], [], []][state]
    bumps = Bumps([Bump("a", "npm", "1", "2", ["CVE-2"], new_sha="b")] if state == 3 else [], {"CVE-2": "pending-release"} if state == 4 else {})
    out = account(records, closed={"CVE-1", "CVE-2"} if state in (0, 3) else (), picks=picks, bumps=bumps, expected={"CVE-1": ("img",)} if cls == "os" and state == 0 else {},
                  dropped=(lane,) if lane else ())
    ids = {r.id for r in records}
    assert set(out.closed) | set(out.expected) | set(out.leftovers) == ids
    assert not (set(out.closed) & set(out.expected)) and not ({*out.closed, *out.expected} & set(out.leftovers))
    assert set(out.leftovers.values()) <= ID_CODES
    got = {i: "closed" if i in out.closed else "expected" if i in out.expected else out.leftovers[i] for i in ids}
    first, second = oracle(cls, fixed, accepted, state, lane)
    assert got == {"CVE-1": first, "CVE-2": second}


def test_unpredicted_replaces_only_the_default_guess_and_the_ids_of_a_package_the_stack_changed():
    records = [rec("CVE-1"), rec("CVE-2", pkg="a"), rec("CVE-3", pkg="b"), rec("CVE-4", pkg="c"), rec("CVE-5", pkg="d"), rec("CVE-6", pkg="e")]
    picks = [pick("p1", closes=["CVE-1"]), pick("p2", "hold: min-age", held_ids=["CVE-2"]), pick("p3", "skip: conflict", not_applied=["CVE-3"])]
    bumps = Bumps([], {"CVE-4": "bump: unsupported-ecosystem"})
    why = "unpredicted: no-lock"
    out = account(records, picks=picks, bumps=bumps, unpredicted=dict.fromkeys(("CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"), why))
    assert out.leftovers["CVE-1"] == why  # a package a landed pick changed: the versions decide
    assert out.leftovers["CVE-5"] == why  # the default guess (no-direct-path) gives way
    assert out.leftovers["CVE-2"] == "hold: min-age" and out.leftovers["CVE-3"] == "not-applied" and out.leftovers["CVE-4"] == "bump: unsupported-ecosystem"
    assert out.leftovers["CVE-6"] == "no-direct-path"
