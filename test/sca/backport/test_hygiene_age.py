"""``hold: min-age`` (5.5 rule 1) and ``hold: new-id`` (rule 2)."""

from datetime import timedelta
from types import SimpleNamespace

import pytest
from fakes import FakeRegistry
from test_picks import ANY, Line
from test_picks_locks import LOCK, manifest, npm_lock
from worlds import NOW

from sca.backport import hygiene, picks
from sca.backport.findings import Record
from sca.backport.gitrepo import Git
from sca.backport.gradle import Poms


def test_too_young_names_the_day_the_youngest_version_is_old_enough():
    fake = FakeRegistry(NOW)
    fake.released.update({("npm", "a", "1.0.0"): NOW - timedelta(days=1), ("pypi", "b", "2.0"): NOW - timedelta(hours=1), ("npm", "old", "1.0.0"): NOW - timedelta(days=9)})
    age = hygiene.Age(fake, 3, NOW)
    hold = hygiene.too_young({("npm", "a", "1.0.0"), ("pypi", "b", "2.0"), ("npm", "old", "1.0.0"), ("npm", "unknown", "1.0.0")}, age)
    assert (hold.code, hold.detail, hold.until) == ("min-age", ("a@1.0.0", "unknown@1.0.0?", "b@2.0"), "2026-12-18")  # b: old enough at 11:00 on the 17th, so from the 18th
    assert hygiene.too_young({("npm", "old", "1.0.0")}, age) is None
    assert hygiene.too_young({("npm", "a", "1.0.0")}, hygiene.Age(fake, 1, NOW)) is None  # exactly old enough
    only = hygiene.too_young({("npm", "unknown", "1.0.0"), ("npm", "old", "1.0.0")}, age)  # no release time: held, the day unknown
    assert (only.code, only.detail, only.until) == ("min-age", ("unknown@1.0.0?",), "")
    midnight = FakeRegistry(NOW)
    midnight.released[("npm", "m", "1")] = NOW - timedelta(days=2, hours=12)
    assert hygiene.too_young({("npm", "m", "1")}, hygiene.Age(midnight, 3, NOW)).until == "2026-12-15"  # old enough at 00:00 on the 15th


def test_a_pick_that_introduces_a_young_version_is_held_with_the_day_and_one_that_is_old_enough_is_applied(git_repo):
    line = Line(git_repo, {"package.json": manifest(), LOCK: npm_lock(), "requirements.txt": "requests==2.0\n"})
    young = line.dev("bump lodash", {"package.json": manifest("1.2.0"), LOCK: npm_lock("1.2.0")})
    old = line.dev("bump requests", {"requirements.txt": "requests==2.5\n"})
    fake = FakeRegistry(NOW)
    fake.released.update({("npm", "lodash", "1.2.0"): NOW - timedelta(days=1), ("pypi", "requests", "2.5"): NOW - timedelta(days=10)})
    records = [Record("CVE-1", "lodash", "lang", "HIGH", False, True, "1.2.0"), Record("CVE-2", "requests", "lang", "HIGH", False, True, "2.5")]
    stack = line.run(records, fake, age=hygiene.Age(fake, 3, NOW))
    first, second = stack.picks
    assert (first.sha, first.code, first.detail, first.until, first.held_ids, first.new_sha) == (young, "hold: min-age", ("lodash@1.2.0",), "2026-12-17", ["CVE-1"], None)
    assert (second.sha, second.code, second.until) == (old, "picked: full", "")


def tree(keys):
    return SimpleNamespace(packages={k: {(f"p{k}", "1")} for k in keys})



def test_new_id_blames_a_commit_per_round_three_rounds_then_the_whole_lane_is_dropped():
    builds, scans = [], []

    def build(held):
        builds.append(dict(held))
        return tree([k for k in "1234" if k not in held and "*" not in held])

    def scan(built):
        scans.append(sorted(built.packages))
        top = max(built.packages, default=None)  # the newest remaining commit carries a new id; the next shows only when it is out
        return {f"CVE-{top}": {(f"p{top}", "1")}} if top else {}

    built, info = hygiene.new_ids(build, scan, set())
    assert len(scans) == 4 and len(builds) == 5 and info.rounds == 3 and info.dropped
    assert [sorted(b) for b in builds[:4]] == [[], ["4"], ["3", "4"], ["2", "3", "4"]] and builds[4] == {"*": ("CVE-1",)}
    assert built.packages == {} and info.held == {"*": ("CVE-1",)} and info.ids == ("CVE-1",)


def test_new_id_is_quiet_when_the_ids_are_in_the_base_scan_and_drops_the_lane_at_once_when_no_commit_is_to_blame():
    built, info = hygiene.new_ids(lambda held: tree("12"), lambda b: {"CVE-9": {("p1", "1")}}, {"CVE-9"})
    assert (info.rounds, info.dropped, info.held) == (0, False, {}) and sorted(built.packages) == ["1", "2"]
    built, info = hygiene.new_ids(lambda held: tree("" if "*" in held else "12"), lambda b: {"CVE-9": {("ghost", "9")}} if b.packages else {}, set())
    assert (info.rounds, info.dropped, info.ids) == (0, True, ("CVE-9",)) and built.packages == {}


def lane(line, fake):
    g = Git(line.repo.path, protected=())
    poms = Poms(fake)

    def build(held):
        stack = picks.run(g, "release", "main", poms, list(ANY), held=held)
        return SimpleNamespace(stack=stack, packages={p.sha: hygiene.commit_packages(g, p.new_sha, poms) for p in stack.picks if p.new_sha})

    return build


@pytest.mark.parametrize("always", [False, True])
def test_new_id_with_the_pick_loop_holds_the_pick_that_introduced_the_package_and_a_dropped_lane_holds_every_pick(git_repo, always):
    line = Line(git_repo, {"requirements.txt": "six==1.0\nrequests==2.0\n"})
    a = line.dev("bump six", {"requirements.txt": "six==1.2\nrequests==2.0\n"})
    b = line.dev("bump requests", {"requirements.txt": "six==1.2\nrequests==2.5\n"})
    carried = lambda built: {"CVE-X": {("ghost", "9") if always else ("requests", "2.5")}} if any(always or ("requests", "2.5") in p for p in built.packages.values()) else {}  # noqa: E731
    built, info = hygiene.new_ids(lane(line, FakeRegistry(NOW)), carried, set())
    codes = [(p.sha, p.code, p.detail) for p in built.stack.picks]
    if always:  # no commit to blame: the whole lane is dropped, Base is the tree
        assert info.dropped and codes == [(a, "hold: new-id", ("CVE-X",)), (b, "hold: new-id", ("CVE-X",))]
        assert Git(line.repo.path, protected=())("rev-parse", "HEAD") == built.stack.base
    else:
        assert (info.rounds, info.dropped, info.held) == (1, False, {b: ("CVE-X",)})
        assert [c[:2] for c in codes] == [(a, "picked: full"), (b, "hold: new-id")]


def test_a_lock_entry_from_another_host_is_not_judged_for_its_age_and_a_default_registry_entry_without_a_release_time_is_held(git_repo):
    line = Line(git_repo, {"package.json": manifest(), LOCK: npm_lock()})
    other = line.dev("bump lodash", {"package.json": manifest("1.2.0"), LOCK: npm_lock("1.2.0", host="download.pytorch.org")})
    nothing = line.dev("bump again", {"package.json": manifest("1.3.0"), LOCK: npm_lock("1.3.0")})
    fake = FakeRegistry(NOW)  # knows no release time
    stack = line.run(list(ANY), fake, age=hygiene.Age(fake, 3, NOW), allowed=("registry.npmjs.org", "download.pytorch.org"))
    first, second = stack.picks
    assert (first.sha, first.code) == (other, "picked: full")
    assert (second.sha, second.code, second.until, second.detail) == (nothing, "hold: min-age", "", ("lodash@1.3.0?",))
