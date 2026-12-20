"""Generative tests (M5b): seeded random histories of a repo (dependency commits of several kinds, source files, ``.github/``, lock-only commits,
reverts, merges, hotfixes on the release line, held versions, majors) driven through the same simulated world as the scenarios. Every seed is
a regular test; ``SCA_GEN_SEEDS=n`` runs the seeds ``0..n-1``. A failing seed prints its seed and the recipe of its history, to be pinned as a
regular test with ``pin(...)``."""

import contextlib
import json
import os
import random
import re
import subprocess
from datetime import timedelta

import pytest
from sim import ID, NOW, Sim, package
from worlds import vuln

from sca.backport import files, gitrepo
from sca.backport.gitrepo import Git, patch_id

SEEDS = range(int(os.environ.get("SCA_GEN_SEEDS", "20")))
LODASH = ["4.17.16", "4.17.19", "4.17.21", "5.0.0"]
OTHER = ["1.0.0", "1.1.0", "1.2.0"]
TRAILER = re.compile(r"^\((cherry picked from|dependency part of) commit ([0-9a-f]{40})\)$", re.M)
LANE = re.compile(r"^Backport-lane: (deps|image)$", re.M)
KINDS = ("lodash", "lodash", "other", "src", "mixed", "github", "mixed-github", "lock", "dockerfile", "revert", "merge", "hotfix")


@pytest.fixture(autouse=True)
def frozen_commit_dates(monkeypatch):
    """The sha of a commit the backport makes depends on its dates: pinned, the same inputs give the same shas (and the same ``backport.json``)."""
    when = NOW.isoformat()
    monkeypatch.setitem(gitrepo.ENV, "GIT_COMMITTER_DATE", when)
    monkeypatch.setitem(gitrepo.ENV, "GIT_AUTHOR_DATE", when)


def lock(version: str, name: str = "app") -> str:
    entry = {"version": version, "resolved": f"https://registry.npmjs.org/lodash/-/lodash-{version}.tgz", "integrity": "sha512-x"}
    return json.dumps({"name": name, "lockfileVersion": 3, "packages": {"": {"name": name}, "node_modules/lodash": entry}}, indent=2) + "\n"


class World:
    """One random world: a ``Sim`` plus the recipe of what was done to it (a list of the actions, printed when a property fails)."""

    def __init__(self, tmp_path, seed: int) -> None:
        self.rng, self.recipe, self.counter = random.Random(seed), [f"seed {seed}"], 0
        self.seen = {"stack": False, "image": False}  # what the seed exercised: a stack commit, an image commit
        rng = self.rng
        image_lane = rng.random() < 0.4
        vulns = [vuln(ID, fixed="4.17.21"), vuln("CVE-2", pkg="lodash", fixed="5.0.0"), vuln("CVE-3", pkg="other", fixed="1.2.0"), vuln("CVE-4", fixed=""),
                 vuln("CVE-5", accepted={"reason": "x"})][: rng.randint(1, 5)]
        self.sim = Sim(tmp_path, image_lane=image_lane, vulns=vulns, pinned=rng.random() < 0.3)
        if image_lane:
            self.sim.set_findings([self.sim.os_vuln(), *vulns])
        self.lodash, self.other = "4.17.15", "1.0.0"
        self.ids = {v["id"] for v in vulns} | ({"CVE-OS"} if image_lane else set())
        for version in LODASH:  # the registry: some versions are fresh (held by the minimum age), the rest old
            self.sim.registry.available["npm", "lodash"] = ["4.17.15", *LODASH]
            self.sim.registry.released["npm", "lodash", version] = NOW - timedelta(days=rng.choice([1, 30, 30]))
        for version in OTHER:
            self.sim.registry.available["npm", "other"] = ["1.0.0", *OTHER]
            self.sim.registry.released["npm", "other", version] = NOW - timedelta(days=rng.choice([1, 30, 30]))
        self.sim.set_findings(vulns, age=timedelta(hours=1)) if not image_lane else None
        self.touching: list[str] = []  # dev commits that changed package.json (the reverts pick among them)
        self.history(rng.randint(2, 6))

    def history(self, count: int) -> None:
        for _ in range(count):
            self.act(self.rng.choice(KINDS))
        self.sim.sync()

    def unique(self, prefix: str) -> dict[str, str]:
        self.counter += 1
        return {f"src/{prefix}{self.counter}.txt": f"{prefix} {self.counter}\n"}

    def act(self, kind: str) -> None:
        o, rng = self.sim.origin, self.rng
        o.git("checkout", "-q", "development")
        if kind == "lodash":
            self.lodash = rng.choice([v for v in LODASH if v != self.lodash])
            self.touching.append(o.commit(f"lodash {self.lodash}", package(self.lodash, self.other)))
        elif kind == "other":
            self.other = rng.choice([v for v in OTHER if v != self.other])
            self.touching.append(o.commit(f"other {self.other}", package(self.lodash, self.other)))
        elif kind == "src":
            o.commit("source", self.unique("s"))
        elif kind == "mixed":
            self.lodash = rng.choice(LODASH)
            self.touching.append(o.commit(f"mixed {self.lodash}", {**package(self.lodash, self.other), **self.unique("m")}))
        elif kind == "github":
            o.commit("workflow", {".github/workflows/ci.yml": f"name: ci{self.bump()}\n"})
        elif kind == "mixed-github":
            self.lodash = rng.choice(LODASH)
            self.touching.append(o.commit(f"gh {self.lodash}", {**package(self.lodash, self.other), ".github/dependabot.yml": f"v: {self.bump()}\n"}))
        elif kind == "lock":
            self.touching.append(o.commit("lock only", {"package-lock.json": lock(rng.choice(LODASH), f"app{self.bump()}")}))
        elif kind == "dockerfile":
            o.commit("dockerfile", {"Dockerfile": f"FROM alpine:3.21\nRUN echo {self.bump()}\n"})
        elif kind == "revert":
            if not self.touching:
                return self.recipe.append("revert: nothing to revert")
            target = rng.choice(self.touching)
            try:
                o.git("revert", "--no-edit", target)
            except subprocess.CalledProcessError:
                with contextlib.suppress(subprocess.CalledProcessError):  # nothing to abort when the revert never started (a merge commit needs ``-m``)
                    o.git("revert", "--abort")
                return self.recipe.append(f"revert {target[:7]}: conflict, skipped")
            self.touching.append(o.git("rev-parse", "HEAD"))
            kind += f" {target[:7]}"
        elif kind == "merge":
            o.git("checkout", "-q", "-b", "side", "development")
            self.lodash = rng.choice([v for v in LODASH if v != self.lodash])
            o.commit(f"side {self.lodash}", package(self.lodash, self.other))
            o.git("checkout", "-q", "development")
            o.commit("main source", self.unique("t"))
            o.git("merge", "-q", "--no-ff", "-m", "merge side", "side")
            o.git("branch", "-q", "-D", "side")
            self.touching.append(o.git("rev-parse", "HEAD^2"))
        elif kind == "hotfix":
            o.git("checkout", "-q", "release-1.2")
            o.commit("hotfix", self.unique("h"))
            o.git("checkout", "-q", "development")
        self.recipe.append(kind)

    def bump(self) -> int:
        self.counter += 1
        return self.counter


def shuffled(value, rng: random.Random):
    """The same JSON value with the keys of every object in another order."""
    if isinstance(value, dict):
        items = list(value.items())
        rng.shuffle(items)
        return {k: shuffled(v, rng) for k, v in items}
    return [shuffled(v, rng) for v in value] if isinstance(value, list) else value


def stack_commits(w: World, doc: dict) -> list[str]:
    """The stack commits of a run (fetched from its bundle into a scratch ref), oldest first."""
    bundle = w.sim.root / doc["lane"] / "stack.bundle"
    if not doc["stack"]:
        assert not bundle.exists()
        return []
    o = w.sim.origin
    o.git("fetch", "-q", "-f", str(bundle), "refs/heads/sca-backport-work:refs/chk/work")
    return o.git("rev-list", "--reverse", f"{doc['base']['sha']}..refs/chk/work").split()


def properties(w: World, docs: dict[str, dict]) -> None:
    deps, image = docs["deps"], docs["image"]
    for doc in docs.values():
        assert "failed" not in doc["codes"], doc.get("error")
    # every in-scope id has exactly one reason: closed by the deps lane, expected by the image lane, or one leftover of its lane
    closed, expected = {c["id"] for c in deps["lanes"]["deps"]["closed"]}, {e["id"] for e in image["lanes"]["image"]["expected"]}
    left = [x["id"] for doc in docs.values() for x in doc["leftovers"]]
    assert len(left) == len(set(left)) and not closed & expected and not closed & set(left) and not expected & set(left), (closed, expected, left)
    if all(doc["branch"]["action"] in ("created", "updated", "rebuilt") for doc in docs.values()):  # both lanes ran and wrote a result: every id is accounted
        assert closed | expected | set(left) == w.ids, (closed, expected, left, w.ids)
    for doc in docs.values():
        lane_properties(w, doc)
    w.seen["image"] |= bool(image["lanes"]["image"]["commits"])


def lane_properties(w: World, doc: dict) -> None:
    o = w.sim.origin
    g = Git(o.path, protected=())
    commits = stack_commits(w, doc)
    w.seen["stack"] |= bool(commits)
    held = {p["sha"] for p in doc["lanes"]["deps"]["picks"] if p["status"] == "held"} if doc["lane"] == "deps" else set()
    named, subjects = set(), set()
    for sha in commits:
        message = o.git("show", "-s", "--format=%B", sha)
        names = o.git("diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", sha).split()
        assert not any(n.startswith(".github/") for n in names), (sha, names)
        assert LANE.search(message) and (TRAILER.search(message) or re.search(r"^Backport-(Bump|Image): ", message, re.M)), message
        picked = TRAILER.search(message)
        if picked:
            origin = picked[2]
            named.add(origin)
            if picked[1].startswith("cherry"):  # a whole pick is the dev commit's own patch
                assert patch_id(g, f"{sha}^", sha) == patch_id(g, f"{origin}^1", origin), (sha, origin)
            else:  # the dependency part: dependency files of that commit only
                assert set(names) <= set(o.git("diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", f"{origin}^1", origin).split()), (sha, origin)
                assert all(files.is_dep(n, ()) for n in names), names
        elif "Backport-Bump: " in message:
            assert all(files.is_dep(n, ()) for n in names), names  # a bump stays in its manifest and lockfile
        else:
            assert all(posix_name(n) == "Dockerfile" or posix_name(n).startswith("Dockerfile") for n in names), names
            for line in o.git("diff-tree", "-p", "-U0", "--no-commit-id", "--no-renames", sha).splitlines():
                if line[:1] in "+-" and not line.startswith(("+++", "---")):
                    assert line[1:].lstrip().upper().startswith("FROM "), (sha, line)  # Dockerfile diffs touch FROM lines only
    assert not held & named, held & named  # a held pick is not in the stack


def posix_name(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def run_world(w: World) -> None:
    sim = w.sim
    doc = sim.run()
    properties(w, sim.docs)
    first = {lane: (sim.root / lane / "backport.json").read_bytes() for lane in sim.docs}
    docs = dict(sim.docs)
    report = json.loads(sim.fake.run_artifacts[7][0]["files"]["report.json"])
    sim.fake.run_artifacts[7][0]["files"]["report.json"] = json.dumps(shuffled(report, w.rng))
    sim.run()  # the same inputs with the keys of the report in another order: the same hashes and the same bytes
    for lane, again in sim.docs.items():
        assert again["need"]["hash"] == docs[lane]["need"]["hash"]
        assert (sim.root / lane / "backport.json").read_bytes() == first[lane]
    sim.fake.run_artifacts[7][0]["files"]["report.json"] = json.dumps(report)
    if any(d["pr"]["action"] in ("created", "updated") for d in docs.values()):  # a second round on top of the published branches
        out = sim.publish_real(doc)
        for lane, one in sim.published.items():
            assert one["refusal"] is one["error"] is None and not {"failed", "line: verify-failed", "line: write-conflict"} & set(one["codes"]), (lane, one)
        w.history(w.rng.randint(1, 3))
        w.recipe.append("round 2")
        sim.run()
        properties(w, sim.docs)


def pin(seed: int, tmp_path) -> None:
    run_world(World(tmp_path, seed))


SEEN: dict[int, dict[str, bool]] = {}


@pytest.mark.parametrize("seed", SEEDS)
def test_random_history(tmp_path, seed):
    w = World(tmp_path, seed)
    try:
        run_world(w)
        SEEN[seed] = w.seen
    except Exception as error:
        raise AssertionError(f"seed {seed}; recipe {w.recipe}\n{type(error).__name__}: {error}") from error


def test_the_seeds_do_not_pass_vacuously():
    """The properties are about stacks: at least half of the seeds must have produced one, and some must have used the image lane."""
    if len(SEEN) < len(SEEDS):
        pytest.skip("not every seed ran")
    assert sum(v["stack"] for v in SEEN.values()) * 2 >= len(SEEN), SEEN
    assert any(v["image"] for v in SEEN.values()), SEEN
