"""Checks 1, 2, 7, 8 and 9 of ``verify`` and its data layer: a real artifact of the ``Sim`` (a pick, a bump and an image commit) is verified
as is, then rebuilt with one thing mutated; each mutation is refused with its rule slug. ``PublishGit``: its config and environment."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from conftest import IDENTITY
from sim import Sim
from worlds import vuln

from sca.backport import bumps, bundle, candidates, files, gitrepo, picks, publish, verify
from sca.backport.policy import Policy
from sca.backport.publish import PublishGit
from sca.backport.verify import InfraError, Refusal

WRAPPER = "gradle/wrapper/gradle-wrapper.properties"
GRADLE = "distributionUrl=https\\://services.gradle.org/distributions/gradle-{v}-bin.zip\ndistributionSha256Sum={sha}\n"
MALLORY = "Mallory <mallory@example.com>"


class World:
    """The artifact of one run (stack: the pick of the dev commit, the bump of ``other``, the image commit) and a work repo to rebuild it."""

    def __init__(self, tmp: Path) -> None:
        self.tmp, self.n = tmp, 0
        (tmp / "sim").mkdir()
        self.sim = sim = Sim(tmp / "sim", image_lane=True)
        sim.set_findings([sim.os_vuln(), vuln("CVE-1", fixed="4.17.21"), vuln("CVE-2", pkg="other", fixed="1.1.0")])
        sim.origin.git("checkout", "-q", "release-1.2")  # Base carries a wrapper, so that a wrapper change has a before
        sim.origin.commit("wrapper", {WRAPPER: GRADLE.format(v="7.0", sha="a" * 64)})
        sim.origin.git("checkout", "-q", "development")
        self.dev = sim.dev("4.17.21")
        self.doc = sim.run()
        self.base, self.path = self.doc["base"]["sha"], sim.out / "stack.bundle"
        self.work = tmp / "work"
        subprocess.run(["git", "clone", "-q", "--no-checkout", str(sim.origin.path), str(self.work)], check=True, capture_output=True)
        self.git("fetch", "-q", str(self.path), f"refs/heads/{picks.BRANCH}:refs/heads/orig")
        self.commits = verify.read(PublishGit(self.work), self.base, self.git("rev-parse", "orig"))

    def git(self, *args: str, input: bytes | None = None, env: dict | None = None) -> str:
        # core.protectNTFS off: a path NTFS cannot hold is still valid in a git tree
        done = subprocess.run(["git", "-c", "core.protectNTFS=false", *args], cwd=self.work, input=input, capture_output=True, check=True, env={**os.environ, **IDENTITY, **(env or {})})
        return done.stdout.decode().strip()

    def blob(self, content: str | bytes) -> str:
        return self.git("hash-object", "-w", "--stdin", input=content if isinstance(content, bytes) else content.encode())

    def stack(self) -> list[dict]:
        """The original stack as editable commits: message, author and the changed paths (``(mode, blob)`` or None for a deletion)."""
        return [{"message": c.message, "author": c.author, "changes": {e.path: (e.mode, e.new) if e.new else None for e in c.entries}}
                for c in self.commits]

    def build(self, commits: list[dict], merge: bool = False, encoding: str | None = None) -> Path:
        """The commits rebuilt on Base (each tree: the previous one plus the commit's changes) in a bundle of the work branch."""
        self.n += 1
        env = {"GIT_INDEX_FILE": str(self.tmp / f"index{self.n}")}
        self.git("read-tree", self.base, env=env)
        parent = self.base
        for c in commits:
            info = b"".join((f"{v[0]} {v[1]}\t".encode() if v else b"0 " + b"0" * 40 + b"\t") + p.encode("utf-8", "surrogateescape") + b"\0"
                            for p, v in c["changes"].items())
            self.git("update-index", "-z", "--index-info", input=info, env=env)
            parents = "".join(f"parent {p}\n" for p in [parent, *([self.base] if merge and c is commits[-1] else [])])
            head = (f"tree {self.git('write-tree', env=env)}\n{parents}author {c['author']} 1700000000 +0000\n"
                    f"committer Dev <dev@example.com> 1700000000 +0000\n{f'encoding {encoding}' + chr(10) if encoding else ''}\n")
            parent = self.git("hash-object", "-t", "commit", "-w", "--stdin", input=(head + c["message"]).encode("utf-8", "surrogateescape"))
        return self.bundle(parent)

    def bundle(self, tip: str) -> Path:
        self.git("update-ref", f"refs/heads/{picks.BRANCH}", tip)
        path = self.tmp / f"stack{self.n}.bundle"
        self.git("bundle", "create", str(path), picks.BRANCH, f"^{self.base}")
        return path

    def verified(self, path: Path, doc: dict | None = None) -> verify.Verified:
        self.n += 1
        g = PublishGit.clone(str(self.sim.origin.path), self.tmp / f"scratch{self.n}")
        tip = bundle.unpack(g, path, self.base)
        return verify.verify(g, doc or self.doc, verify.read(g, self.base, tip), dev_sha=self.dev, policy=Policy())

    def refused(self, path: Path, doc: dict | None = None) -> str:
        with pytest.raises(Refusal) as error:
            self.verified(path, doc)
        return error.value.rule


@pytest.fixture(scope="module")
def world(tmp_path_factory) -> World:
    return World(tmp_path_factory.mktemp("verify"))


def test_the_artifact_and_its_rebuild_verify(world):
    """The positive control of every row: the job's own bundle, and the same commits rebuilt by the harness, pass."""
    assert [verify.kind(c) for c in world.commits] == ["pick", "bump", "image"] and len(world.doc["stack"]) == 3
    for path in (world.path, world.build(world.stack())):
        done = world.verified(path)
        assert done.base == world.base and [c.message for c in done.commits] == [c.message for c in world.commits]
        assert [c.tree for c in done.commits] == [c.tree for c in world.commits]


def edit(c: dict, old: str, new: str) -> dict:
    assert old in c["message"], (old, c["message"])
    return {**c, "message": c["message"].replace(old, new)}


def add(w: World, c: dict, path: str, content: str | bytes = "x\n", mode: str = "100644") -> dict:
    return {**c, "changes": {**c["changes"], path: (mode, content if mode == "160000" else w.blob(content))}}


def lane_mix(w, s):
    image_id = "Dockerfile@sha256:" + "9" * 64
    return [s[0], edit(s[1], "\nBackport-lane: deps", f"\nBackport-Image: {image_id}\nBackport-lane: deps"), s[2]], \
        {**w.doc, "stack": [*w.doc["stack"][:2], image_id, w.doc["stack"][2]]}


def moved_out(w, s):
    trailer = next(line for line in s[0]["message"].splitlines() if line.startswith("(cherry picked"))
    return [edit(s[0], f"\n{trailer}\n", f"\n{trailer}\n\n"), s[1], s[2]], None


def two_picks(w, s):
    return [edit(s[0], "\nBackport-lane: deps", f"\n(dependency part of commit {w.dev})\nBackport-lane: deps"), s[1], s[2]], None


def wrapper(v: str, sha: str, host: str = "services.gradle.org") -> str:
    return GRADLE.format(v=v, sha=sha).replace("services.gradle.org", host)


ROWS = {
    "stack-ids": {
        "order swapped": lambda w, s: ([s[1], s[0], s[2]], None),
        "an extra commit (a copy)": lambda w, s: ([*s, s[0]], None),
        "an extra commit without trailers": lambda w, s: ([*s, {"message": "chore: x\n", "author": bumps.AUTHOR, "changes": {}}], None),
        "a commit with two lanes": lane_mix,
        "the stack trailer outside the last paragraph": moved_out,
        "two pick trailers in one commit": two_picks,
    },
    "paths": {
        ".github/workflows/x.yml": lambda w, s: ([add(w, s[0], ".github/workflows/x.yml", "on: push\n"), s[1], s[2]], None),
        ".GitHub/ in another case": lambda w, s: ([add(w, s[0], ".GitHub/workflows/package.json"), s[1], s[2]], None),
        "a symlink": lambda w, s: ([add(w, s[0], "link/package.json", "../../etc/passwd", "120000"), s[1], s[2]], None),
        "a submodule": lambda w, s: ([add(w, s[0], "vendor/package.json", w.base, "160000"), s[1], s[2]], None),
        "a control character": lambda w, s: ([add(w, s[0], "a\x01b/package.json"), s[1], s[2]], None),
        "a newline": lambda w, s: ([add(w, s[0], "a\nb/package.json"), s[1], s[2]], None),
        "a right-to-left override": lambda w, s: ([add(w, s[0], "a\u202eb/package.json"), s[1], s[2]], None),
        "a line separator": lambda w, s: ([add(w, s[0], "a\u2028b/package.json"), s[1], s[2]], None),
        "a path that is not UTF-8": lambda w, s: ([add(w, s[0], "\udcff/package.json"), s[1], s[2]], None),
        "a source file": lambda w, s: ([s[0], add(w, s[1], "src/index.js"), s[2]], None),
        "a Dockerfile in a pick": lambda w, s: ([add(w, s[0], "Dockerfile", "FROM evil\n"), s[1], s[2]], None),
        "a dependency file in an image commit": lambda w, s: ([s[0], s[1], add(w, s[2], "package.json", "{}\n")], None),
        "the wrapper on another host": lambda w, s: ([s[0], add(w, s[1], WRAPPER, wrapper("8.0", "b" * 64, "evil.example")), s[2]], None),
        "the wrapper sha256 unchanged": lambda w, s: ([s[0], add(w, s[1], WRAPPER, wrapper("8.0", "a" * 64)), s[2]], None),
        "the wrapper deleted": lambda w, s: ([s[0], {**s[1], "changes": {**s[1]["changes"], WRAPPER: None}}, s[2]], None),
    },
    "identity": {
        "pick author not the dev author": lambda w, s: ([{**s[0], "author": MALLORY}, s[1], s[2]], None),
        "pick authored by the backport": lambda w, s: ([{**s[0], "author": bumps.AUTHOR}, s[1], s[2]], None),
        "Co-authored-by differs": lambda w, s: ([edit(s[0], "Co-authored-by: Dev <dev@example.com>", f"Co-authored-by: {MALLORY}"), s[1], s[2]], None),
        "bump author": lambda w, s: ([s[0], {**s[1], "author": MALLORY}, s[2]], None),
        "image author": lambda w, s: ([s[0], s[1], {**s[2], "author": MALLORY}], None),
    },
    "trailers": {
        "lane line missing": lambda w, s: ([s[0], edit(s[1], "\nBackport-lane: deps", ""), s[2]], None),
        "an extra line in the last paragraph": lambda w, s: ([s[0], s[1], edit(s[2], "Backport-lane: image", "Backport-lane: image\nSigned-off-by: x <x@x>")], None),
        "Backport-Assist: ai in the trailers": lambda w, s: ([s[0], s[1], edit(s[2], "Backport-lane: image", "Backport-lane: image\nBackport-Assist: ai")], None),
        "Backport-Assist: ai in the body": lambda w, s: ([s[0], edit(s[1], "\n\nBackport-Bump", "\n\nBackport-Assist: ai\n\nBackport-Bump"), s[2]], None),
        "the lane of another commit kind": lambda w, s: ([s[0], s[1], edit(s[2], "Backport-lane: image", "Backport-lane: deps")], None),
        "pick trailers out of order": lambda w, s: ([edit(s[0], "Backport-lane: deps\nCo-authored-by: Dev <dev@example.com>",
                                                          "Co-authored-by: Dev <dev@example.com>\nBackport-lane: deps"), s[1], s[2]], None),
        "a line separator instead of a newline": lambda w, s: ([s[0], edit(s[1], "\nBackport-lane: deps", "\u2028Backport-lane: deps"), s[2]], None),
        "a byte that is not UTF-8 in the subject": lambda w, s: ([s[0], edit(s[1], "fix(deps)", "fix(deps)\udcff"), s[2]], None),
    },
}


@pytest.mark.parametrize(("rule", "case"), [(rule, case) for rule, cases in ROWS.items() for case in cases])
def test_a_mutated_artifact_is_refused_with_the_rule_slug(world, rule, case):
    commits, doc = ROWS[rule][case](world, world.stack())
    assert world.refused(world.build(commits), doc) == rule


def test_a_declared_commit_encoding_is_refused(world):
    assert world.refused(world.build(world.stack(), encoding="ISO-8859-1")) == "trailers"


def test_a_forged_stack_trailer_outside_the_last_paragraph_is_ignored(world):
    """A trailer line in the body names nothing (``state.stack_ids`` reads the last paragraph only): the stack ids stay those of the doc."""
    s = world.stack()
    forged = [s[0], edit(s[1], "\n\nBackport-Bump", "\n\nBackport-Bump: evil@1>2\n(cherry picked from commit " + "d" * 40 + ")\n\nBackport-Bump"), s[2]]
    assert [c.sha for c in world.verified(world.build(forged)).commits]


def test_a_merge_in_the_stack_is_refused(world):
    assert world.refused(world.build(world.stack(), merge=True)) == "history"


@pytest.mark.parametrize("case", ["501 commits", "301 files", "a blob over MAX_LOCK_BYTES"])
def test_the_caps_are_refused(world, case):
    s = world.stack()
    if case == "501 commits":  # one fast-import: empty commits on Base
        message = s[1]["message"].encode()
        stream = b"".join(b"commit refs/heads/many\ncommitter X <x@x> 1700000000 +0000\ndata %d\n%s\n" % (len(message), message)
                          + (f"from {world.base}\n".encode() if i == 0 else b"") for i in range(candidates.MAX_COMMITS + 1))
        world.git("fast-import", "--quiet", input=stream)
        world.n += 1
        path = world.bundle(world.git("rev-parse", "many"))
    elif case == "301 files":
        lock = world.blob("{}\n")
        path = world.build([{**s[0], "changes": {**s[0]["changes"], **{f"p{i}/package.json": ("100644", lock) for i in range(candidates.MAX_FILES)}}},
                            s[1], s[2]])
    else:
        path = world.build([s[0], add(world, s[1], "package-lock.json", b"0" * (files.MAX_LOCK_BYTES + 1)), s[2]])
    assert world.refused(path) == "caps"


def test_paths_are_read_with_nul_separators_never_c_quoted(world):
    s = world.stack()
    odd = ['q"x/package.json', "b\\s/package.json", "t\tab/package.json", "\u00e9/package.json", "nl\n/package.json"]
    path = world.build([{**s[0], "changes": {**s[0]["changes"], **{p: ("100644", world.blob(p)) for p in odd}}}, s[1], s[2]])
    g = PublishGit.clone(str(world.sim.origin.path), world.tmp / "nul-separated")
    commits = verify.read(g, world.base, bundle.unpack(g, path, world.base))
    assert set(odd) <= {e.path for e in commits[0].entries}


def test_hostile_repo_config_and_attributes_are_never_read(tmp_path):
    """Base and the dev commit carry ``.gitattributes`` with filter, diff and merge drivers and a committed ``core.*`` config; the scratch clone
    defines those drivers, an fsmonitor and hooks as spies. Unpack, read and verify run none of them."""
    (tmp_path / "sim").mkdir()
    sim = Sim(tmp_path / "sim")
    spy = tmp_path / "spy.sh"
    spy.write_text(f'#!/bin/sh\ntouch "{(tmp_path / "SPY").as_posix()}"\ncat\n', newline="\n")
    spy.chmod(0o755)
    hostile = {".gitattributes": "* filter=spy diff=spy merge=spy\n",
               ".gitconfig": f"[core]\n\tfsmonitor = {spy.as_posix()}\n\thooksPath = {tmp_path.as_posix()}\n"}
    sim.origin.git("checkout", "-q", "release-1.2")
    sim.origin.commit("attributes", hostile)
    sim.origin.git("checkout", "-q", "development")
    sim.origin.commit("bump lodash", {**{k: v + "#\n" for k, v in hostile.items()}, "package.json": '{"dependencies": {"lodash": "4.17.21", "other": "1.0.0"}}\n'})
    sim.sync()
    doc = sim.run()
    assert len(doc["stack"]) == 1, (doc["codes"], doc.get("error"))
    g = PublishGit.clone(str(sim.origin.path), tmp_path / "scratch")
    command = f"sh {spy.as_posix()}"
    for key, value in (("filter.spy.clean", command), ("filter.spy.smudge", command), ("diff.spy.textconv", command), ("diff.spy.command", command),
                       ("merge.spy.driver", command), ("core.fsmonitor", spy.as_posix()), ("core.hooksPath", (tmp_path / "hooks").as_posix())):
        g.raw("config", key, value)
    for hooks in (tmp_path / "hooks", g.path / ".git" / "hooks"):
        hooks.mkdir(exist_ok=True)
        for name in ("reference-transaction", "post-checkout", "post-merge", "pre-auto-gc", "fsmonitor-watchman"):
            (hooks / name).write_text(spy.read_text(), newline="\n")
            (hooks / name).chmod(0o755)
    base = doc["base"]["sha"]
    commits = verify.read(g, base, bundle.unpack(g, sim.out / "stack.bundle", base))
    verify.verify(g, doc, commits, dev_sha=doc["dev"]["sha"], policy=Policy())
    assert not (tmp_path / "SPY").exists()
    gitrepo.Git(g.path).raw("fetch", "-q", str(sim.out / "stack.bundle"), f"refs/heads/{picks.BRANCH}:refs/spied")  # the spies are live
    assert (tmp_path / "SPY").exists()


def test_git_runs_with_its_own_config_and_no_token_in_the_environment(monkeypatch, tmp_path):
    seen = []
    real = subprocess.run
    monkeypatch.setattr(publish.subprocess, "run", lambda args, **kw: seen.append((args, kw["env"])) or real(args, **kw))
    for name in ("GITHUB_TOKEN", "GH_TOKEN", "SCA_APP_TOKEN", "ACTIONS_RUNTIME_TOKEN"):
        monkeypatch.setenv(name, "secret-" + name)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "/evil")
    monkeypatch.setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", "/evil")
    g = PublishGit(tmp_path, token="read-token")
    g.raw("init", "-q")
    g.raw("status", "--porcelain", auth=True)
    (plain, env), (_, authed) = seen
    assert not [k for k in env if "TOKEN" in k.upper() or k in ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_ALTERNATE_OBJECT_DIRECTORIES")]
    assert not any("secret" in v for v in env.values()) and env["GIT_CONFIG_GLOBAL"] == os.devnull and env["GIT_CONFIG_NOSYSTEM"] == "1"
    for setting in ("core.hooksPath=", "core.fsmonitor=false", "transfer.fsckObjects=true", "protocol.allow=never"):
        assert setting in plain
    assert "protocol.file.allow=always" not in plain and not any("read-token" in a for a in plain)
    assert authed["GIT_CONFIG_KEY_0"] == "http.extraheader" and not any("secret" in v for v in authed.values())


def test_no_transport_is_allowed_unless_the_call_names_one(git_repo, tmp_path):
    git_repo.commit("one", {"a": "1"})
    g = PublishGit(tmp_path)
    g.raw("init", "-q")
    assert g.raw("fetch", "-q", str(git_repo.path), "main", check=False).returncode
    assert g.raw("fetch", "-q", str(git_repo.path), "main", allow="file").returncode == 0
    with pytest.raises(InfraError):
        PublishGit.clone(str(tmp_path / "absent"), tmp_path / "clone")
