"""Check 6 of ``verify`` (lock entries) and the producer cases of checks 2 to 4 the ``Sim`` world lacks: an artifact made on a small line by
``picks.run`` and ``bumps.run`` (fake npm), with image commits written as ``image.run`` writes them, verifies as is; each mutation is refused
with its rule slug. The line: a pick that changes ``package.json`` and ``package-lock.json``; a Gradle bump (``java_edit``), a bump with the
targeted lock update only, a bump from an unknown version; image commits of ``Dockerfile`` (an ``x.y.z-suffix`` tag), ``web.Dockerfile`` and
``build/dockerfile``."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from conftest import GitRepo
from fakes import FakeRegistry
from test_bumps import rec
from test_locks_solver import Runner
from test_picks import Line
from test_picks_locks import manifest
from test_verify import Aged, World, add, cite, edit, text
from worlds import NOW

from sca.backport import bumps, bundle, hygiene, image, picks, reconcile, result, verify
from sca.backport.gitrepo import Git
from sca.backport.gradle import Poms
from sca.backport.locks.solver import Locks
from sca.backport.policy import DEFAULT_REGISTRIES, Policy, parse
from sca.backport.publish import PublishGit
from sca.backport.verify import Refusal
from sca.rules import VersionError

LOCK = "package-lock.json"
DIGEST = "sha256:" + "3" * 64
JACKSON = "com.fasterxml.jackson.core:jackson-databind"
DOCKERFILES = {"Dockerfile": ("node:20.11.1-alpine", "node:20.11.3-alpine"), "web.Dockerfile": ("nginx:1.27.0", "nginx:1.27.0"),
               "build/dockerfile": ("python:3.12.1-slim", "python:3.12.4-slim")}


def entry(name: str, version: str, host: str = "registry.npmjs.org", integrity: str | None = None, **extra) -> dict:
    return {"version": version, "resolved": f"https://{host}/{name}/-/{name}-{version}.tgz", "integrity": integrity or f"sha512-{name}{version}", **extra}


def lock(lodash: str = "1.0.0", **more: dict) -> str:
    packages = {"": {"name": "app"}, "node_modules/lodash": entry("lodash", lodash), **{f"node_modules/{n}": e for n, e in more.items()}}
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages}, indent=2) + "\n"


def targeted(name: str, version: str):
    """``npm install <name>@<version> --package-lock-only``: the lock entry of the package only."""
    def effect(cwd: Path) -> None:
        data = json.loads((cwd / LOCK).read_text("utf-8"))
        data["packages"][f"node_modules/{name}"] = entry(name, version)
        (cwd / LOCK).write_text(json.dumps(data, indent=2) + "\n", "utf-8")
    return effect


class Made(World):
    """The artifact of the producers on a ``Line`` (Base ``release``, Dev ``main``), in the shape of the ``Sim`` world of ``test_verify``."""

    def __init__(self, tmp: Path, lane: str = "deps") -> None:
        self.tmp, self.n = tmp, 0
        (tmp / "origin").mkdir()
        repo = self.repo = GitRepo(tmp / "origin")
        gradle = {"gradle.properties": "jackson=2.15.0\n", "build.gradle": f'dependencies {{\n    implementation "{JACKSON}:${{jackson}}"\n}}\n'}
        Line(repo, {"package.json": manifest(ms=">=0"), LOCK: lock(), **gradle, **{p: f"FROM {old}\n" for p, (old, _) in DOCKERFILES.items()}})
        self.base = repo.git("rev-parse", "release")
        self.dev = repo.commit("bump lodash", {"package.json": manifest("1.1.0", ms=">=0"), LOCK: lock("1.1.0")})
        if lane == "image":  # the image lane of the run: one commit per Dockerfile on Base, as ``image.run`` writes them (the reference pinned)
            repo.git("checkout", "-q", "-B", picks.BRANCH, self.base)
            for path, (old, new) in DOCKERFILES.items():
                target = repo.path / path
                target.write_bytes(target.read_bytes().replace(old.encode(), f"{new}@{DIGEST}".encode()))
                repo.git("add", "--", path)
                repo.git("commit", "-q", "--author", image.AUTHOR, "-m", f"fix(image): refresh the base image of {path}\n\nBackport-Image: {path}@{DIGEST}\nBackport-lane: image")
            stack, made = None, None
        else:
            g = Git(repo.path, protected=())
            runner = Runner({"npm": "10.9.2"}, {"npm install lodash@": targeted("lodash", "1.2.0"), "npm install ms@": targeted("ms", "2.1.3")})
            locks, poms = Locks(runner, env={}), Poms(FakeRegistry(NOW))
            records = [rec("CVE-0", fixed="1.1.0", installed=("1.0.0",)), rec("CVE-1", fixed="1.2.0", installed=("1.1.0",)), rec("CVE-2", "ms", "2.1.3", ("2.0.0",)), rec("CVE-3", JACKSON, "2.15.4", ("2.15.0",))]
            stack = picks.run(g, "release", "main", poms, records, locks=locks, allowed=DEFAULT_REGISTRIES)
            made = bumps.run(g, stack, records, poms, locks, None, DEFAULT_REGISTRIES)
        self.path = tmp / "stack.bundle"
        repo.git("bundle", "create", str(self.path), picks.BRANCH, f"^{self.base}")
        self.work = tmp / "work"
        subprocess.run(["git", "clone", "-q", "--no-checkout", str(repo.path), str(self.work)], check=True, capture_output=True)
        self.git("fetch", "-q", str(self.path), f"refs/heads/{picks.BRANCH}:refs/heads/orig")
        self.commits = verify.read(PublishGit(self.work, protected=()), self.base, self.git("rev-parse", "orig"))
        self.doc = {"lane": lane, "stack": reconcile.stack_of(c.message for c in self.commits), "lockfiles": result.lockfiles(stack, made) if made else [],
                    "lanes": {"deps": {"bumps": [{"package": b.pkg, "from": b.old, "to": b.new, "closes": b.ids, "commit": b.new_sha} for b in made.bumps]}} if made else {"image": {}}}
        self.origin, self.registry = repo.path, Aged()

    def scratch(self) -> PublishGit:
        self.n += 1
        return PublishGit.clone(str(self.repo.path), self.tmp / f"scratch{self.n}", protected=())


@pytest.fixture(scope="module")
def made(tmp_path_factory) -> Made:
    return Made(tmp_path_factory.mktemp("made"))


@pytest.fixture(scope="module")
def imaged(tmp_path_factory) -> Made:
    return Made(tmp_path_factory.mktemp("imaged"), "image")


def at(s: list[dict], needle: str) -> int:
    (i,) = [n for n, c in enumerate(s) if needle in c["message"]]
    return i


def put(w: Made, s: list[dict], needle: str, path: str, content: str) -> list[dict]:
    """The stack with ``path`` of the commit whose message holds ``needle`` set to ``content``."""
    i = at(s, needle)
    return [add(w, c, path, content) if n == i else c for n, c in enumerate(s)]


def picked(w: Made, s: list[dict], content: str) -> list[dict]:
    return put(w, s, "cherry picked", LOCK, content)


def test_the_producers_artifact_and_its_rebuild_verify(made):
    """The positive control: a pick with its lockfile, the Gradle bump (``java_edit``: the property only), the lodash bump (the targeted lock
    update only), the bump from an unknown version (``>=0`` and no lock entry), three image commits; the job's bundle and its rebuild pass."""
    kinds = [(verify.kind(c), sorted(e.path for e in c.entries)) for c in made.commits]
    assert kinds == [("pick", [LOCK, "package.json"]), ("bump", ["gradle.properties"]), ("bump", [LOCK]), ("bump", [LOCK])]
    assert made.doc["stack"][1:4] == [f"{JACKSON}@2.15.0>2.15.4", "lodash@1.1.0>1.2.0", "ms@unknown>2.1.3"]
    assert [(x["path"], x["entries_without_integrity"]) for x in made.doc["lockfiles"]] == [(LOCK, 0)]
    for path in (made.path, made.build(made.stack())):
        assert [c.tree for c in made.verified(path).commits] == [c.tree for c in made.commits]


EVIL = "evil.example"
ROWS = {
    "lock-entries": {
        "an entry from a host outside allowed_registries": lambda w, s: (picked(w, s, lock("1.1.0", evil=entry("evil", "1.0.0", EVIL))), None),
        "the package moved to another host, same key": lambda w, s: (picked(w, s, lock("1.1.0").replace("registry.npmjs.org", EVIL)), None),
        "a git source": lambda w, s: (picked(w, s, lock("1.1.0", evil={"version": "1.0.0", "resolved": "git+https://github.com/x/evil.git#ab", "integrity": "x"})), None),
        "a file source": lambda w, s: (picked(w, s, lock("1.1.0", evil={"version": "1.0.0", "resolved": "file:../evil", "integrity": "x"})), None),
        "a URL with userinfo": lambda w, s: (picked(w, s, lock("1.1.0", evil=entry("evil", "1.0.0", f"registry.npmjs.org@{EVIL}"))), None),
        "an entry from another host in a bump's lockfile": lambda w, s: (put(w, s, "Backport-Bump: lodash", LOCK, lock("1.2.0", evil=entry("evil", "1.0.0", EVIL))), None),
        "an unparsable lockfile": lambda w, s: (picked(w, s, "{not json"), None),
        "an npm lockfile of version 2": lambda w, s: (picked(w, s, lock("1.1.0").replace('"lockfileVersion": 3', '"lockfileVersion": 2')), None),
        "wrong entries_without_integrity": lambda w, s: (s, {**w.doc, "lockfiles": [{**w.doc["lockfiles"][0], "entries_without_integrity": 1}]}),
        "a changed lockfile the document does not list": lambda w, s: (s, {**w.doc, "lockfiles": []}),
        "a lockfile the document lists and the stack does not change": lambda w, s: (s, {**w.doc, "lockfiles": [*w.doc["lockfiles"], {**w.doc["lockfiles"][0], "path": "web/" + LOCK}]}),
    },
    "pick": {
        "a lockfile deleted that the dev commit changes": lambda w, s: ([{**s[0], "changes": {**s[0]["changes"], LOCK: None}}, *s[1:]], None),
    },
    "bump": {
        "from unknown while a version resolves": lambda w, s: (lambda i: ([edit(c, "lodash@1.1.0>", "lodash@unknown>") if n == i else c for n, c in enumerate(s)],
                                                                          {**w.doc, "stack": [x.replace("lodash@1.1.0>", "lodash@unknown>") for x in w.doc["stack"]]}))(at(s, "Backport-Bump: lodash")),
        "from unknown with a manifest rewrite": lambda w, s: (put(w, s, "Backport-Bump: ms", "package.json", text(w, s[0], "package.json").replace('">=0"', '">=2.1.3"')), None),
        "another Gradle property changed": lambda w, s: (put(w, s, "Backport-Bump: com", "gradle.properties", "jackson=2.15.4\nevil=1\n"), None),
        "the Gradle property beyond the target": lambda w, s: (put(w, s, "Backport-Bump: com", "gradle.properties", "jackson=2.15.5\n"), None),
    },
}


@pytest.mark.parametrize(("rule", "case"), [(rule, case) for rule, cases in ROWS.items() for case in cases])
def test_a_mutated_artifact_is_refused_with_the_rule_slug(made, rule, case):
    commits, doc = ROWS[rule][case](made, made.stack())
    assert made.refused(made.build(commits), doc) == rule


IMAGE_ROWS = {
    "image": {
        "an x.y.z tag beyond its minor": lambda w, s: (put(w, s, "Backport-Image: Dockerfile@", "Dockerfile", f"FROM node:20.12.0-alpine@{DIGEST}\n"), None),
        "an x.y.z tag down": lambda w, s: (put(w, s, "Backport-Image: Dockerfile@", "Dockerfile", f"FROM node:20.11.0-alpine@{DIGEST}\n"), None),
        "an x.y.z tag without its suffix": lambda w, s: (put(w, s, "Backport-Image: Dockerfile@", "Dockerfile", f"FROM node:20.11.3@{DIGEST}\n"), None),
    },
}


@pytest.mark.parametrize(("rule", "case"), [(rule, case) for rule, cases in IMAGE_ROWS.items() for case in cases])
def test_a_mutated_image_artifact_is_refused_with_the_rule_slug(imaged, rule, case):
    commits, doc = IMAGE_ROWS[rule][case](imaged, imaged.stack())
    assert imaged.refused(imaged.build(commits), doc) == rule


def test_the_image_artifact_and_its_rebuild_verify(imaged):
    assert [(verify.kind(c), sorted(e.path for e in c.entries)) for c in imaged.commits] == [("image", [p]) for p in DOCKERFILES]
    for path in (imaged.path, imaged.build(imaged.stack())):
        assert [c.tree for c in imaged.verified(path).commits] == [c.tree for c in imaged.commits]


CONTROLS = {  # the lockfile content is not re-derived: entries the solver may add pass when Base or Dev has them or their host is allowed
    "an extra transitive entry from the default host": lock("1.1.0", dep={"version": "1.0.0", "integrity": "sha512-d"}),
    "an extra transitive entry from registry.npmjs.org": lock("1.1.0", dep=entry("dep", "1.0.0")),
}


@pytest.mark.parametrize("case", CONTROLS)
def test_lockfile_entries_the_host_rule_admits_pass(made, case):
    assert made.verified(made.build(picked(made, made.stack(), CONTROLS[case]))).commits


def linked(resolved: str) -> str:
    return lock("1.1.0", app={"link": True, "resolved": resolved})


def link_dev(made: Made, resolved: str) -> str:
    """A dev commit (another history of Dev, the pick's dev commit its parent) whose lockfile holds the link."""
    made.repo.git("checkout", "-q", "-b", f"link-{abs(hash(resolved))}", made.dev)
    sha = made.repo.commit("link", {LOCK: linked(resolved)})
    made.repo.git("checkout", "-q", picks.BRANCH)
    return sha


@pytest.mark.parametrize(("pick", "dev", "ok"), [
    ("packages/app", "packages/app", True),  # the same link at Dev, inside the root
    ("packages/app", None, False),  # a link neither Base nor Dev has
    ("packages/app", "packages/other", False),  # another target than Dev's link
    ("../outside", "../outside", False),  # the same link at Dev, outside the root
    ("/etc", "/etc", False),
    ("a/../../x", "a/../../x", False),
])
def test_an_npm_link_passes_only_as_the_same_link_of_base_or_dev_inside_the_root(made, pick, dev, ok):
    path, sha = made.build(picked(made, made.stack(), linked(pick))), made.dev if dev is None else link_dev(made, dev)
    if ok:
        assert made.verified(path, dev=sha).commits
    else:
        assert made.refused(path, dev=sha) == "lock-entries"


def test_an_entry_from_a_host_the_policy_allows_passes_and_without_it_is_refused(made):
    path = made.build(picked(made, made.stack(), lock("1.1.0", dep=entry("dep", "1.0.0", "npm.internal.example"))))
    allowed = parse('enabled = true\nallowed_registries = ["npm.internal.example"]\n')
    assert made.verified(path, policy=allowed).commits
    assert made.refused(path) == "lock-entries"


def test_a_lockfile_the_backport_does_not_parse_is_refused_even_where_the_dev_commit_brings_it(made):
    """A dev commit (on another history of Dev) adds ``web/package.json`` and ``web/yarn.lock``: its full pick passes checks 1 to 5 and is
    refused by check 6 (``yarn.lock`` is not one of the parsed lockfiles)."""
    repo = made.repo
    repo.git("checkout", "-q", "-b", "with-yarn", made.dev)
    dev = repo.commit("web app", {"web/package.json": manifest(), "web/yarn.lock": "lodash@^1.0.0:\n  version \"1.0.0\"\n"})
    added = {p: ("100644", made.blob((repo.path / p).read_bytes())) for p in ("web/package.json", "web/yarn.lock")}
    repo.git("checkout", "-q", picks.BRANCH)
    s = made.stack()
    pick = {**s[0], "changes": added}
    commits, doc = cite(made, [pick, *s[1:]], dev)
    with pytest.raises(Refusal) as error:
        made.verified(made.build(commits[:1]), {**doc, "stack": doc["stack"][:1], "lockfiles": []}, dev=dev)
    assert (error.value.rule, "yarn.lock" in error.value.detail) == ("lock-entries", True)


def test_a_part_pick_keeps_the_dependency_files_of_the_live_ecosystems_only(git_repo, tmp_path):
    """npm is not supported on a line with a ``yarn.lock`` at Base: the producer picks the dev commit that changes ``package.json`` and
    ``requirements.txt`` as a part pick of ``requirements.txt``; verify takes the same selection (``files.unsupported_lines``)."""
    line = Line(git_repo, {"package.json": manifest(), "yarn.lock": "x\n", "requirements.txt": "six==1.0\n"})
    dev = line.dev("bump", {"package.json": manifest("1.1.0"), "requirements.txt": "six==1.2\n"})
    g = Git(git_repo.path, protected=())
    stack = picks.run(g, "release", "main", Poms(FakeRegistry(NOW)), [rec("CVE-9", "six", "1.2", ("1.0",))])
    assert [(p.code, p.sha) for p in stack.picks] == [("picked: part", dev)]
    base = git_repo.git("rev-parse", "release")
    git_repo.git("bundle", "create", str(tmp_path / "s.bundle"), picks.BRANCH, f"^{base}")
    scratch = PublishGit.clone(str(git_repo.path), tmp_path / "scratch", protected=())
    tip = bundle.unpack(scratch, tmp_path / "s.bundle", base, dev_sha=dev)
    commits = verify.read(scratch, base, tip)
    assert [e.path for e in commits[0].entries] == ["requirements.txt"]
    assert verify.verify(scratch, {"lane": "deps", "stack": [f"{dev}:part"], "lockfiles": []}, commits, dev_sha=dev, policy=Policy(), protected=(".github/",),
                         age=hygiene.Age(Aged(), 3, NOW)).commits


def test_a_hostile_lockfile_version_raises_version_error(made):
    """Two lodash entries in the pick's lockfile, one with a version ``compare`` cannot read: ``bumps.resolved`` raises ``VersionError`` in
    check 4 (``publish`` turns it into ``failed``, its catch-all: test_publish)."""
    s = picked(made, made.stack(), lock("1.1.0", **{"a/node_modules/lodash": entry("lodash", "!!")}))
    with pytest.raises(VersionError):
        made.verified(made.build(s))
