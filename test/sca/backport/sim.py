"""A simulated world: a local git repo mirrored into a host world (``hostworlds``: ``FakeGitHub`` behind the GitHub adapter, or ``FakeForge``, the port itself)
with the same shas (commits, trees and blobs), a ``FakeRegistry``, a fake Trivy over ``package.json``, and the real ``publish`` against the host (a read client
and a write client), whose commits are mirrored back into the local repo with the same ids. Every write of ``publish`` is recorded at the port (``log``)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path

import jsonschema
from conftest import GitRepo
from fakes import FakeRegistry, git_time
from hostworlds import APP, BRANCHES, LANES, NAMES, READ, WORLDS, Recording, allowed, git_bytes, trusted  # noqa: F401
from worlds import NOW, REPO, vuln

from sca.backport import cli, gitrepo, image, state
from sca.backport.locks.solver import Locks
from sca.backport.publish import PublishGit

SCHEMAS = Path(__file__).resolve().parents[3] / "schema"


def check(name: str, document: dict) -> None:
    schema = json.loads((SCHEMAS / f"{name}.schema.json").read_text())
    errors = [f"{list(e.path)}: {e.message}" for e in jsonschema.Draft202012Validator(schema).iter_errors(document)]
    assert errors == []


D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64
ALPINE = "docker.io/library/alpine"
ID = "CVE-1"
NAME = NAMES["deps"]  # the default lane of the helpers


def package(version: str, other: str = "1.0.0") -> dict:
    return {"package.json": json.dumps({"dependencies": {"lodash": version, "other": other}}) + "\n"}


def locked(version: str, other: str = "1.0.0") -> dict:
    """The npm lockfile of ``package``: closure is by resolved versions (RD16), so the lines of the sim have one; ``.tool-versions`` names npm."""
    entry = lambda name, v, **extra: {f"node_modules/{name}": {"version": v, "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{v}.tgz", "integrity": f"sha512-{name}{v}", **extra}}
    packages = {"": {"name": "app"}, **entry("lodash", version, dependencies={"other": "^1.0.0"}), **entry("other", other)}  # lodash depends on other: a path for the closing candidates
    return {"package-lock.json": json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages}, indent=2) + "\n", ".tool-versions": "npm 10.9.2\n"}


class Generator:
    """The Gradle generator of a line without a Gradle build: never called."""

    def __call__(self, tree):
        raise AssertionError("no Gradle build here")


class Npm:
    """A fake npm for the solver: ``npm install name@version --package-lock-only`` sets that version in the lock and the manifest, the rest passes."""

    def __call__(self, cmd, cwd, env):
        if cmd[1:] == ["--version"]:
            return 0, "10.9.2"
        if cmd[1] == "install" and "@" in cmd[2]:
            name, version = cmd[2].rsplit("@", 1)
            lock = json.loads((cwd / "package-lock.json").read_text("utf-8"))
            lock["packages"].setdefault(f"node_modules/{name}", {})["version"] = version
            (cwd / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n", "utf-8", newline="\n")
            manifest = json.loads((cwd / "package.json").read_text("utf-8"))
            manifest["dependencies"][name] = version
            (cwd / "package.json").write_text(json.dumps(manifest) + "\n", "utf-8", newline="\n")
        return 0, ""




class Sim:
    def __init__(self, tmp_path: Path, image_lane: bool = False, vulns=None, pinned: bool = False, world: str = "github") -> None:
        self.gradle = None  # the Gradle lockfile generator of the run (RD16), None: the line has no Gradle build
        self.tmp, self.runs, self.now, self.scan_ids = tmp_path, 0, NOW, [ID]  # scan_ids: what the fake Trivy finds in lodash below 4.17.21
        self.log: list = []  # every verb of every publish as the port saw it (``hostworlds.Write``)
        self.ci_used = False
        (tmp_path / "origin").mkdir()
        self.origin = GitRepo(tmp_path / "origin")
        dockerfile = f"FROM alpine:3.21@{D2}\n" if pinned else "FROM alpine:3.21\n"
        self.origin.commit("root", {**package("4.17.15"), **locked("4.17.15"), "Dockerfile": dockerfile})
        self.origin.git("branch", "-m", "development")
        self.origin.git("branch", "release-1.2")
        self.world, self.registry, self.image_lane = WORLDS[world](dockerfile), FakeRegistry(NOW), image_lane
        self.protected = self.world.forge().limits().protected_paths
        self.registry.available["npm", "lodash"] = ["4.17.15", "4.17.21", "4.17.22"]
        self.registry.released["npm", "lodash", "4.17.21"] = self.registry.released["npm", "lodash", "4.17.22"] = NOW - timedelta(days=30)
        self.registry.available["npm", "other"] = ["1.0.0", "1.1.0"]
        self.registry.released["npm", "other", "1.1.0"] = NOW - timedelta(days=30)
        self.registry.digests[ALPINE, "3.21"] = D1
        self.registry.tags[ALPINE] = ["3.21"]
        self.set_findings(vulns or [vuln(ID, fixed="4.17.21")])
        self.sync()

    @property
    def fake(self):
        """The ``FakeGitHub`` of the ``github`` world (tests of the GitHub wire only)."""
        return self.world.fake

    # the world ---------------------------------------------------------------------------------
    def set_findings(self, vulns, age=timedelta(hours=1)) -> None:
        pictures = [{"id": "img", "kind": "image", "image": "app", "image_digest": D1}] if self.image_lane else []
        report = {"schema_version": 4, "targets": pictures, "versions": [{"ref": "1.2.3", "kind": "release", "status": "ok", "targets": [t["id"] for t in pictures], "vulns": vulns}]}
        self.world.set_report(report, self.now - age)

    def os_vuln(self, id_="CVE-OS") -> dict:
        return {**vuln(id_, cls="os", pkg="musl", fixed="1.2.5"), "where": ["img"]}

    def dev(self, version: str, message: str = "bump lodash", other: str = "1.0.0") -> str:
        self.origin.git("checkout", "-q", "development")
        sha = self.origin.commit(message, {**package(version, other), **locked(version, other)})
        self.sync()
        return sha

    def hotfix(self) -> str:
        self.origin.git("checkout", "-q", "release-1.2")
        sha = self.origin.commit("hotfix", {"NOTES": "x\n"})
        self.origin.git("checkout", "-q", "development")
        self.sync()
        return sha

    def human(self, lane: str = "deps") -> str:
        self.origin.git("checkout", "-q", f"sca-backport/{lane}/release-1.2")
        sha = self.origin.commit("owner fix", {"NOTES": "owner\n"}, author="Owner")
        self.origin.git("checkout", "-q", "development")
        self.sync()
        return sha

    def sync(self) -> None:
        """Mirror every commit and branch of the local repo into the host with the same shas (the commits above Base are the engine's own)."""
        base = self.origin.git("rev-parse", "release-1.2")
        mine = {c for lane in LANES if self.branch_tip(lane) for c in self.origin.git("rev-list", f"{base}..sca-backport/{lane}/release-1.2").split()}
        self.world.load(self.origin, self.now, mine)

    def git_bytes(self, *args: str, input: bytes | None = None) -> bytes:
        return git_bytes(self.origin, *args, input=input)

    def branch_tip(self, lane: str = "deps") -> str | None:
        """The tip of the lane branch in the local repo."""
        name = BRANCHES[lane]
        tip = self.origin.git("rev-parse", "--verify", "-q", f"refs/heads/{name}") if self.origin.git("branch", "--list", name) else ""
        return tip or None

    def tip(self, lane: str = "deps") -> str | None:
        """The tip of the lane branch on the host."""
        return self.world.tip(BRANCHES[lane])

    def ancestors(self, sha: str) -> list[str]:
        """``sha`` and its first-parent ancestors, newest first (the local repo holds every commit the host has, ``mirror``)."""
        return self.origin.git("rev-list", "--first-parent", sha).split()

    # the CI of the PR head ---------------------------------------------------------------------
    def ci(self, conclusion: str | None, lane: str | None = None) -> None:
        """A required check ``ci`` with this conclusion on the head of the PRs of ``lane`` (None: of both lanes; the other lane is green), the
        conclusion None: green on Base and on every head."""
        self.ci_used = True
        self.world.set_ci(conclusion, lane, self.origin.git("rev-parse", "release-1.2"))

    # a run and the publish boundary ------------------------------------------------------------
    def args(self, **over) -> argparse.Namespace:
        out = self.tmp / f"out{self.runs}"
        base = {"repo": REPO, "lines": None, "force": False, "dev_branch": "development", "scan_max_age_hours": 48, "policy": None, "line": "1.2", "output_dir": out, "dry_run": False,
                "min_release_age_days": 3, "trivy_version": "v0.0.0", "clone_url": str(self.origin.path), "cache_dir": None, **self.world.args}
        return argparse.Namespace(**{**base, **over})

    def forge(self):
        """The read side of a run over the local origin."""
        return self.world.forge(str(self.origin.path))

    def clone(self, dest: Path):
        return gitrepo.clone(str(self.origin.path), dest, protected=self.protected)

    def trivy(self, tree: Path) -> dict:
        """A Trivy over the ``package.json`` of the tree: lodash below 4.17.21 has CVE-1."""
        version = json.loads((tree / "package.json").read_text())["dependencies"].get("lodash", "9")
        bad = tuple(map(int, version.split("."))) < (4, 17, 21)
        return {"Results": [{"Target": "package.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
            {"VulnerabilityID": i, "PkgName": "lodash", "InstalledVersion": version, "FixedVersion": "4.17.21", "Severity": "HIGH"} for i in self.scan_ids] if bad else []}]}

    def run(self, dry: bool = False, lane: str = "deps", failed: bool = False, **over) -> dict:
        """One run of the line (both lanes); returns the ``backport.json`` of ``lane``, ``self.docs`` has both, ``self.out`` is the directory of the
        deps lane and ``self.root`` the output directory."""
        self.runs += 1
        self.registry.now = self.now
        mark = self.world.mark()
        args = self.args(dry_run=dry, **over)
        code = cli.run_job(args, self.forge(), self.now, self.registry, self.clone, self.trivy,
                           lambda ref, platform: image.Scanned(frozenset(), frozenset({"musl"})), Locks(Npm(), env={}), self.gradle or Generator())
        assert code == int(failed), [(d.parent.name, json.loads(d.read_text()).get("error")) for d in args.output_dir.glob("*/backport.json")]  # why a lane failed
        assert self.world.clean(mark)  # a run writes nothing to the host
        self.root, self.out = args.output_dir, args.output_dir / "deps"
        self.docs = {}
        for name in LANES:
            path = args.output_dir / name
            if not (path / "backport.json").exists():
                continue
            self.docs[name] = json.loads((path / "backport.json").read_text())
            assert self.docs[name]["lane"] == name
            check("backport", self.docs[name])
            if (path / "pr-body.md").exists():
                body = (path / "pr-body.md").read_text()
                assert len(body) < 60000
                marker = state.parse_marker(body)
                assert marker is not None and marker.lane == name
                check("backport-marker", json.loads(body.rstrip().splitlines()[-1].removeprefix("<!-- sca-backport: ").removesuffix(" -->")))
        return self.docs[lane]

    def mark(self) -> int:
        """The position in the record of the writes (``writes``, ``last_branch_write``)."""
        return len(self.log)

    def writes(self, start: int = 0) -> list[tuple]:
        """The verbs of ``publish`` since ``start`` as the port saw them: ``(verb, branch or PR number)``."""
        return [(w.verb, w.target) for w in self.log[start:]]

    def last_branch_write(self):
        """The last branch write that took effect."""
        return [w for w in self.log if w.verb == "write_branch" and w.info.get("tip")][-1]

    def publish_real(self, doc: dict | None = None, artifact: Path | None = None, lane: str = "deps", **over) -> dict:
        """The real ``publish`` (``cli.publish_job``) of the last run's artifact against the host, both lanes, deps then image; ``artifact`` replaces
        the directory of ``lane`` (a changed copy of it). Its commits and refs are mirrored back into the local repo with the same ids, the PR heads
        follow the branches. Returns the ``publish.json`` of ``lane``; ``self.published`` has both."""
        root = self.root
        if artifact is not None:
            root = self.tmp / f"artifact{self.runs}"
            shutil.rmtree(root, ignore_errors=True)
            shutil.copytree(self.root, root)
            shutil.rmtree(root / lane)
            shutil.copytree(artifact, root / lane)
        assert doc is None or doc == json.loads((root / lane / "backport.json").read_text())
        out = self.tmp / f"publish{self.runs}"
        args = argparse.Namespace(**{"artifact_dir": root, "repo": REPO, "dev_branch": "development", "dry_run": False, "policy": None, "output_dir": out, "line": "1.2",
                                     "min_release_age_days": 3, **self.world.args, **over})
        mark, start = self.world.mark(), len(self.log)
        read, write = self.world.sides(args)
        code = cli.publish_job(args, read, Recording(write, self.log), lambda dest: PublishGit.clone(str(self.origin.path), dest, protected=read.limits().protected_paths),
                               sleep=lambda s: None, registry=self.registry, now=self.now)
        self.published = {name: json.loads((out / name / "publish.json").read_text()) for name in LANES if (out / name / "publish.json").exists()}
        for result in self.published.values():
            check("backport-publish", result)
            assert ("line: write-conflict" in result["codes"]) == ("note" in result and "policy" not in result["note"])
        assert code == (1 if any("failed" in r["codes"] for r in self.published.values()) else 0)
        trusted(self.log[start:], self.world.prs(), tuple(p.lower() for p in self.protected))
        self.world.check_wire(mark, self.log[start:])
        tips = {name: self.tip(name) for name in LANES}  # before the first sync resets the refs of the other lane to the local ones
        for name in LANES:
            self.mirror(root / name, name, tips[name])
        return self.published[lane]

    def mirror(self, artifact: Path, lane: str = "deps", tip: str | None = None) -> None:
        """The commits ``publish`` made on the host, recreated in the local repo as identical objects (the host's ids are git's: signing
        off), then the branch ref and the PR head."""
        branch = BRANCHES[lane]
        tip = tip or self.tip(lane)
        if tip:
            new, cur = [], tip
            while subprocess.run(["git", "cat-file", "-e", f"{cur}^{{commit}}"], cwd=self.origin.path, capture_output=True).returncode:
                new.append(cur)
                (cur,) = self.world.commits[cur]["parents"]
            if new and (artifact / "stack.bundle").exists():  # the trees and blobs of the commits
                self.git_bytes("fetch", "-q", "-f", str(artifact / "stack.bundle"), "refs/heads/sca-backport-work:refs/sim/bundle")
            for sha in reversed(new):
                c = self.world.commits[sha]
                who = lambda x: f"{x['name']} <{x['email']}> {git_time(x['date'])}"  # noqa: E731
                text = "\n".join([f"tree {c['tree']}", *(f"parent {p}" for p in c["parents"]), f"author {who(c['author'])}", f"committer {who(c['committer'])}"])
                made = self.git_bytes("hash-object", "-t", "commit", "-w", "--stdin", input=(text + "\n\n" + c["message"]).encode()).decode().strip()
                assert made == sha, (made, sha)
            self.origin.git("update-ref", f"refs/heads/{branch}", tip)
        self.world.set_head(branch, tip)
        self.sync()
        if self.ci_used:
            self.ci(None)

    def prs(self) -> list:
        """Every PR of the host as the port reads it (``forge.Pr``), by number; no call on the wire."""
        return self.world.prs()

    def pr_of(self, lane: str = "deps"):
        """The newest PR of ``lane`` as the port reads it."""
        return [p for p in self.prs() if p.head.split("/")[1] == lane][-1]

    def pr(self, lane: str = "deps") -> dict:
        """The newest PR of ``lane`` as ``FakeGitHub`` holds it (the GitHub world only, for the tests of the wire)."""
        return [p for p in self.fake.prs if p["head"]["ref"].split("/")[1] == lane][-1]

    def marker(self, lane: str = "deps") -> state.Marker | None:
        return state.parse_marker(self.pr_of(lane).body)
