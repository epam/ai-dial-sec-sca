"""A simulated world: a local git repo mirrored into ``FakeGitHub`` with the same shas (commits, trees and blobs), a ``FakeRegistry``, a fake
Trivy over ``package.json``, and the real ``publish`` against the fake (two clients: the read token and the App token), whose commits are
mirrored back into the local repo with the same ids."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path
from urllib.parse import unquote

import jsonschema
from conftest import GitRepo
from fakes import FakeGitHub, FakeRegistry, git_time
from worlds import BOT, NOW, REPO, TODAY, forge_of, vuln, writer_of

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
READ, APP = "read-token", "app-token"  # the workflow token (reads) and the App token (writes) of ``publish``
LANES = ("deps", "image")
NAMES = {lane: f"heads/sca-backport/{lane}/release-1.2" for lane in LANES}
NAME = NAMES["deps"]  # the default lane of the helpers
ALLOWED = r"^(?:POST git/(?:blobs|trees|commits|refs)|POST pulls|PATCH pulls/\d+|POST issues/\d+/labels|DELETE issues/\d+/labels/[^/]+|POST issues/\d+/comments)$"  # the REST writes of publish
READ_QUERY = r"^query\(\$owner:String!,\$name:String!\)\{repository\(owner:\$owner,name:\$name\)\{id\}\}$"


def allowed(fake: FakeGitHub, start: int = 0, hold: str = state.HOLD) -> None:
    """The call allow-list of ``publish`` over ``fake.calls[start:]``: GETs and the ``repository{id}`` query with the workflow token; every
    other call with the App token, only the REST writes of ``ALLOWED`` and GraphQL ``updateRefs``, and on their payloads: a PR is created as a
    draft from ``sca-backport/*`` into ``release-*``, ``PATCH pulls/{n}`` carries ``body``, ``title`` or ``state`` = ``closed`` only, the hold label is
    never written, refs are ``refs/heads/sca-backport/*`` only (never a release branch, never a delete)."""
    for (method, url), token, load in list(zip(fake.calls, fake.tokens, fake.payloads))[start:]:
        what = (method, url)
        rel = url.split("/repos/" + REPO + "/")[-1].split("?")[0]
        if url.endswith("/graphql"):
            assert method == "POST", what
            query = load["query"]
            if "updateRefs" in query:
                assert token == APP and query.startswith("mutation(") and "deleteRef" not in query, what
                assert all(u["name"].startswith("refs/heads/sca-backport/") for u in load["variables"]["input"]["refUpdates"]), load
            else:
                assert token == READ and re.fullmatch(READ_QUERY, query), what
            continue
        if method == "GET":
            assert token == READ, what
            continue
        assert token == APP and re.search(ALLOWED, f"{method} {rel}"), what
        if rel == "git/refs":
            assert load["ref"].startswith("refs/heads/sca-backport/"), load
        elif rel == "pulls":
            assert load["draft"] is True and load["base"].startswith("release-") and load["head"].startswith("sca-backport/"), load
        elif method == "PATCH":
            assert set(load) <= {"body", "title", "state"} and load.get("state", "closed") == "closed", load
        elif rel == "git/trees":
            assert not any(str(item["path"]).startswith(".github/") for item in load["tree"]), load  # no commit touches the workflows
        elif rel == "git/commits":
            assert load["author"]["name"].endswith("[bot]") and load["author"]["email"].endswith("[bot]@users.noreply.github.com"), load
        elif rel.endswith("/labels"):
            assert hold not in load["labels"], load
        elif method == "DELETE":
            assert unquote(rel.rsplit("/", 1)[-1]) != hold, what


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
    def __init__(self, tmp_path: Path, image_lane: bool = False, vulns=None, pinned: bool = False) -> None:
        self.gradle = None  # the Gradle lockfile generator of the run (RD16), None: the line has no Gradle build
        self.tmp, self.runs, self.now, self.scan_ids = tmp_path, 0, NOW, [ID]  # scan_ids: what the fake Trivy finds in lodash below 4.17.21
        (tmp_path / "origin").mkdir()
        self.origin = GitRepo(tmp_path / "origin")
        dockerfile = f"FROM alpine:3.21@{D2}\n" if pinned else "FROM alpine:3.21\n"
        self.origin.commit("root", {**package("4.17.15"), **locked("4.17.15"), "Dockerfile": dockerfile})
        self.origin.git("branch", "-m", "development")
        self.origin.git("branch", "release-1.2")
        self.fake, self.registry, self.image_lane = FakeGitHub(REPO), FakeRegistry(NOW), image_lane
        self.fake.logins[APP] = BOT
        self.registry.available["npm", "lodash"] = ["4.17.15", "4.17.21", "4.17.22"]
        self.registry.released["npm", "lodash", "4.17.21"] = self.registry.released["npm", "lodash", "4.17.22"] = NOW - timedelta(days=30)
        self.registry.available["npm", "other"] = ["1.0.0", "1.1.0"]
        self.registry.released["npm", "other", "1.1.0"] = NOW - timedelta(days=30)
        self.registry.digests[ALPINE, "3.21"] = D1
        self.registry.tags[ALPINE] = ["3.21"]
        self.set_findings(vulns or [vuln(ID, fixed="4.17.21")])
        self.fake.tree_paths, self.fake.contents[".github/sca-backport.toml"] = ["package.json", "package-lock.json", "Dockerfile"], f'enabled = true\nschedule = "{TODAY}"\n'
        self.fake.contents["Dockerfile"] = dockerfile
        self.sync()

    # the world ---------------------------------------------------------------------------------
    def set_findings(self, vulns, age=timedelta(hours=1)) -> None:
        pictures = [{"id": "img", "kind": "image", "image": "app", "image_digest": D1}] if self.image_lane else []
        report = {"schema_version": 4, "targets": pictures, "versions": [{"ref": "1.2.3", "kind": "release", "status": "ok", "targets": [t["id"] for t in pictures], "vulns": vulns}]}
        self.fake.runs = [{"id": 7, "conclusion": "success", "updated_at": (self.now - age).isoformat()}]
        self.fake.run_artifacts[7] = [{"name": "sca-report", "files": {"report.json": json.dumps(report)}}]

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
        """Mirror every commit and branch of the local repo into the fake with the same shas (the bot commits above Base carry the bot login)."""
        base = self.origin.git("rev-parse", "release-1.2")
        mine = {c for lane in LANES if self.branch_tip(lane) for c in self.origin.git("rev-list", f"{base}..sca-backport/{lane}/release-1.2").split()}
        self.objects()
        for sha in self.origin.git("rev-list", "--all").split():
            parents, tree = self.origin.git("show", "-s", "--format=%P", sha).split(), self.origin.git("rev-parse", f"{sha}^{{tree}}")
            files = self.origin.git("diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", *([] if parents else ["--root"]), sha).split()
            name, date = self.origin.git("show", "-s", "--format=%an", sha), (self.now - timedelta(hours=1)).isoformat()
            made = self.fake.commits.get(sha, {})
            self.fake.commits[sha] = ({**made, "login": BOT if sha in mine else name, "files": files, "date": date} if "committer" in made else  # made by publish
                                      {"tree": tree, "parents": parents, "message": self.origin.git("show", "-s", "--format=%B", sha), "login": BOT if sha in mine else name,
                                       "files": files, "date": date, "author": {"name": name, "email": f"{name}@example.com", "date": date}})
        for ref in self.origin.git("for-each-ref", "--format=%(refname:short) %(objectname)", "refs/heads").splitlines():
            name, sha = ref.split()
            self.fake.refs[f"heads/{name}"] = sha

    def objects(self) -> None:
        """Every tree and blob of the local repo into the fake (``git/trees`` of ``publish`` builds on them, as on GitHub)."""
        listed = self.git_bytes("cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)").decode().split("\n")
        want = [sha for sha, kind in (x.split() for x in listed if x) if kind in ("tree", "blob") and sha not in self.fake.trees and sha not in self.fake.blobs]
        out, i = self.git_bytes("cat-file", "--batch", input="".join(f"{s}\n" for s in want).encode()), 0
        for sha in want:
            end = out.index(b"\n", i)
            kind, size = out[i:end].split(b" ")[1:3]
            data, i = out[end + 1:end + 1 + int(size)], end + 2 + int(size)
            if kind == b"blob":
                self.fake.blobs[sha] = data
                continue
            entries, j = [], 0
            while j < len(data):
                nul = data.index(b"\0", j)
                mode, _, name = data[j:nul].decode().partition(" ")
                entries.append((mode, name, data[nul + 1:nul + 21].hex()))
                j = nul + 21
            self.fake.trees[sha] = entries

    def git_bytes(self, *args: str, input: bytes | None = None) -> bytes:
        return subprocess.run(["git", *args], cwd=self.origin.path, input=input, capture_output=True, check=True).stdout

    def branch_tip(self, lane: str = "deps") -> str | None:
        name = f"sca-backport/{lane}/release-1.2"
        tip = self.origin.git("rev-parse", "--verify", "-q", f"refs/heads/{name}") if self.origin.git("branch", "--list", name) else ""
        return tip or None

    # the CI of the PR head ---------------------------------------------------------------------
    def ci(self, conclusion: str | None, lane: str | None = None) -> None:
        """A required check ``ci`` with this conclusion on the head of the PRs of ``lane`` (None: of both lanes; the other lane is green), the
        conclusion None: green on Base and on every head."""
        self.fake.protection["release-1.2"] = ["ci"]
        green = {"name": "ci", "status": "completed", "conclusion": "success"}
        self.fake.check_runs[self.origin.git("rev-parse", "release-1.2")] = [green]
        for pr in self.fake.prs:
            mine = lane is None or pr["head"]["ref"].split("/")[1] == lane
            self.fake.check_runs[pr["head"]["sha"]] = [{**green, "conclusion": conclusion}] if conclusion and mine else [green]

    # a run and the publish boundary ------------------------------------------------------------
    def args(self, **over) -> argparse.Namespace:
        out = self.tmp / f"out{self.runs}"
        base = {"forge": "github", "repo": REPO, "lines": None, "force": False, "dev_branch": "development", "scan_workflow": "sca-scan.yml", "scan_artifact": "sca-report",
                "scan_max_age_hours": 48, "app_slug": "app", "policy": None, "line": "1.2", "output_dir": out, "dry_run": False,
                "min_release_age_days": 3, "trivy_version": "v0.0.0", "clone_url": str(self.origin.path), "cache_dir": None}
        return argparse.Namespace(**{**base, **over})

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
        calls = len(self.fake.calls)
        args = self.args(dry_run=dry, **over)
        code = cli.run_job(args, forge_of(self.fake, clone_url=str(self.origin.path)), self.now, self.registry, lambda dest: gitrepo.clone(str(self.origin.path), dest), self.trivy,
                           lambda ref, platform: image.Scanned(frozenset(), frozenset({"musl"})), Locks(Npm(), env={}), self.gradle or Generator())
        assert code == int(failed), [(d.parent.name, json.loads(d.read_text()).get("error")) for d in args.output_dir.glob("*/backport.json")]  # why a lane failed
        assert {m for m, _ in self.fake.calls[calls:]} == {"GET"}  # a run writes nothing to GitHub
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

    def publish_real(self, doc: dict | None = None, artifact: Path | None = None, lane: str = "deps", **over) -> dict:
        """The real ``publish`` (``cli.publish_job``) of the last run's artifact against the fake, both lanes, deps then image; ``artifact`` replaces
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
        args = argparse.Namespace(**{"forge": "github", "artifact_dir": root, "repo": REPO, "app_slug": "app", "app_user_id": 42, "dev_branch": "development", "dry_run": False,
                                     "policy": None, "output_dir": out, "line": "1.2", "min_release_age_days": 3, **over})
        calls = len(self.fake.calls)
        read = forge_of(self.fake, READ, sleep=lambda s: None, user_id=args.app_user_id, slug=args.app_slug)
        code = cli.publish_job(args, read, writer_of(read, self.fake, APP, lambda s: None),
                               lambda dest: PublishGit.clone(str(self.origin.path), dest), sleep=lambda s: None, registry=self.registry, now=self.now)
        self.published = {name: json.loads((out / name / "publish.json").read_text()) for name in LANES if (out / name / "publish.json").exists()}
        for result in self.published.values():
            check("backport-publish", result)
            assert ("line: write-conflict" in result["codes"]) == ("note" in result and "policy" not in result["note"])
        assert code == (1 if any("failed" in r["codes"] for r in self.published.values()) else 0)
        allowed(self.fake, calls)
        tips = {name: self.fake.refs.get(NAMES[name]) for name in LANES}  # before the first sync resets the refs of the other lane to the local ones
        for name in LANES:
            self.mirror(root / name, name, tips[name])
        return self.published[lane]

    def mirror(self, artifact: Path, lane: str = "deps", tip: str | None = None) -> None:
        """The commits ``publish`` made through the API, recreated in the local repo as identical objects (the fake's ids are git's: signing
        off), then the branch ref and the PR head."""
        name = NAMES[lane]
        tip = tip or self.fake.refs.get(name)
        if tip:
            new, cur = [], tip
            while subprocess.run(["git", "cat-file", "-e", f"{cur}^{{commit}}"], cwd=self.origin.path, capture_output=True).returncode:
                new.append(cur)
                (cur,) = self.fake.commits[cur]["parents"]
            if new and (artifact / "stack.bundle").exists():  # the trees and blobs of the commits
                self.git_bytes("fetch", "-q", "-f", str(artifact / "stack.bundle"), "refs/heads/sca-backport-work:refs/sim/bundle")
            for sha in reversed(new):
                c = self.fake.commits[sha]
                who = lambda x: f"{x['name']} <{x['email']}> {git_time(x['date'])}"  # noqa: E731
                text = "\n".join([f"tree {c['tree']}", *(f"parent {p}" for p in c["parents"]), f"author {who(c['author'])}", f"committer {who(c['committer'])}"])
                made = self.git_bytes("hash-object", "-t", "commit", "-w", "--stdin", input=(text + "\n\n" + c["message"]).encode()).decode().strip()
                assert made == sha, (made, sha)
            self.origin.git("update-ref", f"refs/{name}", tip)
        for pr in self.fake.prs:
            if pr["state"] == "open" and pr["head"]["ref"] == name.removeprefix("heads/") and tip:
                pr["head"]["sha"] = tip
        self.sync()
        self.ci(None) if self.fake.protection else None

    def pr(self, lane: str = "deps") -> dict:
        """The newest PR of ``lane``."""
        return [p for p in self.fake.prs if p["head"]["ref"].split("/")[1] == lane][-1]

    def marker(self, lane: str = "deps") -> state.Marker | None:
        return state.parse_marker(self.pr(lane)["body"])
