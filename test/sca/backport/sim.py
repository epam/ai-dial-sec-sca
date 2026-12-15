"""A simulated world up to the publish boundary: a local git repo mirrored into ``FakeGitHub`` with the same shas, a ``FakeRegistry``, a fake
Trivy over ``package.json``, and ``publish`` replaced by what it would do to the world (the branch from ``stack.bundle``, the PR from
``backport.json`` and ``pr-body.md``)."""

from __future__ import annotations

import argparse
import json
from datetime import timedelta
from pathlib import Path

import jsonschema
from conftest import GitRepo
from fakes import FakeGitHub, FakeRegistry
from worlds import BOT, NOW, REPO, TODAY, vuln

from sca.backport import cli, gitrepo, image, state
from sca.backport.ghapi import GitHub

SCHEMAS = Path(__file__).resolve().parents[3] / "schema"


def check(name: str, document: dict) -> None:
    schema = json.loads((SCHEMAS / f"{name}.schema.json").read_text())
    errors = [f"{list(e.path)}: {e.message}" for e in jsonschema.Draft202012Validator(schema).iter_errors(document)]
    assert errors == []


D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64
ALPINE = "docker.io/library/alpine"
ID = "CVE-1"


def package(version: str, other: str = "1.0.0") -> dict:
    return {"package.json": json.dumps({"dependencies": {"lodash": version, "other": other}}) + "\n"}


class Sim:
    def __init__(self, tmp_path: Path, image_lane: bool = False, vulns=None, pinned: bool = False) -> None:
        self.tmp, self.runs, self.now, self.scan_ids = tmp_path, 0, NOW, [ID]  # scan_ids: what the fake Trivy finds in lodash below 4.17.21
        (tmp_path / "origin").mkdir()
        self.origin = GitRepo(tmp_path / "origin")
        dockerfile = f"FROM alpine:3.21@{D2}\n" if pinned else "FROM alpine:3.21\n"
        self.origin.commit("root", {**package("4.17.15"), "Dockerfile": dockerfile})
        self.origin.git("branch", "-m", "development")
        self.origin.git("branch", "release-1.2")
        self.fake, self.registry, self.image_lane = FakeGitHub(REPO), FakeRegistry(NOW), image_lane
        self.registry.available["npm", "lodash"] = ["4.17.15", "4.17.21"]
        self.registry.released["npm", "lodash", "4.17.21"] = NOW - timedelta(days=30)
        self.registry.available["npm", "other"] = ["1.0.0", "1.1.0"]
        self.registry.released["npm", "other", "1.1.0"] = NOW - timedelta(days=30)
        self.registry.digests[ALPINE, "3.21"] = D1
        self.registry.tags[ALPINE] = ["3.21"]
        self.set_findings(vulns or [vuln(ID, fixed="4.17.21")])
        self.fake.tree_paths, self.fake.contents[".github/sca-backport.toml"] = ["package.json", "Dockerfile"], f'enabled = true\nschedule = "{TODAY}"\n'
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
        sha = self.origin.commit(message, package(version, other))
        self.sync()
        return sha

    def hotfix(self) -> str:
        self.origin.git("checkout", "-q", "release-1.2")
        sha = self.origin.commit("hotfix", {"NOTES": "x\n"})
        self.origin.git("checkout", "-q", "development")
        self.sync()
        return sha

    def human(self) -> str:
        self.origin.git("checkout", "-q", "sca-backport/release-1.2")
        sha = self.origin.commit("owner fix", {"NOTES": "owner\n"}, author="Owner")
        self.origin.git("checkout", "-q", "development")
        self.sync()
        return sha

    def sync(self) -> None:
        """Mirror every commit and branch of the local repo into the fake with the same shas (the bot commits above Base carry the bot login)."""
        base = self.origin.git("rev-parse", "release-1.2")
        mine = set(self.origin.git("rev-list", f"{base}..sca-backport/release-1.2").split()) if self.branch_tip() else set()
        for sha in self.origin.git("rev-list", "--all").split():
            parents = self.origin.git("show", "-s", "--format=%P", sha).split()
            files = self.origin.git("diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", *([] if parents else ["--root"]), sha).split()
            name = self.origin.git("show", "-s", "--format=%an", sha)
            self.fake.commits[sha] = {"tree": "", "parents": parents, "message": self.origin.git("show", "-s", "--format=%B", sha), "login": BOT if sha in mine else name,
                                      "files": files, "date": (self.now - timedelta(hours=1)).isoformat(),
                                      "author": {"name": name, "email": f"{name}@example.com", "date": (self.now - timedelta(hours=1)).isoformat()}}
        for ref in self.origin.git("for-each-ref", "--format=%(refname:short) %(objectname)", "refs/heads").splitlines():
            name, sha = ref.split()
            self.fake.refs[f"heads/{name}"] = sha

    def branch_tip(self) -> str | None:
        tip = self.origin.git("rev-parse", "--verify", "-q", "refs/heads/sca-backport/release-1.2") if self.origin.git("branch", "--list", "sca-backport/release-1.2") else ""
        return tip or None

    # the CI of the PR head ---------------------------------------------------------------------
    def ci(self, conclusion: str | None) -> None:
        """A required check ``ci`` with this conclusion on the PR head (None: on Base only, green)."""
        self.fake.protection["release-1.2"] = ["ci"]
        green = {"name": "ci", "status": "completed", "conclusion": "success"}
        self.fake.check_runs[self.origin.git("rev-parse", "release-1.2")] = [green]
        for pr in self.fake.prs:
            self.fake.check_runs[pr["head"]["sha"]] = [{**green, "conclusion": conclusion}] if conclusion else [green]

    # a run and the publish boundary ------------------------------------------------------------
    def args(self, **over) -> argparse.Namespace:
        out = self.tmp / f"out{self.runs}"
        base = {"repo": REPO, "lines": None, "force": False, "dev_branch": "development", "scan_workflow": "sca-scan.yml", "scan_artifact": "sca-report",
                "scan_max_age_hours": 48, "ci_stale_hours": 24, "app_slug": "app", "policy": None, "line": "1.2", "output_dir": out, "dry_run": False,
                "min_release_age_days": 3, "trivy_version": "v0.0.0", "clone_url": None}
        return argparse.Namespace(**{**base, **over})

    def trivy(self, tree: Path) -> dict:
        """A Trivy over the ``package.json`` of the tree: lodash below 4.17.21 has CVE-1."""
        version = json.loads((tree / "package.json").read_text())["dependencies"].get("lodash", "9")
        bad = tuple(map(int, version.split("."))) < (4, 17, 21)
        return {"Results": [{"Target": "package.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
            {"VulnerabilityID": i, "PkgName": "lodash", "InstalledVersion": version, "FixedVersion": "4.17.21", "Severity": "HIGH"} for i in self.scan_ids] if bad else []}]}

    def run(self, dry: bool = False, **over) -> dict:
        self.runs += 1
        self.registry.now = self.now
        calls = len(self.fake.calls)
        args = self.args(dry_run=dry, **over)
        code = cli.run_job(args, GitHub("t", self.fake), self.now, self.registry, lambda dest: gitrepo.clone(str(self.origin.path), dest), self.trivy,
                           lambda ref, platform: image.Scanned(frozenset(), frozenset({"musl"})))
        assert code == 0
        assert {m for m, _ in self.fake.calls[calls:]} == {"GET"}  # a run writes nothing to GitHub
        self.out = args.output_dir
        doc = json.loads((self.out / "backport.json").read_text())
        check("backport", doc)
        if (self.out / "pr-body.md").exists():
            body = (self.out / "pr-body.md").read_text()
            assert len(body) < 60000
            marker = state.parse_marker(body)
            assert marker is not None
            check("backport-marker", json.loads(body.rstrip().splitlines()[-1].removeprefix("<!-- sca-backport: ").removesuffix(" -->")))
        return doc

    def publish(self, doc: dict) -> None:
        """What ``publish`` will do with the artifact: the branch from the bundle, the PR from the body (the planned writes of the document)."""
        name = state.BRANCH.format(line="1.2")
        for op in doc["planned_writes"]:
            if op["op"] in ("create-branch", "update-branch"):
                self.origin.git("fetch", "-q", "-f", str(self.out / "stack.bundle"), f"refs/heads/sca-backport-work:refs/heads/{name}")
            elif op["op"] == "create-pr":
                self.fake.prs.append({"number": len(self.fake.prs) + 1, "state": "open", "body": "", "labels": [], "merged_at": None, "merge_commit_sha": None, "html_url": "u",
                                      "head": {"ref": name, "sha": None}, "base": {"ref": "release-1.2"}})
            elif op["op"] == "close-pr":
                self.fake.prs[op["number"] - 1]["state"] = "closed"
        self.sync()
        if doc["pr"]["action"] in ("created", "updated"):
            pr = self.fake.prs[-1] if doc["pr"]["action"] == "created" else self.fake.prs[doc["pr"]["number"] - 1]
            pr["body"] = (self.out / "pr-body.md").read_text()
            pr["labels"] = [{"name": doc["pr"]["label"]}]
            pr["head"]["sha"] = self.fake.refs[f"heads/{name}"]
        self.ci(None) if self.fake.protection else None

    def pr(self) -> dict:
        return self.fake.prs[-1]

    def marker(self) -> state.Marker | None:
        return state.parse_marker(self.pr()["body"])
