"""A repo world for the evaluate tests: release lines, a development branch, a scan artifact."""

from __future__ import annotations

import json
import tempfile
from datetime import UTC, datetime, timedelta

from fakes import FakeGitHub

from sca.backport import evaluate
from sca.backport.forge.ghapi import GitHub
from sca.backport.forge.github import GitHubForge, GitHubWriter
from sca.backport.gitrepo import Git
from sca.backport.policy import WEEKDAYS, parse

REPO = "example/repo"
NOW = datetime(2026, 12, 14, 12, tzinfo=UTC)
TODAY = WEEKDAYS[NOW.weekday()]
OTHER_DAY = WEEKDAYS[(NOW.weekday() + 1) % 7]
BOT = "app[bot]"


def forge_of(fake, token="t", slug="app", user_id=42, repo=REPO, sleep=None, **kwargs):
    """The GitHub adapter over ``fake`` (the read side; ``slug`` names the App whose commits are the engine's own)."""
    return GitHubForge(GitHub(token, fake, **({"sleep": sleep} if sleep else {})), repo, slug, user_id, **kwargs)


def writer_of(read, fake, token="app-token", sleep=None):
    """The write side of the GitHub adapter (``token``: the App token) next to the read side ``read``."""
    return GitHubWriter(GitHub(token, fake, **({"sleep": sleep} if sleep else {})), read)


def vuln(id_, severity="HIGH", fixed="2.0.0", cls="lang", pkg="lodash", accepted=None, upgrades=None):
    upgrades = [{"installed": "1.0.0", "target": fixed or None, "reason": None}] if upgrades is None else upgrades
    return {"id": id_, "pkg": pkg, "class": cls, "severity": severity, "fixed": fixed, "accepted": accepted, "upgrades": upgrades}


def report(*versions, schema=4):
    return {"schema_version": schema, "targets": [], "versions": [
        {"ref": ref, "kind": "release", "status": "ok", "targets": [], "vulns": vulns} for ref, vulns in versions]}


class World:
    def __init__(self, lines=("1.2",), vulns=None, report_age=timedelta(hours=1)):
        vulns = vulns or (vuln("CVE-1"),)
        self.fake = FakeGitHub(REPO)
        self.tmp = tempfile.TemporaryDirectory()
        self.git = self.fake.mirror = Git(self.tmp.name)  # the repo the evaluation reads; ``url`` is its clone url
        self.url = self.tmp.name
        self.git("init", "-q", "--bare")
        self.git("config", "uploadpack.allowFilter", "true")
        self.git("config", "uploadpack.allowAnySHA1InWant", "true")
        self.root = self.fake.add_commit("root", [])
        self.base = {}
        for line in lines:
            self.base[line] = self.fake.add_commit(f"base {line}", [self.root])
            self.fake.refs[f"heads/release-{line}"] = self.base[line]
        self.dev = self.fake.add_commit("dev", [self.root])
        self.fake.refs["heads/development"] = self.dev
        self.set_report(*[(f"{line}.3", list(vulns)) for line in lines], age=report_age)

    def set_report(self, *versions, age=timedelta(hours=1)):
        self.fake.runs = [{"id": 7, "conclusion": "success", "updated_at": (NOW - age).isoformat()}]
        self.fake.run_artifacts[7] = [{"name": "sca-report", "files": {"report.json": json.dumps(report(*versions))}}]

    def dev_commit(self, files=("package.json",), message="bump"):
        self.dev = self.fake.add_commit(message, [self.dev], files=list(files))
        self.fake.refs["heads/development"] = self.dev
        return self.dev

    def branch(self, line, message="pick\n\n(cherry picked from commit " + "a" * 40 + ")", author=BOT, lane="deps"):
        head = self.fake.add_commit(message, [self.base[line]], author=author, date=(NOW - timedelta(hours=1)).isoformat())
        self.fake.refs[f"heads/sca-backport/{lane}/release-{line}"] = head
        return head

    def pr(self, line, body="no marker", state="open", labels=(), merged=False, head=None, merge_sha=None, lane="deps"):
        number = len(self.fake.prs) + 1
        self.fake.prs.append({"number": number, "state": state, "body": body, "labels": [{"name": n} for n in labels],
                              "merged_at": "2026-12-01T00:00:00Z" if merged else None, "merge_commit_sha": merge_sha,
                              "head": {"ref": f"sca-backport/{lane}/release-{line}", "sha": head or self.fake.refs.get(f"heads/sca-backport/{lane}/release-{line}"),
                                       "repo": {"full_name": self.fake.repo}},
                              "base": {"ref": f"release-{line}"}})

    def runs(self, policy="", app_slug="app", **kwargs):
        """Every result of a run: ``{(line, lane): Result}``; ``app_slug`` names the App whose commits are the engine's own."""
        forge = forge_of(self.fake, slug=app_slug)
        params = {"forge": forge, "repo": REPO, "policy": parse("enabled = true\n" + policy),
                  "findings": forge.scan_findings(timedelta(hours=48), NOW),
                  "fetch": lambda *shas: self.git, "dev_branch": "development", "dev_sha": self.dev, "now": NOW}
        return {(r.line, r.lane): r for r in evaluate.evaluate(evaluate.Run(**{**params, **kwargs}))}

    def run(self, policy="", lane="deps", **kwargs):
        """The results of one lane (the deps lane by default): ``{line: Result}``."""
        return {line: r for (line, ln), r in self.runs(policy, **kwargs).items() if ln == lane}

    def marker(self, line, ids=("CVE-1",), held=(), lane="deps", **over):
        """A marker body that matches the current need of ``line`` and ``lane`` (as written by the previous run)."""
        first = self.run(f'schedule = "{TODAY}"', lane=lane)[line]
        m = {"v": 4, "lane": lane, "hash": first.need["hash"], "base_sha": self.base[line],
             "findings_source": "artifact", "codes": [], "leftovers": [], "leftovers_more": 0,
             "fixable_ids": list(ids), **({"held": list(held)} if lane == "deps" else {}), **over}
        return f"body\n\n<!-- sca-backport: {json.dumps(m)} -->"
