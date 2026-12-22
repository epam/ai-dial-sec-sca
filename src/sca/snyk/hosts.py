"""The repo hosts of the Snyk scan: the latest engine report of a repo (GitHub: the ``sca-report`` artifact of the newest ``sca-scan.yml``
run; GitLab: the artifact of the scan job of the newest pipeline) and the checkout of a commit. github.com is GitHub, any other host
is GitLab with the API ``https://<host>/api/v4``."""

from __future__ import annotations

import io
import json
import os
import subprocess
import time
import zipfile
from collections.abc import Callable, Collection, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from sca.backport.forge.ghapi import GitHub, GitHubError
from sca.backport.forge.glapi import GitLab, GitLabError
from sca.backport.transport import Transport, urllib_transport
from sca.lib.context import CommandError, UsageError
from sca.toolchain import kinds

GITHUB = "github.com"
WORKFLOW, ARTIFACT = "sca-scan.yml", "sca-report"
ACTIVE = ("created", "waiting_for_resource", "preparing", "pending", "running", "scheduled")  # GitLab pipeline statuses
PIPELINES = 30  # the newest pipelines searched for the scan job
TOKENS = {GITHUB: "SCA_GITHUB_TOKEN"}  # every other host: SCA_GITLAB_TOKEN


def report_of(archive: bytes) -> dict[str, Any] | None:
    """``report.json`` of an artifact zip; None when the zip has none or it is not a JSON object."""
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            report = json.loads(zf.read("report.json"))
    except (zipfile.BadZipFile, KeyError, ValueError):
        return None
    return report if isinstance(report, dict) else None


class Hosts:
    def __init__(self, env: Mapping[str, str], transport: Transport = urllib_transport, sleep: Callable[[float], None] = time.sleep) -> None:
        self.env, self.transport, self.sleep = env, transport, sleep
        self.clients: dict[str, GitHub | GitLab] = {}

    def require(self, hosts: Collection[str]) -> None:
        """A usage error when the token of one of ``hosts`` is not set."""
        for host in hosts:
            if not self.env.get(TOKENS.get(host, "SCA_GITLAB_TOKEN")):
                raise UsageError(f"{TOKENS.get(host, 'SCA_GITLAB_TOKEN')} is not set (the token of {host})")

    def client(self, host: str) -> GitHub | GitLab:
        if host not in self.clients:
            self.require([host])
            token = self.env[TOKENS.get(host, "SCA_GITLAB_TOKEN")]
            self.clients[host] = GitHub(token, self.transport, self.sleep) if host == GITHUB else GitLab(token, f"https://{host}/api/v4", self.transport, self.sleep)
        return self.clients[host]

    def report(self, entry: Mapping[str, Any], daily: bool) -> dict[str, Any] | None:
        """The latest engine report of the repo ``entry`` (``daily``: of a scheduled run only), None when it has none; a host error other
        than a missing workflow or project (404) is raised."""
        client = self.client(entry["host"])
        if isinstance(client, GitHub):
            return github_report(client, entry["repo"], daily)
        return gitlab_report(client, entry["repo"], entry["ref"], entry["job"], daily)

    def checkout(self, host: str, repo: str, commit: str, tree: Path, timeout: float) -> None:
        """``commit`` of ``repo`` in the new folder ``tree``. GitHub: a shallow fetch without credentials and ``git lfs pull`` (core keeps
        gradle-wrapper.jar in LFS), all within ``timeout`` seconds (``subprocess.TimeoutExpired``). GitLab: the repository archive, read with the token
        (``read_repository``)."""
        if timeout <= 0:
            raise subprocess.TimeoutExpired("checkout", 0)
        tree.mkdir(parents=True)
        if host != GITHUB:
            client = self.client(host)
            try:
                kinds.unpack(io.BytesIO(client.raw(f"projects/{quote(repo, safe='')}/repository/archive.tar.gz?sha={commit}")), tree)
            except GitLabError as error:
                if error.status in (401, 403, 404):
                    raise CommandError(f"{TOKENS.get(host, 'SCA_GITLAB_TOKEN')} cannot read {repo} (HTTP {error.status}): no such project or no access") from error
                raise
            except OSError as error:  # the socket timeout of the transport, a refused connection
                raise CommandError(f"no answer from {host} for the archive of {repo}: {error}") from error
            return
        env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""), "GIT_TERMINAL_PROMPT": "0"}
        end = time.monotonic() + timeout
        for command in (
            ["git", "init", "-q"],
            ["git", "lfs", "install", "--local"],
            ["git", "fetch", "-q", "--depth", "1", f"https://{host}/{repo}", commit],
            ["git", "checkout", "-q", "FETCH_HEAD"],
            ["git", "lfs", "pull"],
        ):
            if (p := subprocess.run(command, cwd=tree, env=env, text=True, capture_output=True, check=False, timeout=max(1, end - time.monotonic()))).returncode:
                raise CommandError(f"{' '.join(command[:2])} failed: {p.stderr.strip()[:150]}")


def github_report(gh: GitHub, repo: str, daily: bool) -> dict[str, Any] | None:
    """The report of the newest completed ``sca-scan.yml`` run (``daily``: event ``schedule`` only), whatever its age or conclusion."""
    try:
        runs = gh.get(f"repos/{repo}/actions/workflows/{WORKFLOW}/runs?per_page=10" + ("&event=schedule" if daily else ""))["workflow_runs"]
    except GitHubError as error:
        if error.status != 404:  # 404: the workflow file is not on the default branch
            raise
        return None
    run = next((r for r in runs if r["status"] == "completed"), None)  # an active run is replaced by the newest completed one
    if run is None:
        return None
    artifacts = gh.get(f"repos/{repo}/actions/runs/{run['id']}/artifacts")["artifacts"]
    found = next((a for a in artifacts if a["name"] == ARTIFACT and not a["expired"]), None)
    return report_of(gh.send("GET", gh.url(f"repos/{repo}/actions/artifacts/{found['id']}/zip")).body) if found else None


def gitlab_report(gl: GitLab, repo: str, ref: str | None, job: str, daily: bool) -> dict[str, Any] | None:
    """The report of the ``job`` of the newest completed pipeline on ``ref`` (default: the default branch) that has it (``daily``: scheduled
    pipelines only), whatever its age; only a successful job has one."""
    project = f"projects/{quote(repo, safe='')}"
    try:
        ref = ref or gl.get(project)["default_branch"]
        pipelines = gl.get(f"{project}/pipelines?ref={quote(ref, safe='')}&order_by=id&sort=desc&per_page={PIPELINES}" + ("&source=schedule" if daily else ""))
    except GitLabError as error:
        if error.status != 404:  # 404: no such project, or the token cannot see it
            raise
        return None
    for pipeline in (p for p in pipelines if p["status"] not in ACTIVE):
        if found := next((j for j in gl.pages(f"{project}/pipelines/{pipeline['id']}/jobs") if j["name"] == job), None):
            break
    else:
        return None
    expires = found.get("artifacts_expire_at")
    if found["status"] != "success" or (expires and datetime.fromisoformat(str(expires)) < datetime.now(UTC)) or not any(a["file_type"] == "archive" for a in found.get("artifacts") or ()):
        return None
    try:
        return report_of(gl.raw(f"{project}/jobs/{found['id']}/artifacts"))
    except GitLabError as error:
        if error.status != 404:  # erased: the same as expired
            raise
        return None
