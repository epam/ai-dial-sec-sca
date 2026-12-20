"""``FakeGitLab``: the REST verbs the GitLab adapter uses, as the ``glapi`` transport; its project is a local git repo (``origin``, also the push target of the
adapter), so branches, tags, files and shas are the repo's. Merge requests, notes, pipelines and jobs are dicts. The shapes are those of GitLab 17 (checked
with read-only calls on a real project)."""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable, Mapping
from urllib.parse import parse_qs, unquote, urlsplit

from sca.backport.forge.glapi import Response

PROJECT, WEB = "example/repo", "https://gitlab.example.com/example/repo"


def reply(data, status: int = 200, headers: Mapping[str, str] | None = None) -> Response:
    return Response(status, json.dumps(data).encode(), dict(headers or {}))


def missing() -> Response:
    return reply({"message": "404 Not Found"}, 404)


class FakeGitLab:
    """``origin``: the repo (a ``GitRepo`` or anything with ``path``); ``files``: path -> bytes over the tree (the policy); ``mrs``: iid -> the raw MR (its ``sha``
    follows the source branch while it is open); ``notes``: iid -> [{body, system, author}]; ``pipelines``: id -> {status, sha, ref, updated_at, jobs}; ``artifacts``:
    job id -> {file: text}. ``before(match, action)`` runs ``action`` once before the next call whose URL contains ``match``; ``inject(match, *statuses)`` fails the
    next calls that match with those statuses (``(status, headers)`` for headers)."""

    def __init__(self, project: str = PROJECT, origin=None) -> None:
        self.project, self.origin = project, origin
        self.files: dict[str, bytes] = {}
        self.mrs: dict[int, dict] = {}
        self.notes: dict[int, list[dict]] = {}
        self.pipelines: dict[int, dict] = {}
        self.artifacts: dict[int, dict[str, str]] = {}
        self.calls: list[tuple[str, str]] = []
        self.tokens: list[str] = []
        self.payloads: list[object] = []
        self.hooks: list[tuple[str, Callable[[], None]]] = []
        self.injected: list[tuple[str, list]] = []
        self.ci_config_path = ""
        self.auto_green = False  # a commit or an MR head without a pipeline of its own gets a green one (a repo whose CI always runs)
        self.honours_draft = True  # False: a host that ignores the ``Draft: `` prefix
        self.head_pipelines: dict[int, int] = {}  # iid -> pipeline id, over the pipeline of the MR's sha

    def before(self, match: str, action: Callable[[], None]) -> None:
        self.hooks.append((match, action))

    def inject(self, match: str, *failures) -> None:
        self.injected.append((match, list(failures)))

    def git(self, *args: str) -> str | None:
        done = subprocess.run(["git", "-C", str(self.origin.path), *args], capture_output=True, text=True, encoding="utf-8")
        return done.stdout.strip() if done.returncode == 0 else None

    def refs(self, kind: str = "heads") -> dict[str, str]:
        out = self.git("for-each-ref", "--format=%(refname) %(objectname)", f"refs/{kind}") or ""
        return {name.removeprefix(f"refs/{kind}/"): sha for name, sha in (line.split() for line in out.splitlines())}

    def mr(self, iid: int) -> dict:
        """The MR as GitLab shows it: an open one has the tip of its source branch as ``sha``."""
        raw = dict(self.mrs[iid])
        if raw["state"] == "opened" and (tip := self.refs().get(raw["source_branch"])):
            raw["sha"] = tip
        return raw

    def pipeline(self, sha: str) -> dict | None:
        found = [{"id": i, **p} for i, p in self.pipelines.items() if p["sha"] == sha and p.get("ref") is None]
        green = {"id": 9000, "status": "success", "sha": sha, "jobs": []}
        return max(found, key=lambda p: p["id"]) if found else green if self.auto_green else None

    def __call__(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Response:
        self.calls.append((method, url))
        self.tokens.append(headers.get("PRIVATE-TOKEN", ""))
        self.payloads.append(payload := json.loads(body) if body else None)
        for index, (match, action) in enumerate(self.hooks):
            if match in url:
                del self.hooks[index]
                action()
                break
        for entry in self.injected:
            if entry[0] in url and entry[1]:
                failure = entry[1].pop(0)
                status, extra = failure if isinstance(failure, tuple) else (failure, {})
                return reply({"message": f"injected {status}"}, status, extra)
        parts = urlsplit(url)
        prefix = f"/api/v4/projects/{self.project.replace('/', '%2F')}"
        if parts.path != prefix and not parts.path.startswith(prefix + "/"):
            return missing()
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        return self.rest(method, parts.path[len(prefix) :].lstrip("/"), query, payload)

    def rest(self, method: str, path: str, query: dict, payload: dict | None) -> Response:
        if method == "GET" and path == "":
            return reply({"id": 42, "path_with_namespace": self.project, "web_url": WEB, "http_url_to_repo": WEB + ".git", "ci_config_path": self.ci_config_path})
        if method == "GET" and (m := re.fullmatch(r"repository/branches/(.+)", path)):
            tip = self.refs().get(unquote(m[1]))
            return reply({"name": unquote(m[1]), "commit": {"id": tip}}) if tip else missing()
        if method == "GET" and path == "repository/branches":
            prefix = query.get("search", "").removeprefix("^")
            return reply([{"name": n, "commit": {"id": s}} for n, s in self.refs().items() if n.startswith(prefix)])
        if method == "GET" and path == "repository/tags":
            return reply([{"name": n, "commit": {"id": s}} for n, s in self.refs("tags").items()])
        if method == "GET" and (m := re.fullmatch(r"repository/files/(.+)/raw", path)):
            name = unquote(m[1])
            data = self.files.get(name)
            if data is None and (shown := subprocess.run(["git", "-C", str(self.origin.path), "show", f"{query['ref']}:{name}"], capture_output=True)).returncode == 0:
                data = shown.stdout
            return Response(200, data) if data is not None else missing()
        if method == "GET" and path == "merge_requests":
            keep = [self.mr(i) for i in sorted(self.mrs) if query.get("state", "all") in ("all", self.mrs[i]["state"]) and query.get("source_branch", self.mrs[i]["source_branch"]) == self.mrs[i]["source_branch"]]
            return reply(keep)
        if method == "GET" and (m := re.fullmatch(r"merge_requests/(\d+)", path)):
            if int(m[1]) not in self.mrs:
                return missing()
            raw = self.mr(int(m[1]))
            head = ({"id": self.head_pipelines[int(m[1])], **self.pipelines[self.head_pipelines[int(m[1])]]} if int(m[1]) in self.head_pipelines else self.pipeline(raw["sha"]))
            return reply({**raw, "head_pipeline": {"id": head["id"], "status": head["status"], "sha": head["sha"], "ref": head.get("mr_ref", f"refs/merge-requests/{raw['iid']}/head")} if head else None})
        if method == "GET" and (m := re.fullmatch(r"merge_requests/(\d+)/notes", path)):
            return reply(self.notes.get(int(m[1]), []))
        if method == "POST" and path == "merge_requests":
            if any(r["source_branch"] == payload["source_branch"] and r["state"] == "opened" for r in self.mrs.values()):
                return reply({"message": ["Another open merge request already exists for this source branch: !1"]}, 409)
            iid = len(self.mrs) + 1
            self.mrs[iid] = {"iid": iid, "state": "opened", "title": payload["title"], "draft": self.honours_draft and payload["title"].startswith("Draft: "), "description": payload.get("description"),
                             "labels": [], "source_branch": payload["source_branch"], "target_branch": payload["target_branch"], "sha": self.refs().get(payload["source_branch"]),
                             "merge_commit_sha": None, "squash_commit_sha": None, "source_project_id": 42, "target_project_id": 42, "web_url": f"{WEB}/-/merge_requests/{iid}"}
            return reply(self.mr(iid), 201)
        if method == "PUT" and (m := re.fullmatch(r"merge_requests/(\d+)", path)):
            raw = self.mrs[int(m[1])]
            for key, value in payload.items():
                if key == "state_event":
                    raw["state"] = "closed"
                elif key == "add_labels":
                    raw["labels"] = sorted({*raw["labels"], value})
                elif key == "remove_labels":
                    raw["labels"] = [x for x in raw["labels"] if x != value]
                else:
                    raw[key] = value
            return reply(self.mr(int(m[1])))
        if method == "POST" and (m := re.fullmatch(r"merge_requests/(\d+)/notes", path)):
            self.notes.setdefault(int(m[1]), []).append({"id": sum(map(len, self.notes.values())) + 1, "body": payload["body"], "system": False, "author": {"username": "backport-bot"}})
            return reply(self.notes[int(m[1])][-1], 201)
        if method == "GET" and path == "pipelines":
            if "sha" in query:
                found = [{"id": i, **p} for i, p in self.pipelines.items() if p["sha"] == query["sha"]] or ([self.pipeline(query["sha"])] if self.auto_green else [])
            else:
                found = [{"id": i, **p} for i, p in self.pipelines.items() if p.get("ref") == query["ref"] and p["status"] == query["status"]]
            return reply(sorted(found, key=lambda p: -p["id"])[: int(query.get("per_page", 100))])
        if method == "GET" and (m := re.fullmatch(r"pipelines/(\d+)/jobs", path)):
            return reply(self.pipelines[int(m[1])]["jobs"]) if int(m[1]) in self.pipelines else missing()
        if method == "GET" and (m := re.fullmatch(r"jobs/(\d+)/artifacts/(.+)", path)):
            text = self.artifacts.get(int(m[1]), {}).get(m[2])
            return Response(200, text.encode()) if text is not None else missing()
        return reply({"message": "404 Not Found"}, 404)
