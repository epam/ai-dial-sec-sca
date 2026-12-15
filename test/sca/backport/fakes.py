"""In-memory worlds for the backport tests: ``FakeGitHub`` (the ``ghapi`` transport) and
``FakeRegistry``. No network, deterministic."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import zipfile
from collections.abc import Mapping
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlsplit

from sca.backport.ghapi import Response
from sca.backport.registry import Denied, Registry

PER_PAGE = 30
ZERO = "0" * 40
SIGNED = "signed.example"  # host of the artifact download redirect


def sha(*parts: object) -> str:
    return hashlib.sha1(json.dumps(parts, sort_keys=True).encode()).hexdigest()


class FakeGitHub:
    """One repo. ``refs`` name -> sha (``heads/x``), ``commits`` sha -> {tree, parents, message,
    author, files, date}, ``prs`` list of dicts; ``check_runs``, ``statuses``, ``rulesets``,
    ``artifacts`` are served as given. ``runs`` are workflow runs (newest first), ``run_artifacts``
    run id -> [{name, files}] (zip downloads redirect to ``SIGNED``), ``branch_rules`` branch ->
    rules, ``protection`` branch -> classic required contexts, ``contents`` path -> text. ``inject(match, *statuses)`` makes the next calls whose URL contains
    ``match`` fail with those statuses (``(status, headers)`` for headers)."""

    def __init__(self, repo: str = "example/repo") -> None:
        self.repo = repo
        self.refs: dict[str, str] = {}
        self.commits: dict[str, dict] = {}
        self.trees: dict[str, dict] = {}
        self.blobs: dict[str, str] = {}
        self.prs: list[dict] = []
        self.labels: dict[int, list[str]] = {}
        self.check_runs: dict[str, list[dict]] = {}
        self.statuses: dict[str, list[dict]] = {}
        self.rulesets: list[dict] = []
        self.artifacts: list[dict] = []
        self.calls: list[tuple[str, str]] = []
        self.injected: list[tuple[str, list]] = []
        self.runs: list[dict] = []
        self.run_artifacts: dict[int, list[dict]] = {}
        self.branch_rules: dict[str, list[dict]] = {}
        self.protection: dict[str, list[str]] = {}
        self.contents: dict[str, str] = {}
        self.tree_paths: list[str] = []  # the files of every tree (``GET git/trees``)
        self.signed_headers: list[Mapping[str, str]] = []
        self.signed: dict[str, bytes] = {}

    def inject(self, match: str, *failures: int | tuple[int, Mapping[str, str]]) -> None:
        self.injected.append((match, list(failures)))

    def add_commit(self, message: str, parents: list[str], tree: str = "", author: str = "dev", login: str | None = None,
                   files: list[str] | None = None, date: str = "2026-12-01T00:00:00Z") -> str:
        """``author`` is the git author name; ``login`` the GitHub user it maps to (default: the name)."""
        commit = {"tree": tree, "parents": parents, "message": message, "login": login or author, "files": files or [], "date": date,
                  "author": {"name": author, "email": f"{author}@example.com", "date": date}}
        self.commits[digest := sha(commit)] = commit
        return digest

    def ancestors(self, head: str) -> list[str]:
        """``head`` and its ancestors, newest first (breadth first)."""
        seen, queue = [], [head]
        while queue:
            if (current := queue.pop(0)) not in seen:
                seen.append(current)
                queue += self.commits[current]["parents"]
        return seen

    def __call__(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Response:
        self.calls.append((method, url))
        for entry in self.injected:
            if entry[0] in url and entry[1]:
                failure = entry[1].pop(0)
                status, extra = failure if isinstance(failure, tuple) else (failure, {})
                return reply({"message": f"injected {status}"}, status, extra)
        parts = urlsplit(url)
        if parts.netloc == SIGNED:
            self.signed_headers.append(headers)
            return Response(200, self.signed.pop(parts.path))
        path, query = parts.path, {k: v[0] for k, v in parse_qs(parts.query).items()}
        payload = json.loads(body) if body else None
        if path == "/graphql":
            return reply(self.graphql(payload))
        prefix = f"/repos/{self.repo}/"
        if not path.startswith(prefix):
            return reply({"message": "Not Found"}, 404)
        return self.rest(method, path[len(prefix) :], query, payload, url)

    def rest(self, method: str, path: str, query: dict, payload: dict | None, url: str) -> Response:
        if method == "GET" and (m := re.fullmatch(r"git/ref/(.+)", path)):
            return reply({"ref": f"refs/{m[1]}", "object": {"sha": self.refs[m[1]]}}) if m[1] in self.refs else missing()
        if method == "POST" and path == "git/refs":
            name = payload["ref"].removeprefix("refs/")
            if name in self.refs:
                return reply({"message": "Reference already exists"}, 422)
            self.refs[name] = payload["sha"]
            return reply({"ref": payload["ref"], "object": {"sha": payload["sha"]}}, 201)
        if method == "POST" and path == "git/blobs":
            self.blobs[digest := sha(payload)] = payload["content"]
            return reply({"sha": digest}, 201)
        if method == "POST" and path == "git/trees":
            self.trees[digest := sha(payload)] = payload
            return reply({"sha": digest}, 201)
        if method == "POST" and path == "git/commits":
            author = payload.get("author", {})
            digest = self.add_commit(payload["message"], payload["parents"], payload["tree"], author.get("name", "dev"))
            return reply({"sha": digest}, 201)
        if method == "GET" and re.fullmatch(r"git/trees/[0-9a-f]+", path):
            return reply({"truncated": False, "tree": [{"path": p, "type": "blob"} for p in self.tree_paths]})
        if method == "GET" and (m := re.fullmatch(r"git/commits/([0-9a-f]+)", path)):
            if m[1] not in self.commits:
                return missing()
            commit = self.commits[m[1]]
            return reply({"sha": m[1], "tree": {"sha": commit["tree"]}, "parents": [{"sha": p} for p in commit["parents"]],
                          "message": commit["message"], "author": commit["author"]})
        if method == "GET" and (m := re.fullmatch(r"commits/([0-9a-f]+)", path)):
            return reply({"sha": m[1], **self.commit_view(m[1])}) if m[1] in self.commits else missing()
        if method == "GET" and (m := re.fullmatch(r"git/matching-refs/(.+)", path)):
            found = [{"ref": f"refs/{n}", "object": {"sha": s}} for n, s in self.refs.items() if n.startswith(m[1])]
            return paged(found, query, url)
        if method == "GET" and (m := re.fullmatch(r"compare/(.+)\.\.\.(.+)", path)):
            return reply(self.compare(m[1], m[2], query))
        if method == "GET" and (m := re.fullmatch(r"contents/(.+)", path)):
            if m[1] not in self.contents:
                return missing()
            return reply({"content": base64.b64encode(self.contents[m[1]].encode()).decode(), "encoding": "base64"})
        if method == "GET" and (m := re.fullmatch(r"branches/(.+)", path)):
            if f"heads/{m[1]}" not in self.refs:
                return missing()
            protection = {"required_status_checks": {"contexts": self.protection[m[1]]}} if m[1] in self.protection else {}
            return reply({"name": m[1], "protection": protection})
        if method == "GET" and (m := re.fullmatch(r"rules/branches/(.+)", path)):
            return paged(self.branch_rules.get(m[1], []), query, url)
        if method == "GET" and (m := re.fullmatch(r"actions/workflows/(.+)/runs", path)):
            found = [r for r in self.runs if (r.get("conclusion") == "success" or query.get("status") != "success")
                     and r.get("head_branch", query.get("branch")) == query.get("branch", r.get("head_branch"))]
            return paged(found, query, url, "workflow_runs")
        if method == "GET" and (m := re.fullmatch(r"actions/runs/(\d+)/artifacts", path)):
            listed = [{"id": 1000 * int(m[1]) + i, "name": a["name"], "expired": a.get("expired", False),
                       "archive_download_url": f"https://api.github.com/repos/{self.repo}/actions/artifacts/{1000 * int(m[1]) + i}/zip"}
                      for i, a in enumerate(self.run_artifacts.get(int(m[1]), [])) if query.get("name") in (None, a["name"])]
            return reply({"artifacts": listed, "total_count": len(listed)})
        if method == "GET" and (m := re.fullmatch(r"actions/artifacts/(\d+)/zip", path)):
            run, index = divmod(int(m[1]), 1000)
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                for name, content in self.run_artifacts[run][index]["files"].items():
                    archive.writestr(name, content)
            self.signed[f"/{m[1]}.zip"] = buffer.getvalue()
            return Response(302, b"", {"location": f"https://{SIGNED}/{m[1]}.zip"})
        if method == "GET" and path == "pulls":
            head = query.get("head", "").split(":")[-1]
            state = query.get("state", "open")
            found = [p for p in self.prs if (not head or p["head"]["ref"] == head) and state in ("all", p["state"])]
            return paged(sorted(found, key=lambda p: -p["number"]), query, url)  # newest first
        if method == "POST" and path == "pulls":
            if any(p["head"]["ref"] == payload["head"] and p["state"] == "open" for p in self.prs):
                message = f"A pull request already exists for {self.repo.split('/')[0]}:{payload['head']}."
                return reply({"message": "Validation Failed", "errors": [{"resource": "PullRequest", "code": "custom", "message": message}]}, 422)
            pr = {"number": len(self.prs) + 1, "state": "open", "draft": payload.get("draft", False),
                  "title": payload["title"], "body": payload.get("body", ""),
                  "head": {"ref": payload["head"]}, "base": {"ref": payload["base"]}}
            self.prs.append(pr)
            return reply(pr, 201)
        if method == "PATCH" and (m := re.fullmatch(r"pulls/(\d+)", path)):
            pr = self.prs[int(m[1]) - 1]
            pr.update(payload)
            return reply(pr)
        if method == "POST" and (m := re.fullmatch(r"issues/(\d+)/labels", path)):
            self.labels.setdefault(int(m[1]), []).extend(payload["labels"])
            return reply([{"name": name} for name in self.labels[int(m[1])]])
        if method == "GET" and (m := re.fullmatch(r"commits/([0-9a-f]+)/check-runs", path)):
            return paged(self.check_runs.get(m[1], []), query, url, "check_runs")
        if method == "GET" and (m := re.fullmatch(r"commits/([0-9a-f]+)/statuses", path)):
            return paged(self.statuses.get(m[1], []), query, url)
        if method == "GET" and path == "rulesets":
            return paged(self.rulesets, query, url)
        if method == "GET" and path == "actions/artifacts":
            return paged(self.artifacts, query, url, "artifacts")
        return missing()

    def commit_view(self, digest: str) -> dict:
        """``GET commits/{sha}``: ``author.login`` (the user), ``commit.author`` (git), ``files``."""
        commit = self.commits[digest]
        return {"parents": [{"sha": p} for p in commit["parents"]], "author": {"login": commit["login"]},
                "commit": {"message": commit["message"], "author": commit["author"], "committer": {"date": commit["date"]}},
                "files": [{"filename": name} for name in commit["files"]]}

    def compare(self, base: str, head: str, query: dict) -> dict:
        base, head = (self.refs.get(f"heads/{name}") or self.refs.get(f"tags/{name}") or name for name in (base, head))
        known = set(self.ancestors(base))
        chain = self.ancestors(head)
        merge_base = next(sha_ for sha_ in chain if sha_ in known)
        ahead = [sha_ for sha_ in reversed(chain) if sha_ not in known]
        size, page = int(query.get("per_page", PER_PAGE)), int(query.get("page", 1))
        status = "identical" if base == head else "behind" if head in self.ancestors(base) else "ahead" if base in known and merge_base == base else "diverged"
        return {"merge_base_commit": {"sha": merge_base}, "status": status, "total_commits": len(ahead),
                "commits": [{"sha": sha_, **self.commit_view(sha_)} for sha_ in ahead[(page - 1) * size : page * size]]}

    def graphql(self, payload: dict) -> dict:
        """``updateRefs``: every update needs the ref at its ``beforeOid`` (the lease; all zeros = the ref
        must not exist yet) and, unless ``force``, must move it forward (a fast-forward)."""
        updates = payload["variables"]["input"]["refUpdates"]
        for update in updates:
            name = update["name"].removeprefix("refs/")
            current = self.refs.get(name)
            if (None if update["beforeOid"] == ZERO else update["beforeOid"]) != current:
                return {"data": None, "errors": [{"path": ["updateRefs"], "message": f"Expected {update['beforeOid']} but ref {name} is {current}"}]}
            if current and not update.get("force") and current not in self.ancestors(update["afterOid"]):
                return {"data": None, "errors": [{"path": ["updateRefs"], "message": f"Ref {name} is not a fast-forward"}]}
        for update in updates:
            self.refs[update["name"].removeprefix("refs/")] = update["afterOid"]
        return {"data": {"updateRefs": {"clientMutationId": None}}}


def reply(data: object, status: int = 200, headers: Mapping[str, str] | None = None) -> Response:
    return Response(status, json.dumps(data).encode(), dict(headers or {}))


def missing() -> Response:
    return reply({"message": "Not Found"}, 404)


def paged(items: list, query: dict, url: str, key: str | None = None) -> Response:
    """One page of ``items`` (``per_page``, ``page``) with the ``Link`` header."""
    size, page = int(query.get("per_page", PER_PAGE)), int(query.get("page", 1))
    chunk = items[(page - 1) * size : page * size]
    headers = {}
    if page * size < len(items):
        base = url.split("?")[0]
        headers["link"] = f'<{base}?{"&".join(f"{k}={v}" for k, v in {**query, "page": page + 1}.items())}>; rel="next"'
    return reply({key: chunk, "total_count": len(items)} if key else chunk, 200, headers)


class FakeRegistry:
    """Package release dates, image digests and tags, poms; all set by the test."""

    def __init__(self, now: datetime) -> None:
        self.now = now
        self.released: dict[tuple[str, str, str], datetime] = {}  # (ecosystem, package, version)
        self.digests: dict[tuple[str, str], str] = {}  # (image, tag) -> index digest
        self.tags: dict[str, list[str]] = {}
        self.private: set[str] = set()  # images whose registry wants credentials
        self.poms: dict[tuple[str, str, str], str] = {}  # (group, artifact, version)
        self.available: dict[tuple[str, str], list[str]] = {}  # (ecosystem, package) -> published versions, oldest first

    def versions(self, ecosystem: str, package: str) -> list[str]:
        return self.available[ecosystem, package]

    fix_versions = Registry.fix_versions

    def release_age(self, ecosystem: str, package: str, version: str) -> timedelta:
        return self.now - self.released[ecosystem, package, version]

    def digest(self, image: str, tag: str) -> str:
        if image in self.private:
            raise Denied(image)
        if (image, tag) not in self.digests:
            raise LookupError(image)
        return self.digests[image, tag]

    def image_tags(self, image: str) -> list[str]:
        if image in self.private:
            raise Denied(image)
        return self.tags.get(image, [])

    def pom(self, group: str, artifact: str, version: str) -> str:
        return self.poms[group, artifact, version]
