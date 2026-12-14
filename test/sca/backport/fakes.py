"""In-memory worlds for the backport tests: ``FakeGitHub`` (the ``ghapi`` transport) and
``FakeRegistry``. No network, deterministic."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlsplit

from sca.backport.ghapi import Response

PER_PAGE = 30
ZERO = "0" * 40


def sha(*parts: object) -> str:
    return hashlib.sha1(json.dumps(parts, sort_keys=True).encode()).hexdigest()


class FakeGitHub:
    """One repo. ``refs`` name -> sha (``heads/x``), ``commits`` sha -> {tree, parents, message,
    author}, ``prs`` list of dicts; ``check_runs``, ``statuses``, ``rulesets``, ``artifacts``
    are served as given. ``inject(match, *statuses)`` makes the next calls whose URL contains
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

    def inject(self, match: str, *failures: int | tuple[int, Mapping[str, str]]) -> None:
        self.injected.append((match, list(failures)))

    def add_commit(self, message: str, parents: list[str], tree: str = "", author: str = "dev", login: str | None = None) -> str:
        """``author`` is the git author name; ``login`` the GitHub user it maps to (default: the name)."""
        commit = {"tree": tree, "parents": parents, "message": message,
                  "author": {"name": author, "email": f"{author}@example.com", "date": "2026-12-01T00:00:00Z"}, "login": login or author}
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
        if method == "GET" and (m := re.fullmatch(r"git/commits/([0-9a-f]+)", path)):
            if m[1] not in self.commits:
                return missing()
            commit = self.commits[m[1]]
            return reply({"sha": m[1], "tree": {"sha": commit["tree"]}, "parents": [{"sha": p} for p in commit["parents"]],
                          "message": commit["message"], "author": commit["author"]})
        if method == "GET" and (m := re.fullmatch(r"commits/([0-9a-f]+)", path)):
            if m[1] not in self.commits:
                return missing()
            commit = self.commits[m[1]]
            return reply({"sha": m[1], "parents": [{"sha": p} for p in commit["parents"]], "author": {"login": commit["login"]},
                          "commit": {"message": commit["message"], "author": commit["author"]}})
        if method == "GET" and (m := re.fullmatch(r"compare/(.+)\.\.\.(.+)", path)):
            return reply(self.compare(m[1], m[2]))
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

    def compare(self, base: str, head: str) -> dict:
        known = set(self.ancestors(base))
        chain = self.ancestors(head)
        merge_base = next(sha_ for sha_ in chain if sha_ in known)
        ahead = [sha_ for sha_ in reversed(chain) if sha_ not in known]
        return {"merge_base_commit": {"sha": merge_base},
                "commits": [{"sha": sha_, "parents": [{"sha": p} for p in self.commits[sha_]["parents"]]} for sha_ in ahead]}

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
        self.poms: dict[tuple[str, str, str], str] = {}  # (group, artifact, version)

    def release_age(self, ecosystem: str, package: str, version: str) -> timedelta:
        return self.now - self.released[ecosystem, package, version]

    def digest(self, image: str, tag: str) -> str:
        return self.digests[image, tag]

    def image_tags(self, image: str) -> list[str]:
        return self.tags[image]

    def pom(self, group: str, artifact: str, version: str) -> str:
        return self.poms[group, artifact, version]
