"""In-memory worlds for the backport tests: ``FakeGitHub`` (the ``ghapi`` transport) and
``FakeRegistry``. No network, deterministic."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import zipfile
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, unquote, urlsplit

from sca.backport.forge.ghapi import Response
from sca.backport.gitrepo import Git
from sca.backport.registry import Denied, Registry

PER_PAGE = 30
ZERO = "0" * 40
SIGNED = "signed.example"  # host of the artifact download redirect
TREE_MODE = "40000"  # a directory entry in a git tree object


def sha(*parts: object) -> str:
    return hashlib.sha1(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def git_id(kind: str, data: bytes) -> str:
    """The git object id: sha1 of ``<kind> <size>\\0`` and the object text."""
    return hashlib.sha1(f"{kind} {len(data)}".encode() + b"\0" + data).hexdigest()


def git_time(date: str) -> str:
    """``<seconds> <+hhmm>`` of an ISO date (no offset = UTC); a bad date is a ValueError."""
    moment = datetime.fromisoformat(date)
    moment = moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    offset = int(moment.utcoffset().total_seconds() // 60)
    return f"{int(moment.timestamp())} {'-' if offset < 0 else '+'}{abs(offset) // 60:02d}{abs(offset) % 60:02d}"


class FakeGitHub:
    """One repo. ``refs`` name -> sha (``heads/x``), ``commits`` sha -> {tree, parents, message,
    author, files, date}, ``prs`` list of dicts; ``check_runs``, ``statuses``, ``rulesets``,
    ``artifacts`` are served as given. ``runs`` are workflow runs (newest first), ``run_artifacts``
    run id -> [{name, files}] (zip downloads redirect to ``SIGNED``), ``branch_rules`` branch ->
    rules, ``protection`` branch -> classic required contexts, ``contents`` path -> text. ``inject(match, *statuses)`` makes the next calls whose URL contains
    ``match`` fail with those statuses (``(status, headers)`` for headers).

    Objects written through the API are real git objects (the ids of ``git hash-object``, ``git mktree``,
    ``git commit-tree``): ``blobs`` id -> bytes, ``trees`` id -> [(mode, name, id)] (git order),
    ``commits`` as above plus ``committer``. A commit whose ``tree`` is not a tree made here keeps the
    old synthetic id. ``signing`` on gives every created commit a fresh id (a signature would), ``tokens``
    is the token and ``payloads`` the JSON body of each call in ``calls``, ``comments`` issue -> [body], ``before(match, action)`` runs
    ``action`` once before the next call whose URL contains ``match``."""

    def __init__(self, repo: str = "example/repo") -> None:
        self.repo = repo
        self.refs: dict[str, str] = {}
        self.commits: dict[str, dict] = {}
        self.trees: dict[str, list[tuple[str, str, str]]] = {}
        self.blobs: dict[str, bytes] = {}
        self.prs: list[dict] = []
        self.labels: dict[int, list[str]] = {}
        self.check_runs: dict[str, list[dict]] = {}
        self.jobs: dict[int, dict] = {}  # job (= check run) id -> its jobs API record, ``{"steps": [...]}``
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
        self.contents_at: dict[tuple[str, str], str] = {}  # (ref, path) -> text: a file at one commit, over ``contents``
        self.tree_paths: list[str] = []  # the files of every tree (``GET git/trees``)
        self.signed_headers: list[Mapping[str, str]] = []
        self.signed: dict[str, bytes] = {}
        self.comments: dict[int, list[str]] = {}
        self.tokens: list[str] = []
        self.hooks: list[tuple[str, Callable[[], None]]] = []
        self.signing = False
        self.signatures = 0
        self.repository_id = "R_fake"
        self.logins: dict[str, str] = {}  # token -> the login GitHub shows as the author of a comment (default: the token)
        self.comment_logins: dict[int, list[str]] = {}
        self.ref_updates: list[dict] = []  # the ``refUpdates`` of every ``updateRefs`` that went through
        self.users: dict[str, int] = {}  # login -> user id (``GET users/<login>``)
        self.payloads: list[object] = []  # the JSON body of each call in ``calls`` (None without one)
        self.mirror: Git | None = None  # a bare repo that gets every commit too: its shas are the real ones (the evaluation reads git)

    def before(self, match: str, action: Callable[[], None]) -> None:
        self.hooks.append((match, action))

    def inject(self, match: str, *failures: int | tuple[int, Mapping[str, str]]) -> None:
        self.injected.append((match, list(failures)))

    def add_commit(self, message: str, parents: list[str], tree: str = "", author: str = "dev", login: str | None = None,
                   files: list[str] | None = None, date: str = "2026-12-01T00:00:00Z") -> str:
        """``author`` is the git author name; ``login`` the GitHub user it maps to (default: the name)."""
        commit = {"tree": tree, "parents": parents, "message": message, "login": login or author, "files": files or [], "date": date,
                  "author": {"name": author, "email": f"{author}@example.com", "date": date}}
        digest = self.mirrored(message, parents, files or [], author, date) if self.mirror else sha(commit)
        self.commits[digest] = commit
        return digest

    def mirrored(self, message: str, parents: list[str], files: list[str], author: str, date: str) -> str:
        """The commit in ``mirror``: the tree of its first parent with each file of ``files`` changed (its text is unique to the commit)."""
        g, env = self.mirror, {"GIT_INDEX_FILE": str(self.mirror.path / "index"), "GIT_AUTHOR_NAME": author, "GIT_AUTHOR_EMAIL": f"{author}@example.com",
                               "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
        g.raw("read-tree", *(parents[:1] or ["--empty"]), env=env)
        for name in files:
            blob = g.raw("hash-object", "-w", "--stdin", input=f"{message} {name} {len(self.commits)}".encode()).stdout.decode().strip()
            g.raw("update-index", "--add", "--cacheinfo", f"100644,{blob},{name}", env=env)
        tree = g.raw("write-tree", env=env).stdout.decode().strip()
        return g.raw("commit-tree", tree, *(a for p in parents for a in ("-p", p)), "-m", message, env=env).stdout.decode().strip()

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
        self.tokens.append(headers.get("Authorization", "").removeprefix("Bearer "))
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
        if parts.netloc == SIGNED:
            self.signed_headers.append(headers)
            return Response(200, self.signed.pop(parts.path))
        path, query = parts.path, {k: v[0] for k, v in parse_qs(parts.query).items()}
        if path == "/graphql":
            return reply(self.graphql(payload))
        prefix = f"/repos/{self.repo}/"
        if method == "GET" and path.startswith("/users/"):
            return reply({"login": unquote(path[7:]), "id": self.users[unquote(path[7:])]}) if unquote(path[7:]) in self.users else missing()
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
            data = base64.b64decode(payload["content"]) if payload.get("encoding") == "base64" else payload["content"].encode()
            self.blobs[digest := git_id("blob", data)] = data
            return reply({"sha": digest}, 201)
        if method == "GET" and (m := re.fullmatch(r"git/blobs/([0-9a-f]+)", path)):
            if m[1] not in self.blobs:
                return missing()
            return reply({"sha": m[1], "encoding": "base64", "content": base64.b64encode(self.blobs[m[1]]).decode(), "size": len(self.blobs[m[1]])})
        if method == "POST" and path == "git/trees":
            return self.make_tree(payload)
        if method == "POST" and path == "git/commits":
            return self.make_commit(payload)
        if method == "POST" and (m := re.fullmatch(r"issues/(\d+)/comments", path)):
            self.comments.setdefault(int(m[1]), []).append(payload["body"])
            self.comment_logins.setdefault(int(m[1]), []).append(self.logins.get(self.tokens[-1], self.tokens[-1]))
            return reply({"id": sum(map(len, self.comments.values())), "body": payload["body"]}, 201)
        if method == "GET" and (m := re.fullmatch(r"issues/(\d+)/comments", path)):
            n = int(m[1])
            return paged([{"id": i + 1, "body": b, "user": {"login": login}} for i, (b, login) in enumerate(zip(self.comments.get(n, []), self.comment_logins.get(n, [])))], query, url)
        if method == "GET" and (m := re.fullmatch(r"git/trees/([0-9a-f]+)", path)):
            if m[1] in self.trees:
                files = self.flatten(m[1]) if query.get("recursive") else {n: (mode, s) for mode, n, s in self.trees[m[1]]}
                return reply({"sha": m[1], "truncated": False, "tree": [{"path": p, "mode": mode, "sha": s, "type": "tree" if mode == TREE_MODE else "blob"}
                                                                          for p, (mode, s) in files.items()]})
            return reply({"truncated": False, "tree": [{"path": p, "type": "blob"} for p in self.tree_paths]})
        if method == "GET" and (m := re.fullmatch(r"git/commits/([0-9a-f]+)", path)):
            if m[1] not in self.commits:
                return missing()
            commit = self.commits[m[1]]
            return reply({"sha": m[1], "tree": {"sha": commit["tree"]}, "parents": [{"sha": p} for p in commit["parents"]],
                          "message": commit["message"], "author": commit["author"], "committer": commit.get("committer", commit["author"])})
        if method == "GET" and (m := re.fullmatch(r"commits/([0-9a-f]+)", path)):
            return reply({"sha": m[1], **self.commit_view(m[1])}) if m[1] in self.commits else missing()
        if method == "GET" and (m := re.fullmatch(r"git/matching-refs/(.+)", path)):
            found = [{"ref": f"refs/{n}", "object": {"sha": s}} for n, s in self.refs.items() if n.startswith(m[1])]
            return paged(found, query, url)
        if method == "GET" and (m := re.fullmatch(r"compare/(.+)\.\.\.(.+)", path)):
            return reply(self.compare(m[1], m[2], query)) if all(self.refs.get(f"heads/{n}") or self.refs.get(f"tags/{n}") or n in self.commits for n in m.groups()) else missing()
        if method == "GET" and (m := re.fullmatch(r"contents/(.+)", path)):
            if (text := self.contents_at.get((query.get("ref", ""), m[1]), self.contents.get(m[1]))) is None:
                return missing()
            return reply({"content": base64.b64encode(text.encode()).decode(), "encoding": "base64"})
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
                  "title": payload["title"], "body": payload.get("body", ""), "labels": [], "merged_at": None, "merge_commit_sha": None,
                  "html_url": f"https://github.com/{self.repo}/pull/{len(self.prs) + 1}",
                  "head": {"ref": payload["head"], "sha": self.refs.get(f"heads/{payload['head']}"), "repo": {"full_name": self.repo}}, "base": {"ref": payload["base"]}}
            self.prs.append(pr)
            return reply(pr, 201)
        if method == "GET" and (m := re.fullmatch(r"pulls/(\d+)", path)):
            return reply(self.prs[int(m[1]) - 1]) if 0 < int(m[1]) <= len(self.prs) else missing()
        if method == "PATCH" and (m := re.fullmatch(r"pulls/(\d+)", path)):
            pr = self.prs[int(m[1]) - 1]
            pr.update(payload)
            return reply(pr)
        if method == "POST" and (m := re.fullmatch(r"issues/(\d+)/labels", path)):
            labels = self.issue_labels(int(m[1]))
            self.set_labels(int(m[1]), [*labels, *(x for x in payload["labels"] if x not in labels)])
            return reply([{"name": name} for name in self.labels[int(m[1])]])
        if method == "DELETE" and (m := re.fullmatch(r"issues/(\d+)/labels/(.+)", path)):
            labels = self.issue_labels(int(m[1]))
            if (name := unquote(m[2])) not in labels:
                return reply({"message": "Label does not exist"}, 404)
            self.set_labels(int(m[1]), [x for x in labels if x != name])
            return reply([{"name": label} for label in self.labels[int(m[1])]])
        if method == "GET" and (m := re.fullmatch(r"commits/([0-9a-f]+)/check-runs", path)):
            return paged(self.check_runs.get(m[1], []), query, url, "check_runs")
        if method == "GET" and (m := re.fullmatch(r"actions/jobs/(\d+)", path)):
            return reply(self.jobs[int(m[1])]) if int(m[1]) in self.jobs else missing()
        if method == "GET" and (m := re.fullmatch(r"commits/([0-9a-f]+)/statuses", path)):
            return paged(self.statuses.get(m[1], []), query, url)
        if method == "GET" and path == "rulesets":
            return paged(self.rulesets, query, url)
        if method == "GET" and path == "actions/artifacts":
            return paged(self.artifacts, query, url, "artifacts")
        return missing()

    def issue_labels(self, n: int) -> list[str]:
        """The labels of issue ``n``: those of the PR of that number when there is one (``prs[n - 1]["labels"]``), else ``labels[n]``."""
        if 0 < n <= len(self.prs):
            self.labels[n] = [label["name"] for label in self.prs[n - 1].get("labels", [])]
        return self.labels.setdefault(n, [])

    def set_labels(self, n: int, names: list[str]) -> None:
        self.labels[n] = names
        if 0 < n <= len(self.prs):
            self.prs[n - 1]["labels"] = [{"name": name} for name in names]

    def flatten(self, tree: str) -> dict[str, tuple[str, str]]:
        """Path -> (mode, id) of every file below ``tree``."""
        files = {}
        for mode, name, digest in self.trees[tree]:
            if mode == TREE_MODE:
                files |= {f"{name}/{path}": entry for path, entry in self.flatten(digest).items()}
            else:
                files[name] = mode, digest
        return files

    def store_tree(self, files: Mapping[str, tuple[str, str]]) -> str:
        """The tree object of a flat path -> (mode, id) map; nested trees are stored too, the id is git's."""
        nested: dict[str, dict] = {}
        for path, entry in files.items():
            head, _, rest = path.partition("/")
            nested.setdefault(head, {})[rest] = entry
        listed = [(*(sub[""] if "" in sub else (TREE_MODE, self.store_tree(sub))), name) for name, sub in nested.items()]
        listed = [(mode, name, digest) for mode, digest, name in listed]
        listed.sort(key=lambda e: (e[1] + "/" if e[0] == TREE_MODE else e[1]).encode())
        data = b"".join(f"{mode} {name}".encode() + b"\0" + bytes.fromhex(digest) for mode, name, digest in listed)
        self.trees[digest := git_id("tree", data)] = listed
        return digest

    def make_tree(self, payload: dict) -> Response:
        files = {}
        if base := payload.get("base_tree"):
            if base not in self.trees:
                return reply({"message": "Invalid base_tree"}, 422)
            files = self.flatten(base)
        for item in payload["tree"]:
            path, digest = item["path"], item.get("sha")
            files = {p: e for p, e in files.items() if p != path and not p.startswith(f"{path}/")}
            if digest is None:
                continue
            if item.get("type") == "tree" or item["mode"] == "040000":
                files |= {f"{path}/{p}": e for p, e in self.flatten(digest).items()}
            elif item.get("type") != "commit" and digest not in self.blobs:
                return reply({"message": f"Invalid blob {digest}"}, 422)
            else:
                files[path] = item["mode"], digest
        return reply({"sha": self.store_tree(files)}, 201)

    def make_commit(self, payload: dict) -> Response:
        """A commit on a tree made here gets git's id (author and committer lines from the payload, the committer
        defaults to the author); on any other tree the old synthetic one (``add_commit``)."""
        author = payload.get("author", {})
        if payload["tree"] not in self.trees:
            return reply({"sha": self.add_commit(payload["message"], payload["parents"], payload["tree"], author.get("name", "dev"))}, 201)
        author = {"name": "dev", "email": "dev@example.com", "date": "2026-12-01T00:00:00Z", **author}
        committer = {**author, **payload.get("committer", {})}
        try:
            idents = [f"{who['name']} <{who['email']}> {git_time(who['date'])}" for who in (author, committer)]
        except ValueError:
            return reply({"message": "Invalid date"}, 422)
        lines = [f"tree {payload['tree']}", *(f"parent {p}" for p in payload["parents"]), f"author {idents[0]}", f"committer {idents[1]}"]
        if self.signing:
            self.signatures += 1
            lines.append(f"gpgsig fake-{self.signatures}")
        digest = git_id("commit", ("\n".join(lines) + "\n\n" + payload["message"]).encode())
        self.commits[digest] = {"tree": payload["tree"], "parents": payload["parents"], "message": payload["message"], "login": author["name"],
                                "files": [], "date": committer["date"], "author": author, "committer": committer}
        return reply({"sha": digest}, 201)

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
        if "updateRefs" not in payload["query"]:  # ``repository(owner, name) { id }``
            return {"data": {"repository": {"id": self.repository_id}}}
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
        self.ref_updates += updates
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
