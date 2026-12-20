"""GitHub REST and GraphQL over the injected transport: pagination, the redirect of an artifact download and the rate-limit retry. Tests run
against a fake and never touch the network."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterator, Mapping
from typing import Any

from .. import transport
from ..transport import BACKOFF, MAX_WAIT, RETRIES, Response, Transport, parse_error, urllib_transport  # noqa: F401
from . import ForgeError

API = "https://api.github.com"
PAGES = 1000  # the pages of one listing read at most
NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


def rate_limited(response: Response) -> bool:
    """The rule of ``transport`` and GitHub's ``x-ratelimit-remaining: 0``."""
    return transport.rate_limited(response, lambda r: r.headers.get("x-ratelimit-remaining") == "0")


def wait_of(response: Response, retry: int, now: float) -> float:
    """The wait of ``transport`` and, without a ``retry-after``, the time to GitHub's ``x-ratelimit-reset``."""
    return transport.wait_of(response, retry, now, lambda r, n: max(0.0, float(r.headers["x-ratelimit-reset"]) - n) if r.headers.get("x-ratelimit-reset") else None)


class GitHubError(ForgeError):
    """A failed call. ``errors`` is the ``errors`` list of the answer (the GraphQL errors with their
    ``type`` and ``path``, or the REST validation errors), so a caller can tell a lease failure."""

    def __init__(self, status: int, message: str, url: str, errors: list | None = None) -> None:
        super().__init__(f"{url}: HTTP {status}: {message}")
        self.status, self.errors = status, errors or []


class GitHub:
    def __init__(
        self,
        token: str,
        transport: Transport = urllib_transport,
        sleep: Callable[[float], None] = time.sleep,
        api: str = API,
    ) -> None:
        self.transport, self.sleep, self.api = transport, sleep, api.rstrip("/")
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        }

    def send(self, method: str, url: str, payload: Any = None) -> Response:
        """One call; a rate limit (429, or such a 403) is retried with backoff, at most ``RETRIES`` times;
        a GET redirect (an artifact download) is followed without the token."""
        body = None if payload is None else json.dumps(payload).encode()
        for retry in range(RETRIES + 1):
            response = self.transport(method, url, self.headers, body)
            if not rate_limited(response) or retry == RETRIES:
                break
            if (wait := wait_of(response, retry, time.time())) > MAX_WAIT:
                break  # answered as it is: the rate limit raises below
            self.sleep(wait)
        if response.status in (301, 302, 307) and method == "GET" and "location" in response.headers:
            response = self.transport("GET", response.headers["location"], {}, None)  # signed URL: no token
        if response.status >= 400:
            message, errors = parse_error(response)
            raise GitHubError(response.status, message, url, errors)
        return response

    def url(self, path: str) -> str:
        return path if path.startswith("https://") else f"{self.api}/{path.lstrip('/')}"

    def request(self, method: str, path: str, payload: Any = None) -> Any:
        """The decoded JSON answer (``None`` for an empty one)."""
        body = self.send(method, self.url(path), payload).body
        return json.loads(body) if body else None

    def get(self, path: str) -> Any:
        return self.request("GET", path)

    def pages(self, path: str, key: str | None = None) -> Iterator[Any]:
        """The items of every page (``Link: rel="next"``); ``key`` names the list inside
        an object answer, for example ``check_runs``."""
        url: str | None = self.url(path)
        if "per_page=" not in url:
            url += ("&" if "?" in url else "?") + "per_page=100"
        seen: set[str] = set()
        while url:
            if url in seen or len(seen) >= PAGES or not url.startswith(f"{self.api}/"):  # a loop, an endless listing, or a link that leaves the API (the token goes with it)
                raise GitHubError(200, "pagination does not end or leaves the API", url)
            seen.add(url)
            response = self.send("GET", url)
            data = json.loads(response.body)
            yield from data[key] if key else data
            url = (match := NEXT.search(response.headers.get("link", ""))) and match[1]

    def graphql(self, query: str, variables: Mapping[str, Any] | None = None) -> Any:
        """The ``data`` of a GraphQL answer; its ``errors`` raise (GraphQL answers 200)."""
        answer = self.request("POST", "graphql", {"query": query, "variables": variables or {}})
        if answer.get("errors"):
            raise GitHubError(200, "; ".join(e.get("message", "") for e in answer["errors"]), "graphql", answer["errors"])
        return answer["data"]
