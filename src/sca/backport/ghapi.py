"""GitHub REST and GraphQL over ``urllib``: pagination and the 403/429 backoff. The
transport is injected, so tests run against a fake and never touch the network."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

API = "https://api.github.com"
RETRIES = 3  # answers 403 and 429 are retried this many times (the only retry rule)
RETRY_STATUS = (403, 429)
BACKOFF = 60  # seconds, times the number of the retry, when GitHub gives no Retry-After
NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)


Transport = Callable[[str, str, Mapping[str, str], bytes | None], Response]


class GitHubError(Exception):
    def __init__(self, status: int, message: str, url: str) -> None:
        super().__init__(f"{url}: HTTP {status}: {message}")
        self.status = status


def urllib_transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Response:
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return Response(response.status, response.read(), {k.lower(): v for k, v in response.headers.items()})
    except urllib.error.HTTPError as error:
        return Response(error.code, error.read(), {k.lower(): v for k, v in error.headers.items()})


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
        """One call; 403 and 429 are retried with backoff (``Retry-After`` when given)."""
        body = None if payload is None else json.dumps(payload).encode()
        for retry in range(RETRIES + 1):
            response = self.transport(method, url, self.headers, body)
            if response.status not in RETRY_STATUS or retry == RETRIES:
                break
            self.sleep(float(response.headers.get("retry-after", BACKOFF * (retry + 1))))
        if response.status >= 400:
            message = json.loads(response.body or b"{}").get("message", "") if response.body else ""
            raise GitHubError(response.status, message, url)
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
        while url:
            response = self.send("GET", url)
            data = json.loads(response.body)
            yield from data[key] if key else data
            url = (match := NEXT.search(response.headers.get("link", ""))) and match[1]

    def graphql(self, query: str, variables: Mapping[str, Any] | None = None) -> Any:
        """The ``data`` of a GraphQL answer; its ``errors`` raise (GraphQL answers 200)."""
        answer = self.request("POST", "graphql", {"query": query, "variables": variables or {}})
        if answer.get("errors"):
            raise GitHubError(200, "; ".join(e.get("message", "") for e in answer["errors"]), "graphql")
        return answer["data"]
