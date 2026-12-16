"""GitHub REST and GraphQL over ``urllib``: pagination and the rate-limit backoff. The
transport is injected, so tests run against a fake and never touch the network."""

from __future__ import annotations

import email.utils
import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

API = "https://api.github.com"
RETRIES = 3  # a rate-limited answer is retried this many times (the only retry rule)
PAGES = 1000  # the pages of one listing read at most
MAX_WAIT = 300  # seconds: a longer wait is not taken (the App token is held while the run sleeps), the call fails
BACKOFF = 60  # seconds, times the number of the retry, when GitHub gives no Retry-After
NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)


Transport = Callable[[str, str, Mapping[str, str], bytes | None], Response]


class GitHubError(Exception):
    """A failed call. ``errors`` is the ``errors`` list of the answer (the GraphQL errors with their
    ``type`` and ``path``, or the REST validation errors), so a caller can tell a lease failure."""

    def __init__(self, status: int, message: str, url: str, errors: list | None = None) -> None:
        super().__init__(f"{url}: HTTP {status}: {message}")
        self.status, self.errors = status, errors or []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are answered as they are: ``GitHub.send`` follows them without the token."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def urllib_transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Response:
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    try:
        with OPENER.open(request, timeout=60) as response:
            return Response(response.status, response.read(), {k.lower(): v for k, v in response.headers.items()})
    except urllib.error.HTTPError as error:
        return Response(error.code, error.read(), {k.lower(): v for k, v in error.headers.items()})


def parse_error(response: Response) -> tuple[str, list]:
    """``(message, errors)`` of an error answer; a body that is not a JSON object is the message."""
    try:
        data = json.loads(response.body)
    except ValueError:
        data = None
    if isinstance(data, dict):
        return data.get("message", ""), data.get("errors") or []
    return response.body.decode(errors="replace")[:200], []


def rate_limited(response: Response) -> bool:
    """429, or a 403 that is a rate limit (``retry-after``, ``x-ratelimit-remaining: 0`` or its message)."""
    if response.status == 429:
        return True
    return response.status == 403 and (
        "retry-after" in response.headers
        or response.headers.get("x-ratelimit-remaining") == "0"
        or "rate limit" in parse_error(response)[0].lower()
    )


def wait_of(response: Response, retry: int, now: float) -> float:
    """Seconds to wait: ``retry-after`` (seconds or an HTTP date), else until ``x-ratelimit-reset``, else the backoff."""
    if after := response.headers.get("retry-after"):
        if after.isdigit():
            return float(after)
        return max(0.0, email.utils.parsedate_to_datetime(after).timestamp() - now)
    if reset := response.headers.get("x-ratelimit-reset"):
        return max(0.0, float(reset) - now)
    return BACKOFF * (retry + 1)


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
