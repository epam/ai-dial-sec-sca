"""GitLab REST v4 over the injected transport: pagination, the redirect of an artifact download and the rate-limit retry. Tests run against a fake and
never touch the network."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterator
from urllib.parse import urlsplit
from typing import Any

from .. import transport
from ..transport import MAX_WAIT, RETRIES, Response, Transport, parse_error, urllib_transport
from .port import ForgeError

PAGES = 1000  # the pages of one listing read at most
NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


def rate_limited(response: Response) -> bool:
    """The rule of ``transport`` and GitLab's ``ratelimit-remaining: 0``."""
    return transport.rate_limited(response, lambda r: r.headers.get("ratelimit-remaining") == "0")


def wait_of(response: Response, retry: int, now: float) -> float:
    """The wait of ``transport`` and, without a ``retry-after``, the time to GitLab's ``ratelimit-reset`` (a Unix time)."""
    return transport.wait_of(response, retry, now, lambda r, n: max(0.0, float(r.headers["ratelimit-reset"]) - n) if r.headers.get("ratelimit-reset") else None)


class GitLabError(ForgeError):
    """A failed call: the status and the message of the answer (GitLab's ``message`` is text, a list or an object)."""

    def __init__(self, status: int, message: str, url: str) -> None:
        super().__init__(f"{url}: HTTP {status}: {message}")
        self.status, self.message = status, message


class GitLab:
    def __init__(self, token: str, api: str, transport: Transport = urllib_transport, sleep: Callable[[float], None] = time.sleep) -> None:
        self.transport, self.sleep, self.api = transport, sleep, api.rstrip("/")
        self.headers = {"PRIVATE-TOKEN": token, "Accept": "application/json", "Content-Type": "application/json"}

    def send(self, method: str, url: str, payload: Any = None) -> Response:
        """One call; a rate limit (429, or such a 403) is retried with the host's wait, at most ``RETRIES`` times; a GET redirect (an artifact
        download) is followed without the token."""
        body = None if payload is None else json.dumps(payload).encode()
        for retry in range(RETRIES + 1):
            response = self.transport(method, url, self.headers, body)
            if not rate_limited(response) or retry == RETRIES:
                break
            if (wait := wait_of(response, retry, time.time())) > MAX_WAIT:
                break  # answered as it is: the rate limit raises below
            self.sleep(wait)
        if response.status in (301, 302, 307) and method == "GET" and "location" in response.headers:
            response = self.transport("GET", response.headers["location"], {}, None)
        if response.status >= 400:
            raise GitLabError(response.status, str(parse_error(response)[0]), url)
        return response

    def url(self, path: str) -> str:
        return path if path.startswith("https://") else f"{self.api}/{path.lstrip('/')}"

    def request(self, method: str, path: str, payload: Any = None) -> Any:
        """The decoded JSON answer (``None`` for an empty one)."""
        body = self.send(method, self.url(path), payload).body
        return json.loads(body) if body else None

    def get(self, path: str) -> Any:
        return self.request("GET", path)

    def raw(self, path: str) -> bytes:
        return self.send("GET", self.url(path)).body

    def same_api(self, url: str) -> str | None:
        """``url`` on the API of this client: a next link names the host as the server sees itself (behind a proxy the scheme or host may differ), so only its path
        and query are taken, under the API base; a link outside the API path is None."""
        link, base = urlsplit(url), urlsplit(self.api)
        return f"{self.api}{link.path.removeprefix(base.path)}" + (f"?{link.query}" if link.query else "") if link.path.startswith(base.path + "/") else None

    def pages(self, path: str) -> Iterator[Any]:
        """The items of every page (``Link: rel="next"``)."""
        url: str | None = self.url(path)
        if "per_page=" not in url:
            url += ("&" if "?" in url else "?") + "per_page=100"
        seen: set[str] = set()
        while url:
            url = self.same_api(url)
            if url is None or url in seen or len(seen) >= PAGES:  # a loop, an endless listing, or a link that leaves the API (the token goes with it)
                raise GitLabError(200, "pagination does not end or leaves the API", str(url))
            seen.add(url)
            response = self.send("GET", url)
            yield from json.loads(response.body)
            url = (match := NEXT.search(response.headers.get("link", ""))) and match[1]
