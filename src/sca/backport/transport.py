"""HTTP over ``urllib`` with an injected transport: the response type, the rate-limit rule (429, or a 403 that says so) and its backoff. Shared by the
forge clients and the registry clients; what a host says in its own rate-limit headers is the client's predicate."""

from __future__ import annotations

import email.utils
import json
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

RETRIES = 3  # a rate-limited answer is retried this many times
MAX_WAIT = 300  # seconds: a longer wait is not taken (the write credential is held while the run sleeps), the call fails
BACKOFF = 60  # seconds, times the number of the retry, when the host gives no Retry-After


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)


Transport = Callable[[str, str, Mapping[str, str], bytes | None], Response]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are answered as they are: the forge client follows them without the token."""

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


def rate_limited(response: Response, limit: Callable[[Response], bool] = lambda response: False) -> bool:
    """429, or a 403 that is a rate limit (``retry-after``, its message, or what the host's own ``limit`` says of the headers)."""
    if response.status == 429:
        return True
    return response.status == 403 and ("retry-after" in response.headers or limit(response) or "rate limit" in parse_error(response)[0].lower())


def wait_of(response: Response, retry: int, now: float, reset: Callable[[Response, float], float | None] = lambda response, now: None) -> float:
    """Seconds to wait: ``retry-after`` (seconds or an HTTP date), else what the host's ``reset`` says of the headers, else the backoff."""
    if after := response.headers.get("retry-after"):
        if after.isdigit():
            return float(after)
        return max(0.0, email.utils.parsedate_to_datetime(after).timestamp() - now)
    if (until := reset(response, now)) is not None:
        return until
    return BACKOFF * (retry + 1)
