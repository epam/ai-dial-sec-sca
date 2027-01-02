"""Fakes of the Snyk scan tests: a host transport and engine report artifacts."""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Callable
from typing import Any

from sca.backport.transport import Response

SHA = {"development": "d" * 40, "1.2.0": "a" * 40, "1.1.0": "b" * 40, "x": "c" * 40}
REPORT: dict[str, Any] = {
    "targets": [
        {"id": "d", "kind": "fs", "ref": "development", "commit_sha": SHA["development"], "packages_scanned": 100},
        {"id": "r", "kind": "fs", "ref": "1.2.0", "commit_sha": SHA["1.2.0"]},
        {"id": "o", "kind": "fs", "ref": "1.1.0", "commit_sha": SHA["1.1.0"]},
        {"id": "x", "kind": "image", "ref": "1.0.0", "commit_sha": None},
    ],
    "versions": [
        {"ref": "development", "kind": "development", "targets": ["d"]},
        {"ref": "1.2.0", "kind": "release", "targets": ["r"]},
        {"ref": "1.1.0", "kind": "release", "targets": ["o"]},
        {"ref": "1.0.0", "kind": "release", "targets": ["x"]},  # a third release: not counted
    ],
}


def zipped(report: Any, name: str = "report.json") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr(name, report if isinstance(report, str) else json.dumps(report))
    return buffer.getvalue()


def ok(data: Any) -> Response:
    return Response(200, data if isinstance(data, bytes) else json.dumps(data).encode())


def missing() -> Response:
    return Response(404, b'{"message": "Not Found"}')


class Transport:
    """Answers by the first route whose key the url contains (the longest key first); every call is recorded; an unknown url is a 404."""

    def __init__(self, routes: dict[str, Response | Callable[[str], Response]]) -> None:
        self.routes, self.calls = routes, []

    def __call__(self, method: str, url: str, headers: Any, body: bytes | None) -> Response:
        self.calls.append(url)
        for key in sorted(self.routes, key=len, reverse=True):
            if key in url:
                answer = self.routes[key]
                return answer(url) if callable(answer) else answer
        return missing()
