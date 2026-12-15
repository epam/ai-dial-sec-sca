"""The base image facts the evaluation needs before the clone (3 Hashes): the digest pins of the ``FROM`` lines of the release images'
Dockerfiles at Base and the current registry digests of their tags, read through the git tree and contents APIs and the registry."""

from __future__ import annotations

import base64
from collections.abc import Mapping
from urllib.parse import quote

from . import image
from .ghapi import GitHub


def fill(gh: GitHub, repo: str, base: str, images: Mapping[str, str], registry) -> tuple[dict[str, str], dict[str, str]]:
    """``(pins, digests)`` for the release ``images`` of a line: ``image.pinned`` and ``base_digests`` over their Dockerfiles at ``base``
    (an image without a findable Dockerfile adds nothing; its lane reports the leftover)."""
    paths = [e["path"] for e in gh.get(f"repos/{repo}/git/trees/{base}?recursive=1")["tree"] if e["type"] == "blob"]

    def read(path: str) -> str:
        return base64.b64decode(gh.get(f"repos/{repo}/contents/{quote(path)}?ref={base}")["content"]).decode("utf-8", "replace")

    pins, digests, seen = {}, {}, set()
    for name in sorted(images):
        path, _ = image.discover(name, paths, read)
        if path and path not in seen:
            seen.add(path)
            stages = image.parse(read(path))
            pins |= image.pinned(stages, path)
            digests |= image.digests(stages, registry)
    return pins, digests
