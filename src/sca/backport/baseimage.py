"""The base image facts the evaluation needs before the clone (3 Hashes): the digest pins of the ``FROM`` lines of the release images'
Dockerfiles at Base and the current registry digests of their tags, read through the forge (tree and files) and the registry."""

from __future__ import annotations

from collections.abc import Mapping

from . import image
from .forge import Forge, NotFound


def fill(forge: Forge, base: str, images: Mapping[str, str], registry, own: bool = False) -> tuple[dict[str, str], dict[str, str]]:
    """``(pins, digests)`` for the release ``images`` of a line: ``image.pinned`` and ``base_digests`` over their Dockerfiles at ``base``
    (an image without a findable Dockerfile adds nothing; its lane reports the leftover). ``own``: an own scan names no images, the
    Dockerfiles of the Base tree are the release images (7.1), so the source of the findings does not change the digests."""
    paths = [path for path, _ in forge.list_tree(base).files]

    def read(path: str) -> str:
        if (data := forge.read_file(base, path)) is None:
            raise NotFound(f"{path} is not in {base}")
        return data.decode("utf-8", "replace")

    pins, digests, seen = {}, {}, set()
    named = {p: p for p in image.dockerfiles(paths)} if own else {}
    for name in sorted(named or images):
        path = named.get(name) or image.discover(name, paths, read)[0]
        if path and path not in seen:
            seen.add(path)
            stages = image.parse(read(path))
            pins |= image.pinned(stages, path)
            digests |= image.digests(stages, registry)
    return pins, digests
