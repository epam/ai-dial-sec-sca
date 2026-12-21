"""The stack bundle: the header is read and checked before git sees the file, then the one head is fetched into the scratch clone."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import TYPE_CHECKING

from . import files, picks
from .verify import InfraError, Refusal

if TYPE_CHECKING:
    from .publish import PublishGit

HEADER_MAX = 64 * 1024
# The bundle file is refused above this size before a byte of it is read (``strict`` reads it whole). The caps of a stack bound nothing
# useful here (MAX_COMMITS x MAX_FILES x MAX_LOCK_BYTES is terabytes); a real stack is a few manifest and lockfile versions, delta
# compressed in the pack, far below one lockfile at the per-blob cap. Four blobs at that cap (256 MiB) keep a wide margin for a stack of
# large lockfiles and bound the memory publish spends on a hostile file.
MAX_BYTES = 4 * files.MAX_LOCK_BYTES
SIGNATURES = (b"# v2 git bundle", b"# v3 git bundle")
SHA = re.compile(rb"[0-9a-f]{40}")


def header(path: Path) -> tuple[list[str], list[str]]:
    """``(prerequisite shas, ref names)`` of the header (the lines up to the blank line); anything but a sha1 v2 or v3 bundle of at most
    ``MAX_BYTES`` is refused."""
    if (size := path.stat().st_size) > MAX_BYTES:
        raise Refusal("bundle-format", f"{size} bytes, at most {MAX_BYTES}")
    with path.open("rb") as f:
        raw = f.read(HEADER_MAX + 1)
    end = raw.find(b"\n\n")
    if end < 0:
        raise Refusal("bundle-format", "no header end within 64 KiB" if len(raw) > HEADER_MAX else "truncated header")
    lines = raw[:end].split(b"\n")
    if lines[0] not in SIGNATURES:
        raise Refusal("bundle-format", "not a v2 or v3 git bundle")
    prerequisites, refs, v3 = [], [], lines[0] == SIGNATURES[1]
    for line in lines[1:]:
        if line.startswith(b"@"):
            if not v3 or line != b"@object-format=sha1" or refs or prerequisites:
                raise Refusal("bundle-format", "capability other than object-format=sha1")
        elif line.startswith(b"-") and SHA.fullmatch(line[1:41]) and line[41:42] in (b"", b" "):
            prerequisites.append(line[1:41].decode())
        elif SHA.fullmatch(line[:40]) and line[40:41] == b" " and len(line) > 41:
            refs.append(line[41:].decode("utf-8", "replace"))
        else:
            raise Refusal("bundle-format", "a header line is neither a prerequisite nor a ref")
    return prerequisites, refs


def strict(g: PublishGit, path: Path) -> None:
    """Every object of the bundle's pack through ``index-pack --strict`` (fsck, warnings as errors: a tree with a ``.git`` entry, a bad date,
    a broken link), before the fetch: git 2.39 does not apply ``transfer.fsckObjects`` to a bundle. A pack whose checksum does not hold is
    cut or corrupt in transit (``InfraError``); a well-formed pack with a malformed object is refused (``bundle-format``)."""
    data = path.read_bytes()
    pack = data[data.index(b"\n\n") + 2:]
    if len(pack) < 32 or pack[:4] != b"PACK" or hashlib.sha1(pack[:-20]).digest() != pack[-20:]:
        raise InfraError("bundle fetch failed: the pack is cut short or corrupt (checksum)")
    done = g.raw("index-pack", "--stdin", "--strict", "--fix-thin", input=pack, check=False)
    if done.returncode:
        raise Refusal("bundle-format", f"an object fails the strict check: {done.stderr.decode('utf-8', 'replace')[-300:]}")


def unpack(g: PublishGit, path: Path, base_sha: str, ref: str = "refs/sca-verify/stack", *, dev_sha: str | None = None) -> str:
    """Fetch the bundle's one head into ``ref`` of the scratch clone ``g`` and return its tip sha; the prerequisites must be exactly ``[base_sha]``.
    Order: Base and the anchored ``dev_sha`` are already in the clone (from origin, ``PublishGit.have``), so Dev's history is never read from
    objects only the bundle carried; then the strict object check; then the fetch, the one call that may read a local file (the bundle)."""
    needs, refs = header(path)
    if needs != [base_sha]:
        raise Refusal("prerequisite", f"prerequisites {needs}, expected [{base_sha}]")
    if refs != [f"refs/heads/{picks.BRANCH}"]:
        raise Refusal("bundle-heads", f"heads {refs}, expected exactly refs/heads/{picks.BRANCH}")
    for name, sha in (("base", base_sha), ("dev", dev_sha)):
        if sha and g.raw("cat-file", "-e", f"{sha}^{{commit}}", check=False).returncode:
            raise InfraError(f"{name} {sha} is missing in the scratch clone")
    strict(g, path)
    done = g.raw("fetch", "--no-tags", "--no-recurse-submodules", "-q",
                 str(path.resolve()), f"refs/heads/{picks.BRANCH}:{ref}", check=False, allow="file")  # git runs in the clone: a relative path would not be found
    if done.returncode:
        raise InfraError(f"bundle fetch failed: {done.stderr.decode('utf-8', 'replace')[-300:]}")
    return g("rev-parse", "--verify", ref)
