"""The stack bundle: the header is read and checked before git sees the file, then the one head is fetched into the scratch clone."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from . import picks
from .verify import InfraError, Refusal

if TYPE_CHECKING:
    from .publish import PublishGit

HEADER_MAX = 64 * 1024
SIGNATURES = (b"# v2 git bundle", b"# v3 git bundle")
SHA = re.compile(rb"[0-9a-f]{40}")


def header(path: Path) -> tuple[list[str], list[str]]:
    """``(prerequisite shas, ref names)`` of the header (the lines up to the blank line); anything but a sha1 v2 or v3 bundle is refused."""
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


def prerequisites(path: Path) -> list[str]:
    return header(path)[0]


def unpack(g: PublishGit, path: Path, base_sha: str, ref: str = "refs/sca-verify/stack") -> str:
    """Fetch the bundle's one head into ``ref`` of the scratch clone ``g`` and return its tip sha; the prerequisites must be exactly ``[base_sha]``.
    The fetch is the one call that may read a local file (the bundle); every received object is checked (``transfer.fsckObjects``)."""
    needs, refs = header(path)
    if needs != [base_sha]:
        raise Refusal("prerequisite", f"prerequisites {needs}, expected [{base_sha}]")
    if refs != [f"refs/heads/{picks.BRANCH}"]:
        raise Refusal("bundle-heads", f"heads {refs}, expected exactly refs/heads/{picks.BRANCH}")
    if g.raw("cat-file", "-e", f"{base_sha}^{{commit}}", check=False).returncode:
        raise InfraError(f"base {base_sha} is missing in the scratch clone")
    done = g.raw("fetch", "--no-tags", "--no-recurse-submodules", "-q", str(path), f"refs/heads/{picks.BRANCH}:{ref}", check=False, allow="file")
    if done.returncode:
        raise InfraError(f"bundle fetch failed: {done.stderr.decode('utf-8', 'replace')[-300:]}")
    return g("rev-parse", "--verify", ref)
