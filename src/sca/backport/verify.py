"""Verification of the stack bundle before anything is written. The commits are read from git objects only (``cat-file``, ``diff-tree -z``:
no checkout, no attributes, no repo code), then checked one rule at a time; the first failed check raises ``Refusal`` with its slug."""

from __future__ import annotations

import posixpath
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import bumps, candidates, files, image, state

if TYPE_CHECKING:
    from .gitrepo import Git
    from .policy import Policy


class Refusal(Exception):
    """The artifact is defective (``line: verify-failed``); ``rule`` is the slug of the refused rule. Not a frozen dataclass: a frozen
    exception cannot carry a traceback."""

    def __init__(self, rule: str, detail: str = "") -> None:
        super().__init__(f"{rule}: {detail}" if detail else rule)
        self.rule, self.detail = rule, detail


class InfraError(Exception):
    """A clone, fetch, GitHub or self-check failure: a retry, not a defect of the artifact (``failed``, exit 1)."""


@dataclass(frozen=True)
class Entry:
    """One changed path of a commit (``diff-tree -z --raw``): ``mode`` is the new mode, the old one for a deletion, and a non-regular mode of
    either side wins; ``old``/``new`` are the blob shas, None where the path is absent."""
    path: str
    mode: str
    old: str | None
    new: str | None


@dataclass(frozen=True)
class Commit:
    sha: str
    parents: tuple[str, ...]
    tree: str
    message: str
    author: str  # ``Name <email>`` as stored
    entries: tuple[Entry, ...]


@dataclass(frozen=True)
class Verified:
    base: str
    tip: str
    commits: tuple[Commit, ...]  # oldest first, linear on base


REGULAR, ABSENT = ("100644", "100755"), "000000"
MARKS = (("pick", re.compile(r"\((?:cherry picked from|dependency part of) commit [0-9a-f]{40}\)")),
         ("bump", re.compile(r"Backport-Bump: \S.*")), ("image", re.compile(r"Backport-Image: \S.*")))
TEXT = r"[^\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]"  # one character of a trailer value: no control, line separator or undecodable byte
LAYOUTS = {  # the last paragraph exactly as picks.py, bumps.py and image.py write it
    "pick": re.compile(rf"\((?:cherry picked from|dependency part of) commit [0-9a-f]{{40}}\)\nBackport-lane: deps\nCo-authored-by: {TEXT}+"),
    "bump": re.compile(rf"Backport-Bump: {TEXT}+\nBackport-lane: deps"),
    "image": re.compile(rf"(?:Backport-Image: {TEXT}+\n)+Backport-lane: image"),
}
AUTHORS = {"bump": bumps.AUTHOR, "image": image.AUTHOR}


def parse(sha: str, raw: bytes, entries: tuple[Entry, ...] = ()) -> Commit:
    """A commit object as git stores it."""
    head, _, body = raw.partition(b"\n\n")
    fields: dict[bytes, list[bytes]] = {}
    for line in head.split(b"\n"):
        if not line.startswith(b" "):  # not a continuation line of a signature
            key, _, value = line.partition(b" ")
            fields.setdefault(key, []).append(value)
    text = lambda b: b.decode("utf-8", "surrogateescape")
    return Commit(sha, tuple(text(p) for p in fields.get(b"parent", [])), text(fields[b"tree"][0]), text(body),
                  text(fields[b"author"][0].rsplit(b" ", 2)[0]), entries)


def objects(g: Git, shas: Sequence[str]) -> dict[str, bytes]:
    """The raw commit objects of ``shas`` (one ``cat-file --batch``); a missing one is an infrastructure error."""
    out, found, i = g.raw("cat-file", "--batch", input="".join(f"{s}\n" for s in shas).encode()).stdout, {}, 0
    for sha in shas:
        end = out.index(b"\n", i)
        type_, size = (out[i:end].split(b" ") + [b"", b""])[1:3]
        if type_ != b"commit":
            raise InfraError(f"{sha}: not a commit in the scratch clone ({type_.decode() or 'missing'})")
        found[sha], i = out[end + 1:end + 1 + int(size)], end + 2 + int(size)
    return found


def changes(g: Git, shas: Sequence[str]) -> dict[str, tuple[Entry, ...]]:
    """The changed paths of each commit against its one parent (``diff-tree --stdin -z``: NUL separated, never C-quoted)."""
    out = g.raw("diff-tree", "--stdin", "-z", "-r", "--raw", "--no-renames", "--always", input="".join(f"{s}\n" for s in shas).encode()).stdout
    tokens, found, current, i = out.split(b"\0"), {s: [] for s in shas}, None, 0
    while i < len(tokens) and tokens[i]:
        if tokens[i].startswith(b":"):  # ``:old-mode new-mode old new status``, then the path: a path is never taken for a commit id
            old_mode, new_mode, old, new = tokens[i][1:].decode().split(" ")[:4]
            mode = next((m for m in (new_mode, old_mode) if m not in (*REGULAR, ABSENT)), old_mode if new_mode == ABSENT else new_mode)
            found[current].append(Entry(tokens[i + 1].decode("utf-8", "surrogateescape"), mode, None if set(old) == {"0"} else old,
                                        None if set(new) == {"0"} else new))
            i += 2
        else:
            current, i = tokens[i].decode(), i + 1
            if current not in found:
                raise InfraError(f"diff-tree printed an unexpected commit {current[:60]!r}")
    return {s: tuple(e) for s, e in found.items()}


def read(g: Git, base_sha: str, tip: str) -> list[Commit]:
    """The commits of ``base..tip``, oldest first. More than ``MAX_COMMITS`` are refused before any is read; a merge, or a history that does
    not start on ``base`` and run linear to ``tip``, is refused."""
    shas = g.raw("rev-list", "--reverse", "--topo-order", f"{base_sha}..{tip}").stdout.decode().split()
    if len(shas) > candidates.MAX_COMMITS:
        raise Refusal("caps", f"{len(shas)} commits, at most {candidates.MAX_COMMITS}")
    if not shas or shas[-1] != tip:
        raise Refusal("history", "no commit above Base")
    raws, entries = objects(g, shas), changes(g, shas)
    if declared := [s for s in shas if re.search(rb"^encoding ", raws[s].partition(b"\n\n")[0], re.MULTILINE)]:
        raise Refusal("trailers", f"{declared[0]}: the commit declares an encoding (a message not in UTF-8)")
    commits = [parse(s, raws[s], entries[s]) for s in shas]
    for prev, c in zip([base_sha, *shas], commits):
        if c.parents != (prev,):
            raise Refusal("history", f"{c.sha}: parents {list(c.parents)}, expected [{prev}] (merges and non-linear history are refused)")
    return commits


def marks(message: str) -> set[str]:
    """The lanes the stack trailers of a message name: ``pick``, ``bump``, ``image``."""
    return {kind for line in state.trailers(message) for kind, pattern in MARKS if pattern.fullmatch(line)}


def kind(c: Commit) -> str:
    (k,) = marks(c.message)  # exactly one once check_stack_ids passed
    return k


def check_caps(g: Git, commits: Sequence[Commit]) -> None:
    """Check 9: commits, files per commit and blob sizes within the existing caps."""
    if len(commits) > candidates.MAX_COMMITS:
        raise Refusal("caps", f"{len(commits)} commits, at most {candidates.MAX_COMMITS}")
    for c in commits:
        if len(c.entries) > candidates.MAX_FILES:
            raise Refusal("caps", f"{c.sha}: {len(c.entries)} files, at most {candidates.MAX_FILES}")
    blobs = sorted({e.new for c in commits for e in c.entries if e.new and e.mode in REGULAR})
    out = g.raw("cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)", input="".join(f"{b}\n" for b in blobs).encode()).stdout
    for line in out.decode().splitlines():
        sha, type_, size = (line.split(" ") + ["", ""])[:3]
        if type_ != "blob" or not size.isdigit():
            raise InfraError(f"blob {sha} is missing in the scratch clone")
        if int(size) > files.MAX_LOCK_BYTES:
            raise Refusal("caps", f"blob {sha}: {size} bytes, at most {files.MAX_LOCK_BYTES}")


def check_stack_ids(doc: Mapping, commits: Sequence[Commit]) -> None:
    """Check 1: each commit names the ids of one lane (exactly one for a pick or a bump), and the ids of all commits, in order and each once,
    are ``doc.stack``."""
    ids: list[str] = []
    for c in commits:
        lanes, named = marks(c.message), state.stack_ids(c.message)
        if len(lanes) != 1 or (lanes != {"image"} and len(named) != 1):
            raise Refusal("stack-ids", f"{c.sha}: trailers of {sorted(lanes) or 'no'} lane(s), {len(named)} id(s)")
        ids += named
    if not ids or ids != list(doc["stack"]) or len(set(ids)) != len(ids):
        raise Refusal("stack-ids", f"stack ids {ids} of the commits, {list(doc['stack'])} in the document")


def blob(g: Git, sha: str | None) -> str:
    return g.raw("cat-file", "blob", sha).stdout.decode("utf-8", "replace") if sha else ""


def check_paths(g: Git, commits: Sequence[Commit]) -> None:
    """Check 2: regular files only, printable UTF-8 paths, nothing under ``.github/``, dependency files (``Dockerfile*`` in an image commit),
    the Gradle wrapper only under the 5.1 rule."""
    for c in commits:
        image_commit = kind(c) == "image"
        for e in c.entries:
            name, bad = posixpath.basename(e.path), ""
            if e.mode not in REGULAR:
                bad = f"mode {e.mode}"
            elif any(unicodedata.category(ch)[0] == "C" or unicodedata.category(ch) in ("Zl", "Zp") for ch in e.path):
                bad = "a control, format or undecodable character"
            elif e.path.lower().startswith(".github/") or any(p.lower() in ("", ".", "..", ".git") for p in e.path.split("/")):
                bad = "under .github/ or a reserved component"
            elif not (name.startswith("Dockerfile") if image_commit else files.is_dep(e.path)):
                bad = "not a Dockerfile" if image_commit else "not a dependency file"
            elif name == "gradle-wrapper.properties" and not files.wrapper_ok(blob(g, e.old), blob(g, e.new)):
                bad = "a wrapper change outside the 5.1 rule"
            if bad:
                raise Refusal("paths", f"{c.sha}: {e.path!r}: {bad}")


def check_identity(g: Git, commits: Sequence[Commit]) -> None:
    """Check 7: the author is the commit's producer: a pick keeps the dev commit's author and names it in its one ``Co-authored-by``; a bump
    and an image commit carry ``bumps.AUTHOR`` and ``image.AUTHOR``."""
    for c in commits:
        k = kind(c)
        if k == "pick":
            dev = state.stack_ids(c.message)[0][:40]
            raw = g.raw("cat-file", "commit", dev, check=False)
            if raw.returncode:
                raise Refusal("identity", f"{c.sha}: dev commit {dev} unknown")
            want = parse(dev, raw.stdout).author
            if [line for line in state.trailers(c.message) if line.startswith("Co-authored-by:")] != [f"Co-authored-by: {want}"]:
                raise Refusal("identity", f"{c.sha}: Co-authored-by is not the dev author {want!r}")
        else:
            want = AUTHORS[k]
        if c.author != want:
            raise Refusal("identity", f"{c.sha}: author {c.author!r}, expected {want!r}")


def check_trailers(commits: Sequence[Commit]) -> None:
    """Check 8: the last paragraph is exactly the producer's layout (newline separated, no other line); no ``Backport-Assist`` anywhere and
    no undecodable byte in the message."""
    for c in commits:
        last = "\n".join(state.trailers(c.message))
        if (re.search(r"^Backport-Assist:", c.message, re.MULTILINE) or re.search(r"[\ud800-\udfff]", c.message)
                or not c.message.rstrip().endswith(last) or not LAYOUTS[kind(c)].fullmatch(last)):
            raise Refusal("trailers", f"{c.sha}: last paragraph {last[-200:]!r} is not the {kind(c)} layout")


def verify(g: Git, doc: Mapping, commits: Sequence[Commit], *, dev_sha: str, policy: Policy) -> Verified:
    """Run the checks and return the verified stack; the first failure raises ``Refusal``. The caps run first (no check walks or reads more
    than they allow), then checks 1 to 8 in their order."""
    check_caps(g, commits)
    check_stack_ids(doc, commits)
    check_paths(g, commits)
    # checks 3 to 6 (check_pick, check_bump, check_image, check_lock_entries; they use dev_sha and policy) follow in M6 steps 4 and 5
    check_identity(g, commits)
    check_trailers(commits)
    return Verified(commits[0].parents[0], commits[-1].sha, tuple(commits))
