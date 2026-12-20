"""Verification of the stack bundle before anything is written. The commits are read from git objects only (``cat-file``, ``diff-tree -z``:
no checkout, no attributes, no repo code), then checked one rule at a time; the first failed check raises ``Refusal`` with its slug."""

from __future__ import annotations

import posixpath
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from sca.rules import VersionError, compare, norm

from . import bumps, files, hygiene, image, majors, picks, state
from .change import major_of
from .forge import Identity
from .gradle import Poms, declared
from .locks.parse import parse as parse_lock
from .registry import RegistryError

if TYPE_CHECKING:
    from .gitrepo import Git
    from .policy import Policy

MAX_COMMITS = 500  # an artifact with more commits, or a commit with more files, is refused
MAX_FILES = 300


class Refusal(Exception):
    """The artifact is defective (``line: verify-failed``); ``rule`` is the slug of the refused rule. Not a frozen dataclass: a frozen
    exception cannot carry a traceback."""

    def __init__(self, rule: str, detail: str = "") -> None:
        super().__init__(f"{rule}: {detail}" if detail else rule)
        self.rule, self.detail = rule, detail


class InfraError(Exception):
    """A clone, fetch, forge or self-check failure: a retry, not a defect of the artifact (``failed``, exit 1)."""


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
    author_date: str = ""  # ISO 8601 with the stored offset; empty when the object has none that reads
    committer_date: str = ""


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
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")  # a finding id as the schemas take it (``leftovers[].id``, ``fixable_ids``)


def when(line: bytes) -> str:
    """The ``<seconds> <+hhmm>`` end of an author or committer line as ISO 8601; empty when it is not one."""
    m = re.fullmatch(rb".*> (\d{1,12}) ([+-])(\d\d)(\d\d)", line, re.DOTALL)
    if not m or int(m[3]) > 23 or int(m[4]) > 59:
        return ""
    zone = timezone(timedelta(hours=int(m[3]), minutes=int(m[4])) * (-1 if m[2] == b"-" else 1))
    try:
        return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=int(m[1]))).astimezone(zone).isoformat()
    except OverflowError:
        return ""


def parse(sha: str, raw: bytes, entries: tuple[Entry, ...] = ()) -> Commit:
    """A commit object as git stores it."""
    head, _, body = raw.partition(b"\n\n")
    fields: dict[bytes, list[bytes]] = {}
    for line in head.split(b"\n"):
        if not line.startswith(b" "):  # not a continuation line of a signature
            key, _, value = line.partition(b" ")
            fields.setdefault(key, []).append(value)
    text = lambda b: b.decode("utf-8", "surrogateescape")
    author, committer = fields[b"author"][0], (fields.get(b"committer") or [b""])[0]
    return Commit(sha, tuple(text(p) for p in fields.get(b"parent", [])), text(fields[b"tree"][0]), text(body), text(author.rsplit(b" ", 2)[0]),
                  entries, when(author), when(committer))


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


def entry(meta: bytes, path: bytes) -> Entry:
    """One ``:old-mode new-mode old new status`` record of ``diff-tree -z --raw`` and its path."""
    old_mode, new_mode, old, new = meta[1:].decode().split(" ")[:4]
    mode = next((m for m in (new_mode, old_mode) if m not in (*REGULAR, ABSENT)), old_mode if new_mode == ABSENT else new_mode)
    return Entry(path.decode("utf-8", "surrogateescape"), mode, None if set(old) == {"0"} else old, None if set(new) == {"0"} else new)


def changes(g: Git, shas: Sequence[str]) -> dict[str, tuple[Entry, ...]]:
    """The changed paths of each commit against its one parent (``diff-tree --stdin -z``: NUL separated, never C-quoted)."""
    out = g.raw("diff-tree", "--stdin", "-z", "-r", "--raw", "--no-renames", "--always", input="".join(f"{s}\n" for s in shas).encode()).stdout
    tokens, found, current, i = out.split(b"\0"), {s: [] for s in shas}, None, 0
    while i < len(tokens) and tokens[i]:
        if tokens[i].startswith(b":"):  # a record, then the path: a path is never taken for a commit id
            found[current].append(entry(tokens[i], tokens[i + 1]))
            i += 2
        else:
            current, i = tokens[i].decode(), i + 1
            if current not in found:
                raise InfraError(f"diff-tree printed an unexpected commit {current[:60]!r}")
    return {s: tuple(e) for s, e in found.items()}


def between(g: Git, old: str, new: str) -> dict[str, Entry]:
    """The changed paths of tree ``old`` to tree ``new`` by path (``diff-tree -z``: no commit lines, only records and paths)."""
    tokens = g.raw("diff-tree", "-z", "-r", "--raw", "--no-renames", old, new).stdout.split(b"\0")[:-1]
    if len(tokens) % 2 or not all(t.startswith(b":") for t in tokens[::2]):
        raise InfraError(f"diff-tree {old}..{new}: unexpected output")
    return {e.path: e for e in (entry(m, p) for m, p in zip(tokens[::2], tokens[1::2]))}


def read(g: Git, base_sha: str, tip: str) -> list[Commit]:
    """The commits of ``base..tip``, oldest first. More than ``MAX_COMMITS`` are refused before any is read; a merge, or a history that does
    not start on ``base`` and run linear to ``tip``, is refused."""
    shas = g.raw("rev-list", "--reverse", "--topo-order", f"{base_sha}..{tip}").stdout.decode().split()
    if len(shas) > MAX_COMMITS:
        raise Refusal("caps", f"{len(shas)} commits, at most {MAX_COMMITS}")
    if not shas or shas[-1] != tip:
        raise Refusal("history", "no commit above Base")
    raws, entries = objects(g, shas), changes(g, shas)
    if declared := [s for s in shas if re.search(rb"^encoding ", raws[s].partition(b"\n\n")[0], re.MULTILINE)]:
        raise Refusal("trailers", f"{declared[0]}: the commit declares an encoding (a message not in UTF-8)")
    commits = [parse(s, raws[s], entries[s]) for s in shas]
    if dateless := [c.sha for c in commits if not (c.author_date and c.committer_date)]:
        raise Refusal("identity", f"{dateless[0]}: an author or committer date that does not read")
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
    """Check 9: files per commit and blob sizes within the existing caps (the commit cap is ``read``'s, before any commit is read)."""
    for c in commits:
        if len(c.entries) > MAX_FILES:
            raise Refusal("caps", f"{c.sha}: {len(c.entries)} files, at most {MAX_FILES}")
    blobs = sorted({e.new for c in commits for e in c.entries if e.new and e.mode in REGULAR})
    out = g.raw("cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)", input="".join(f"{b}\n" for b in blobs).encode()).stdout
    for line in out.decode().splitlines():
        sha, type_, size = (line.split(" ") + ["", ""])[:3]
        if type_ != "blob" or not size.isdigit():
            raise InfraError(f"blob {sha} is missing in the scratch clone")
        if int(size) > files.MAX_LOCK_BYTES:
            raise Refusal("caps", f"blob {sha}: {size} bytes, at most {files.MAX_LOCK_BYTES}")


def check_stack_ids(doc: Mapping, commits: Sequence[Commit]) -> None:
    """Check 1: each commit names the ids of one kind (exactly one for a pick or a bump) that belongs to the lane of the document (the lane of its
    bundle), and the ids of all commits, in order and each once, are ``doc.stack``."""
    ids: list[str] = []
    for c in commits:
        lanes, named = marks(c.message), state.stack_ids(c.message)
        if len(lanes) != 1 or (lanes != {"image"} and len(named) != 1) or {"image" if k == "image" else "deps" for k in lanes} != {doc["lane"]}:
            raise Refusal("stack-ids", f"{c.sha}: trailers of {sorted(lanes) or 'no'} kind(s), {len(named)} id(s), the bundle is of the {doc['lane']} lane")
        ids += named
    if not ids or ids != list(doc["stack"]) or len(set(ids)) != len(ids):
        raise Refusal("stack-ids", f"stack ids {ids} of the commits, {list(doc['stack'])} in the document")


def blob(g: Git, sha: str | None) -> str:
    return g.raw("cat-file", "blob", sha).stdout.decode("utf-8", "replace") if sha else ""


def check_paths(g: Git, commits: Sequence[Commit], protected: Sequence[str]) -> None:
    """Check 2: regular files only, printable UTF-8 paths, nothing under the ``protected`` paths of the forge (its CI definitions), dependency files (in an image commit a Dockerfile as
    ``image.dockerfiles`` selects it, the one rule of the image lane), the Gradle wrapper only under the 5.1 rule."""
    for c in commits:
        image_commit = kind(c) == "image"
        for e in c.entries:
            name, bad = posixpath.basename(e.path), ""
            if e.mode not in REGULAR:
                bad = f"mode {e.mode}"
            elif any(unicodedata.category(ch)[0] == "C" or unicodedata.category(ch) in ("Zl", "Zp") for ch in e.path):
                bad = "a control, format or undecodable character"
            elif e.path.lower().startswith(tuple(p.lower() for p in protected)) or any(p.lower() in ("", ".", "..", ".git") for p in e.path.split("/")):
                bad = f"under {', '.join(protected)} or a reserved component"
            elif not (image.dockerfiles([e.path]) == [e.path] if image_commit else files.is_dep(e.path, tuple(protected))):
                bad = "not a Dockerfile" if image_commit else "not a dependency file"
            elif name == "gradle-wrapper.properties" and not files.wrapper_ok(blob(g, e.old), blob(g, e.new)):
                bad = "a wrapper change outside the 5.1 rule"
            if bad:
                raise Refusal("paths", f"{c.sha}: {e.path!r}: {bad}")


def live_of(g: Git, base: str):
    """The producer's ``live`` predicate (``picks.run``): a dependency file outside the ecosystems ``files.unsupported_lines`` names at Base."""
    tree = g.raw("ls-tree", "-r", "-z", "--name-only", base).stdout.decode("utf-8", "surrogateescape").split("\0")
    dead = files.unsupported_lines((p, g.show(base, p)) for p in tree if p and files.is_lock(p))
    return lambda path: files.is_dep(path, g.protected) and files.ecosystem(path) not in dead


_GIT_OK: set[str] = set()  # the clone paths whose git is checked: once per process and clone


def git_floor(g: Git) -> None:
    key = str(g.path)
    if key in _GIT_OK:
        return
    version = g.raw("version").stdout.decode()
    if (m := re.match(r"git version (\d+)\.(\d+)", version)) is None or tuple(map(int, m.groups())) < (2, 40):
        raise Refusal("pick", f"{version.strip()!r} is older than git 2.40: a partly applied pick cannot be re-derived")
    _GIT_OK.add(key)


def merged(g: Git, ours: str, parent: str, sha: str) -> tuple[str, set[str]]:
    """The 3-way merge ``git cherry-pick -n`` computes: ``parent..sha`` onto ``ours`` (hunks already in ``ours`` drop out). ``merge-tree --write-tree``
    needs git 2.40 (``--merge-base``), older fails closed. Output with ``-z`` (git-merge-tree, OUTPUT): the tree oid, NUL, the conflicted
    paths (``--name-only``) each NUL-terminated, an empty field, then messages; exit 0 clean, 1 conflicts, else an error."""
    git_floor(g)
    done = g.raw("merge-tree", "--write-tree", "-z", "--name-only", f"--merge-base={parent}", ours, sha, check=False)
    tree, *rest = done.stdout.decode("utf-8", "surrogateescape").split("\0")
    if done.returncode not in (0, 1) or not re.fullmatch(r"[0-9a-f]{40,64}", tree):
        raise Refusal("pick", f"merge-tree of {sha} onto {ours} failed: {done.stderr.decode('utf-8', 'replace')[-200:]}")
    return tree, set(rest[:rest.index("")] if "" in rest else rest) if done.returncode else set()


def oid(g: Git, rev: str, path: str) -> str:
    return g.raw("rev-parse", "--verify", "-q", f"{rev}:{path}", check=False).stdout.decode().strip()


def mode_oid(g: Git, rev: str, path: str) -> str:
    """``<mode> <oid>`` of ``path`` at ``rev`` (empty when absent): a mode change is a change too."""
    return g.raw("ls-tree", "-z", rev, "--", path, check=False).stdout.decode("utf-8", "surrogateescape").split("\t")[0]


def check_pick(g: Git, base: str, commits: Sequence[Commit], dev_sha: str) -> None:
    """Check 3: the dev commit a pick names is on the first-parent chain ``merge-base(base, dev)..dev`` of the anchored ``dev_sha`` (so it is
    read from Dev's history, never from an object only the bundle carried); every non-lockfile path of the pick has the mode and presence of the same path in the dev commit and the blob that the 3-way merge of
    the dev commit onto the pick's parent gives (``merged``: hunks already in Base are not in the pick); its lockfiles are among the dev commit's, deleted only where the dev commit deletes them
    (their bytes are regenerated, not compared); its non-lockfile paths are exactly those of the
    dev commit that the producer keeps, less those the merge leaves as the parent's blob (all hunks already in Base), the dependency files of the live ecosystems (``picks.run``: ``files.is_dep`` outside the ecosystems
    ``files.unsupported_lines`` names at Base); ``full`` exactly when every path of the dev commit is one of them."""
    picks = [c for c in commits if kind(c) == "pick"]
    if not picks:
        return
    live = live_of(g, base)
    fork = g.raw("merge-base", base, dev_sha, check=False).stdout.decode().strip()
    chain = set(g.raw("rev-list", "--first-parent", f"{fork}..{dev_sha}").stdout.decode().split()) if fork else set()
    for c in picks:
        sha, how = state.stack_ids(c.message)[0].split(":")
        if sha not in chain:
            raise Refusal("pick-not-candidate", f"{c.sha}: {sha} is not on the first-parent chain {fork[:12]}..{dev_sha[:12]}")
        parent = parse(sha, objects(g, [sha])[sha]).parents[0]
        theirs = between(g, parent, sha)
        tree, conflicted = merged(g, c.parents[0], parent, sha)
        for e in c.entries:
            d = theirs.get(e.path)
            if d is None or (e.new is None and d.new is not None) or (not files.is_lock(e.path) and (
                    (e.mode, e.old is None, e.new is None) != (d.mode, d.old is None, d.new is None)
                    or e.path in conflicted or mode_oid(g, tree, e.path) != mode_oid(g, c.sha, e.path))):
                raise Refusal("pick", f"{c.sha}: {e.path!r} is not the change of {sha} to that path")
        kept = {p for p in theirs if live(p)}
        if (how == "full") != (kept == set(theirs)):
            raise Refusal("pick", f"{c.sha}: {sha} is picked {how}, the producer picks it {'full' if kept == set(theirs) else 'part'}")
        noop = {p for p in kept if p not in conflicted and oid(g, tree, p) == oid(g, c.parents[0], p)}  # every hunk already in Base
        if {p for p in kept - noop if not files.is_lock(p)} != {e.path for e in c.entries if not files.is_lock(e.path)}:
            raise Refusal("pick", f"{c.sha}: a {how} pick of {sha} without exactly the paths the producer keeps")


def manifest_texts(g: Git, rev: str, key: str, to: str) -> tuple[str, list[bumps.Decl], dict[str, str]]:
    """What ``bumps.run``/``bumps.apply`` do at ``rev`` for the package ``key`` and the target ``to``: the declared name, the declarations and
    the edited manifest texts. Raises ``Refusal`` where the producer would have made no commit."""
    tree = set(g.raw("ls-tree", "-r", "-z", "--name-only", rev).stdout.decode("utf-8", "surrogateescape").split("\0")) - {""}
    decls, jvm = bumps.declarations(g, tree, key, rev), majors.jvm_files(g, rev)
    if not decls:
        name = next((k for k in declared(jvm).versions if norm(k) == key), None)
        found = bumps.java_position(jvm, key, majors.gradle_scripts(g, rev)) if name else ("", "no declaration")
        if isinstance(found, tuple):
            raise Refusal("bump", f"{key}: {found[1]}")
        return name, decls, bumps.java_rewrite(found, jvm, to)
    if any(not files.matches(d.path, bumps.SUPPORTED) for d in decls):
        raise Refusal("bump", f"{key}: a declaration in a manifest the bump does not rewrite")
    texts: dict[str, str] = {}
    for d in decls:
        if bumps.admits(d.spec, to):
            continue
        new = bumps.retarget(d.spec, to)
        if not (edited := new and bumps.edit_manifest(d.path, texts.get(d.path) or g.show(rev, d.path), d.name, d.spec, new, d.section)):
            raise Refusal("bump", f"{key}: {d.spec!r} in {d.path} cannot be rewritten")
        texts[d.path] = edited
    return decls[0].name, decls, texts


def check_bump(g: Git, commits: Sequence[Commit]) -> None:
    """Check 4: the trailer ``<pkg>@<from>><to>`` names the package as declared and the version it resolves to before the commit; ``to`` is
    above ``from`` in the same major; the manifests are exactly what the declaration finder and the rewrite of ``bumps.py`` make of them (no
    other key, no other byte), and the only other files are the lockfiles of those declarations (their entries are bounded by check 6).
    ``from`` is ``unknown`` where ``bumps.run`` resolves no version (a range such as ``*`` or ``>=0`` and a lockfile without the package):
    then no version resolves before the commit either, and with no ``from`` to bound the major the commit may change no manifest, only the
    lockfiles of the declarations (the targeted update of a range that admits ``to``)."""
    for c in commits:
        if kind(c) != "bump":
            continue
        pkg, _, change = state.stack_ids(c.message)[0].rpartition("@")
        old, _, to = change.partition(">")
        key, rev, unknown = norm(pkg), c.parents[0], old == "unknown"
        try:
            ok = bumps.valid(to) and (unknown or (compare(old, to) < 0 and major_of(old) == major_of(to) is not None))
        except VersionError:
            ok = False
        if not ok:
            raise Refusal("bump", f"{c.sha}: {old!r} to {to!r} is not a version above in the same major")
        if f"\n{bumps.LOCK_ONLY}\n" in c.message:
            check_lock_only(g, c, key, old, to)
            continue
        name, decls, texts = manifest_texts(g, rev, key, to)
        resolved = bumps.lowest_of(filter(None, [bumps.resolved(g, rev, d) for d in decls] + [bumps.java_version(majors.jvm_files(g, rev), key)]))
        if name != pkg or resolved != (None if unknown else old):
            raise Refusal("bump", f"{c.sha}: {pkg}@{old}, the manifests declare {name}@{resolved}")
        moved = re.search(r"(?m)^Moves: (.+)$", c.message)
        if (moved[1] if moved else "") != ("" if decls else bumps.moves(bumps.java_position(majors.jvm_files(g, rev), key, majors.gradle_scripts(g, rev)), to)):
            raise Refusal("bump", f"{c.sha}: the Moves line is not the coordinates of the position of {pkg}")
        edits, locks = {p: t for p, t in texts.items() if t != g.show(rev, p)}, {d.lock for d in decls if d.lock}
        if unknown and edits:
            raise Refusal("bump", f"{c.sha}: {pkg} from an unknown version with a manifest rewrite")
        for e in c.entries:
            if e.path in edits and e.new and g.raw("cat-file", "blob", e.new).stdout == edits[e.path].encode("utf-8"):
                continue
            if e.path not in locks or e.new is None:
                raise Refusal("bump", f"{c.sha}: {e.path!r} is not the rewrite of the {pkg} declaration or its lockfile")
        if missing := set(edits) - {e.path for e in c.entries}:
            raise Refusal("bump", f"{c.sha}: the {pkg} declaration of {sorted(missing)[0]!r} is not rewritten")


def check_lock_only(g: Git, c: Commit, key: str, old: str, to: str) -> None:
    """A bump of a package no manifest declares (``bumps.transitive``): only lockfiles that held the package change, and ``from``/``to`` are the
    lowest versions of it the commit removed from and added to those lockfiles (``bumps.changed``)."""
    rev = c.parents[0]
    tree = set(g.raw("ls-tree", "-r", "-z", "--name-only", rev).stdout.decode("utf-8", "surrogateescape").split("\0")) - {""}
    paths = [e.path for e in c.entries]
    if bumps.declarations(g, tree, key, rev) or bumps.java_version(majors.jvm_files(g, rev), key) is not None:
        raise Refusal("bump", f"{c.sha}: {key} is declared by a manifest, the lock-only layout is for packages none declares")
    try:
        moved = [bumps.changed(g.show(rev, path), g.show(c.sha, path), path, key) for path in paths]
    except bumps.LockError:
        moved = [([], [])]
    lowest = lambda found: bumps.lowest_of(v for versions in found for v in versions)
    if not all(r and a for r, a in moved) or (lowest(r for r, _ in moved), lowest(a for _, a in moved)) != (old, to):
        raise Refusal("bump", f"{c.sha}: the commit does not change only lockfiles that held {key}, from {old} to {to}")


def patch_tag(old: str, new: str) -> bool:
    """The tag rule of 7.3: a patch tag moves only within its minor, suffix kept, never down; any other tag stays."""
    a, b = image.PATCH.fullmatch(old), image.PATCH.fullmatch(new)
    if not a:
        return new == old
    return bool(b) and (b[1], b[2], b[4]) == (a[1], a[2], a[4]) and int(b[3]) >= int(a[3])


def check_image(g: Git, commits: Sequence[Commit]) -> None:
    """Check 5: one Dockerfile modified; every changed line is the ``FROM`` of an external image whose token became
    ``<name as written>:<tag>@<digest>`` (no other byte of the line changed), the tag under the patch-tag rule; the ``Backport-Image``
    trailers are ``<path>@<digest>`` of those lines, in order, each once."""
    for c in commits:
        if kind(c) != "image":
            continue
        if len(c.entries) != 1 or not (c.entries[0].old and c.entries[0].new):
            raise Refusal("image", f"{c.sha}: {len(c.entries)} paths, an image commit modifies one Dockerfile")
        e = c.entries[0]
        before, after = (g.raw("cat-file", "blob", b).stdout.decode("utf-8", "surrogateescape").split("\n") for b in (e.old, e.new))
        stages, ids = {s.line: s for s in image.parse("\n".join(before))}, []
        if len(before) != len(after):
            raise Refusal("image", f"{c.sha}: lines added or removed")
        for n, (x, y) in enumerate(zip(before, after)):
            if x == y:
                continue
            s = stages.get(n)
            if s is None or s.kind != "external" or not s.ref.tag:
                raise Refusal("image", f"{c.sha}: line {n + 1} is not the FROM line of a tagged external image")
            (a, b), tail = s.span, len(x) - s.span[1]
            token, ref = y[a:len(y) - tail], image.parse_ref(y[a:len(y) - tail])
            if (len(y) - tail < a or y[:a] != x[:a] or y[len(y) - tail:] != x[b:] or ref is None or not ref.tag or not ref.digest
                    or token != f"{s.ref.written}:{ref.tag}@{ref.digest}"):
                raise Refusal("image", f"{c.sha}: line {n + 1} changes more than the image reference, or the name")
            if not patch_tag(s.ref.tag, ref.tag):
                raise Refusal("image", f"{c.sha}: tag {s.ref.tag!r} to {ref.tag!r} is outside the patch-tag rule")
            ids.append(f"{e.path}@{ref.digest}")
        if not ids or list(dict.fromkeys(ids)) != state.stack_ids(c.message):
            raise Refusal("image", f"{c.sha}: the trailers do not name the digests of the new FROM lines")


def check_lock_entries(g: Git, doc: Mapping, commits: Sequence[Commit], dev_sha: str, allowed: Sequence[str]) -> None:
    """Check 6: every changed lockfile is one ``locks/parse.py`` reads and parses at the commit, its parent, Base and Dev, and the commit adds
    no entry from a host outside ``allowed`` that Base and Dev lack (``hygiene.lock_source``, the producer's own rule 6 check). Then a
    consistency check of the document: ``doc.lockfiles`` lists, as ``picks.lockfiles`` measures them at the last pick (where ``run`` measures
    them, before the bumps), the supported lockfiles changed since Base, and, measured at the tip, those only a bump changed, with their ``entries_without_integrity``."""
    base = commits[0].parents[0]
    for c in commits:
        paths = [e.path for e in c.entries if files.is_lock(e.path)]
        if other := [p for p in paths if not files.matches(p, hygiene.LOCKS)]:
            raise Refusal("lock-entries", f"{c.sha}: {other[0]!r} is a lockfile the backport does not parse")
        if hold := hygiene.lock_source(g, c.sha, paths, base, dev_sha, tuple(allowed)):
            raise Refusal("lock-entries", f"{c.sha}: {hold.code} in {list(hold.detail)}")
    last = next((c.sha for c in reversed(commits) if kind(c) == "pick"), None)
    measured = {e.path: parse_lock(e.path, g.show(last, e.path)).entries_without_integrity
                for e in (between(g, base, last).values() if last else ()) if e.new and files.matches(e.path, hygiene.LOCKS)}
    if commits:  # a lockfile only a bump changed: measured at the tip
        measured |= {e.path: parse_lock(e.path, g.show(commits[-1].sha, e.path)).entries_without_integrity
                     for e in between(g, base, commits[-1].sha).values() if e.new and files.matches(e.path, hygiene.LOCKS) and e.path not in measured}
    if measured != {x["path"]: x["entries_without_integrity"] for x in doc.get("lockfiles", [])}:
        raise Refusal("lock-entries", f"entries without integrity {measured} at the last pick and the tip, {doc.get('lockfiles')} in the document")


def check_identity(g: Git, commits: Sequence[Commit], app: Identity | None = None) -> None:
    """Check 7: the author is the commit's producer: a pick keeps the dev commit's author and names it in its one ``Co-authored-by``; a bump
    and an image commit carry ``bumps.AUTHOR`` and ``image.AUTHOR``. A dev commit is a person's or another producer's, never one of ours
    (the App, the bump or the image author; by name or by email). Runs after check 3: the dev commit is one of Dev's history."""
    ours = {part.lower() for who in (bumps.AUTHOR, image.AUTHOR, *([app.author] if app else [])) for part in who[:-1].split(" <")}
    for c in commits:
        k = kind(c)
        if k == "pick":
            dev = state.stack_ids(c.message)[0][:40]
            raw = g.raw("cat-file", "commit", dev, check=False)
            if raw.returncode:
                raise Refusal("identity", f"{c.sha}: dev commit {dev} unknown")
            want = parse(dev, raw.stdout).author
            if {part.lower() for part in want.removesuffix(">").split(" <", 1)} & ours:
                raise Refusal("identity", f"{c.sha}: the dev commit {dev} is authored by the backport itself ({want!r})")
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


def check_messages(g: Git, doc: Mapping, commits: Sequence[Commit]) -> None:
    """Check 10: each message is the one its producer writes, as ``git commit -m`` stores it (``git stripspace``): a pick's from its dev
    commit (``picks.message``), a bump's from its stack id and the ids the document says it closes (``bumps.message``; each a finding id),
    an image commit's from its path and stack ids (``image.message``). Nothing else reaches a published message (``[skip ci]`` included)."""
    closes = {f"{b['package']}@{b['from']}>{b['to']}": b["closes"] for b in doc.get("lanes", {}).get("deps", {}).get("bumps", []) if b.get("commit")}
    for c in commits:
        k, ids = kind(c), state.stack_ids(c.message)
        if k == "pick":
            text = picks.message(g, ids[0][:40], ids[0].endswith(":full"))
        elif k == "image":
            text = image.message(c.entries[0].path, ids)
        elif (named := closes.get(ids[0])) is None or not all(isinstance(i, str) and ID.fullmatch(i) for i in named):
            raise Refusal("message", f"{c.sha}: the document lists no bump {ids[0]!r} with the finding ids it closes")
        else:  # the message names the ids the bump targeted, the document those of them the closure closed (a subset)
            targeted = re.search(r"(?m)^Closes: (.+)$", c.message)
            wanted = targeted[1].split(", ") if targeted else []
            open_ids = {x["id"] for x in doc.get("leftovers", ())}  # the targeted ids the closure left open are leftovers of the document
            if not all(ID.fullmatch(i) for i in wanted) or not set(named) <= set(wanted) <= set(named) | open_ids:
                raise Refusal("message", f"{c.sha}: the ids of the message are not the closed and the leftover ids of the document")
            pkg, _, change = ids[0].rpartition("@")
            moved = re.search(r"(?m)^Moves: (.+)$", c.message)
            text = bumps.message(pkg, *change.partition(">")[::2], wanted, moved[1] if moved else "", f"\n{bumps.LOCK_ONLY}\n" in c.message)
        if c.message != g.raw("stripspace", input=text.encode("utf-8", "surrogateescape")).stdout.decode("utf-8", "surrogateescape"):
            raise Refusal("message", f"{c.sha}: the message is not the one the {k} producer writes")


class Strict:
    """The registry of the hold re-check: an error or an unknown release time or pom is an ``InfraError`` (``failed``, a retry), never the
    hold the producer makes of it (``hygiene.too_young``: unknown day; ``majors``: bom unreadable). Only a definite hold refuses."""

    def __init__(self, registry) -> None:
        self.registry = registry

    def __getattr__(self, name: str):
        call = getattr(self.registry, name)

        def strict(*args, **kwargs):
            try:
                return call(*args, **kwargs)
            except (LookupError, RegistryError, OSError) as error:  # OSError: a timeout or a refused connection
                raise InfraError(f"registry {name} {list(args)}: {type(error).__name__}: {error}") from error
        return strict


def check_holds(g: Git, commits: Sequence[Commit], dev_sha: str, policy: Policy, age: hygiene.Age) -> None:
    """Check 11: the producer's holds that follow from git objects (and the registries' release times, ``min-age``) are judged again with
    its own ``hygiene.judge``: a pick on its dev commit (5.3 major, 5.5 pm-config, new-direct-dep, build-logic, min-age, and the other rules
    ``judge`` runs), a bump on itself, as ``picks.run`` and ``bumps.apply`` call it. ``new-id`` needs the scans and is not judged here. The
    registry is ``Strict``: what it cannot answer is a failure, not a hold."""
    base, age = commits[0].parents[0], replace(age, registry=Strict(age.registry))
    live, sources, poms = live_of(g, base), (base, dev_sha, tuple(policy.allowed_registries)), Poms(age.registry)
    for c in commits:
        if (k := kind(c)) == "image":
            continue
        sha = state.stack_ids(c.message)[0][:40] if k == "pick" else c.sha
        paths = list(between(g, parse(sha, objects(g, [sha])[sha]).parents[0], sha)) if k == "pick" else [e.path for e in c.entries]
        deps = [p for p in paths if (live(p) if k == "pick" else files.is_dep(p, g.protected))]
        judged = [p for p in paths if live(p) or not files.is_dep(p, g.protected)] if k == "pick" else paths
        if hold := hygiene.judge(g, sha, judged, majors.diff(g, sha, deps, poms, base), sources, age):
            raise Refusal(k, f"{c.sha}: the producer holds {sha} (hold: {hold.code} {list(hold.detail)})")


def verify(g: Git, doc: Mapping, commits: Sequence[Commit], *, dev_sha: str, policy: Policy, age: hygiene.Age, protected: Sequence[str], app: Identity | None = None) -> Verified:
    """Run the checks and return the verified stack; the first failure raises ``Refusal``. The caps run first (no check walks or reads more
    than they allow), then checks 1 to 8 and 10 in their order, the holds (11, registry calls) last. ``dev_sha`` is the anchored dev sha,
    present in the scratch clone (from origin) before the bundle was unpacked; ``age`` the ``min-age`` input; ``protected`` the paths of
    the forge no commit touches; ``app`` the identity the published commits get."""
    check_caps(g, commits)
    check_stack_ids(doc, commits)
    check_paths(g, commits, protected)
    check_pick(g, commits[0].parents[0], commits, dev_sha)
    check_bump(g, commits)
    check_image(g, commits)
    check_lock_entries(g, doc, commits, dev_sha, policy.allowed_registries)
    check_identity(g, commits, app)
    check_trailers(commits)
    check_messages(g, doc, commits)
    check_holds(g, commits, dev_sha, policy, age)
    return Verified(commits[0].parents[0], commits[-1].sha, tuple(commits))
