"""The image lane (7): the external ``FROM`` lines of the Dockerfiles of the release images, after ``ARG`` substitution, moved to the current
index digest of their tag (a tag-only one gets the digest pinned) or to the newest patch tag of the same minor (``\\d+\\.\\d+\\.\\d+`` with an
identical suffix; any other tag form is digest-only). Only the image token of a ``FROM`` line is rewritten, every other byte stays. A
reference that cannot be fixed on its own ``FROM`` line (an ``ARG`` reference, no tag) is left alone, and so is a registry that is not public
(no credentials are used in v1). Every name, tag and digest is validated before it reaches a file or a commit message."""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field

from .findings import Record
from .gitrepo import Git
from .registry import DIGEST, NAME, TAG, Denied, RegistryError

AUTHOR = "sca-backport <sca-backport@users.noreply.github.com>"
FROM = re.compile(r"(\s*FROM\s+)(\S.*?)(\s*)", re.IGNORECASE)
PATCH = re.compile(r"(\d+)\.(\d+)\.(\d+)([-_+].*)?")
VAR = re.compile(r"\$(\w+)|\$\{(\w+)(?:(:?[-+])([^}$]*))?\}")
HOST = re.compile(r"(?:[a-z0-9-]+\.)*[a-z0-9-]+(?::\d+)?")
PATH = re.compile(r"[\w.+-]+(?:/[\w.+-]+)*")  # a path that is safe in a commit trailer
DOCKERFILE = re.compile(r"(?:.*/)?(?:Dockerfile(?:[.-].*)?|.*\.Dockerfile)", re.IGNORECASE)
JIB = re.compile(r"com\.google\.cloud\.tools\.jib|jib-maven-plugin|bootBuildImage|spring-boot:build-image|buildpacks?\b", re.IGNORECASE)
BUILD_FILES = ("build.gradle", "build.gradle.kts", "pom.xml")


@dataclass(frozen=True)
class Ref:
    name: str  # ``host/repository``, normalized (``node`` is ``docker.io/library/node``)
    written: str  # the name as written, without tag and digest
    tag: str | None
    digest: str | None

    @property
    def key(self) -> str:
        return f"{self.name}:{self.tag}"


@dataclass(frozen=True)
class Stage:
    line: int  # index of the physical line
    span: tuple[int, int]  # the image token within it
    token: str  # as written
    ref: Ref | None  # None: not an external, resolvable reference (``kind``)
    kind: str  # external, stage, scratch, arg (unresolved or ``ARG`` based), invalid
    alias: str | None


def parse_ref(text: str) -> Ref | None:
    """``[host/]name[:tag][@sha256:...]``; None when it is not valid (uppercase, whitespace, a ``$``, a bad tag or digest)."""
    rest, at, digest = text.partition("@")
    if at and not DIGEST.fullmatch(digest):
        return None
    head, slash, last = rest.rpartition("/")
    name, colon, tag = last.partition(":")
    written = f"{head}{slash}{name}"
    first, sep, path = written.partition("/")
    host, path = (first, path) if sep and ("." in first or ":" in first or first == "localhost") else ("docker.io", written)
    host = {"index.docker.io": "docker.io", "registry-1.docker.io": "docker.io"}.get(host, host)
    if host == "docker.io" and "/" not in path:
        path = "library/" + path
    if (colon and not TAG.fullmatch(tag)) or not HOST.fullmatch(host) or not NAME.fullmatch(path):
        return None
    return Ref(f"{host}/{path}", written, tag if colon else None, digest or None)


def substitute(word: str, args: Mapping[str, str]) -> str | None:
    """``$X``, ``${X}``, ``${X:-d}``, ``${X-d}``, ``${X:+w}`` and ``${X+w}`` with the global ``ARG`` defaults; None when a variable has no value."""
    ok = True

    def value(m: re.Match) -> str:
        nonlocal ok
        var, op, word2 = m.group(1) or m.group(2), m.group(3), m.group(4) or ""
        have = args.get(var)
        if op in (":-", "-"):
            return have if have not in (None, "") or (op == "-" and have is not None) else word2
        if op in (":+", "+"):
            return word2 if have not in (None, "") or (op == "+" and have is not None) else ""
        if have is None:
            ok = False
        return have or ""

    out = VAR.sub(value, word)
    return out if ok and "$" not in out else None


def unquote(text: str) -> str:
    return text[1:-1] if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'" else text


def parse(text: str) -> list[Stage]:
    """Every ``FROM`` of a Dockerfile in order, with the ``ARG`` defaults declared before the first one and the stage aliases applied."""
    args: dict[str, str] = {}
    stages: list[Stage] = []
    aliases: set[str] = set()
    for number, raw in enumerate(text.split("\n")):
        line = raw.rstrip("\r")
        head = line.split(None, 1)
        if not head or head[0].startswith("#"):
            continue
        if head[0].upper() == "ARG" and not stages and len(head) > 1:
            for item in head[1].split():
                name, eq, value = item.partition("=")
                args[name] = unquote(value) if eq else args.get(name, "")
            continue
        m = FROM.fullmatch(line)
        if not m or head[0].upper() != "FROM":
            continue
        words = [(w.start(), w.end(), w.group()) for w in re.finditer(r"\S+", m.group(2), 0)]
        base = len(m.group(1))
        words = [(s + base, e + base, w) for s, e, w in words]
        flagless = [w for w in words if not w[2].startswith("--")]
        if not flagless or line.endswith(("\\", "`")):
            stages.append(Stage(number, (0, 0), "", None, "invalid", None))
            continue
        start, end, token = flagless[0]
        alias = flagless[2][2].lower() if len(flagless) == 3 and flagless[1][2].upper() == "AS" else None
        if len(flagless) not in (1, 3) or (len(flagless) == 3 and alias is None):
            kind, ref = "invalid", None
        elif token.lower() in aliases:
            kind, ref = "stage", None
        elif token.lower() == "scratch":
            kind, ref = "scratch", None
        elif "$" in token:
            kind, ref = "arg", None  # in scope after substitution, but its value is not on this line: never rewritten
        else:
            ref = parse_ref(token)
            kind = "external" if ref else "invalid"
        stages.append(Stage(number, (start, end), token, ref, kind, alias))
        if alias:
            aliases.add(alias)
    return stages


def newest_patch(tag: str, tags: Iterable[str]) -> str:
    """The newest tag of the same minor with the same suffix and a higher patch number; ``tag`` itself when there is none (or it is not a patch tag)."""
    m = PATCH.fullmatch(tag)
    if not m:
        return tag
    best = (int(m[3]), tag)
    for other in tags:
        o = PATCH.fullmatch(other)
        if o and o[1] == m[1] and o[2] == m[2] and o[4] == m[4] and int(o[3]) > best[0]:
            best = (int(o[3]), other)
    return best[1]


def target(stage: Stage, registry) -> tuple[str, str]:
    """``(tag, digest)`` the ``FROM`` should have: the newest patch tag (or the tag) and its current index digest."""
    ref = stage.ref
    new = newest_patch(ref.tag, registry.image_tags(ref.name)) if PATCH.fullmatch(ref.tag) else ref.tag
    return new, registry.digest(ref.name, new)


def render(stage: Stage, tag: str, digest: str) -> str:
    """The new image token: the name as written, the tag, the digest; validated before it is written anywhere."""
    token = f"{stage.ref.written}:{tag}@{digest}"
    if not (TAG.fullmatch(tag) and DIGEST.fullmatch(digest) and (parse_ref(token) or Ref("", "", None, None)).digest == digest):
        raise RegistryError(f"not a valid image reference: {token[:80]!r}")
    return token


def rewrite(text: str, edits: Mapping[int, str], stages: Iterable[Stage]) -> str:
    """``text`` with the image token of the ``FROM`` lines of ``edits`` (line index -> new token) replaced; every other byte is kept."""
    lines = text.split("\n")
    for stage in stages:
        if stage.line in edits:
            a, b = stage.span
            lines[stage.line] = lines[stage.line][:a] + edits[stage.line] + lines[stage.line][b:]
    return "\n".join(lines)


def pinned(stages: Iterable[Stage]) -> dict[str, str]:
    """The ``FROM`` lines pinned by digest and tagged: ``name:tag`` -> the pinned digest (the input of the ``digest`` trigger)."""
    return {s.ref.key: s.ref.digest for s in stages if s.kind == "external" and s.ref.tag and s.ref.digest}


def stale(pins: Mapping[str, str], current: Mapping[str, str]) -> bool:
    """The ``digest`` trigger (3, Q2): a pinned ``FROM`` whose digest differs from the current registry digest of its tag."""
    return any(key in current and current[key] != digest for key, digest in pins.items())


def digests(stages: Iterable[Stage], registry) -> dict[str, str]:
    """``base_digests`` of the need hash: ``name:tag`` -> the current index digest, for the tagged external ``FROM`` lines a public registry answers."""
    out = {}
    for s in stages:
        if s.kind == "external" and s.ref.tag:
            try:
                out[s.ref.key] = registry.digest(s.ref.name, s.ref.tag)
            except (Denied, LookupError):
                pass
    return out


def discover(image: str, paths: Collection[str], read: Callable[[str], str]) -> tuple[str | None, str]:
    """``(dockerfile, "")`` of a release image, or ``(None, reason)``. A Dockerfile named for the image (``<image>/Dockerfile``, ``Dockerfile.<image>``,
    ``<image>.Dockerfile``, by the last segment of the image name) wins; else the only Dockerfile of the tree. None: ``image: unsupported-build`` when
    the tree builds an image with Jib, ``bootBuildImage`` or buildpacks, else ``image: no-dockerfile`` (also when several Dockerfiles fit)."""
    stem = image.rsplit("/", 1)[-1].lower()
    found = sorted(p for p in paths if DOCKERFILE.fullmatch(p) and PATH.fullmatch(p))
    named = [p for p in found if stem in (posixpath.basename(posixpath.dirname(p)).lower(), posixpath.basename(p).lower().removeprefix("dockerfile.").removesuffix(".dockerfile"),
                                          posixpath.basename(p).lower().removeprefix("dockerfile-"))]
    if len(named) == 1:
        return named[0], ""
    if named:
        return None, "image: no-dockerfile"
    if any(JIB.search(read(p)) for p in paths if posixpath.basename(p) in BUILD_FILES):
        return None, "image: unsupported-build"
    return (found[0], "") if len(found) == 1 else (None, "image: no-dockerfile")


@dataclass
class Commit:
    path: str
    stack_ids: list[str]
    new_sha: str | None = None


@dataclass
class Lane:
    commits: list[Commit] = field(default_factory=list)
    expected: dict[str, tuple[str, ...]] = field(default_factory=dict)  # id -> the stack ids of its image commit
    reasons: dict[str, str] = field(default_factory=dict)  # id -> ``image: ...``, ``image-unfixed`` or ``no-fix`` for the ids that stay
    digests: dict[str, str] = field(default_factory=dict)  # ``base_digests`` seen


def runtime(stages: list[Stage]) -> Stage | None:
    """The stage that ships: the last ``FROM``, followed back through stage aliases to its external ``FROM``."""
    if not stages:
        return None
    last = stages[-1]
    seen: set[str] = set()
    while last.kind == "stage" and last.token.lower() not in seen:
        seen.add(last.token.lower())
        last = next((s for s in stages if s.alias == last.token.lower()), last)
    return last


def trivy_ids(ref: str) -> set[str]:
    """The vulnerability ids of a Trivy image scan of ``ref`` (the engine's scan profile, no credentials)."""
    from pathlib import Path
    from tempfile import TemporaryDirectory

    from sca.trivy import SCAN_ENV, isolated, trivy

    with TemporaryDirectory() as out, isolated() as apart:
        result = Path(out) / "trivy.json"
        done = trivy(["image", "--format", "json", "--output", str(result), ref], SCAN_ENV | apart, capture=True)
        if done.returncode:
            raise RegistryError(f"trivy image {ref}: {done.stderr.strip()[-300:]}")
        doc = json.loads(result.read_text("utf-8"))
    return {v["VulnerabilityID"] for r in doc.get("Results") or [] for v in r.get("Vulnerabilities") or []}


def run(g: Git, rev: str, images: Mapping[str, str], records: Collection[Record], registry, scan: Callable[[str], set[str]], *, own_scan: bool = False) -> Lane:
    """The image lane on the checkout ``g`` (Base at ``rev``): one commit per Dockerfile that changes. ``images``: the release images (name ->
    released digest); ``records``: the in-scope records of the line. With ``own_scan`` the OS ids are not known: only digest-pinned ``FROM`` lines are
    acted on and ``expected`` is empty. ``scan(ref)`` gives the ids of a Trivy image scan of the new base."""
    lane = Lane()
    paths = g.lines("ls-tree", "-r", "--name-only", rev)
    os_records = [r for r in records if r.cls == "os" and r.fixable]
    for image in sorted(images):
        ids = sorted({r.id for r in os_records if not r.images or image in r.images})

        path, reason = discover(image, paths, lambda p: g.show(rev, p))
        if path is None:
            lane.reasons.update(dict.fromkeys(ids, reason))
            continue
        file = g.path / path
        text = file.read_bytes().decode("utf-8", "surrogateescape")
        stages = parse(text)
        lane.digests.update(digests(stages, registry))
        edits: dict[int, tuple[str, str, str]] = {}
        outcome: dict[int, str] = {}  # per external FROM: why nothing changes
        for s in stages:
            if s.kind in ("arg", "invalid") or (s.kind == "external" and not s.ref.tag):
                outcome[s.line] = "image-unfixed"
            elif s.kind == "external" and (s.ref.digest or not own_scan and ids):
                try:
                    tag, digest = target(s, registry)
                except Denied:
                    outcome[s.line] = "image: private-registry"
                    continue
                except LookupError:
                    outcome[s.line] = "no-fix"
                    continue
                if (tag, digest) == (s.ref.tag, s.ref.digest):
                    outcome[s.line] = "no-fix"
                else:
                    edits[s.line] = (render(s, tag, digest), tag, digest)
        ship = runtime(stages)
        if edits:
            file.write_bytes(rewrite(text, {n: e[0] for n, e in edits.items()}, stages).encode("utf-8", "surrogateescape"))
            stack = [f"{path}@{e[2]}" for _, e in sorted(edits.items())]
            g("add", "--", path)
            body = "".join(f"Backport-Image: {i}\n" for i in stack)
            g("commit", "-q", "--author", AUTHOR, "-m", f"fix(image): refresh the base image of {path}\n\n{body}Backport-lane: image")
            lane.commits.append(Commit(path, stack, g("rev-parse", "HEAD")))
        if ship is not None and ship.line in edits and ids and not own_scan:
            new = f"{ship.ref.name}@{edits[ship.line][2]}"
            if parse_ref(new) is None:
                raise RegistryError(f"not a valid image reference: {new[:80]!r}")
            still = scan(new)
            for i in ids:
                if i in still:
                    lane.reasons[i] = "image-unfixed"
                else:
                    lane.expected[i] = (f"{path}@{edits[ship.line][2]}",)
        elif ids:
            lane.reasons.update(dict.fromkeys(ids, outcome.get(ship.line if ship else -1) or ("no-fix" if ship and ship.kind == "external" else "image-unfixed")))
    return lane
