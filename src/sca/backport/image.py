"""The image lane (7): the external ``FROM`` lines of the Dockerfiles of the release images, after ``ARG`` substitution, moved to the current
index digest of their tag (a tag-only one gets the digest pinned) or to the newest patch tag of the same minor (``\\d+\\.\\d+\\.\\d+`` with an
identical suffix; any other tag form is digest-only). Only the image token of a ``FROM`` line is rewritten, every other byte stays. A
reference that cannot be fixed on its own ``FROM`` line (an ``ARG`` reference, no tag) is left alone, and so is a registry that is not public
(``BASE_REGISTRY_*`` go to the policy's ``base_registry`` only, see ``registry``). Every name, tag and digest is validated before it reaches a file or a commit message."""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from sca.rules import norm

from .findings import Record
from .gitrepo import Git
from .registry import DIGEST, NAME, TAG, Denied, RegistryError, Truncated

AUTHOR = "sca-backport <sca-backport@users.noreply.github.com>"
FROM = re.compile(r"(\s*FROM\s+)(\S.*?)(\s*)", re.IGNORECASE)
PATCH = re.compile(r"(\d+)\.(\d+)\.(\d+)([-_+].*)?")
VAR = re.compile(r"\$(\w+)|\$\{(\w+)(?:(:?[-+])([^}$]*))?\}")
HOST = re.compile(r"(?:[a-z0-9-]+\.)*[a-z0-9-]+(?::\d+)?")
PATH = re.compile(r"[\w.+-]+(?:/[\w.+-]+)*")  # a path that is safe in a commit trailer
DOCKERFILE = re.compile(r"(?:.*/)?(?:Dockerfile(?:[.-].*)?|.*\.Dockerfile)", re.IGNORECASE)
DOCS = (".md", ".txt", ".rst")
DIRECTIVE = re.compile(r"#\s*(escape|syntax|check)\s*=\s*(\S+)\s*", re.IGNORECASE)
HEREDOC = re.compile(r"<<(-?)\s*(?:\"([^\"]+)\"|'([^']+)'|(\w+))")
PLATFORM = re.compile(r"[a-z0-9]+/[a-z0-9]+(?:/[a-z0-9]+)?")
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
    kind: str  # external, stage, scratch, arg (``ARG`` based: its substituted ``ref`` counts for hashes and the trigger, it is never rewritten), invalid
    alias: str | None
    platform: str | None = None  # a literal ``--platform``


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
    """Every ``FROM`` of a Dockerfile in order, with the ``ARG`` defaults declared before the first one and the stage aliases applied. A BOM is
    skipped, ``# escape=`` is honoured, and continuation lines and heredoc bodies of other instructions are not read as instructions."""
    bom = text.startswith("\ufeff")
    escape, directives, continuing = "\\", True, False
    args: dict[str, str] = {}
    stages: list[Stage] = []
    aliases: set[str] = set()
    heredocs: list[tuple[str, bool]] = []
    for number, raw in enumerate(text.split("\n")):
        shift = 1 if bom and number == 0 else 0
        line = raw.rstrip("\r")[shift:]
        if heredocs:
            word, dash = heredocs[0]
            if (line.lstrip("\t") if dash else line) == word:
                heredocs.pop(0)
            continue
        if continuing:
            if line.strip() and not line.lstrip().startswith("#"):
                continuing = line.rstrip().endswith(escape)
            continue
        if directives:
            found = DIRECTIVE.fullmatch(line.strip())
            if found:
                escape = found[2] if found[1].lower() == "escape" and found[2] in ("\\", "`") else escape
                continue
            directives = False
        head = line.split(None, 1)
        if not head or head[0].startswith("#"):
            continue
        more = line.rstrip().endswith(escape)
        instruction = head[0].upper()
        if instruction == "ARG" and not stages and len(head) > 1:
            for item in head[1].split():
                name, eq, value = item.partition("=")
                args[name] = unquote(value) if eq else args.get(name, "")
        elif instruction == "FROM" and (m := FROM.fullmatch(line)):
            base = len(m.group(1))
            words = [(w.start() + base, w.end() + base, w.group()) for w in re.finditer(r"\S+", m.group(2))]
            flagless = [w for w in words if not w[2].startswith("--")]
            if not flagless or more:
                stages.append(Stage(number, (0, 0), "", None, "invalid", None))
            else:
                start, end, token = flagless[0]
                alias = flagless[2][2].lower() if len(flagless) == 3 and flagless[1][2].upper() == "AS" else None
                platform = next((w[2][11:] for w in words if w[2].lower().startswith("--platform=")), None)
                platform = platform if platform and PLATFORM.fullmatch(platform) else None
                if len(flagless) not in (1, 3) or (len(flagless) == 3 and alias is None):
                    kind, ref = "invalid", None
                elif token.lower() in aliases:
                    kind, ref = "stage", None
                elif token.lower() == "scratch":
                    kind, ref = "scratch", None
                elif "$" in token:
                    resolved = substitute(token, args)
                    kind, ref = "arg", parse_ref(resolved) if resolved else None
                else:
                    ref = parse_ref(token)
                    kind = "external" if ref else "invalid"
                stages.append(Stage(number, (start + shift, end + shift), token, ref, kind, alias, platform))
                if alias:
                    aliases.add(alias)
        elif instruction in ("RUN", "COPY", "ADD") and len(head) > 1:
            heredocs += [(m[2] or m[3] or m[4], m[1] == "-") for m in HEREDOC.finditer(head[1])]
        continuing = more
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


def pinned(stages: Iterable[Stage], path: str = "") -> dict[str, str]:
    """The tagged ``FROM`` lines pinned by digest (an ``ARG`` one with its substituted reference): ``<path>:<line>=<name>:<tag>`` -> the pinned digest."""
    return {f"{path}:{s.line}={s.ref.key}": s.ref.digest for s in stages if s.kind in ("external", "arg") and s.ref and s.ref.tag and s.ref.digest}


def stale(pins: Mapping[str, str], current: Mapping[str, str]) -> bool:
    """The ``digest`` trigger (3, Q2): a pinned ``FROM`` whose digest differs from the current registry digest of its tag."""
    return any(key.partition("=")[2] in current and current[key.partition("=")[2]] != digest for key, digest in pins.items())


def digests(stages: Iterable[Stage], registry) -> dict[str, str]:
    """``base_digests`` of the need hash: ``name:tag`` -> the current index digest, for the tagged ``FROM`` lines (``ARG`` ones included) a registry answers."""
    out = {}
    for s in stages:
        if s.kind in ("external", "arg") and s.ref and s.ref.tag:
            try:
                out[s.ref.key] = registry.digest(s.ref.name, s.ref.tag)
            except (Denied, LookupError):
                pass
    return out


def safe(path: str) -> bool:
    """A path that is plain: nothing but word characters, dots, plus and dash, no empty, ``.`` or ``..`` part."""
    return bool(PATH.fullmatch(path)) and all(part not in (".", "..") for part in path.split("/"))


def discover(image: str, paths: Collection[str], read: Callable[[str], str]) -> tuple[str | None, str]:
    """``(dockerfile, "")`` of a release image, or ``(None, reason)``. A Dockerfile named for the image (``<image>/Dockerfile``, ``Dockerfile.<image>``,
    ``<image>.Dockerfile``, by the last segment of the image name) wins; else the only Dockerfile of the tree. None: ``image: unsupported-build`` when
    the tree builds an image with Jib, ``bootBuildImage`` or buildpacks, else ``image: no-dockerfile`` (also when several Dockerfiles fit)."""
    stem = image.rsplit("/", 1)[-1].lower()
    found = dockerfiles(paths)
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
    details: dict[str, str] = field(default_factory=dict)  # id -> why, where a reason has a text (``tag list truncated``)
    digests: dict[str, str] = field(default_factory=dict)  # ``base_digests`` seen
    predicted: bool = True  # False: a base moved but its expected ids are unknown (own scan or a failed scan): ``image: not-predicted``


@dataclass(frozen=True)
class Scanned:
    ids: frozenset[str]  # the vulnerability ids of the scanned image
    packages: frozenset[str]  # its packages, normalized (``--list-all-pkgs``)


def runtime(stages: list[Stage], target: str | None = None) -> Stage | None:
    """The stage that ships: the stage ``target`` (the release workflow's build target) or the last ``FROM``, followed back through stage aliases to
    its external ``FROM``."""
    if not stages:
        return None
    last = next((s for s in stages if target and s.alias == target.lower()), stages[-1])
    seen: set[str] = set()
    while last.kind == "stage" and last.token.lower() not in seen:
        seen.add(last.token.lower())
        last = next((s for s in stages if s.alias == last.token.lower()), last)
    return last


def trivy_scan(ref: str, platform: str | None = None, cache_dir: Path | None = None) -> Scanned:
    """A Trivy image scan of ``ref`` (the engine's scan profile, no credentials, the databases of ``cache_dir``) for ``platform``: its vulnerability ids and all its packages."""
    from tempfile import TemporaryDirectory

    from sca.trivy import SCAN_ENV, isolated, trivy

    with TemporaryDirectory() as out, isolated() as apart:
        result = Path(out) / "trivy.json"
        extra = ["--platform", platform] if platform and PLATFORM.fullmatch(platform) else []
        done = trivy(["image", "--list-all-pkgs", *extra, "--format", "json", "--output", str(result), ref], SCAN_ENV | ({"TRIVY_CACHE_DIR": str(cache_dir.resolve())} if cache_dir else {}) | apart, capture=True)
        if done.returncode:
            raise RegistryError(f"trivy image {ref}: {done.stderr.strip()[-300:]}")
        doc = json.loads(result.read_text("utf-8"))
    results = doc.get("Results") or []
    return Scanned(frozenset(v["VulnerabilityID"] for r in results for v in r.get("Vulnerabilities") or []),
                   frozenset(norm(p["Name"]) for r in results for p in r.get("Packages") or []))


def tree(g: Git, rev: str) -> list[str]:
    """The regular files of ``rev`` (no symlinks, no submodules) with plain paths."""
    out = g.raw("ls-tree", "-r", "-z", rev).stdout.decode("utf-8", "surrogateescape").split("\0")
    entries = [e.partition("\t") for e in out if e]
    return [path for meta, _, path in entries if meta.split()[:2] in (["100644", "blob"], ["100755", "blob"]) and safe(path)]


def dockerfiles(paths: Collection[str]) -> list[str]:
    """The Dockerfiles of a tree (plain paths, no documentation): the release images of an own scan, which has no findings that name them."""
    return sorted(p for p in paths if DOCKERFILE.fullmatch(p) and not p.lower().endswith(DOCS) and safe(p))


def message(path: str, stack: Iterable[str]) -> str:
    """The message of the image commit of ``path`` (``publish`` checks the published one against it)."""
    body = "".join(f"Backport-Image: {i}\n" for i in stack)
    return f"fix(image): refresh the base image of {path}\n\n{body}Backport-lane: image"


def run(g: Git, rev: str, images: Mapping[str, str], records: Collection[Record], registry, scan: Callable[[str, str | None], Scanned], *,
        own_scan: bool = False, target_stage: str | None = None, released: Mapping[str, str] | None = None,
        files: Mapping[str, str] | None = None) -> Lane:
    """The image lane on the checkout ``g`` (Base at ``rev``): one commit per Dockerfile that changes (images that share a Dockerfile share its
    commit). ``images``: the release images (name -> released digest); ``records``: the in-scope records of the line (the OS ids and the library ids
    that come from the image only). With ``own_scan`` the ids are not known: only digest-pinned ``FROM`` lines are acted on and the moved base is
    ``not-predicted``. ``scan(ref, platform)`` is the Trivy image scan of the new base; ``target_stage``: the build target of the release workflow;
    ``released``: ``name:tag`` -> the digest the released image was built on (a tag-only ``FROM`` still on it is ``no-fix``);
    ``files``: image -> its Dockerfile where the tree names it (an own scan), else the Dockerfile is discovered."""
    lane, released = Lane(), released or {}
    pending: list[tuple[str, str, list[str]]] = []  # (Dockerfile, new text, stack): committed once the prediction is known
    paths = tree(g, rev)
    known = [r for r in records if r.fixable and (r.cls == "os" or not r.in_source)]
    groups: dict[str, list[str]] = {}
    ids_of = {image: sorted({r.id for r in known if not r.images or image in r.images}) for image in images}
    for image in sorted(images):
        path, reason = (files[image], "") if files else discover(image, paths, lambda p: g.raw("show", f"{rev}:{p}").stdout.decode("utf-8", "replace"))
        if path is None or not (g.path / path).resolve().is_relative_to(g.path.resolve()):
            lane.reasons.update(dict.fromkeys(ids_of[image], reason if path is None else "image: no-dockerfile"))
        else:
            groups.setdefault(path, []).append(image)
    for path, members in groups.items():
        ids = sorted({i for m in members for i in ids_of[m]})
        pkgs = {i: {r.pkg for r in known if r.id == i} for i in ids}
        text = g.raw("show", f"{rev}:{path}").stdout.decode("utf-8", "surrogateescape")
        stages = parse(text)
        lane.digests.update(digests(stages, registry))
        edits: dict[int, tuple[str, str, str]] = {}
        outcome: dict[int, str] = {}  # per FROM: why nothing changes
        notes: dict[int, str] = {}
        for s in stages:
            if s.kind in ("arg", "invalid") or (s.kind == "external" and not s.ref.tag):
                outcome[s.line] = "image-unfixed"
            elif s.kind == "external" and (s.ref.digest or not own_scan and ids):
                try:
                    tag, digest = target(s, registry)
                except Denied:
                    outcome[s.line] = "image: private-registry"
                    continue
                except Truncated:
                    outcome[s.line], notes[s.line] = "no-fix", "tag list truncated"
                    continue
                except LookupError:
                    outcome[s.line] = "no-fix"
                    continue
                if (tag, digest) == (s.ref.tag, s.ref.digest) or (not s.ref.digest and tag == s.ref.tag and released.get(s.ref.key) == digest):
                    outcome[s.line] = "no-fix"
                else:
                    edits[s.line] = (render(s, tag, digest), tag, digest)
        ship = runtime(stages, target_stage)
        if edits:
            stack = list(dict.fromkeys(f"{path}@{e[2]}" for _, e in sorted(edits.items())))  # an image two FROM lines share counts once
            pending.append((path, rewrite(text, {n: e[0] for n, e in edits.items()}, stages), stack))
        if ship is None or ship.line not in edits:
            why = outcome.get(ship.line if ship else -1) or ("no-fix" if ship and ship.kind == "external" else "image-unfixed")
            lane.reasons.update(dict.fromkeys(ids, why))
            if ship and ship.line in notes:
                lane.details.update(dict.fromkeys(ids, notes[ship.line]))
            continue
        moved = f"{path}@{edits[ship.line][2]}"
        unproven = not ship.ref.digest and ship.ref.key not in released  # a tag-only FROM, the released digest unknown
        scanned = None
        if not own_scan and ids:
            new = f"{ship.ref.name}@{edits[ship.line][2]}"
            if parse_ref(new) is None:
                raise RegistryError(f"not a valid image reference: {new[:80]!r}")
            try:
                scanned = scan(new, ship.platform)
            except (RegistryError, OSError, ValueError):
                scanned = None
        if scanned is None:
            lane.predicted &= not (ids or own_scan)  # nothing to predict for an image without ids
            lane.reasons.update(dict.fromkeys(ids, "image: not-predicted"))
            continue
        for i in ids:
            if i in scanned.ids or not pkgs[i] & scanned.packages:  # still there, or its package is not from the base (a RUN layer)
                lane.reasons[i] = "image-unfixed"
            else:
                lane.expected[i] = (moved,)
        if unproven and not any(i in lane.expected for i in ids):  # the pin closes nothing: no fix is shown, the digest refresh is not one
            lane.reasons.update(dict.fromkeys(ids, "no-fix"))
    lane.predicted = lane.predicted and not (own_scan and bool(pending))
    if not lane.predicted or lane.expected:  # else the prediction is complete and closes no id: a digest refresh is maintenance, no commit, the ids stay ``image-unfixed`` (``no-fix`` for a tag-only ``FROM`` on an unknown released digest)
        for path, text, stack in pending:
            (g.path / path).write_bytes(text.encode("utf-8", "surrogateescape"))
            g("add", "--", path)
            g("commit", "-q", "--author", AUTHOR, "-m", message(path, stack))
            lane.commits.append(Commit(path, stack, g("rev-parse", "HEAD")))
    return lane
