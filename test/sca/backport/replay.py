"""Record and replay of a whole ``sca backport run`` (M5b part A).

A case is a directory ``data/replay/<case>/``::

    case.json            repo, line, dev branch (what the recorder runs)
    policy.toml          the policy the run used (the schedule is the weekday of the recording)
    cassette.json        meta (``now``, shas) and the answers of every seam, see below
    git/                 shallow, packed-refs and the one pack of the frozen repo: real shas, offline
    golden/              backport.json and pr-body.md, reviewed by hand

The seams of ``job.Job``: GitHub and the registries share one HTTP transport (keyed by method + normalised URL + body hash for a POST,
so the order of the requests does not matter), the manifest ``runner`` is keyed by the hash of the files of the tree, ``scan_image`` by
(ref, platform), the ``Locks`` runner by (command, hashes of the files of its working directory); ``clone`` returns a local clone of the
frozen repo. Replay is strict: an unknown request raises with its key, nothing falls back to the network.

Recording is manual, see ``data/replay/README.md``; the tests never record::

    GITHUB_TOKEN=$(gh auth token) python test/sca/backport/replay.py record <case>
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zlib
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

import golden
from sca.backport import cli, evaluate, gitrepo, image, job, ownscan, policy
from sca.backport.forge.ghapi import GitHub, Response, urllib_transport
from sca.backport.forge.github import GitHubForge
from sca.backport.gitrepo import Git
from sca.backport.locks import solver
from sca.backport.locks.solver import Locks
from sca.backport.registry import Registry, RegistryError
from sca.backport.registry import transport as registry_transport

DATA = Path(os.environ.get("SCA_REPLAY_DIR") or Path(__file__).resolve().parent / "data" / "replay")  # the recorded cases stay local: see data/replay/README.md
KEPT = ("link", "location", "retry-after", "etag", "content-type", "www-authenticate", "docker-content-digest")  # plus every x-ratelimit-*
SIGNED = {"sig", "se", "sp", "sv", "sr", "spr", "skoid", "sktid", "skt", "ske", "sks", "skv", "token", "jwt", "signature", "expires", "key-pair-id", "policy",
          "x-amz-signature", "x-amz-credential", "x-amz-security-token", "x-amz-date", "x-amz-expires", "x-amz-signedheaders", "x-amz-algorithm"}
BIG = 64 * 1024  # bodies over this are stored deflated (base64): the cassette stays small
APP = "dial-sca-backport"


class Unrecorded(AssertionError):
    """Replay met a request (or a tool call) the cassette does not have: moving a seam or the code needs a new recording."""


def digest(*parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def normal(url: str) -> str:
    """The URL without what changes between runs: a signed URL loses its whole query string, any other keeps its query (sorted)."""
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    if any(k.lower() in SIGNED for k, _ in query):
        query = []
    return parts._replace(query=urlencode(sorted(query)), fragment="").geturl()


def key_of(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> str:
    """The key of a request: method, normalised URL, ``[auth]`` when it carries an ``Authorization`` header (the registry answers the same URL
    with a 401 and, with its anonymous token, with the data), the hash of a body."""
    auth = " [auth]" if any(k.lower() == "authorization" for k in headers) else ""
    return f"{method} {normal(url)}{auth}" + (f" #{hashlib.sha256(body).hexdigest()[:16]}" if body else "")


def slim(url: str, body: bytes) -> bytes:
    """A registry document cut to what the engine reads (``registry.Registry.load``): npm ``versions`` (names) and ``time``, PyPI ``releases``
    (``yanked``, ``upload_time_iso_8601``). The full documents of a big package are megabytes."""
    parts = urlsplit(url)
    try:
        doc = json.loads(body)
    except ValueError:
        return body
    if parts.hostname == "registry.npmjs.org" and isinstance(doc, dict) and "versions" in doc:
        doc = {"versions": dict.fromkeys(doc["versions"], {}), "time": doc.get("time", {})}
    elif parts.hostname == "pypi.org" and parts.path.endswith("/json") and isinstance(doc, dict) and "releases" in doc:
        doc = {"releases": {v: [{k: f.get(k) for k in ("yanked", "upload_time_iso_8601")} for f in files] for v, files in doc["releases"].items()}}
    else:
        return body
    return json.dumps(doc, separators=(",", ":")).encode()


REDACTED = "redacted@example.invalid"


def scrub_value(value):
    """Personal data of a GitHub answer: the ``email`` of a commit's author or committer and, beside it, the ``name``. The engine reads neither
    (it reads the commit message, the committer date and the ``login`` of the commit, a public handle: kept)."""
    if isinstance(value, dict):
        named = "email" in value and "date" in value
        return {k: (REDACTED if k == "email" else "redacted" if k == "name" and named else scrub_value(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_value(v) for v in value]
    return value


def scrub(url: str, body: bytes) -> bytes:
    if urlsplit(url).hostname != "api.github.com":
        return body
    try:
        doc = json.loads(body)
    except ValueError:
        return body
    clean = scrub_value(doc)
    return body if clean == doc else json.dumps(clean, separators=(",", ":")).encode()


def leaks(cassette: Mapping) -> list[str]:
    """What must not be in a cassette: a header the code does not read, a signed query string in a key, a token of GitHub or an e-mail in a
    GitHub answer (every body decoded first)."""
    found = []
    for key, entry in cassette["http"].items():
        if not all(h in KEPT or h.startswith("x-ratelimit-") for h in entry["headers"]):
            found.append(f"{key}: header")
        if any(f"{name}=" in key.lower() for name in SIGNED):
            found.append(f"{key}: signed query")
        body = decode(entry).decode("utf-8", "replace")
        found += [f"{key}: {needle}" for needle in ("ghp_", "github_pat_", "gho_", "ghs_", "ghu_", "AccessToken", "Bearer ey") if needle in body]
        if key.startswith("GET https://api.github.com/") and re.search(r'"email":\s*"(?!redacted@example\.invalid")', body):
            found.append(f"{key}: e-mail")
    return found


def encode(body: bytes) -> dict:
    if len(body) > BIG:
        return {"deflated": base64.b64encode(zlib.compress(body, 9)).decode()}
    try:
        return {"text": body.decode("utf-8")}
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(body).decode()}


def decode(entry: Mapping) -> bytes:
    if "text" in entry:
        return entry["text"].encode()
    if "deflated" in entry:
        return zlib.decompress(base64.b64decode(entry["deflated"]))
    return base64.b64decode(entry["base64"]) if "base64" in entry else b""


@dataclass
class Cassette:
    path: Path
    meta: dict = field(default_factory=dict)
    http: dict = field(default_factory=dict)
    runner: dict = field(default_factory=dict)
    images: dict = field(default_factory=dict)
    locks: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> Cassette:
        return cls(path, **json.loads(path.read_text("utf-8")))

    def save(self) -> None:
        body = {k: getattr(self, k) for k in ("meta", "http", "runner", "images", "locks")}
        self.path.write_text(json.dumps(body, indent=1, sort_keys=True) + "\n", "utf-8")

    @property
    def now(self) -> datetime:
        return datetime.fromisoformat(self.meta["now"])


# HTTP ----------------------------------------------------------------------------------------------------------------------------------
def record_http(cassette: Cassette, real: Callable) -> Callable:
    def transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Response:
        for attempt in range(5):  # the network of a recording machine is not the subject: a dropped connection is tried again
            try:
                response = real(method, url, headers, body)
                break
            except OSError:
                if attempt == 4:
                    raise
                time.sleep(2 * (attempt + 1))
        data = response.body
        if urlsplit(url).path.endswith("/token"):  # an anonymous registry pull token: not kept
            data = b'{"access_token":"anonymous","token":"anonymous"}'
        data = scrub(url, slim(url, data))
        kept = {k: v for k, v in response.headers.items() if k.lower() in KEPT or k.lower().startswith("x-ratelimit-")}
        if "location" in kept:
            kept["location"] = normal(kept["location"])
        cassette.http.setdefault(key_of(method, url, headers, body), {"status": response.status, "headers": kept, **encode(data)})
        return response

    return transport


def replay_http(cassette: Cassette) -> Callable:
    def transport(method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> Response:
        key = key_of(method, url, headers, body)
        if key not in cassette.http:
            raise Unrecorded(f"no recorded answer for {key}")
        entry = cassette.http[key]
        return Response(entry["status"], decode(entry), dict(entry["headers"]))

    return transport


# the manifest scan, the image scan, the lock tools -------------------------------------------------------------------------------------
def files_of(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file() and ".git" not in p.relative_to(root).parts}


def tree_key(root: Path) -> str:
    return digest(sorted((name, hashlib.sha256(data).hexdigest()) for name, data in files_of(root).items()))


ERRORS = {c.__name__: c for c in (ownscan.ScanError, RegistryError, FileNotFoundError, OSError, ValueError, RuntimeError)}


def failure(error: Exception) -> dict:
    """A tool that failed is part of the recording: the engine turns it into a code, and so must the replay."""
    return {"error": {"type": next(c.__name__ for c in ERRORS.values() if isinstance(error, c)), "message": str(error)}}


def recorded(entry: Mapping) -> Mapping:
    if "error" in entry:
        raise ERRORS[entry["error"]["type"]](entry["error"]["message"])
    return entry


def record_runner(cassette: Cassette, real: Callable) -> Callable:
    def run(tree: Path) -> Mapping:
        key = tree_key(tree)
        try:
            result = real(tree)
        except tuple(ERRORS.values()) as error:
            cassette.runner.setdefault(key, failure(error))
            raise
        cassette.runner.setdefault(key, {"result": json.loads(json.dumps(result))})
        return result

    return run


def replay_runner(cassette: Cassette) -> Callable:
    def run(tree: Path) -> Mapping:
        if (key := tree_key(tree)) not in cassette.runner:
            raise Unrecorded(f"no recorded Trivy result for the tree {key[:12]}: {sorted(files_of(tree))[:6]}")
        return recorded(cassette.runner[key])["result"]

    return run


def record_images(cassette: Cassette, real: Callable) -> Callable:
    def scan(ref: str, platform: str | None) -> image.Scanned:
        try:
            scanned = real(ref, platform)
        except tuple(ERRORS.values()) as error:
            cassette.images.setdefault(digest(ref, platform), {"ref": ref, "platform": platform, **failure(error)})
            raise
        cassette.images.setdefault(digest(ref, platform), {"ref": ref, "platform": platform, "ids": sorted(scanned.ids), "packages": sorted(scanned.packages)})
        return scanned

    return scan


def replay_images(cassette: Cassette) -> Callable:
    def scan(ref: str, platform: str | None) -> image.Scanned:
        if (key := digest(ref, platform)) not in cassette.images:
            raise Unrecorded(f"no recorded image scan for {ref} {platform}")
        entry = recorded(cassette.images[key])
        return image.Scanned(frozenset(entry["ids"]), frozenset(entry["packages"]))

    return scan


def lock_key(cmd: list[str], cwd: Path) -> str:
    return digest(cmd, sorted((name, hashlib.sha256(data).hexdigest()) for name, data in files_of(cwd).items()))


def record_locks(cassette: Cassette, real: solver.Runner = solver.run) -> solver.Runner:
    def run(cmd: list[str], cwd: Path, env: dict[str, str]) -> tuple[int, str]:
        key, before = lock_key(cmd, cwd), files_of(cwd)
        code, out = real(cmd, cwd, env)
        after = files_of(cwd)
        changed = {n: encode(after[n]) if n in after else None for n in sorted({*before, *after}) if before.get(n) != after.get(n)}
        cassette.locks.setdefault(key, {"cmd": cmd, "code": code, "out": out, "changed": changed})
        return code, out

    return run


def replay_locks(cassette: Cassette) -> solver.Runner:
    def run(cmd: list[str], cwd: Path, env: dict[str, str]) -> tuple[int, str]:
        if (key := lock_key(cmd, cwd)) not in cassette.locks:
            raise Unrecorded(f"no recorded tool run for {' '.join(cmd)} in a directory of {len(files_of(cwd))} files")
        entry = cassette.locks[key]
        for name, data in entry["changed"].items():
            if data is None:
                (cwd / name).unlink(missing_ok=True)
            else:
                (cwd / name).parent.mkdir(parents=True, exist_ok=True)
                (cwd / name).write_bytes(decode(data))
        return entry["code"], entry["out"]

    return run


# the frozen git repo ---------------------------------------------------------------------------------------------------------------------
def git(cwd: Path, *args: str, input: bytes | None = None) -> str:
    done = subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=cwd, input=input, capture_output=True, check=False)
    if done.returncode:
        raise RuntimeError(f"git {' '.join(args)}: {done.stderr.decode(errors='replace')[-300:]}")
    return done.stdout.decode().strip()


def freeze(full: Path, refs: Mapping[str, str], out: Path) -> str:
    """A shallow bare repo with the history from the merge base of the refs (``refs``: name -> sha) up: everything not reachable from the
    parents of the merge base (``--shallow-exclude``, so the cut follows the graph, not the commit dates), real shas, one pack. Returns the
    parents of the merge base (the boundary), space separated."""
    base = git(full, "merge-base", *refs.values())
    parents = git(full, "rev-parse", f"{base}^@").split()
    for name, sha in refs.items():  # a clone takes the local branches only
        git(full, "update-ref", f"refs/heads/{name}", sha)
    for i, parent in enumerate(parents):
        git(full, "update-ref", f"refs/heads/cut-{i}", parent)
    since = " ".join(parents)
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        bare = Path(tmp) / "bare.git"
        git(full, "clone", "-q", "--bare", "--no-single-branch", *(f"--shallow-exclude=cut-{i}" for i in range(len(parents))), full.resolve().as_uri(), str(bare))
        for ref in git(bare, "for-each-ref", "--format=%(refname)").splitlines():
            if ref.removeprefix("refs/heads/") not in refs:
                git(bare, "update-ref", "-d", ref)
        for name, sha in refs.items():
            assert git(bare, "rev-parse", f"refs/heads/{name}") == sha, f"{name} is not at {sha} in the frozen repo (the boundary is wrong)"
        git(bare, "reflog", "expire", "--expire=now", "--all")
        git(bare, "repack", "-a", "-d", "-q")
        git(bare, "prune", "--expire=now")
        git(bare, "pack-refs", "--all")
        (pack,) = list((bare / "objects" / "pack").glob("*.pack"))
        shutil.copyfile(pack, out / "repo.pack")
        if (bare / "shallow").exists():  # no parent of the merge base (a root): the whole history, nothing cut
            shutil.copyfile(bare / "shallow", out / "shallow")
        (out / "packed-refs").write_text("".join(f"{sha} refs/heads/{name}\n" for name, sha in sorted(refs.items())), "utf-8", newline="\n")
    return since


def thaw(case: Path, tmp: Path) -> Path:
    """The bare repo of a case rebuilt in ``tmp``."""
    bare = tmp / "frozen.git"
    git(tmp, "init", "-q", "--bare", str(bare))
    pack = bare / "objects" / "pack" / "pack-frozen.pack"
    shutil.copyfile(case / "git" / "repo.pack", pack)
    git(bare, "index-pack", str(pack))
    if (case / "git" / "shallow").exists():
        shutil.copyfile(case / "git" / "shallow", bare / "shallow")
    shutil.copyfile(case / "git" / "packed-refs", bare / "packed-refs")
    return bare


@contextmanager
def frozen_git(now: datetime) -> Iterator[None]:
    """The commits of a run carry the time of the run (author and committer date): the clock of git is the recording instant, so the new shas
    are the same in every replay. The configuration of the machine (git-lfs filters, ``autocrlf`` of a Windows git) is off, so the trees are the
    same everywhere. ``gitrepo.ENV`` is the environment of every git call of the engine."""
    keys = ("GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL")
    before = {k: gitrepo.ENV.get(k) for k in keys}
    gitrepo.ENV |= {"GIT_AUTHOR_DATE": now.isoformat(), "GIT_COMMITTER_DATE": now.isoformat(), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    try:
        yield
    finally:
        for key, value in before.items():
            if value is None:
                gitrepo.ENV.pop(key, None)
            else:
                gitrepo.ENV[key] = value


# a run -----------------------------------------------------------------------------------------------------------------------------------
WIRE: list[str] = []  # the GitHub requests of the last ``run``, as golden lines


def logged(transport: Callable) -> Callable:
    """``transport`` that notes each request in ``WIRE`` (the golden wire log of a replay)."""

    def send(method: str, url: str, headers, body):
        WIRE.append(golden.entry(method, url, "", json.loads(body) if body else None))
        return transport(method, url, headers, body)

    return send


def run(case: Path, cassette: Cassette, transport_gh: Callable, transport_reg: Callable, clone: Callable[[Path], Git], runner: Callable, scan_image: Callable,
        locks_runner: solver.Runner, output: Path, token: str = "replay") -> list[dict]:
    """``job.execute`` of the case with these seams (the wiring of ``cli.run_job``, which has no seam for the locks)."""
    meta = json.loads((case / "case.json").read_text("utf-8"))
    now = cassette.now
    args = argparse.Namespace(repo=meta["repo"], lines=None, force=False, dev_branch=meta["dev_branch"], scan_workflow="sca-scan.yml", scan_artifact="sca-report",
                              scan_max_age_hours=48, app_slug=APP, policy=case / "policy.toml", line=meta["line"])
    forge = GitHubForge(GitHub(token, logged(transport_gh), sleep=lambda _s: None), meta["repo"], APP)
    registry = Registry(transport_reg, sleep=lambda _s: None, now=lambda: now)
    pol, state, forge, registry = cli.prepare(args, forge, now, registry)
    assert isinstance(state, evaluate.Run), "the policy of the case must be enabled"
    planning = tempfile.mkdtemp(prefix="sca-plan-")
    state = dataclasses.replace(state, fetch=lambda *shas: clone(Path(tempfile.mkdtemp(dir=planning))))  # the candidates read the frozen repo, not the network
    entry = pol.lines.get(meta["line"])
    locks = Locks(runner=locks_runner, python=entry.toolchain.get("python") if entry else None)
    j = job.Job(forge, meta["line"], state, clone, registry, runner, scan_image, output, locks, dry_run=True)
    with frozen_git(now):
        return job.execute(j)


def replay(case: Path, output: Path, tmp: Path) -> list[dict]:
    """The offline run of a recorded case into ``output`` (a directory per lane with ``backport.json`` and ``pr-body.md``): the documents of the lanes."""
    cassette = Cassette.load(case / "cassette.json")
    bare = thaw(case, tmp) if (case / "git").exists() else None
    transport = replay_http(cassette)

    def clone(dest: Path) -> Git:
        if bare is None:
            raise Unrecorded("the run cloned the repo, the case has no frozen git data")
        return gitrepo.clone(str(bare), dest, protected=(".github/",))

    return run(case, cassette, transport, transport, clone, replay_runner(cassette), replay_images(cassette), replay_locks(cassette), output)


def record(case: Path) -> None:
    """The manual recording: the real network and tools, a dry run; writes the cassette, the git data and the goldens."""
    meta = json.loads((case / "case.json").read_text("utf-8"))
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit("GITHUB_TOKEN (a read-only token) is required to record")
    now = datetime.now(UTC).replace(microsecond=0)
    cassette = Cassette(case / "cassette.json", meta={"now": now.isoformat(), "pinned_trivy": ownscan.PINNED})
    (case / "policy.toml").write_text(f'enabled = true\nschedule = "{policy.WEEKDAYS[now.weekday()]}"\n' + meta.get("policy", ""), "utf-8", newline="\n")
    tmp = Path(tempfile.mkdtemp(prefix="sca-record-"))
    url, cloned = f"https://github.com/{meta['repo']}.git", []

    def clone(dest: Path) -> Git:
        cloned.append(dest)
        return gitrepo.clone(url, dest, token, protected=(".github/",))

    transport_gh = record_http(cassette, urllib_transport)
    live = run(case, cassette, transport_gh, record_http(cassette, registry_transport), clone, record_runner(cassette, ownscan.trivy_runner()),
               record_images(cassette, image.trivy_scan), record_locks(cassette), tmp / "live", token)
    print(f"live: codes={[d['codes'] for d in live]} cloned={bool(cloned)}")
    if any("failed" in d["codes"] for d in live):
        sys.exit(f"the live run failed, nothing written: {[d.get('error') for d in live]}")
    if cloned:  # the clone of the run is gone with its temporary directory: the frozen repo is cut from a new one (same shas)
        doc = live[0]
        since = freeze(gitrepo.clone(url, tmp / "full", token, protected=()).path, {f"release-{meta['line']}": doc["base"]["sha"], meta["dev_branch"]: doc["dev"]["sha"]}, case / "git")
        cassette.meta |= {"base": doc["base"]["sha"], "dev": doc["dev"]["sha"], "shallow_exclude": since}
    cassette.save()
    out = case / "golden"
    shutil.rmtree(out, ignore_errors=True)
    again = replay(case, out, tmp)
    if again != live:
        print("WARNING: the replay differs from the live run (the frozen repo or a seam is incomplete); the golden is the replay's:", file=sys.stderr)
        for a, b in zip(live, again):
            for k in sorted({*a, *b}):
                if a.get(k) != b.get(k):
                    print(f"  {a['lane']} {k}: live {str(a.get(k))[:300]} | replay {str(b.get(k))[:300]}", file=sys.stderr)
    for bundle in out.rglob("stack.bundle"):
        bundle.unlink()
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"{case.name}: {[(d['lane'], d['codes'], len(d['stack'])) for d in again]} size={sum(p.stat().st_size for p in case.rglob('*') if p.is_file())}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("action", choices=["record"])
    parser.add_argument("case")
    args = parser.parse_args(argv)
    record(DATA / args.case)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
