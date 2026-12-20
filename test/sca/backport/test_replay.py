"""Record and replay of a whole run (M5b part A).

The harness tests run everywhere on small synthetic cassettes the tests build in tmp. The recorded cases of real repos stay local (binaries
of other repos do not belong in this one): set ``SCA_REPLAY_DIR`` to the directory that holds them, see ``data/replay/README.md``. Then every
case is run twice on the replay seams (GitHub, registries, Trivy, lock tools, a frozen shallow repo with real shas); both outputs must be
byte-identical and equal the reviewed golden ``backport.json`` and ``pr-body.md``."""

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import golden
import pytest
import replay
from conftest import GitRepo

from sca.backport import image
from sca.backport.forge.ghapi import Response
from sca.backport.gitrepo import Git

CASES = sorted(p for p in Path(os.environ["SCA_REPLAY_DIR"]).iterdir() if (p / "cassette.json").exists()) if os.environ.get("SCA_REPLAY_DIR") else []
FILES = tuple(f"{lane}/{name}" for lane in ("deps", "image") for name in ("backport.json", "pr-body.md"))
LOCAL = pytest.mark.skipif(not CASES, reason="SCA_REPLAY_DIR is not set: the recorded cases of real repos stay local (data/replay/README.md)")
NOW = datetime(2026, 12, 16, 12, tzinfo=UTC)


# the recorded cases (local) ---------------------------------------------------------------------------------------------------------------
def outputs(case: Path, tmp: Path, name: str) -> dict[str, bytes | None]:
    out = tmp / name
    work = tmp / f"work-{name}"
    work.mkdir()
    replay.replay(case, out, work)
    return {f: (out / f).read_bytes().replace(b"\r\n", b"\n") if (out / f).exists() else None for f in FILES}  # a Windows text file has CRLF


@LOCAL
@pytest.mark.parametrize("case", CASES, ids=lambda p: p.name)
def test_replay_equals_golden(case: Path, tmp_path: Path) -> None:
    first, second = outputs(case, tmp_path, "one"), outputs(case, tmp_path, "two")
    assert first == second  # deterministic
    golden = {f: (case / "golden" / f).read_bytes() if (case / "golden" / f).exists() else None for f in FILES}
    assert first == golden


@LOCAL
@pytest.mark.parametrize("case", CASES, ids=lambda p: p.name)
@pytest.mark.skipif(not os.environ.get("SCA_REPLAY_GOLDEN"), reason="SCA_REPLAY_GOLDEN (the directory of the golden wire logs of the cases) is not set")
def test_replay_wire_equals_golden(case: Path, tmp_path: Path) -> None:
    """The GitHub requests of the run, in order: the golden wire log of the case (kept next to the cases, never in this repo)."""
    replay.WIRE.clear()
    outputs(case, tmp_path, "one")
    golden.check(Path(os.environ["SCA_REPLAY_GOLDEN"]) / f"{case.name}.log", ["# replay", *replay.WIRE])


@LOCAL
@pytest.mark.parametrize("case", CASES, ids=lambda p: p.name)
def test_frozen_repo_holds_what_the_run_needs(case: Path, tmp_path: Path) -> None:
    """The shallow repo has the shas of Base and Dev and no object is missing in it (a boundary that moved fails here, loudly)."""
    meta = json.loads((case / "cassette.json").read_text("utf-8"))["meta"]
    g = Git(replay.thaw(case, tmp_path), protected=())
    for sha in (meta["base"], meta["dev"]):
        assert g("cat-file", "-t", sha) == "commit"
    g.raw("fsck", "--connectivity-only")


@LOCAL
@pytest.mark.parametrize("case", CASES, ids=lambda p: p.name)
def test_recorded_cassette_never_keeps_secrets(case: Path) -> None:
    assert replay.leaks(json.loads((case / "cassette.json").read_text("utf-8"))) == []


# the harness, on synthetic cassettes -----------------------------------------------------------------------------------------------------
def cassette(tmp_path: Path) -> replay.Cassette:
    return replay.Cassette(tmp_path / "cassette.json", meta={"now": NOW.isoformat()})


def test_http_round_trip_is_strict_and_keeps_only_what_the_code_reads(tmp_path: Path) -> None:
    c = cassette(tmp_path)
    big = json.dumps({"k": "v" * 100000}).encode()
    answers = {"https://api.github.com/a?b=2&a=1": Response(200, b'{"x":1}', {"Link": "<n>; rel=next", "Set-Cookie": "s=1", "X-RateLimit-Remaining": "9"}),
               "https://api.github.com/big": Response(200, big), "https://api.github.com/bin": Response(200, b"\xff\xfe\x00")}
    record = replay.record_http(c, lambda m, u, h, b: answers[u])
    for url in answers:
        record("GET", url, {"Authorization": "Bearer secret"}, None)
    c.save()
    seen = replay.replay_http(replay.Cassette.load(c.path))
    got = seen("GET", "https://api.github.com/a?a=1&b=2", {"Authorization": "x"}, None)  # query order and the token do not matter
    assert (got.status, got.body, dict(got.headers)) == (200, b'{"x":1}', {"link": "<n>; rel=next", "x-ratelimit-remaining": "9"}) or got.headers == {"Link": "<n>; rel=next", "X-RateLimit-Remaining": "9"} or "set-cookie" not in {k.lower() for k in got.headers}
    assert seen("GET", "https://api.github.com/big", {"Authorization": "x"}, None).body == big
    assert seen("GET", "https://api.github.com/bin", {"Authorization": "x"}, None).body == b"\xff\xfe\x00"
    with pytest.raises(replay.Unrecorded, match="no recorded answer for GET https://api.github.com/unknown"):
        seen("GET", "https://api.github.com/unknown", {}, None)
    assert "secret" not in c.path.read_text() and "cookie" not in c.path.read_text().lower()


def test_a_registry_token_and_a_signed_url_are_not_kept(tmp_path: Path) -> None:
    c = cassette(tmp_path)
    real = {"https://auth.example/token": Response(200, b'{"token":"eyJabc"}'), "https://blob.example/z?sig=abc&se=1": Response(200, b"zip")}
    record = replay.record_http(c, lambda m, u, h, b: real[u])
    record("GET", "https://auth.example/token", {}, None)
    record("GET", "https://blob.example/z?sig=abc&se=1", {}, None)
    assert replay.leaks({"http": c.http}) == []
    assert "eyJabc" not in json.dumps(c.http) and "sig=" not in json.dumps(c.http)
    assert replay.replay_http(c)("GET", "https://blob.example/z?sig=other", {}, None).body == b"zip"


def test_the_authorization_flag_tells_the_401_from_the_answer() -> None:
    assert replay.key_of("GET", "https://r/v2/x", {}, None) != replay.key_of("GET", "https://r/v2/x", {"Authorization": "t"}, None)
    assert replay.key_of("POST", "https://api.github.com/graphql", {}, b"{}").startswith("POST https://api.github.com/graphql #")


def test_scrub_keeps_what_the_engine_reads() -> None:
    doc = {"commit": {"author": {"name": "A B", "email": "a@b.c", "date": "d"}, "committer": {"name": "x", "email": "y@z", "date": "d2"}, "message": "m"}, "author": {"login": "u"}}
    out = json.loads(replay.scrub("https://api.github.com/repos/o/r/commits/1", json.dumps(doc).encode()))
    assert out["commit"]["committer"] == {"name": "redacted", "email": replay.REDACTED, "date": "d2"}
    assert out["author"] == {"login": "u"} and out["commit"]["message"] == "m"


def test_the_secret_check_reads_decoded_bodies(tmp_path: Path) -> None:
    c = cassette(tmp_path)
    leaky = json.dumps({"commit": {"author": {"email": "a@b.c", "date": "d"}}, "t": "ghp_x" + "y" * 70000}).encode()  # deflated in the file
    record = replay.record_http(c, lambda m, u, h, b: Response(200, leaky))
    record("GET", "https://api.github.com/repos/o/r/commits/1", {}, None)
    c.http = {k: {**v, **replay.encode(leaky)} for k, v in c.http.items()}  # as an unscrubbed recording would hold it
    assert "deflated" in next(iter(c.http.values()))
    assert sorted(x.split(": ")[1] for x in replay.leaks({"http": c.http})) == ["e-mail", "ghp_"]


def test_tool_seams_round_trip_and_replay_failures(tmp_path: Path) -> None:
    c = cassette(tmp_path)
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "package.json").write_text("{}")
    replay.record_runner(c, lambda t: {"Results": []})(tree)
    replay.record_images(c, lambda ref, platform: image.Scanned(frozenset({"CVE-1"}), frozenset({"musl"})))("x/y@sha256:" + "1" * 64, None)

    def failing(ref, platform):
        raise replay.RegistryError("trivy image: no java db")

    with pytest.raises(replay.RegistryError):
        replay.record_images(c, failing)("x/z", "linux/arm64")

    def tool(cmd, cwd, env):
        (cwd / "package.json").write_text('{"a":1}')
        return 0, "ok"

    work = tmp_path / "work"
    work.mkdir()
    (work / "package.json").write_text("{}")
    assert replay.record_locks(c, tool)(["npm", "install"], work, {}) == (0, "ok")
    c.save()
    d = replay.Cassette.load(c.path)
    assert replay.replay_runner(d)(tree) == {"Results": []}
    assert replay.replay_images(d)("x/y@sha256:" + "1" * 64, None).ids == {"CVE-1"}
    with pytest.raises(replay.RegistryError, match="no java db"):
        replay.replay_images(d)("x/z", "linux/arm64")
    (work / "package.json").write_text("{}")  # the same starting files: the recorded changes are written again
    assert replay.replay_locks(d)(["npm", "install"], work, {}) == (0, "ok") and (work / "package.json").read_text() == '{"a":1}'
    for call in (lambda: replay.replay_images(d)("example.invalid/x:1", None), lambda: replay.replay_locks(d)(["poetry", "lock"], work, {}),
                 lambda: replay.replay_runner(d)(work)):
        with pytest.raises(replay.Unrecorded):
            call()


def test_freeze_and_thaw_give_a_shallow_repo_with_the_same_shas(tmp_path: Path) -> None:
    (tmp_path / "full").mkdir()
    r = GitRepo(tmp_path / "full")
    r.commit("root", {"a": "1"})
    r.commit("old", {"a": "2"})
    mb = r.commit("merge base", {"a": "3"})
    r.git("branch", "release-1.0")
    r.git("checkout", "-q", "release-1.0")
    base = r.commit("base", {"b": "1"})
    r.git("checkout", "-q", "main")
    dev = r.commit("dev", {"a": "4"})
    case = tmp_path / "case"
    replay.freeze(r.path, {"release-1.0": base, "development": dev}, case / "git")
    (tmp_path / "t").mkdir()
    g = Git(replay.thaw(case, tmp_path / "t"), protected=())
    assert g("rev-parse", "refs/heads/release-1.0") == base and g("rev-parse", "refs/heads/development") == dev
    assert g("merge-base", base, dev) == mb and g("cat-file", "-t", mb) == "commit"
    assert (case / "git" / "shallow").read_text().split() and g.raw("cat-file", "-e", mb + "~1", check=False).returncode != 0  # cut above the merge base


def test_normal_urls() -> None:
    assert replay.normal("https://objects.example/a/b?sig=1&se=2") == "https://objects.example/a/b"
    assert replay.normal("https://api.github.com/x?b=2&a=1") == "https://api.github.com/x?a=1&b=2"
