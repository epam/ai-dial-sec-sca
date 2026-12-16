"""Offline replay of recorded lines (M5b part A): every case under ``data/replay`` is run twice on the replay seams (GitHub, the registries, the
Trivy runs, the lock tools, a frozen shallow repo with real shas) and both outputs must be byte-identical and equal the reviewed golden
``backport.json`` and ``pr-body.md``. Recording is manual, see ``data/replay/README.md``."""

import json
import re
from pathlib import Path

import pytest
import replay

from sca.backport.gitrepo import Git

CASES = sorted(p for p in replay.DATA.iterdir() if (p / "cassette.json").exists()) if replay.DATA.exists() else []
FILES = ("backport.json", "pr-body.md")


def outputs(case: Path, tmp: Path, name: str) -> dict[str, bytes | None]:
    out = tmp / name
    work = tmp / f"work-{name}"
    work.mkdir()
    replay.replay(case, out, work)
    return {f: (out / f).read_bytes().replace(b"\r\n", b"\n") if (out / f).exists() else None for f in FILES}  # a Windows text file has CRLF


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.name)
def test_replay_equals_golden(case: Path, tmp_path: Path) -> None:
    first, second = outputs(case, tmp_path, "one"), outputs(case, tmp_path, "two")
    assert first == second  # deterministic
    golden = {f: (case / "golden" / f).read_bytes() if (case / "golden" / f).exists() else None for f in FILES}
    assert first == golden


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.name)
def test_frozen_repo_holds_what_the_run_needs(case: Path, tmp_path: Path) -> None:
    """The shallow repo has the shas of Base and Dev and no object is missing in it (a boundary that moved fails here, loudly)."""
    meta = json.loads((case / "cassette.json").read_text("utf-8"))["meta"]
    g = Git(replay.thaw(case, tmp_path))
    for sha in (meta["base"], meta["dev"]):
        assert g("cat-file", "-t", sha) == "commit"
    g.raw("fsck", "--connectivity-only")


def test_cassette_is_strict(tmp_path: Path) -> None:
    """An unknown request, tool run or scan raises (no network fallback)."""
    if not CASES:
        pytest.skip("no recorded case")
    cassette = replay.Cassette.load(CASES[0] / "cassette.json")
    with pytest.raises(replay.Unrecorded, match="no recorded answer for GET https://api.github.com/unknown"):
        replay.replay_http(cassette)("GET", "https://api.github.com/unknown", {}, None)
    with pytest.raises(replay.Unrecorded):
        replay.replay_images(cassette)("example.invalid/x:1", None)
    with pytest.raises(replay.Unrecorded):
        replay.replay_locks(cassette)(["poetry", "lock"], tmp_path, {})
    with pytest.raises(replay.Unrecorded):
        replay.replay_runner(cassette)(tmp_path)


def test_cassette_never_keeps_secrets() -> None:
    """Only the headers the code reads are kept, no signed query string is in a key; the decoded bodies hold no token of GitHub and no e-mail."""
    for case in CASES:
        http = json.loads((case / "cassette.json").read_text("utf-8"))["http"]
        for key, entry in http.items():
            assert all(h in replay.KEPT or h.startswith("x-ratelimit-") for h in entry["headers"]), f"{case.name}: {key}"
            assert not any(f"{name}=" in key.lower() for name in replay.SIGNED), f"{case.name}: {key}"
            body = replay.decode(entry).decode("utf-8", "replace")
            for needle in ("ghp_", "github_pat_", "gho_", "ghs_", "ghu_", "AccessToken", "Bearer ey"):
                assert needle not in body, f"{case.name}: {key}: {needle}"
            if key.startswith("GET https://api.github.com/"):
                assert not re.search(r'"email":\s*"(?!redacted@example\.invalid")', body), f"{case.name}: {key}"


def test_scrub_keeps_what_the_engine_reads() -> None:
    doc = {"commit": {"author": {"name": "A B", "email": "a@b.c", "date": "d"}, "committer": {"name": "x", "email": "y@z", "date": "d2"}, "message": "m"}, "author": {"login": "u"}}
    out = json.loads(replay.scrub("https://api.github.com/repos/o/r/commits/1", json.dumps(doc).encode()))
    assert out["commit"]["committer"] == {"name": "redacted", "email": replay.REDACTED, "date": "d2"}
    assert out["author"] == {"login": "u"} and out["commit"]["message"] == "m"


def test_normal_urls() -> None:
    assert replay.normal("https://objects.example/a/b?sig=1&se=2") == "https://objects.example/a/b"
    assert replay.normal("https://api.github.com/x?b=2&a=1") == "https://api.github.com/x?a=1&b=2"
    assert replay.key_of("POST", "https://api.github.com/graphql", {}, b"{}").startswith("POST https://api.github.com/graphql #")
