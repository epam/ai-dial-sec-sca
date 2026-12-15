"""The 62 Gradle commits of the RO2 spike (8 public epam repos, development since 2026-10-15). Data: declaration
files cut to the lines that declare something (``before`` and ``after`` per commit, blobs shared) and the BOM
poms the expansions read, flattened to the coordinates those repos declare without a version."""

import json
from pathlib import Path

import pytest
from fakes import FakeRegistry
from worlds import NOW

from sca.backport.gradle import Poms, diff

DATA = json.loads((Path(__file__).parent / "data" / "ro2.json").read_text(encoding="utf-8"))
COMMITS = [c for c in DATA["commits"] if not c["root"]]


def tree(commit, side):
    return {path: DATA["blobs"][blob] for path, blob in commit[side].items()}


@pytest.fixture(scope="module")
def registry():
    r = FakeRegistry(NOW)
    for key, text in DATA["poms"].items():
        r.poms[tuple(key.split(":"))] = text
    return r


@pytest.fixture(scope="module")
def held(registry):
    poms = Poms(registry)
    return {c["sha"]: diff(tree(c, "before"), tree(c, "after"), poms).held() for c in COMMITS}


def test_the_batch_has_the_62_commits(registry):
    assert len(DATA["commits"]) == 62 and len(COMMITS) == 60 and sum(bool(c["held"]) for c in COMMITS) == 10


def test_every_commit_is_held_exactly_when_the_spike_found_a_major(held):
    assert {sha for sha, changes in held.items() if changes} == {c["sha"] for c in COMMITS if c["held"]}
    assert all(sorted({x.pkg for x in held[c["sha"]]}) == c["held"] for c in COMMITS)


def test_direct_majors_plugins_and_tools_are_held(held):
    pkgs = {sha: {c.pkg for c in changes} for sha, changes in held.items()}
    assert "org.redisson:redisson" in pkgs["dffc24ed"] and "plugin:org.gradle.toolchains.foojay-resolver-convention" in pkgs["764939e6"]
    assert "tool:checkstyle" in pkgs["95e4657d"] and "plugin:io.freefair.lombok" in pkgs["86bf4d1b"]
    assert {"io.kubernetes:client-java", "org.apache.tomcat.embed:tomcat-embed-core"} <= pkgs["c2f69177"]
    assert "plugin:org.springframework.boot" in pkgs["879bda56"] and len(pkgs["879bda56"]) == 18


def test_a_minor_boot_bump_is_held_through_the_bom_expansion(held):
    for sha in ("90e12f8f", "8dd56119"):
        assert [(c.pkg, c.old, c.new) for c in held[sha]] == [("org.flywaydb:flyway-database-postgresql", ("11.14.1",), ("12.4.0",)),
                                                              ("org.flywaydb:flyway-sqlserver", ("11.14.1",), ("12.4.0",))]
        assert {c.note for c in held[sha]} == {"bom org.springframework.boot:spring-boot-dependencies"}


def test_no_bom_was_unreadable_and_nothing_else_was_held(held):
    assert not [c for changes in held.values() for c in changes if c.note == "bom unreadable"]
    assert sum(1 for changes in held.values() if changes) == 10
