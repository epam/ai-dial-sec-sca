import json
from pathlib import Path

import jsonschema
import pytest
from sca.backport.cli import JOBS
from sca.cli import main

SCHEMAS = Path(__file__).resolve().parents[3] / "schema"


def test_help_lists_the_subcommands(capsys):
    with pytest.raises(SystemExit) as stop:
        main(["backport", "--help"])
    assert stop.value.code == 0
    out = capsys.readouterr().out
    assert all(job in out for job in JOBS) and "sca backport" in out


@pytest.mark.parametrize("job", JOBS)
def test_jobs_are_not_implemented_yet(job, capsys):
    assert main(["backport", job]) == 1
    assert "not implemented yet" in capsys.readouterr().err


def test_a_job_is_required(capsys):
    with pytest.raises(SystemExit) as stop:
        main(["backport"])
    assert stop.value.code == 2


def test_the_top_level_help_names_the_command(capsys):
    main(["--help"])
    assert "backport" in capsys.readouterr().out


def schema(name):
    return json.loads((SCHEMAS / name).read_text())


def test_schema_skeletons_are_valid_drafts():
    for name in ("backport.schema.json", "backport-marker.schema.json"):
        jsonschema.Draft202012Validator.check_schema(schema(name))
        assert "draft" in schema(name)["title"]


def test_marker_skeleton_accepts_the_marker_shape():
    marker = {"v": 2, "hash": "a" * 64, "tier_key": "b" * 64, "base_sha": "c" * 40, "findings_source": "artifact",
              "level": 0, "codes": [], "leftovers": [{"id": "CVE-1", "reason": "major"}], "leftovers_more": 0,
              "fixable_ids": ["CVE-1"], "held": [{"sha": "d" * 40, "until": "2026-12-20"}]}
    validator = jsonschema.Draft202012Validator(schema("backport-marker.schema.json"))
    assert not list(validator.iter_errors(marker))
    assert list(validator.iter_errors({**marker, "level": 1}))


def test_backport_skeleton_requires_the_top_level_fields():
    sample = {"schema": 2, "repo": "o/r", "line": "1.0", "base": {}, "dev": {}, "triggers": ["fixable"],
              "priority": "routine", "need": {}, "stack": [], "level": 0, "findings_source": "artifact",
              "lanes": {}, "leftovers": [], "lockfiles": [], "prediction": {}, "ci": {}, "codes": [],
              "branch": {}, "pr": {}, "skipped_inputs": []}
    validator = jsonschema.Draft202012Validator(schema("backport.schema.json"))
    assert not list(validator.iter_errors(sample))
    assert list(validator.iter_errors({k: v for k, v in sample.items() if k != "need"}))


def test_git_fixture(git_repo):
    first = git_repo.commit("one", {"a.txt": "1"})
    git_repo.branch("release-1.0")
    git_repo.commit("two", {"a.txt": "2"}, author="Other")
    assert git_repo.git("log", "--format=%an", "-n1") == "Other"
    assert git_repo.git("rev-parse", "main") == first
