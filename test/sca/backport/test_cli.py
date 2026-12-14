import argparse
import json
from pathlib import Path

import jsonschema
import pytest
from worlds import NOW, REPO, TODAY, World

from sca.backport.cli import JOBS, run_evaluate
from sca.backport.ghapi import GitHub
from sca.cli import main

SCHEMAS = Path(__file__).resolve().parents[3] / "schema"


def test_help_lists_the_subcommands(capsys):
    with pytest.raises(SystemExit) as stop:
        main(["backport", "--help"])
    assert stop.value.code == 0
    out = capsys.readouterr().out
    assert all(job in out for job in JOBS) and "sca backport" in out


@pytest.mark.parametrize("job", [job for job in JOBS if job != "evaluate"])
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


def test_evaluate_writes_one_entry_per_line_and_nothing_to_github(tmp_path, capsys):
    w = World(lines=("1.3", "1.2"))
    w.fake.contents[".github/sca-backport.toml"] = f'enabled = true\nschedule = "{TODAY}"\n'
    args = argparse.Namespace(repo=REPO, lines=None, force=False, dev_branch="development", scan_workflow="sca-scan.yml",
                              scan_artifact="sca-report", scan_max_age_hours=48, ci_stale_hours=24, policy=None, app_slug=None, output=tmp_path / "e.json")
    assert run_evaluate(args, GitHub("t", w.fake), NOW) == 0
    document = json.loads((tmp_path / "e.json").read_text())
    assert [(e["line"], e["effect"], e["triggers"]) for e in document["lines"]] == [("1.3", "run", ["fixable"]), ("1.2", "run", ["fixable"])]
    assert document["findings"] == {"state": "ok", "run_id": 7} and capsys.readouterr().out == "1.3\trun\n1.2\trun\n"
    assert {m for m, _ in w.fake.calls} == {"GET"}
    del w.fake.contents[".github/sca-backport.toml"]  # no policy file: not opted in
    assert run_evaluate(args, GitHub("t", w.fake), NOW) == 0 and json.loads((tmp_path / "e.json").read_text())["lines"] == []
    w.fake.contents[".github/sca-backport.toml"] = "schedule = 5"
    assert run_evaluate(args, GitHub("t", w.fake), NOW) == 1


def args_for(tmp_path, **over):
    base = {"repo": REPO, "lines": None, "force": False, "dev_branch": "development", "scan_workflow": "sca-scan.yml",
            "scan_artifact": "sca-report", "scan_max_age_hours": 48, "ci_stale_hours": 24, "policy": None, "app_slug": None,
            "output": tmp_path / "e.json"}
    return argparse.Namespace(**{**base, **over})


def test_a_missing_token_or_dev_branch_is_a_clean_error(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert run_evaluate(args_for(tmp_path)) == 2
    assert "no token" in capsys.readouterr().err
    w = World()
    del w.fake.refs["heads/development"]
    assert run_evaluate(args_for(tmp_path), GitHub("t", w.fake), NOW) == 1
    assert "dev branch development" in capsys.readouterr().err
    w = World()
    w.fake.contents[".github/sca-backport.toml"] = "enabled = true"
    w.fake.inject("actions/workflows", 500)
    assert run_evaluate(args_for(tmp_path), GitHub("t", w.fake), NOW) == 1
    assert capsys.readouterr().err.startswith("failed:")
