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


def test_publish_documents_its_inputs_and_needs_both_tokens(capsys, monkeypatch, tmp_path):
    with pytest.raises(SystemExit) as stop:
        main(["backport", "publish", "--help"])
    out = capsys.readouterr().out
    assert stop.value.code == 0 and all(x in out for x in ("--artifact-dir", "--line", "--app-slug", "--app-user-id", "--dry-run", "SCA_APP_TOKEN"))
    with pytest.raises(SystemExit):
        main(["backport", "publish", "--artifact-dir", str(tmp_path)])  # the App identity is required
    for name in ("GITHUB_TOKEN", "SCA_APP_TOKEN", "GH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", "read")
    assert main(["backport", "publish", "--artifact-dir", str(tmp_path), "--repo", REPO, "--line", "1.2", "--app-slug", "app", "--app-user-id", "1"]) == 2
    assert "SCA_APP_TOKEN" in capsys.readouterr().err


def test_a_job_is_required(capsys):
    with pytest.raises(SystemExit) as stop:
        main(["backport"])
    assert stop.value.code == 2


def test_the_top_level_help_names_the_command(capsys):
    main(["--help"])
    assert "backport" in capsys.readouterr().out


def schema(name):
    return json.loads((SCHEMAS / name).read_text())


def test_schemas_are_valid_drafts():
    for name in ("backport.schema.json", "backport-marker.schema.json"):
        jsonschema.Draft202012Validator.check_schema(schema(name))
        assert "findings_source" in schema(name)["properties"]


def test_marker_schema_accepts_the_marker_shape():
    marker = {"v": 2, "hash": "a" * 64, "tier_key": "b" * 64, "base_sha": "c" * 40, "findings_source": "artifact",
              "level": 0, "codes": [], "leftovers": [{"id": "CVE-1", "reason": "hold: major"}], "leftovers_more": 0,
              "fixable_ids": ["CVE-1"], "held": [{"sha": "d" * 40, "until": "2026-12-20"}]}
    validator = jsonschema.Draft202012Validator(schema("backport-marker.schema.json"))
    assert not list(validator.iter_errors(marker))
    assert list(validator.iter_errors({**marker, "level": 1}))


def test_backport_schema_requires_the_top_level_fields_and_nothing_else():
    sample = {"schema": 2, "repo": "o/r", "line": "1.0", "base": {"ref": "release-1.0", "sha": "a"}, "dev": {"ref": "development", "sha": "b"}, "triggers": ["fixable"],
              "priority": "routine", "need": {"fixable_ids": [], "hash": "a" * 64, "tier_key": "b" * 64}, "stack": [], "level": 0, "findings_source": "artifact:7",
              "lanes": {"image": {"commits": [], "expected": []}, "deps": {"picks": [], "bumps": [], "closed": []}}, "leftovers": [], "held": [], "lockfiles": [],
              "prediction": {"scanner": "trivy v0", "before_ids": [], "after_ids": []}, "ci": {"state": None, "head_sha": None, "base_state": None}, "codes": [],
              "branch": {"name": "b", "action": "noop", "prev_sha": None, "head_sha": None}, "pr": {"number": None, "url": None, "action": "none", "label": None},
              "skipped_inputs": [], "dry_run": False, "planned_writes": []}
    validator = jsonschema.Draft202012Validator(schema("backport.schema.json"))
    assert not list(validator.iter_errors(sample))
    assert list(validator.iter_errors({k: v for k, v in sample.items() if k != "need"}))
    assert list(validator.iter_errors({**sample, "extra": 1})) and list(validator.iter_errors({**sample, "level": 1}))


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


def test_run_gives_the_solvers_only_the_gpr_variables_and_the_registry_the_base_registry_credentials(tmp_path, monkeypatch):
    from sca.backport import cli

    w = World()
    w.fake.contents[".github/sca-backport.toml"] = 'enabled = true\nbase_registry = "registry.example.com"\n'
    for name, value in {"GPR_USERNAME": "u", "GPR_PASSWORD": "p", "NPM_TOKEN": "x", "BASE_REGISTRY_USER": "b", "BASE_REGISTRY_PASSWORD": "s", "GITHUB_TOKEN": "t"}.items():
        monkeypatch.setenv(name, value)
    seen = []
    monkeypatch.setattr(cli.job, "execute", lambda j: seen.append(j) or {"triggers": [], "codes": ["noop"], "pr": {"action": "none"}, "branch": {"action": "noop"}, "lanes": {"deps": {"closed": []}}, "leftovers": []})
    args = args_for(tmp_path, line="1.2", output_dir=tmp_path / "out", dry_run=False, min_release_age_days=3, trivy_version="v1", clone_url=None)
    assert cli.run_job(args, GitHub("t", w.fake), NOW) == 0
    job = seen[0]
    assert job.locks.explicit == {"GPR_USERNAME": "u", "GPR_PASSWORD": "p"}
    assert job.registry.base == "registry.example.com" and job.registry.credentials
    assert job.run.base_images is not None and job.line == "1.2"


def test_a_backport_json_wins_over_an_evaluate_entry_whatever_the_order_of_the_files(tmp_path):
    from sca.backport import cli

    doc = {"schema": 2, "repo": "o/r", "line": "1.2"}
    (tmp_path / "a-evaluate.json").write_text(json.dumps({"repo": "o/r", "lines": [{"line": "1.2", "code": "skip: no-trigger", "effect": "none", "triggers": [], "codes": []}]}))
    (tmp_path / "z-backport.json").write_text(json.dumps(doc))
    assert cli.summary_rows([tmp_path]) == [doc]
