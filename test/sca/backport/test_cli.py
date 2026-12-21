import argparse
import json
from pathlib import Path

import jsonschema
import pytest
from worlds import NOW, REPO, TODAY, World, forge_of

from sca.lib import schemas
from sca.backport import cli, publish
from sca.backport.cli import JOBS, run_evaluate
from sca.backport.forge import github
from sca.backport.forge.ghapi import GitHub
from sca.cli import main

def fg(w, **kwargs):
    """The read side over the world's fake: no App slug (the evaluation sees no commit as its own), the clone from the world's repo."""
    return forge_of(w.fake, slug=None, clone_url=w.url, **kwargs)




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
        main(["backport", "publish", "--forge", "github", "--artifact-dir", str(tmp_path)])  # the App identity is required
    for name in ("GITHUB_TOKEN", "SCA_APP_TOKEN", "GH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    assert main(["backport", "publish", "--forge", "github", "--artifact-dir", str(tmp_path), "--repo", REPO, "--line", "1.2", "--app-slug", "app", "--app-user-id", "1", "--output-dir", str(tmp_path / "o")]) == 2
    assert "GITHUB_TOKEN" in capsys.readouterr().err
    assert json.loads((tmp_path / "o" / "outputs.json").read_text())["outputs"] == {"status": "failed", "pr-urls": ""}


def test_a_job_is_required(capsys):
    with pytest.raises(SystemExit) as stop:
        main(["backport"])
    assert stop.value.code == 2


def test_the_top_level_help_names_the_command(capsys):
    main(["--help"])
    assert "backport" in capsys.readouterr().out


def schema(name):
    return schemas.load(name.removesuffix(".schema.json"))


def test_schemas_are_valid_drafts():
    for name in ("backport.schema.json", "backport-marker.schema.json"):
        jsonschema.Draft202012Validator.check_schema(schema(name))
        assert "findings_source" in schema(name)["properties"]


def test_marker_schema_accepts_the_marker_shape_of_each_lane():
    marker = {"v": 4, "lane": "deps", "hash": "a" * 64, "base_sha": "c" * 40, "findings_source": "artifact",
              "codes": ["picked: prerequisite", "skip: no-closure", "hold: removes-dependency"], "leftovers": [{"id": "CVE-1", "reason": "hold: major"}], "leftovers_more": 0,
              "fixable_ids": ["CVE-1"], "held": [{"sha": "d" * 40, "until": "2026-12-20"}]}
    image = {**{k: v for k, v in marker.items() if k != "held"}, "lane": "image"}
    validator = jsonschema.Draft202012Validator(schema("backport-marker.schema.json"))
    assert not list(validator.iter_errors(marker)) and not list(validator.iter_errors(image))
    assert list(validator.iter_errors({**marker, "level": "full"})) and list(validator.iter_errors({**marker, "v": 3}))
    assert list(validator.iter_errors({k: v for k, v in marker.items() if k != "held"})) and list(validator.iter_errors({**image, "held": []}))
    assert list(validator.iter_errors({**marker, "lane": "both"})) and list(validator.iter_errors({**marker, "codes": ["ci: red-final"]}))


def test_backport_schema_requires_the_top_level_fields_and_nothing_else():
    sample = {"schema": 4, "lane": "deps", "repo": "o/r", "line": "1.0", "base": {"ref": "release-1.0", "sha": "a"}, "dev": {"ref": "development", "sha": "b"}, "triggers": ["fixable"],
              "priority": "routine", "need": {"fixable_ids": [], "hash": "a" * 64},
              "stack": [], "findings_source": "artifact:7",
              "lanes": {"deps": {"picks": [], "bumps": [], "closed": []}}, "leftovers": [], "held": [], "lockfiles": [],
              "prediction": {"scanner": "trivy v0", "before_ids": [], "after_ids": []}, "closure": [], "resolution": [], "ci": {"state": "red", "head_sha": "a" * 40, "base_state": "green", "failed": [{"name": "build", "step": "Test"}]}, "codes": [],
              "branch": {"name": "b", "action": "noop", "prev_sha": None, "head_sha": None}, "pr": {"number": None, "url": None, "action": "none", "label": None, "sibling": None},
              "skipped_inputs": [], "dry_run": False, "planned_writes": []}
    validator = jsonschema.Draft202012Validator(schema("backport.schema.json"))
    assert not list(validator.iter_errors(sample))
    assert list(validator.iter_errors({k: v for k, v in sample.items() if k != "need"}))
    assert list(validator.iter_errors({**sample, "extra": 1})) and list(validator.iter_errors({**sample, "level": "full"}))
    assert list(validator.iter_errors({**sample, "lane": "image"})) and list(validator.iter_errors({**sample, "lanes": {"deps": {"picks": [], "bumps": [], "closed": []}, "image": {"commits": [], "expected": []}}}))  # one lane per document
    assert list(validator.iter_errors({k: v for k, v in sample.items() if k != "held"}))  # the deps lane has its deps fields


def test_git_fixture(git_repo):
    first = git_repo.commit("one", {"a.txt": "1"})
    git_repo.branch("release-1.0")
    git_repo.commit("two", {"a.txt": "2"}, author="Other")
    assert git_repo.git("log", "--format=%an", "-n1") == "Other"
    assert git_repo.git("rev-parse", "main") == first


def test_evaluate_writes_one_entry_per_line_and_lane_and_nothing_to_github(tmp_path, capsys):
    w = World(lines=("1.3", "1.2"))
    w.fake.contents[".github/sca-backport.toml"] = f'enabled = true\nschedule = "{TODAY}"\n'
    args = argparse.Namespace(forge="github", repo=REPO, lines=None, force=False, dev_branch="development", scan_workflow="sca-scan.yml",
                              scan_artifact="sca-report", scan_max_age_hours=48, policy=None, app_slug=None, output=tmp_path / "e.json", output_dir=tmp_path,
                              clone_url=w.url)
    assert run_evaluate(args, fg(w), NOW) == 0
    document = json.loads((tmp_path / "e.json").read_text())
    assert [(e["line"], e["lane"], e["effect"], e["triggers"]) for e in document["lines"]] == [
        ("1.3", "deps", "run", ["fixable"]), ("1.3", "image", "none", []), ("1.2", "deps", "run", ["fixable"]), ("1.2", "image", "none", [])]
    assert document["findings"] == {"state": "ok", "run_id": 7} and capsys.readouterr().out == "1.3\tdeps\trun\n1.3\timage\tskip: no-trigger\n1.2\tdeps\trun\n1.2\timage\tskip: no-trigger\n"
    assert {m for m, _ in w.fake.calls} == {"GET"}
    del w.fake.contents[".github/sca-backport.toml"]  # no policy file: not opted in
    assert run_evaluate(args, fg(w), NOW) == 0 and json.loads((tmp_path / "e.json").read_text())["lines"] == []
    w.fake.contents[".github/sca-backport.toml"] = "schedule = 5"
    assert run_evaluate(args, fg(w), NOW) == 1


def test_a_central_policy_is_the_base_and_the_repo_file_only_restricts_it_in_evaluate(tmp_path, capsys):
    from sca.backport.cli import prepare
    central = tmp_path / "central.toml"
    central.write_text("enabled = true\n")
    w = World(lines=("1.2",))
    args = argparse.Namespace(forge="github", repo=REPO, lines=None, force=False, dev_branch="development", scan_workflow="sca-scan.yml", scan_artifact="sca-report",
                              scan_max_age_hours=48, policy=central, app_slug=None, output=tmp_path / "e.json", output_dir=tmp_path, clone_url=w.url)
    for toml, enabled, dry in (("enabled = false\n", False, False), ("dry_run = true\nschedule = 'mon'\n", True, True)):
        w.fake.contents[".github/sca-backport.toml"] = toml
        pol = prepare(args, fg(w), NOW)[0]
        assert (pol.enabled, pol.dry_run) == (enabled, dry)
    assert "ignored keys: schedule" in capsys.readouterr().err


def args_for(tmp_path, **over):
    base = {"forge": "github", "repo": REPO, "lines": None, "force": False, "dev_branch": "development", "scan_workflow": "sca-scan.yml",
            "scan_artifact": "sca-report", "scan_max_age_hours": 48, "policy": None, "app_slug": None,
            "output": tmp_path / "e.json", "output_dir": tmp_path, "clone_url": None}
    return argparse.Namespace(**{**base, **over})


def test_a_missing_token_or_dev_branch_is_a_clean_error(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert run_evaluate(args_for(tmp_path)) == 2
    assert "no token" in capsys.readouterr().err
    w = World()
    del w.fake.refs["heads/development"]
    assert run_evaluate(args_for(tmp_path), fg(w), NOW) == 1
    assert capsys.readouterr().err.strip() == "failed: dev branch development: https://api.github.com/repos/example/repo/git/ref/heads/development: HTTP 404: Not Found"
    w = World()
    w.fake.contents[".github/sca-backport.toml"] = "enabled = true"
    w.fake.inject("actions/workflows", *[500] * 6)
    assert run_evaluate(args_for(tmp_path), fg(w), NOW) == 1
    assert capsys.readouterr().err.startswith("failed:")
    document = json.loads((tmp_path / "outputs.json").read_text())
    assert document["status"] == "error" and "HTTP 500" in document["message"]  # the cause is in the outputs, not null


def test_run_gives_the_solvers_only_the_gpr_variables_and_the_registry_the_base_registry_credentials(tmp_path, monkeypatch):
    from sca.backport import cli

    w = World()
    w.fake.contents[".github/sca-backport.toml"] = 'enabled = true\nbase_registry = "registry.example.com"\n'
    for name, value in {"GPR_USERNAME": "u", "GPR_PASSWORD": "p", "NPM_TOKEN": "x", "BASE_REGISTRY_USER": "b", "BASE_REGISTRY_PASSWORD": "s", "GITHUB_TOKEN": "t"}.items():
        monkeypatch.setenv(name, value)
    seen = []
    monkeypatch.setattr(cli.job, "execute", lambda j: seen.append(j) or [{"lane": "deps", "triggers": [], "codes": ["noop"], "pr": {"action": "none"}, "branch": {"action": "noop"}, "lanes": {"deps": {"closed": []}}, "leftovers": [], "planned_writes": []}])
    args = args_for(tmp_path, line="1.2", output_dir=tmp_path / "out", dry_run=False, min_release_age_days=3, trivy_version="v1", clone_url=None, cache_dir=None)
    assert cli.run_job(args, fg(w), NOW) == 0
    job = seen[0]
    assert job.locks.explicit == {"GPR_USERNAME": "u", "GPR_PASSWORD": "p"}
    assert job.registry.base == "registry.example.com" and job.registry.credentials
    assert job.run.base_images is not None and job.line == "1.2"


def test_a_backport_json_wins_over_an_evaluate_entry_whatever_the_order_of_the_files(tmp_path):
    from sca.backport import cli

    doc = {"schema": 4, "repo": "o/r", "line": "1.2", "lane": "deps"}
    (tmp_path / "a-evaluate.json").write_text(json.dumps({"repo": "o/r", "lines": [{"line": "1.2", "lane": "deps", "code": "skip: no-trigger", "effect": "none", "triggers": [], "codes": []}]}))
    (tmp_path / "z-backport.json").write_text(json.dumps(doc))
    assert cli.summary_rows([tmp_path]) == [doc]


def outputs_of(directory):
    document = json.loads((directory / "outputs.json").read_text())
    jsonschema.validate(document, schema("outputs.schema.json"))
    return document["outputs"]


def test_evaluate_writes_outputs_json_with_the_matrix_and_the_codes(tmp_path):
    w = World(lines=("1.3", "1.2"))
    w.fake.contents[".github/sca-backport.toml"] = f'enabled = true\nschedule = "{TODAY}"\n[lines."1.3".toolchain]\nnode = "20"\n'
    out = tmp_path / "out"
    assert run_evaluate(args_for(tmp_path, output=None, output_dir=out, clone_url=w.url), fg(w), NOW) == 0
    outputs = outputs_of(out)
    assert outputs["matrix"] == [{"line": "1.3", "toolchain": {"node": "20"}}, {"line": "1.2", "toolchain": {}}]
    assert outputs["codes"] == {"1.3": {"deps": "run", "image": "skip: no-trigger"}, "1.2": {"deps": "run", "image": "skip: no-trigger"}}
    assert json.loads((out / "evaluate.json").read_text())["lines"][0]["toolchain"] == {"node": "20"}
    w.fake.contents[".github/sca-backport.toml"] = "enabled = false"  # the kill switch: an empty matrix
    run_evaluate(args_for(tmp_path, output=None, output_dir=out), fg(w), NOW)
    assert outputs_of(out) == {"matrix": [], "codes": {}}
    w.fake.contents[".github/sca-backport.toml"] = "schedule = 5"  # a broken policy still leaves outputs
    assert run_evaluate(args_for(tmp_path, output=None, output_dir=out), fg(w), NOW) == 1
    assert outputs_of(out) == {"matrix": [], "codes": {}}


def tree_gh(files, truncated=False, broken=()):
    """A GitHub client over a Base tree of ``files`` (path -> text): the tree with blob shas, ``git/blobs`` and ``contents``; a URL part in
    ``broken`` answers 500. ``seen`` lists the calls."""
    import base64
    from sca.backport.forge.ghapi import Response

    seen = []

    def transport(method, url, headers, body):
        seen.append(url)
        if any(b in url for b in broken):
            return Response(500, b"{}", {})
        data = lambda text: json.dumps({"content": base64.b64encode(text.encode()).decode(), "encoding": "base64"}).encode()
        if "/git/trees/" in url:
            return Response(200, json.dumps({"truncated": truncated, "tree": [{"path": p, "type": "blob", "sha": f"sha:{p}"} for p in files]}).encode(), {})
        if "/git/blobs/sha:" in url:
            return Response(200, data(files[url.split("/git/blobs/sha:")[1]]), {})
        path = url.split("/contents/")[1].split("?")[0]
        return Response(200, data(files[path]), {}) if path in files else Response(404, b"{}", {})

    return forge_of(transport), seen


TREE = {"web/package-lock.json": "{ not read }", "web/package.json": json.dumps({"engines": {"npm": ">=10"}}),
        "api/poetry.lock": '# This file is automatically @generated by Poetry 2.1.3 and should not be changed by hand.\n[metadata]\nlock-version = "2.1"\ncontent-hash = "x"\n',
        "api/b/poetry.lock": '# This file is automatically @generated by Poetry 1.8.3 and should not be changed by hand.\n[metadata]\nlock-version = "2.0"\ncontent-hash = "x"\n',
        "tools/uv.lock": "version = 1\n", "README.md": ""}


def test_the_toolchain_is_the_policy_over_what_the_base_tree_shows():
    from sca.backport import evaluate
    from sca.backport.policy import LinePolicy

    gh, seen = tree_gh(TREE)
    want = {"npm": "10", "poetry": "1", "uv": "latest"}  # one major per tool: the first path (api/b/ sorts before api/poetry.lock)
    assert evaluate.toolchain(gh, "b" * 40, None) == want
    assert not [u for u in seen if "package-lock" in u or "uv.lock" in u]  # an npm or uv lock is never downloaded
    assert evaluate.toolchain(gh, "b" * 40, LinePolicy(toolchain={"python": "3.11", "node": "18"})) == {**want, "python": "3.11", "node": "18"}
    assert evaluate.toolchain(gh, None, LinePolicy(toolchain={"java": "17"})) == {"java": "17"}


@pytest.mark.parametrize(("kwargs"), [{"truncated": True}, {"broken": ("/git/trees/",)}, {"broken": ("/git/blobs/",)}, {"broken": ("/contents/",)}])
def test_a_tree_or_read_github_cannot_give_leaves_the_detected_toolchain_empty(kwargs):
    from sca.backport import evaluate
    from sca.backport.policy import LinePolicy

    gh, _ = tree_gh(TREE, **kwargs)
    assert evaluate.toolchain(gh, "b" * 40, LinePolicy(toolchain={"java": "17"})) == {"java": "17"}


def test_summary_reads_publish_json_and_is_red_on_a_failed_line(tmp_path, capsys):
    from sca.backport import cli

    (tmp_path / "evaluate.json").write_text(json.dumps({"repo": "o/r", "lines": [{"line": "1.2", "lane": "deps", "code": None, "effect": "run", "triggers": ["fixable"], "codes": []}]}))
    publish_doc = {"schema": 2, "repo": "o/r", "line": "1.2", "lane": "deps", "codes": ["dry-run"], "writes": []}
    (tmp_path / "publish.json").write_text(json.dumps(publish_doc))
    (tmp_path / "annotations.json").write_text("[]")
    args = argparse.Namespace(paths=[tmp_path], output_dir=tmp_path / "s")
    assert cli.run_summary(args) == 0 and "dry-run" in capsys.readouterr().out and "dry-run" in (tmp_path / "s" / "summary.md").read_text()
    (tmp_path / "publish.json").write_text(json.dumps({**publish_doc, "codes": ["failed"]}))
    assert cli.run_summary(args) == 1


def test_run_writes_go_and_status(tmp_path, monkeypatch):
    from sca.backport import cli

    w = World()
    w.fake.contents[".github/sca-backport.toml"] = "enabled = true"
    done = [{"lane": "deps", "triggers": [], "codes": ["noop"], "pr": {"action": "none"}, "branch": {"action": "noop"}, "lanes": {"deps": {"closed": []}}, "leftovers": [], "planned_writes": []}]
    out = tmp_path / "out"
    args = args_for(tmp_path, line="1.2", output_dir=out, dry_run=False, min_release_age_days=3, trivy_version="v1", clone_url=None, cache_dir=None)
    for doc, code, want in ((done, 0, {"go": "false", "status": "ok"}), ([{**done[0], "planned_writes": [{"op": "close-pr"}]}], 0, {"go": "true", "status": "ok"}),
                            ([{**done[0], "codes": ["failed"]}], 1, {"go": "false", "status": "failed"})):
        monkeypatch.setattr(cli.job, "execute", lambda j, doc=doc: doc)
        assert cli.run_job(args, fg(w), NOW) == code and outputs_of(out) == want
    w.fake.contents[".github/sca-backport.toml"] = ""  # not opted in
    assert cli.run_job(args, fg(w), NOW) == 0 and outputs_of(out) == {"go": "false", "status": "ok"}


def test_run_passes_the_cache_dir_to_every_trivy_call(tmp_path, monkeypatch):
    import types

    from sca.backport import cli, image, ownscan

    w = World()
    w.fake.contents[".github/sca-backport.toml"] = "enabled = true"
    seen, envs = [], []
    monkeypatch.setattr(cli.job, "execute", lambda j: seen.append(j) or [{"lane": "deps", "triggers": [], "codes": ["noop"], "pr": {"action": "none"}, "branch": {"action": "noop"},
                                                                         "lanes": {"deps": {"closed": []}}, "leftovers": [], "planned_writes": []}])
    cache = tmp_path / "cache"
    args = args_for(tmp_path, line="1.2", output_dir=tmp_path / "out", dry_run=False, min_release_age_days=3, trivy_version="v1", clone_url=None, cache_dir=cache)
    assert cli.run_job(args, fg(w), NOW) == 0
    assert seen[0].scan_image.keywords["cache_dir"] == cache
    import sca.trivy as trivy_module

    def fake_trivy(cmd, env, cwd=None, capture=False):
        if "--output" in cmd:
            envs.append(env)
            open(cmd[cmd.index("--output") + 1], "w").write("{}")
        return types.SimpleNamespace(returncode=0, stdout="Version: 1", stderr="")

    monkeypatch.setattr(trivy_module, "trivy", fake_trivy)
    monkeypatch.setattr(ownscan, "trivy", fake_trivy)
    image.trivy_scan("x", cache_dir=cache)
    ownscan.trivy_runner(cache, version="v1")(tmp_path)
    assert [e["TRIVY_CACHE_DIR"] for e in envs if "TRIVY_CACHE_DIR" in e] == [str(cache.resolve())] * 2


def test_the_python_of_the_poetry_and_uv_lockfiles_joins_the_toolchain_unless_the_policy_names_one():
    from sca.backport import evaluate
    from sca.backport.policy import LinePolicy

    poetry = TREE["api/poetry.lock"]
    files = {"api/poetry.lock": poetry, "api/pyproject.toml": '[tool.poetry.dependencies]\npython = ">=3.11,<3.12"\n'}
    gh, _ = tree_gh(files)
    assert evaluate.toolchain(gh, "b" * 40, None) == {"poetry": "2", "python": "3.11"}
    assert evaluate.toolchain(gh, "b" * 40, LinePolicy(toolchain={"python": "3.13"})) == {"poetry": "2", "python": "3.13"}  # the policy wins
    both = {**files, "svc/uv.lock": "version = 1\n", "svc/.python-version": "3.12\n"}  # two lockfiles that ask for different Pythons: none is picked here
    assert "python" not in evaluate.toolchain(tree_gh(both)[0], "b" * 40, None)
    same = {**files, "svc/uv.lock": "version = 1\n", "svc/.python-version": "3.11\n"}
    assert evaluate.toolchain(tree_gh(same)[0], "b" * 40, None)["python"] == "3.11"
    bad = {**files, "api/pyproject.toml": '[project]\nrequires-python = "<3.11"\n'}  # nothing satisfies: the run names the constraint
    assert "python" not in evaluate.toolchain(tree_gh(bad)[0], "b" * 40, None)


@pytest.mark.parametrize("job", ["evaluate", "run"])
def test_the_real_argument_parser_gives_prepare_every_argument_it_reads(job, tmp_path, monkeypatch):
    from sca.backport import cli

    w = World()
    w.fake.contents[".github/sca-backport.toml"] = f'enabled = true\nschedule = "{TODAY}"\n'
    monkeypatch.setenv("GH_TOKEN", "t")
    monkeypatch.setattr(github, "GitHub", lambda token: GitHub(token, w.fake))
    monkeypatch.setattr(cli.job, "execute", lambda j: [])
    extra = ["--line", "1.2"] if job == "run" else []
    assert main(["backport", job, "--forge", "github", "--repo", REPO, "--clone-url", w.url, "--output-dir", str(tmp_path), *extra]) == 0
    assert json.loads((tmp_path / "outputs.json").read_text())["status"] == "ok"


def test_without_an_app_token_a_run_that_must_write_fails_clearly_and_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.delenv("SCA_APP_TOKEN", raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", "read")
    seen = []
    monkeypatch.setattr(publish, "run", lambda p: seen.append(p) or {"line": "1.2", "lane": p.lane, "codes": ["failed"], "branch": {"action": "noop"}, "pr": {"action": "none", "url": None},
                                                                     "refusal": None, "error": "x"})
    args = argparse.Namespace(forge="github", artifact_dir=tmp_path, repo=REPO, line="1.2", app_slug="app", app_user_id=1, dev_branch="development", dry_run=False, policy=None,
                                  min_release_age_days=3, output_dir=tmp_path / "o")
    cli.publish_job(args)
    assert [p.can_write for p in seen] == [False, False]


def test_the_production_wiring_over_a_fake_transport_reads_with_the_env_tokens_scans_the_dev_branch_and_clones_from_the_host(tmp_path, monkeypatch):
    """No injected forge: ``main`` builds the adapter from the arguments and the environment; the transport is the only fake."""
    from sca.backport import cli

    w = World()
    w.fake.refs["heads/trunk"] = w.fake.refs["heads/development"]
    w.fake.contents[".github/sca-backport.toml"] = f'enabled = true\nschedule = "{TODAY}"\n'
    monkeypatch.setenv("GH_TOKEN", "read-token")
    monkeypatch.setenv("SCA_APP_TOKEN", "app-token")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    made = []
    monkeypatch.setattr(github, "GitHub", lambda token: made.append(token) or GitHub(token, w.fake))
    monkeypatch.setattr(cli.job, "execute", lambda j: [])
    assert main(["backport", "evaluate", "--forge", "github", "--repo", REPO, "--dev-branch", "trunk", "--output-dir", str(tmp_path)]) == 0
    assert made == ["read-token"] and set(w.fake.tokens) == {"read-token"}
    assert any("sca-scan.yml/runs" in url and "branch=trunk" in url for (_, url) in w.fake.calls)  # the scan branch is the dev branch
    seen = []
    monkeypatch.setenv("GITHUB_TOKEN", "publish-read")
    monkeypatch.setattr(publish, "run", lambda p: seen.append(p) or {"line": "1.2", "lane": p.lane, "codes": ["noop"], "branch": {"action": "noop"}, "pr": {"action": "none", "url": None},
                                                                     "refusal": None, "error": None})
    made.clear()
    cli.publish_job(argparse.Namespace(forge="github", artifact_dir=tmp_path, repo=REPO, line="1.2", app_slug="app", app_user_id=1, dev_branch="trunk", dry_run=False, policy=None,
                                       min_release_age_days=3, output_dir=tmp_path / "o", clone_url="https://elsewhere.example/x.git"))
    assert made == ["publish-read", "app-token"] and {p.read.remote()[0] for p in seen} == {f"https://github.com/{REPO}.git"}  # reads and writes use their own tokens; the clone url is the host's
