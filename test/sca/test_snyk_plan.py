"""``sca snyk plan``: the list, the selection of repos, the versions of the latest engine report, the host reads."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from snykfakes import REPORT, SHA, Transport, missing, ok, zipped

from sca import cli
from sca.backport.transport import Response
from sca.lib.context import UsageError
from sca.snyk import cli as snyk_cli
from sca.snyk import hosts as snyk_hosts
from sca.snyk import plan as snyk_plan

GH = "https://api.github.com/repos/o/a/actions"
RUNS = f"{GH}/workflows/sca-scan.yml/runs"


def write(path: Path, data: object) -> Path:
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return path


def github_routes(report: object = REPORT, run_status: str = "completed") -> dict:
    return {
        RUNS: ok({"workflow_runs": [{"id": 7, "status": run_status}]}),
        f"{GH}/runs/7/artifacts": ok({"artifacts": [{"id": 9, "name": "sca-report", "expired": False}]}),
        f"{GH}/artifacts/9/zip": ok(zipped(report)),
    }


def make(entries: list[dict], transport: Transport, mode: str = "daily", only: str | None = None, strict: bool = False, env: dict | None = None) -> dict:
    hosts = snyk_hosts.Hosts(env or {"SCA_GITHUB_TOKEN": "g", "SCA_GITLAB_TOKEN": "l"}, transport, sleep=lambda _: None)
    return snyk_plan.make([{"host": "github.com", "ref": None, "job": "sca-scan", "versions": None} | e for e in entries], mode, only, strict, hosts)


def versions(repo: dict) -> list[tuple]:
    return [(v["ref"], v["commit"], v["slot"], v["status"]) for v in repo["versions"]]


def test_the_versions_are_the_counted_ones_of_the_report_at_their_fs_commits() -> None:
    plan = make([{"repo": "o/a"}], Transport(github_routes()))
    (repo,) = plan["repos"]
    assert (repo["status"], repo["reason"]) == ("planned", "")
    assert versions(repo) == [("development", SHA["development"], "dev", "planned"), ("1.2.0", SHA["1.2.0"], "rel", "planned"), ("1.1.0", SHA["1.1.0"], "rel-1", "planned")]
    assert repo["versions"][0]["engine_packages"] == 100 and repo["versions"][1]["engine_packages"] is None
    assert plan["mode"] == "daily" and plan["skipped"] == [] and plan["created_utc"].endswith("Z")


def test_the_versions_of_an_entry_limit_the_slots_and_a_missing_one_is_noted(capsys: pytest.CaptureFixture) -> None:
    (repo,) = make([{"repo": "o/a", "versions": ["rel", "rc"]}], Transport(github_routes()))["repos"]
    assert versions(repo) == [("1.2.0", SHA["1.2.0"], "rel", "planned")]
    assert "the report has no version rc, skipped" in capsys.readouterr().err


def test_a_version_without_an_fs_commit_is_no_base() -> None:
    report = {"versions": [{"ref": "development", "kind": "development", "targets": ["x"]}], "targets": [{"id": "x", "kind": "image", "ref": "development"}]}
    (repo,) = make([{"repo": "o/a"}], Transport(github_routes(report)))["repos"]
    assert repo["status"] == "planned"
    assert versions(repo) == [("development", None, "dev", "no_base")]
    assert repo["versions"][0]["reason"] == "no fs target with a commit in the latest engine report"


def test_the_role_of_the_engine_names_the_slot() -> None:
    assert snyk_plan.version_slots([{"kind": "release", "role": "rel-1"}, {"kind": "development"}, {"kind": "release", "role": None}]) == [2, 0, None]


@pytest.mark.parametrize(
    "routes",
    [
        {RUNS: missing()},  # the workflow is not on the default branch
        {RUNS: ok({"workflow_runs": []})},  # no run
        {RUNS: ok({"workflow_runs": [{"id": 7, "status": "in_progress"}]})},  # only an active run
        {RUNS: ok({"workflow_runs": [{"id": 7, "status": "completed"}]}), f"{GH}/runs/7/artifacts": ok({"artifacts": []})},
        {**github_routes(), f"{GH}/runs/7/artifacts": ok({"artifacts": [{"id": 9, "name": "sca-report", "expired": True}]})},
        github_routes(REPORT) | {f"{GH}/artifacts/9/zip": ok(b"not a zip")},
        github_routes("{broken"),
        github_routes("[]"),
        github_routes({"versions": []}),  # no counted version
    ],
)
def test_a_repo_without_a_readable_report_or_version_is_no_base(routes: dict) -> None:
    (repo,) = make([{"repo": "o/a"}], Transport(routes))["repos"]
    assert (repo["status"], repo["reason"], repo["versions"]) == ("no_base", "no version to scan in the latest engine report", [])


def test_a_host_error_fails_the_repo_alone() -> None:
    routes = github_routes() | {"o/b/actions": Response(500, b'{"message": "boom"}')}
    plan = make([{"repo": "o/b"}, {"repo": "o/a"}], Transport(routes))
    assert [r["status"] for r in plan["repos"]] == ["failed", "planned"]
    assert plan["repos"][0]["reason"].startswith("GitHubError: ") and len(plan["repos"][0]["reason"]) <= 200


def test_an_active_run_is_replaced_by_the_newest_completed_one() -> None:
    routes = github_routes() | {RUNS: ok({"workflow_runs": [{"id": 8, "status": "queued"}, {"id": 7, "status": "completed"}]})}
    assert make([{"repo": "o/a"}], Transport(routes))["repos"][0]["status"] == "planned"


@pytest.mark.parametrize(("mode", "event"), [("daily", True), ("latest", False)])
def test_daily_reads_scheduled_runs_only(mode: str, event: bool) -> None:
    transport = Transport(github_routes())
    make([{"repo": "o/a"}], transport, mode=mode)
    assert any("event=schedule" in url for url in transport.calls) is event


GL = "https://gl.test/api/v4/projects/g%2Fsub%2Fdoc"


def gitlab_routes(job: dict | None = None, pipelines: list | None = None) -> dict:
    job = {"id": 5, "name": "sca", "status": "success", "artifacts": [{"file_type": "archive"}], "artifacts_expire_at": None} | (job or {})
    return {
        GL: ok({"default_branch": "main"}),
        f"{GL}/pipelines?": ok(pipelines if pipelines is not None else [{"id": 3, "status": "success"}]),
        f"{GL}/pipelines/3/jobs": ok([{"id": 4, "name": "other", "status": "success"}, job]),
        f"{GL}/jobs/5/artifacts": ok(zipped(REPORT)),
    }


GITLAB = {"repo": "g/sub/doc", "host": "gl.test", "job": "sca"}


def test_a_gitlab_repo_reads_the_job_of_the_newest_completed_pipeline_with_it() -> None:
    transport = Transport(gitlab_routes(pipelines=[{"id": 9, "status": "running"}, {"id": 3, "status": "success"}]))
    (repo,) = make([GITLAB], transport)["repos"]
    assert repo["status"] == "planned" and len(repo["versions"]) == 3
    pipelines = next(url for url in transport.calls if "/pipelines?" in url)
    assert "ref=main" in pipelines and "source=schedule" in pipelines
    assert all("pipelines/9" not in url for url in transport.calls)
    transport = Transport(gitlab_routes())
    make([GITLAB | {"ref": "sca-daily"}], transport, mode="latest")
    assert any("ref=sca-daily" in url and "source=schedule" not in url for url in transport.calls) and GL not in transport.calls


@pytest.mark.parametrize(
    "routes",
    [
        {GL: missing()},  # no such project, or not visible
        gitlab_routes(pipelines=[]),
        gitlab_routes(job={"name": "x"}),  # no pipeline has the job
        gitlab_routes(job={"status": "failed"}),
        gitlab_routes(job={"artifacts_expire_at": "2020-01-01T00:00:00Z"}),
        gitlab_routes(job={"artifacts": []}),
        gitlab_routes() | {f"{GL}/jobs/5/artifacts": missing()},  # erased
    ],
)
def test_a_gitlab_repo_without_a_report_is_no_base(routes: dict) -> None:
    assert make([GITLAB], Transport(routes))["repos"][0]["status"] == "no_base"


def test_a_gitlab_read_error_other_than_404_fails_the_repo() -> None:
    assert make([GITLAB], Transport({GL: Response(403, b"{}")}))["repos"][0]["status"] == "failed"


def test_ids_that_are_not_listed_are_skipped_and_named(capsys: pytest.CaptureFixture) -> None:
    transport = Transport(github_routes())
    plan = make([{"repo": "o/a"}], transport, only="o/a, o/zzz,o/zzz")
    assert plan["skipped"] == ["o/zzz"] and [r["repo"] for r in plan["repos"]] == ["o/a"]
    assert "o/zzz is not in the list, skipped" in capsys.readouterr().err
    with pytest.raises(UsageError, match="not in the list: o/zzz"):
        make([{"repo": "o/a"}], transport, only="o/zzz", strict=True)


def test_all_and_no_only_are_every_repo_and_an_empty_one_is_nothing(capsys: pytest.CaptureFixture) -> None:
    entries = [{"repo": "o/a"}, {"repo": "p/b"}]
    for only in (None, "all"):
        assert [r["repo"] for r in make(entries, Transport(github_routes()), only=only)["repos"]] == ["o/a", "p/b"]
    plan = make(entries, Transport({}), only="")
    assert plan["repos"] == [] and "no repo to scan" in capsys.readouterr().err


def test_a_missing_token_is_a_usage_error_before_any_call() -> None:
    transport = Transport(github_routes())
    with pytest.raises(UsageError, match="SCA_GITLAB_TOKEN is not set"):
        make([{"repo": "o/a"}, GITLAB], transport, env={"SCA_GITHUB_TOKEN": "g"})
    assert transport.calls == []
    make([{"repo": "o/a"}], transport, env={"SCA_GITHUB_TOKEN": "g"})  # GitLab is not needed


@pytest.mark.parametrize(
    "data",
    [
        "[",
        [],
        {"repos": {}},
        {"repos": ["o/a"]},
        {"repos": [{"repo": "noslash"}]},
        {"repos": [{"repo": "o/a", "extra": 1}]},
        {"repos": [{"repo": "o/a", "versions": []}]},
        {"repos": [{"repo": "o/a", "versions": ["main"]}]},
        {"repos": [{"repo": "o/a", "host": "bad host"}]},
        {"repos": [{"repo": "o/a"}, {"repo": "o/a"}]},
        {"repos": [{"repo": "o/a"}, {"repo": "p/a"}]},  # one output folder
    ],
)
def test_a_bad_list_is_a_usage_error(data: object, tmp_path: Path) -> None:
    with pytest.raises(UsageError):
        snyk_plan.read_list(write(tmp_path / "l.json", data))
    assert cli.main(["snyk", "plan", "--repos", str(tmp_path / "l.json"), "--mode", "daily", "--out", str(tmp_path / "p.json")]) == 2


def test_the_list_gets_its_defaults(tmp_path: Path) -> None:
    (entry,) = snyk_plan.read_list(write(tmp_path / "l.json", {"repos": [{"repo": "o/a"}]}))
    assert entry == {"repo": "o/a", "host": "github.com", "ref": None, "job": "sca-scan", "versions": None}


def test_the_command_writes_the_plan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    transport = Transport(github_routes())
    monkeypatch.setattr(snyk_cli, "Hosts", lambda env: snyk_hosts.Hosts(env, transport, sleep=lambda _: None))
    monkeypatch.setenv("SCA_GITHUB_TOKEN", "g")
    argv = ["snyk", "plan", "--repos", str(write(tmp_path / "l.json", {"repos": [{"repo": "o/a"}]})), "--mode", "latest", "--out", str(tmp_path / "out" / "plan.json")]
    assert cli.main(argv) == 0
    plan = json.loads((tmp_path / "out" / "plan.json").read_text(encoding="utf-8"))
    assert plan["mode"] == "latest" and plan["repos"][0]["status"] == "planned"
    assert "1 repo(s): 1 planned" in capsys.readouterr().out
    assert cli.main([*argv, "--only", "o/x", "--strict"]) == 2
