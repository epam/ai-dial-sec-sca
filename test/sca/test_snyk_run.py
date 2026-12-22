"""``sca snyk run``: the plan, the clean environment of the Snyk step, the build user, the time limits, the tool check, the files per repo."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from snykfakes import SHA

from sca import cli
from sca.lib.context import CommandError, UsageError
from sca.snyk import scan
from sca.snyk import tools as snyk_tools
from sca.tools import cli as tools_cli

VERIFY, LAUNCH = snyk_tools.verify, scan.launch  # the fixture below replaces them
FIXTURES = Path(__file__).parent / "snyk"
NPM = (FIXTURES / "npm.json").read_text(encoding="utf-8")
GRADLE = (FIXTURES / "gradle.json").read_text(encoding="utf-8")
ENV = {"SNYK_TOKEN": "s3cret", "GPR_USERNAME": "u", "GPR_PASSWORD": "p", "GITHUB_TOKEN": "leak", "SCA_GITLAB_TOKEN": "leak", "SCA_GITHUB_TOKEN": "leak", "JAVA_HOME": "/opt/java", "HOME": "/home/job"}
ALLOWED = {"PATH", "HOME", "JAVA_HOME", "SNYK_TOKEN", "SNYK_DISABLE_ANALYTICS", "GPR_USERNAME", "GPR_PASSWORD"}


class Hosts:
    def __init__(self, fail: str | None = None) -> None:
        self.checkouts: list[tuple[str, str, str]] = []
        self.timeouts: list[float] = []
        self.fail = fail

    def require(self, hosts: Any) -> None:
        self.required = set(hosts)

    def checkout(self, host: str, repo: str, commit: str, tree: Path, timeout: float) -> None:
        self.timeouts.append(timeout)
        self.checkouts.append((host, repo, commit))
        if self.fail:
            raise CommandError(self.fail)
        tree.mkdir(parents=True)
        (tree / "package-lock.json").write_text("{}", encoding="utf-8")


@pytest.fixture(autouse=True)
def fakes(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The platform, the tool check and the page of snyk-to-html are not the test's subject; ``launch`` answers ``seen['answer']`` and records its calls."""
    seen: dict[str, Any] = {"commands": [], "answer": (1, NPM, "log"), "html": []}

    def launch(command: list[str], cwd: Path, timeout: float) -> tuple[int, str, str]:
        seen["commands"].append((command, cwd, timeout, sorted(p.name for p in cwd.iterdir())))
        if isinstance(seen["answer"], Exception):
            raise seen["answer"]
        return seen["answer"]

    monkeypatch.setattr(tools_cli, "current_platform", lambda: "linux-amd64")
    monkeypatch.setattr(snyk_tools, "verify", lambda directory, system: [])
    monkeypatch.setattr(snyk_tools, "writable", lambda directory: [])
    monkeypatch.setattr(scan, "launch", launch)
    monkeypatch.setattr(scan.Job, "html", lambda self, folder: (folder / "snyk.html").write_text("<html/>", encoding="utf-8"))
    return seen


def job(tmp_path: Path, hosts: Hosts | None = None, env: dict[str, str] | None = None, user: tuple | None = None, timeout: float = 1200, remaining: float = 10_000) -> scan.Job:
    return scan.Job(tmp_path / "tools", tmp_path / "out", tmp_path / "work", hosts or Hosts(), env or ENV, "linux-amd64", timeout, scan.monotonic() + remaining, user)


def version(ref: str = "development", engine: int | None = None, status: str = "planned") -> dict[str, Any]:
    ok = status == "planned"
    return {"ref": ref, "commit": SHA["development"] if ok else None, "slot": "dev", "engine_packages": engine, "status": status, "reason": "" if ok else "no fs target with a commit in the latest engine report"}


def entry(repo: str = "o/a", versions: list | None = None, status: str = "planned", reason: str = "") -> dict[str, Any]:
    return {"repo": repo, "host": "github.com", "status": status, "reason": reason, "versions": [version()] if versions is None else versions}


def scanned(j: scan.Job, v: dict | None = None, repo: str = "o/a") -> tuple[str, str, int, Any]:
    v = v or version()
    return scan.scan_version(j, repo, "github.com", v, j.out / "a" / v["ref"], j.work / "a" / v["ref"])


def test_a_version_is_scanned_converted_and_its_files_are_written(tmp_path: Path, fakes: dict) -> None:
    j = job(tmp_path)
    status, reason, tests, report = scanned(j)
    assert (status, reason, tests) == ("ok", "", 1)
    assert report["repo"] == "o/a" and report["host"] == "github.com" and report["versions"][0]["ref"] == "development"
    folder = j.out / "a" / "development"
    assert sorted(p.name for p in folder.iterdir()) == ["snyk.html", "snyk.json", "snyk.log"]
    assert (folder / "snyk.log").read_text(encoding="utf-8") == "log"
    assert not (j.work / "a" / "development").exists()  # the tree is gone
    command, cwd, timeout, files = fakes["commands"][0]
    assert command[-3:] == ["test", "--all-projects", "--json"] and files == ["package-lock.json"] and timeout == 1200


def test_the_log_never_holds_the_token(tmp_path: Path, fakes: dict) -> None:
    fakes["answer"] = (1, NPM, "calling with s3cret now")
    j = job(tmp_path)
    scanned(j)
    assert (j.out / "a" / "development" / "snyk.log").read_text(encoding="utf-8") == "calling with *** now"


def test_the_log_masks_every_secret_of_the_job_and_skips_empty_ones(tmp_path: Path, fakes: dict) -> None:
    fakes["answer"] = (1, NPM, "token s3cret user user1 pass pw-9")
    j = job(tmp_path, env={**ENV, "GPR_USERNAME": "user1", "GPR_PASSWORD": "pw-9", "SNYK_TOKEN": "s3cret"} | {"EMPTY": ""})
    scanned(j)
    assert (j.out / "a" / "development" / "snyk.log").read_text(encoding="utf-8") == "token *** user *** pass ***"
    scan.write_log(tmp_path, None, {"GPR_USERNAME": ""})
    assert (tmp_path / "snyk.log").read_text(encoding="utf-8") == ""


def test_the_log_of_a_timed_out_snyk_is_kept(tmp_path: Path, fakes: dict) -> None:
    fakes["answer"] = subprocess.TimeoutExpired("snyk", 1, "", "building s3cret")
    j = job(tmp_path, env={"SNYK_TOKEN": "s3cret"}, timeout=5)
    assert scanned(j)[:2] == ("failed", "timeout")
    assert (j.out / "a" / "development" / "snyk.log").read_text(encoding="utf-8") == "building ***"


def test_a_checkout_or_jdk_download_that_outlives_the_deadline_is_time_budget_and_gets_the_time_left(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hosts = Hosts()
    j = job(tmp_path, hosts, remaining=60)
    scanned(j)
    assert 1 <= hosts.timeouts[0] <= 60
    monkeypatch.setattr(Hosts, "checkout", lambda *a: (_ for _ in ()).throw(subprocess.TimeoutExpired("git", 1)))
    assert scanned(job(tmp_path))[:2] == ("failed", scan.BUDGET) and not (tmp_path / "work" / "a" / "development").exists()


def test_no_time_left_is_a_timeout_before_the_jdk_download(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tree := tmp_path / "tree").mkdir()
    (tree / "gradle" / "wrapper").mkdir(parents=True)
    (tree / "gradle" / "wrapper" / "gradle-wrapper.properties").write_text("distributionUrl=https://x/gradle-7.6-bin.zip\n", encoding="utf-8")
    monkeypatch.setattr(scan.kinds, "java", lambda *a: pytest.fail("downloaded"))
    monkeypatch.setattr(scan.java, "choose", lambda *a: 17)
    with pytest.raises(subprocess.TimeoutExpired):
        job(tmp_path, remaining=-1).java_home(tree)


def test_a_snyk_error_fails_the_version_with_the_first_error(tmp_path: Path, fakes: dict) -> None:
    fakes["answer"] = (2, json.dumps({"ok": False, "code": "SNYK-0005", "error": "Nope"}), "")
    j = job(tmp_path)
    assert scanned(j) == ("failed", "SNYK-0005 Nope", 0, None)
    assert (j.out / "a" / "development" / "snyk.json").exists()  # kept for the log


def test_a_gradle_graph_far_below_the_engine_count_fails_the_version(tmp_path: Path, fakes: dict) -> None:
    fakes["answer"] = (0, GRADLE, "")
    status, reason, tests, report = scanned(job(tmp_path), version(engine=2000))
    assert (status, report) == ("failed", None) and reason.startswith("incomplete dependency graph: snyk 250 of 2000")
    assert scanned(job(tmp_path), version(engine=300))[0] == "ok"


def test_a_snyk_that_outlives_the_version_timeout_fails_the_version_and_the_tree_goes(tmp_path: Path, fakes: dict) -> None:
    fakes["answer"] = subprocess.TimeoutExpired("snyk", 1)
    j = job(tmp_path, timeout=5)
    assert scanned(j)[:2] == ("failed", "timeout")
    assert fakes["commands"][0][2] == 5 and not (j.work / "a" / "development").exists()


def test_the_time_left_caps_a_version_and_a_version_after_the_deadline_is_not_started(tmp_path: Path, fakes: dict) -> None:
    fakes["answer"] = subprocess.TimeoutExpired("snyk", 1)
    j = job(tmp_path, timeout=1200, remaining=60)
    assert scanned(j)[:2] == ("failed", "time budget") and fakes["commands"][0][2] <= 60
    hosts = Hosts()
    assert scanned(job(tmp_path, hosts, remaining=-1))[:2] == ("failed", "time budget") and hosts.checkouts == []


def test_a_failed_checkout_or_conversion_fails_the_version_alone(tmp_path: Path, fakes: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    assert scanned(job(tmp_path, Hosts(fail="git fetch failed: no")))[:2] == ("failed", "CommandError: git fetch failed: no")
    assert fakes["commands"] == []

    def broken(self: scan.Job, folder: Path) -> None:
        raise scan.Failed("snyk-to-html: boom")

    monkeypatch.setattr(scan.Job, "html", broken)
    assert scanned(job(tmp_path))[:2] == ("failed", "snyk-to-html: boom")


def command(j: scan.Job, java_home: str | None = "/opt/jdk") -> list[str]:
    return j.command(java_home)


def test_the_snyk_step_gets_a_clean_environment_of_the_allowlist_only(tmp_path: Path) -> None:
    cmd = command(job(tmp_path))
    assert cmd[:2] == ["env", "-i"] and cmd[-3:] == ["test", "--all-projects", "--json"]
    env = dict(a.split("=", 1) for a in cmd[2:-4])
    assert set(env) == ALLOWED  # no GITHUB_TOKEN, no SCA_GITLAB_TOKEN, nothing else of the job
    assert env["SNYK_TOKEN"] == "s3cret" and env["GPR_PASSWORD"] == "p" and env["JAVA_HOME"] == "/opt/jdk" and env["HOME"] == "/home/job"
    assert env["PATH"].startswith("/opt/jdk/bin:") and f"{tmp_path / 'tools' / 'bin'}" in env["PATH"] and env["SNYK_DISABLE_ANALYTICS"] == "1"
    assert cmd[-4] == str(tmp_path / "tools" / "bin" / "snyk")


def test_a_variable_the_job_does_not_set_is_not_set_for_the_build(tmp_path: Path) -> None:
    cmd = command(job(tmp_path, env={"SNYK_TOKEN": "s", "PATH": "/x"}), None)
    assert {a.split("=", 1)[0] for a in cmd[2:-4]} == {"PATH", "HOME", "SNYK_TOKEN", "SNYK_DISABLE_ANALYTICS"}


def test_the_build_user_runs_the_snyk_step_under_runuser_with_its_home(tmp_path: Path) -> None:
    cmd = command(job(tmp_path, user=("builder", 1001, 1001, "/home/builder")))
    assert cmd[:6] == ["runuser", "-u", "builder", "--", "env", "-i"] and "HOME=/home/builder" in cmd


@pytest.mark.skipif(sys.platform == "win32", reason="runs a shell script")
def test_the_real_snyk_step_sees_nothing_but_the_allowlist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LEAK", "1")
    j = job(tmp_path)
    (tmp_path / "tools" / "bin").mkdir(parents=True)
    snyk = tmp_path / "tools" / "bin" / "snyk"
    snyk.write_text('#!/bin/sh\nenv | cut -d= -f1 | sort | tr "\\n" " " > "$PWD/seen"\necho "[]"\n', encoding="utf-8")
    snyk.chmod(0o755)
    (tmp_path / "tree").mkdir()
    rc, out, _ = LAUNCH(command(j), tmp_path / "tree", 30)
    seen = set((tmp_path / "tree" / "seen").read_text(encoding="utf-8").split()) - {"PWD", "SHLVL", "_", "OLDPWD"}  # set by the shell
    assert (rc, out.strip()) == (0, "[]") and seen == ALLOWED


@pytest.mark.skipif(sys.platform == "win32", reason="kills a process group")
def test_launch_kills_a_snyk_that_runs_too_long(tmp_path: Path) -> None:
    with pytest.raises(subprocess.TimeoutExpired):
        LAUNCH(["sleep", "30"], tmp_path, 0.2)


def test_every_version_is_cleaned_up_also_when_it_fails(tmp_path: Path, fakes: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    cleaned: list[Path] = []
    owned: list[Path] = []
    monkeypatch.setattr(scan.Job, "cleanup", lambda self, tree: (cleaned.append(tree), shutil.rmtree(tree, ignore_errors=True)))
    monkeypatch.setattr(scan.Job, "own", lambda self, tree: owned.append(tree))
    fakes["answer"] = (3, "", "x")
    j = job(tmp_path, user=("builder", 1, 1, "/h"))
    assert scanned(j)[0] == "failed" and cleaned == owned == [j.work / "a" / "development"]
    fakes["answer"] = RuntimeError("launch")
    assert scanned(j)[:2] == ("failed", "RuntimeError: launch") and len(cleaned) == 2


def args(tmp_path: Path, plan: Any, **kw: Any) -> argparse.Namespace:
    path = tmp_path / "plan.json"
    path.write_text(plan if isinstance(plan, str) else json.dumps({"mode": "daily", "created_utc": "", "skipped": [], "repos": plan}), encoding="utf-8")
    return argparse.Namespace(**{"plan": path, "tools": tmp_path / "tools", "out": tmp_path / "out", "build_user": None, "version_timeout": 20, "deadline": 160, **kw})


def run(tmp_path: Path, plan: Any, hosts: Hosts | None = None, env: dict | None = None, **kw: Any) -> tuple[int, dict[str, dict]]:
    code = scan.run(args(tmp_path, plan, **kw), ENV if env is None else env, hosts or Hosts())
    runs = {p.parent.name: json.loads(p.read_text(encoding="utf-8")) for p in (tmp_path / "out").glob("*/run.json")}
    return code, runs


def test_every_repo_of_the_plan_gets_a_run_json_and_a_repo_that_is_not_planned_keeps_its_plan_status(tmp_path: Path) -> None:
    hosts = Hosts()
    plan = [entry("o/a"), entry("o/b", [], "no_base", "no version to scan in the latest engine report"), entry("o/c", [], "failed", "GitHubError: boom")]
    code, runs = run(tmp_path, plan, hosts)
    assert code == 0 and hosts.checkouts == [("github.com", "o/a", SHA["development"])]
    assert [(r["status"], r["reason"], r["versions"]) for r in (runs["b"], runs["c"])] == [("no_base", "no version to scan in the latest engine report", []), ("failed", "GitHubError: boom", [])]
    assert runs["a"]["status"] == "ok" and runs["a"]["tests"] == 1 and runs["a"]["finished_utc"].endswith("Z") and "refresh" not in runs["a"]
    assert (tmp_path / "out" / "a" / "report.json").exists() and not (tmp_path / "out" / "b" / "report.json").exists()
    assert not list((tmp_path / "out").glob("*/*/*")) == [] and not Path(tmp_path / "work").exists()


def test_the_refresh_id_is_named_in_run_json(tmp_path: Path) -> None:
    assert run(tmp_path, [entry()], env=ENV | {"REFRESH_ID": "77"})[1]["a"]["refresh"] == "77"


def test_a_repo_is_failed_with_the_refs_that_are_not_ok_and_the_ok_versions_are_combined(tmp_path: Path, fakes: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(job: scan.Job, repo: str, host: str, v: dict, folder: Path, tree: Path) -> tuple:
        if v["ref"] == "release/1.2":
            return "failed", "SNYK-0005 broke", 0, None
        return "ok", "", 2, scan.convert(json.loads(NPM), repo, v["ref"], v["commit"], host=host)

    monkeypatch.setattr(scan, "scan_version", fake)
    versions = [version("development"), version("release/1.2"), version("1.1.0"), version("rc", status="no_base")]
    code, runs = run(tmp_path, [entry(versions=versions)])
    run_json = runs["a"]
    assert (run_json["status"], run_json["reason"], run_json["tests"]) == ("failed", "release/1.2, rc", 4)
    assert [(v["ref"], v["status"], v["tests"]) for v in run_json["versions"]] == [("development", "ok", 2), ("release/1.2", "failed", 0), ("1.1.0", "ok", 2), ("rc", "no_base", 0)]
    assert run_json["versions"][3]["reason"] == "no fs target with a commit in the latest engine report" and run_json["versions"][3]["commit"] is None
    combined = json.loads((tmp_path / "out" / "a" / "report.json").read_text(encoding="utf-8"))
    assert [v["ref"] for v in combined["versions"]] == ["development", "1.1.0"]
    ids = [t["id"] for t in combined["targets"]]
    assert ids == ["snyk:development:package-lock.json", "snyk:1.1.0:package-lock.json"]  # unique per version
    assert [v["targets"] for v in combined["versions"]] == [[i] for i in ids] and combined["versions"][0]["counts"]["all"] == len(combined["versions"][0]["vulns"])


def test_a_ref_is_a_safe_folder_name(tmp_path: Path) -> None:
    run(tmp_path, [entry(versions=[version("release/1.2 beta")])])
    assert (tmp_path / "out" / "a" / "release-1.2-beta" / "snyk.json").exists() and snyk_safe("../x") == "..-x"


def snyk_safe(ref: str) -> str:
    return scan.safe_ref(ref)


def test_a_repo_that_raises_is_failed_and_the_next_one_is_scanned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = scan.scan_version

    def boom(job: scan.Job, repo: str, *a: Any) -> tuple:
        if repo == "o/a":
            raise RuntimeError("github down")
        return real(job, repo, *a)

    monkeypatch.setattr(scan, "scan_version", boom)
    code, runs = run(tmp_path, [entry("o/a"), entry("o/b")])
    assert (code, runs["a"]["reason"], runs["b"]["status"]) == (0, "RuntimeError: github down", "ok")


def test_after_the_deadline_every_version_not_scanned_is_failed_time_budget_and_the_job_stays_green(tmp_path: Path) -> None:
    hosts = Hosts()
    code, runs = run(tmp_path, [entry("o/a"), entry("o/b")], hosts, deadline=0)
    assert code == 0 and hosts.checkouts == []
    assert [(r["status"], r["reason"], r["versions"][0]["status"], r["versions"][0]["reason"]) for _, r in sorted(runs.items())] == [("failed", "time budget", "failed", "time budget")] * 2
    assert not (tmp_path / "out" / "a" / "report.json").exists()


def test_a_deadline_in_the_middle_keeps_the_finished_versions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = iter([0.0, 0.0])  # the start of the run and the first version, then past the 100 s
    monkeypatch.setattr(scan, "monotonic", lambda: next(clock, 500.0))
    code, runs = run(tmp_path, [entry(versions=[version("development"), version("1.1.0")])], deadline=100 / 60)
    assert code == 0 and [(v["ref"], v["status"], v["reason"]) for v in runs["a"]["versions"]] == [("development", "ok", ""), ("1.1.0", "failed", "time budget")]
    assert (runs["a"]["status"], runs["a"]["reason"]) == ("failed", "1.1.0") and (tmp_path / "out" / "a" / "report.json").exists()


def test_a_tool_that_is_not_the_pinned_binary_fails_the_remaining_repos_and_exits_3(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(snyk_tools, "verify", lambda directory, system: ["node"])
    hosts = Hosts()
    code, runs = run(tmp_path, [entry("o/a"), entry("o/b", [], "no_base", "r"), entry("o/c")], hosts)
    assert code == 3 and hosts.checkouts == []
    assert [(r["status"], r["reason"], r["versions"]) for _, r in sorted(runs.items())] == [("failed", "tool integrity", []), ("no_base", "r", []), ("failed", "tool integrity", [])]


def test_the_tools_are_checked_before_each_repo_against_the_pins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    checks: list[int] = []
    monkeypatch.setattr(snyk_tools, "verify", lambda directory, system: checks.append(1) or [])
    run(tmp_path, [entry("o/a"), entry("o/b", [], "no_base", "r"), entry("o/c")])
    assert len(checks) == 2  # a repo that is not planned needs no tool
    assert cli.main(["snyk", "run", "--plan", str(tmp_path / "missing.json"), "--tools", str(tmp_path), "--out", str(tmp_path / "o")]) == 2


def test_verify_compares_the_binaries_with_the_pins_of_the_engine_not_with_the_tools_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    from sca.toolchain import kinds
    from sca.tools import pins

    def digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    (tmp_path / "bin").mkdir()
    (tmp_path / "node" / "bin").mkdir(parents=True)
    for path, data in (("bin/snyk", b"snyk"), ("node/bin/node", b"node"), ("bin/uv", b"uv")):
        (tmp_path / path).write_bytes(data)
    snyk = pins.TOOLS["snyk"]
    monkeypatch.setitem(pins.TOOLS, "snyk", pins.Tool(snyk.url, snyk.arch, "v1", {"v1": {"linux-amd64": digest(b"snyk")}}, None, True))
    monkeypatch.setitem(kinds.NODE, "linux-amd64", ("-", digest(b"node")))
    monkeypatch.setitem(kinds.UV_BINARY, "linux-amd64", digest(b"uv"))
    assert VERIFY(tmp_path, "linux-amd64") == []
    (tmp_path / "bin" / "uv").write_bytes(b"evil")
    (tmp_path / "node" / "bin" / "node").unlink()
    assert VERIFY(tmp_path, "linux-amd64") == ["node", "uv"]


@pytest.mark.parametrize(
    "plan",
    [
        "[",
        "{}",
        [{"repo": "o/a"}],
        [entry("bad repo")],
        [entry(versions=[version() | {"commit": "--upload-pack=x"}])],
        [entry(versions=[version() | {"slot": "main"}])],
        [entry(versions=[version() | {"engine_packages": "9"}])],
        [entry("o/a"), entry("p/a")],
        [entry() | {"status": "done"}],
        [entry() | {"host": "a b"}],
        [entry() | {"host": 1}],
        [entry(versions=[version() | {"ref": 7}])],
        [entry(versions=[version() | {"reason": None}])],
        [entry(versions=[version() | {"commit": None}])],
    ],
)
def test_a_bad_plan_is_a_usage_error(tmp_path: Path, plan: Any) -> None:
    with pytest.raises(UsageError, match="bad plan"):
        scan.read_plan(args(tmp_path, plan).plan)


def test_a_missing_snyk_token_is_a_usage_error_only_when_something_is_scanned(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="SNYK_TOKEN"):
        run(tmp_path, [entry()], env={})
    assert run(tmp_path, [entry(versions=[], status="no_base", reason="r")], env={})[0] == 0


def test_a_gitlab_repo_needs_its_token_before_the_scan(tmp_path: Path) -> None:
    hosts = Hosts()
    run(tmp_path, [entry() | {"host": "gl.test"}, entry("o/b")], hosts)
    assert hosts.required == {"gl.test"}


def test_a_build_user_needs_root_and_must_exist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan.os, "geteuid", lambda: 1000, raising=False)
    with pytest.raises(UsageError, match="needs root"):
        run(tmp_path, [entry()], build_user="builder")
    monkeypatch.setattr(scan.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(scan, "lookup_user", lambda name: (_ for _ in ()).throw(UsageError(f"--build-user: no user {name}")))
    with pytest.raises(UsageError, match="no user builder"):
        run(tmp_path, [entry()], build_user="builder")
    monkeypatch.setattr(scan, "lookup_user", lambda name: (1001, 1001, "/home/builder"))
    monkeypatch.setattr(scan.Job, "own", lambda self, tree: None)
    monkeypatch.setattr(scan.Job, "cleanup", lambda self, tree: None)
    assert run(tmp_path, [entry()], build_user="builder")[0] == 0


def test_the_plan_of_the_plan_command_runs(tmp_path: Path) -> None:
    from sca.snyk import plan as snyk_plan

    class Reports:
        def require(self, hosts: Any) -> None: ...

        def report(self, entry: dict, daily: bool) -> dict:
            return {"targets": [{"id": "d", "kind": "fs", "ref": "development", "commit_sha": SHA["development"]}], "versions": [{"ref": "development", "kind": "development", "targets": ["d"]}]}

    plan = snyk_plan.make([{"repo": "o/a", "host": "github.com", "ref": None, "job": "x", "versions": None}], "daily", None, False, Reports())  # type: ignore[arg-type]
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    code, runs = run(tmp_path, path.read_text(encoding="utf-8"))
    assert code == 0 and runs["a"]["status"] == "ok"


def test_the_plan_checks_survive_python_dash_o(tmp_path: Path) -> None:
    plan = args(tmp_path, [entry(versions=[version() | {"commit": "--upload-pack=x"}])]).plan
    code = "import sys; from pathlib import Path; from sca.snyk import scan; from sca.lib.context import UsageError\ntry: scan.read_plan(Path(sys.argv[1]))\nexcept UsageError: sys.exit(0)\nsys.exit(1)"
    assert subprocess.run([sys.executable, "-O", "-c", code, str(plan)], check=False).returncode == 0


def fake_user(monkeypatch: pytest.MonkeyPatch, home: Path, uid: int) -> None:
    entry = types.SimpleNamespace(pw_uid=uid, pw_gid=1, pw_dir=str(home))
    monkeypatch.setitem(sys.modules, "pwd", types.SimpleNamespace(getpwnam=lambda name: entry))


def test_the_home_of_the_build_user_must_be_a_directory_of_its_own(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home, uid = tmp_path / "home", tmp_path.stat().st_uid
    home.mkdir()
    fake_user(monkeypatch, home, uid)
    assert scan.lookup_user("builder") == (uid, 1, str(home))
    for bad, owner in ((tmp_path / "none", uid), (Path(tmp_path.anchor), uid), (home, uid + 1)):  # missing, the root, somebody else's
        fake_user(monkeypatch, bad, owner)
        with pytest.raises(UsageError, match="not a directory of its own"):
            scan.lookup_user("builder")


@pytest.fixture
def fake_proc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    proc = tmp_path / "proc"
    proc.mkdir()
    monkeypatch.setattr(scan, "PROC", str(proc))
    return proc


def make_process(proc: Path, pid: int, state: str) -> None:
    (proc / str(pid)).mkdir()
    (proc / str(pid) / "stat").write_text(f"{pid} (a b) {state} 1 1", encoding="utf-8")


def test_processes_of_skips_zombies_and_a_process_that_vanished(fake_proc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    uid = fake_proc.stat().st_uid
    make_process(fake_proc, 11, "S")
    make_process(fake_proc, 12, "Z")
    make_process(fake_proc, 13, "R")
    (fake_proc / "self").mkdir()
    real_stat = scan.os.stat
    monkeypatch.setattr(scan.os, "stat", lambda path, *a, **k: (_ for _ in ()).throw(FileNotFoundError(path)) if str(path).endswith("/13") else real_stat(path, *a, **k))
    assert scan.processes_of(uid) == [11] and scan.processes_of(uid + 1) == []


@pytest.mark.skipif(sys.platform == "win32", reason="SIGKILL")
def test_cleanup_kills_the_processes_wipes_the_home_and_the_own_files_of_the_temporary_dirs(tmp_path: Path, fake_proc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    uid = tmp_path.stat().st_uid
    home, tmp, shm = tmp_path / "home", tmp_path / "tmp", tmp_path / "shm"
    for d in (home, tmp, shm):
        d.mkdir()
    (home / ".gradle").mkdir()
    (home / ".gradle" / "x").write_text("x", encoding="utf-8")
    (home / "link").symlink_to(tmp_path)
    for d in (tmp, shm):
        (d / "mine").write_text("x", encoding="utf-8")
    monkeypatch.setattr(scan, "TMPS", (tmp, shm))
    make_process(fake_proc, 21, "S")
    make_process(fake_proc, 22, "Z")  # never killed, never waited for
    killed: list[int] = []
    monkeypatch.setattr(scan.os, "kill", lambda pid, sig: (killed.append(pid), shutil.rmtree(fake_proc / str(pid))))
    tree = tmp_path / "tree"
    tree.mkdir()
    job(tmp_path, user=("builder", uid, uid, str(home))).cleanup(tree)
    assert killed == [21] and list(home.iterdir()) == [] and list(tmp.iterdir()) == list(shm.iterdir()) == [] and not tree.exists() and tmp_path.exists()
    monkeypatch.setattr(scan.os, "kill", lambda pid, sig: None)
    make_process(fake_proc, 23, "S")
    with pytest.raises(scan.Failed, match="survive"):
        monkeypatch.setattr(scan.time, "sleep", lambda s: None)
        job(tmp_path, user=("builder", uid, uid, str(home))).cleanup(tree)


@pytest.mark.skipif(sys.platform == "win32", reason="runs a shell script, kills a process group")
def test_a_descendant_that_keeps_the_output_open_does_not_hold_the_exit_of_snyk(tmp_path: Path) -> None:
    (tmp_path / "w").mkdir()
    tree = tmp_path / "w" / "tree"
    tree.mkdir()
    snyk = tmp_path / "snyk"
    snyk.write_text('#!/bin/sh\nsleep 30 &\necho "[]"\necho warn >&2\n', encoding="utf-8")
    snyk.chmod(0o755)
    started = scan.monotonic()
    assert LAUNCH([str(snyk)], tree, 20) == (0, "[]\n", "warn\n") and scan.monotonic() - started < 10


@pytest.mark.skipif(sys.platform == "win32", reason="runs a shell script, kills a process group")
def test_a_killed_snyk_gives_what_it_wrote(tmp_path: Path) -> None:
    (tmp_path / "tree").mkdir()
    with pytest.raises(subprocess.TimeoutExpired) as raised:
        LAUNCH(["sh", "-c", "echo partial >&2; sleep 30"], tmp_path / "tree", 0.5)
    assert raised.value.stderr == "partial\n"
