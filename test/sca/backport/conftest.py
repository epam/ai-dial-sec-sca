"""Fixtures of the backport tests: throwaway git repos (real ``git``, no network)."""

import os
import subprocess
from pathlib import Path

import pytest

IDENTITY = {"GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.com", "GIT_COMMITTER_NAME": "Dev",
            "GIT_COMMITTER_EMAIL": "dev@example.com", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


class GitRepo:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.git("init", "-q", "-b", "main")
        for key in ("gc.auto", "maintenance.auto", "receive.autogc"):  # no background gc or repack of a repo that tests clone (a local clone copies its loose objects: one that goes mid-copy fails the clone)
            self.git("config", key, "false" if key != "gc.auto" else "0")

    def git(self, *args: str, author: str | None = None) -> str:
        env = {**os.environ, **IDENTITY}
        if author:
            env["GIT_AUTHOR_NAME"], env["GIT_AUTHOR_EMAIL"] = author, f"{author}@example.com"
        done = subprocess.run(["git", *args], cwd=self.path, env=env, capture_output=True, text=True, check=True)
        return done.stdout.strip()

    def commit(self, message: str, files: dict[str, str | None], author: str | None = None) -> str:
        """Write ``files`` (``None`` deletes), commit them, return the sha."""
        for name, content in files.items():
            target = self.path / name
            if content is None:
                target.unlink()
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, newline="\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message, author=author)
        return self.git("rev-parse", "HEAD")

    def branch(self, name: str, start: str = "HEAD") -> None:
        self.git("checkout", "-q", "-b", name, start)


@pytest.fixture
def git_repo(tmp_path: Path) -> GitRepo:
    (tmp_path / "repo").mkdir()
    return GitRepo(tmp_path / "repo")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    report = yield
    if report.when == "call":
        item.passed = report.passed
    return report


@pytest.fixture(autouse=True)
def golden_wire(request, monkeypatch):
    """The wire log of the state-machine scenarios (``test_scenarios``): the requests every ``FakeGitHub`` of the test got, against ``data/golden``."""
    if request.module.__name__ != "test_scenarios":
        yield
        return
    import golden
    from fakes import FakeGitHub

    from sca.backport import gitrepo

    for name in ("GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE"):  # the commits of a run carry one clock, so that their ids do not depend on the second they were made in
        monkeypatch.setenv(name, "2026-01-02T03:04:05Z")
        monkeypatch.setitem(gitrepo.ENV, name, "2026-01-02T03:04:05Z")
    made, init = [], FakeGitHub.__init__

    def tracked(self, *args, **kwargs):
        init(self, *args, **kwargs)
        made.append(self)

    monkeypatch.setattr(FakeGitHub, "__init__", tracked)
    yield
    if getattr(request.node, "passed", False) and made:  # the golden wire log is the one of the GitHub world (the port world has no wire)
        golden.check(golden.DIR / f"{golden.name_of(request.node.name.removesuffix('[github]'))}.log", golden.wire(made))
