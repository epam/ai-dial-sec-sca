"""The real package managers on tiny synthetic projects (marker ``needs_pm``): lock-only regeneration, the solver check and the revert
loop. A test is skipped when its tool is absent or of another major. Poetry 1.x and 2.x are looked up in the directory named by
``SCA_TEST_POETRY_1`` / ``SCA_TEST_POETRY_2`` first, then on the PATH. These tests need the network (PyPI, the npm registry)."""

import json
import os
import re
import shutil
import socket
import subprocess
from pathlib import Path

import pytest
from fakes import FakeRegistry
from test_picks import Line
from worlds import NOW

from sca.backport import picks
from sca.backport.findings import Record
from sca.backport.gitrepo import Git
from sca.backport.gradle import Poms
from sca.backport.locks.parse import parse
from sca.backport.locks.solver import Locks, major

pytestmark = pytest.mark.needs_pm
REGISTRIES = ("pypi.org", "registry.npmjs.org")


@pytest.fixture(scope="session")
def online():
    """One quick probe per session: the registries must be reachable, else the real-tool tests are skipped."""
    for name in REGISTRIES:
        try:
            socket.create_connection((name, 443), timeout=3).close()
        except OSError:
            pytest.skip(f"{name} is not reachable")


def tool(name, wanted=None):
    """``(env, major)`` of a usable tool, or a skip."""
    where = os.environ.get(f"SCA_TEST_{name.upper()}_{wanted}") if wanted else None
    env = {**os.environ, "PATH": os.pathsep.join(filter(None, [where, os.environ.get("PATH")]))}
    if not shutil.which(name, path=env["PATH"]):
        pytest.skip(f"{name} is not installed")
    out = subprocess.run([shutil.which(name, path=env["PATH"]), "--version"], capture_output=True, text=True, env=env, check=False).stdout
    found = major(out.split("version")[-1] if name == "poetry" else out)
    if wanted and found != wanted:
        pytest.skip(f"{name} {wanted} is not installed (found {found})")
    return env, found


PYPROJECT = '[tool.poetry]\nname = "app"\nversion = "0.1.0"\ndescription = ""\nauthors = ["a <a@example.com>"]\npackage-mode = false\n\n[tool.poetry.dependencies]\npython = "^3.9"\nsix = "{six}"\n'
UV_PYPROJECT = '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["six{six}"]\n'


class Case:
    """One ecosystem: how to write the manifest for a range, create the real lock, and edit it."""

    def __init__(self, name, wanted=None):
        self.name = name
        self.env, self.major = tool(name if name != "npm" else "npm", wanted)
        self.lock = {"poetry": "poetry.lock", "uv": "uv.lock", "npm": "package-lock.json"}[name]
        self.manifest_name = "package.json" if name == "npm" else "pyproject.toml"

    def manifest(self, rng):
        if self.name == "poetry":
            return PYPROJECT.replace("{six}", rng)
        if self.name == "uv":
            return UV_PYPROJECT.replace("{six}", rng)
        return json.dumps({"name": "app", "version": "1.0.0", "engines": {"npm": f"{self.major}.x"}, "dependencies": {"ms": rng}}, indent=2) + "\n"

    def create(self, root, text):
        (root / self.manifest_name).write_text(text, "utf-8")
        cmd = {"poetry": ["poetry", "lock"], "uv": ["uv", "lock"], "npm": ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]}[self.name]
        done = subprocess.run([shutil.which(cmd[0], path=self.env["PATH"]), *cmd[1:]], cwd=root, env=self.env, capture_output=True, text=True, check=False)
        assert done.returncode == 0, done.stdout + done.stderr
        return (root / self.lock).read_text("utf-8")

    def edit(self, text, **how):
        """The lock with a harmless metadata change (``mark``) or the locked version of the dependency set to ``version``."""
        if self.name == "npm":
            data = json.loads(text)
            if "version" in how:
                data["packages"]["node_modules/ms"]["version"] = how["version"]
            if "mark" in how:
                data["version"] = how["mark"]
            return json.dumps(data, indent=2) + "\n"
        if "version" in how:
            return re.sub(r'(name = "six"\nversion = ")[^"]+', rf"\g<1>{how['version']}", text, count=1)
        pattern = r'(name = "app"\nversion = ")[^"]+' if self.name == "uv" else r'(name = "six"\nversion = "[^"]+"\ndescription = ")[^"]*'
        return re.sub(pattern, rf"\g<1>{how['mark']}", text, count=1)

    def locks(self):
        return Locks(env={"PATH": self.env["PATH"]})


CASES = [("poetry", 1), ("poetry", 2), ("uv", None), ("npm", None)]
RANGES = {"poetry": (">=1.16", ">=1.17"), "uv": (">=1.16", ">=1.17"), "npm": (">=2.0.0", ">=2.1.0")}  # the range of Base and a changed one
UNSOLVABLE = {"npm": ">=2.1.4"}  # no release satisfies it; the others are caught by the stale lock (content hash, requires-dist)


def ranges(case):
    return RANGES[case.name]


@pytest.fixture(params=CASES, ids=lambda c: f"{c[0]}{c[1] or ''}")
def case(request, online):
    return Case(*request.param)


def project(git_repo, tmp_path, case):
    """A repo with a Base line (release) and Dev (main) whose lock is a real lock of the tool."""
    work = tmp_path / "work"
    work.mkdir()
    lock = case.create(work, case.manifest(ranges(case)[0]))
    return Line(git_repo, {case.manifest_name: case.manifest(ranges(case)[0]), case.lock: lock}), lock


def run(line, case):
    records = [Record("CVE-1", "ms" if case.name == "npm" else "six", "lang", "HIGH", False, True, "0")]  # every change of the dependency closes an id (G13)
    return picks.run(Git(line.repo.path), "release", "main", Poms(FakeRegistry(NOW)), records, locks=case.locks())


def test_a_real_lock_is_consistent_and_regeneration_keeps_its_entries(git_repo, tmp_path, case):
    line, lock = project(git_repo, tmp_path, case)
    root = line.repo.path
    assert case.locks().check(root, case.lock) is None
    before = parse(case.lock, lock).keys
    assert case.locks().regenerate(root, case.lock) is None
    assert parse(case.lock, (root / case.lock).read_text("utf-8")).keys == before
    assert not (root / "node_modules").exists() and not (root / ".venv").exists()


def test_a_conflicting_lock_keeps_the_base_side_and_is_regenerated_to_a_consistent_one(git_repo, tmp_path, case):
    line, lock = project(git_repo, tmp_path, case)
    new = ranges(case)[1]
    line.base("base lock", {case.lock: case.edit(lock, mark="0.1.1")})
    dev = line.dev("bump", {case.manifest_name: case.manifest(new), case.lock: case.edit(lock, mark="0.1.2")})
    stack = run(line, case)
    assert [(p.sha, p.code, p.locks) for p in stack.picks] == [(dev, "picked: full", [case.lock])]
    assert stack.unsolved == {} and case.locks().check(line.repo.path, case.lock) is None
    text = (line.repo.path / case.lock).read_text("utf-8")
    assert "<<<<" not in text and "0.1.2" not in text  # the Dev side of the conflict did not survive


def test_an_unsolvable_lock_only_pick_is_reverted_by_the_solver_check(git_repo, tmp_path, case):
    line, lock = project(git_repo, tmp_path, case)
    bad = line.dev("lock only, version too old", {case.lock: case.edit(lock, version="1.0.0")})
    stack = run(line, case)
    assert [(p.sha, p.code) for p in stack.picks] == [(bad, "revert: solver")]
    assert stack.unsolved == {} and stack.head == stack.base


def test_an_unsolvable_mixed_pick_has_no_lock_only_pick_to_revert_and_demotes(git_repo, tmp_path, case):
    line, lock = project(git_repo, tmp_path, case)
    mixed = line.dev("manifest without its lock", {case.manifest_name: case.manifest(UNSOLVABLE.get(case.name, ranges(case)[1]))})
    stack = run(line, case)
    assert [(p.sha, p.code) for p in stack.picks] == [(mixed, "picked: full")]
    assert list(stack.unsolved) == [case.lock]
