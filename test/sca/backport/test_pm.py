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
from sca.rules import compare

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
    return picks.run(Git(line.repo.path, protected=()), "release", "main", Poms(FakeRegistry(NOW)), records, locks=case.locks())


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


# ---------------------------------------------------------------- transitive packages: the lock-only update of the real tools

TRANSITIVE = {  # per tool: the transitive package, the version the lock holds, a fix its parents' ranges admit, and a published one they exclude
    "npm": ("picomatch", "2.0.5", "2.3.1", "2.99.0"), "poetry": ("botocore", "1.29.0", "1.29.165", "1.30.0"), "uv": ("botocore", "1.29.0", "1.29.165", "1.30.0")}
# micromatch 4.0.2 needs picomatch ^2.0.5; boto3 1.26.0 needs botocore >=1.29.0,<1.30.0; debug 2.6.9 needs ms exactly 2.0.0 (fix 2.1.3 is published)


def tool_run(case, work, *cmd):
    done = subprocess.run([shutil.which(cmd[0], path=case.env["PATH"]), *cmd[1:]], cwd=work, env=case.env, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr


def transitive_project(case, work, pinned):
    """``(manifest text, lock text, package, locked version, fix)``. ``pinned`` (npm only): ``debug`` 2.6.9, which pins ``ms`` 2.0.0 exactly. Else a lock that
    holds the transitive package at an old version its parent still admits (declared to get it locked, then no longer declared, the lock kept)."""
    pkg, old, ok, excluded = TRANSITIVE[case.name]
    npm_flags = ["--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]
    if case.name == "npm" and pinned:
        (work / "package.json").write_text(json.dumps({"name": "app", "version": "1.0.0", "engines": {"npm": f"{case.major}.x"}, "dependencies": {"debug": "2.6.9"}}), "utf-8")
        tool_run(case, work, "npm", "install", *npm_flags)
        return (work / "package.json").read_text("utf-8"), (work / "package-lock.json").read_text("utf-8"), "ms", "2.0.0", "2.1.3"
    if case.name == "npm":
        (work / "package.json").write_text(json.dumps({"name": "app", "version": "1.0.0", "engines": {"npm": f"{case.major}.x"}, "dependencies": {"micromatch": "4.0.2"}}), "utf-8")
        tool_run(case, work, "npm", "install", f"{pkg}@{old}", *npm_flags, "--save-exact")
        for name in ("package.json", "package-lock.json"):  # no longer declared: the lock keeps it as a transitive entry
            data = json.loads((work / name).read_text("utf-8"))
            del (data["dependencies"] if name == "package.json" else data["packages"][""]["dependencies"])[pkg]
            (work / name).write_text(json.dumps(data, indent=2) + "\n", "utf-8")
        tool_run(case, work, "npm", "install", *npm_flags)
        assert f'"version": "{old}"' in (work / "package-lock.json").read_text("utf-8")
        return (work / "package.json").read_text("utf-8"), (work / "package-lock.json").read_text("utf-8"), pkg, old, ok
    base = PYPROJECT if case.name == "poetry" else UV_PYPROJECT
    (work / "pyproject.toml").write_text(base.replace('six = "{six}"', f'boto3 = "1.26.0"\n{pkg} = "{old}"').replace('"six{six}"', f'"boto3==1.26.0", "{pkg}=={old}"'), "utf-8")
    tool_run(case, work, case.name, "lock")
    only = base.replace('six = "{six}"', 'boto3 = "1.26.0"').replace('"six{six}"', '"boto3==1.26.0"')
    (work / "pyproject.toml").write_text(only, "utf-8")
    tool_run(case, work, case.name, *(["lock", "--no-update"] if case.name == "poetry" and case.major < 2 else ["lock"]))
    assert f'name = "{pkg}"\nversion = "{old}"' in (work / case.lock).read_text("utf-8")
    return only, (work / case.lock).read_text("utf-8"), pkg, old, ok


@pytest.mark.parametrize("fix", ["ok", "excluded"])
def test_a_transitive_package_moves_by_the_real_tool_within_its_parents_ranges_or_is_parent_range(git_repo, tmp_path, case, fix):
    from test_bumps import bump, rec

    work = tmp_path / "work"
    work.mkdir()
    manifest, lock, pkg, old, ok = transitive_project(case, work, pinned=fix == "excluded")
    excluded = ok if case.name == "npm" else TRANSITIVE[case.name][3]  # npm: the pinned project's own published fix
    fixed = ok if fix == "ok" else excluded
    stack, g, out = bump(Line(git_repo, {case.manifest_name: manifest, case.lock: lock}), [rec("CVE-1", pkg, fixed, (old,), upgrades=((old, fixed, None),))], locks=case.locks())
    (made,) = out.bumps
    assert made.transitive and g("status", "--porcelain") == ""
    if fix == "excluded":  # the parents' ranges exclude a published fix: the lock is put back and the parent is named (uv: the text of its resolution error)
        assert (made.new_sha, made.leftover, out.leftovers) == (None, "parent-range", {"CVE-1": "parent-range"}) and g("rev-parse", "HEAD") == stack.head
        expected = {"npm": "debug@2.6.9 requires 2.0.0", "poetry": "boto3@1.26.0 requires >=1.29.0,<1.30.0"}.get(case.name)
        assert out.details["CVE-1"] == expected if expected else out.details["CVE-1"].startswith("unsatisfiable") and pkg in out.details["CVE-1"]
        return
    assert made.new_sha and out.leftovers == {} and (made.old, made.transitive) == (old, True)
    assert g("diff", "--name-only", f"{stack.head}..HEAD") == case.lock and g.show("HEAD", case.manifest_name).replace("\r\n", "\n") == manifest  # the manifest is not written
    versions = [e.version for e in parse(case.lock, g.show("HEAD", case.lock)).entries if e.name == pkg]
    assert versions and all(compare(v, ok) >= 0 and major(v) == major(old) for v in versions) and made.new == min(versions, key=lambda v: tuple(map(int, v.split("."))))
    if case.name == "npm":
        assert pkg not in json.loads(g.show("HEAD", case.lock))["packages"][""].get("dependencies", {})
    if case.name == "uv":
        assert versions == [ok]  # uv takes exactly the target
