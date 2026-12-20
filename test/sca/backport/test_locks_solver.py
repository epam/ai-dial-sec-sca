import json
import re
import shutil
from pathlib import Path

import pytest

from sca.backport.locks import solver
from sca.backport.locks.solver import Locks, npm_major

DATA = Path(__file__).parent / "data"


class Runner:
    """A fake tool runner: ``versions`` answers ``--version``; ``effects`` maps the start of a command to a function of its cwd and
    returns the exit code (default 0); every call is recorded."""

    def __init__(self, versions=None, effects=None):
        self.versions, self.effects, self.calls = versions or {}, effects or {}, []

    def __call__(self, cmd, cwd, env):
        self.calls.append((cmd, cwd, env))
        if cmd[1:] == ["--version"]:
            return 0, self.versions.get(cmd[0], "")
        for start, effect in self.effects.items():
            if " ".join(cmd).startswith(start):
                code = effect(cwd) or 0
                return code, "boom" if code else ""
        return 0, ""

    def commands(self):
        return [" ".join(c) for c, _, _ in self.calls if c[1:] != ["--version"]]


def tree(root, files):
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, "utf-8")
    return root


NPM_LOCK = (DATA / "npm-v3.json").read_text("utf-8")


def npm_tree(root, engines=">=10 <11"):
    return tree(root, {"package.json": json.dumps({"name": "x", "engines": {"npm": engines}}), "package-lock.json": NPM_LOCK})


def reader(files):
    return lambda path: files.get(path, "")


def test_npm_major_from_engines_then_tool_versions_directory_first_then_root():
    engines = lambda v: json.dumps({"engines": {"npm": v}})
    assert npm_major(reader({"package.json": engines("^10.2.0")}), "package-lock.json") == (10, "engines.npm")
    assert npm_major(reader({"svc/package.json": engines("9.x"), "package.json": engines("10.x")}), "svc/package-lock.json") == (9, "engines.npm")
    assert npm_major(reader({"svc/package.json": "{}", "package.json": engines("10.x")}), "svc/package-lock.json") == (10, "engines.npm")
    assert npm_major(reader({"package.json": "{}", ".tool-versions": "nodejs 20.1.0\nnpm 9.8.1\n"}), "package-lock.json") == (9, ".tool-versions")
    assert npm_major(reader({"svc/.tool-versions": "npm 8.1.0", ".tool-versions": "npm 9.1.0"}), "svc/package-lock.json") == (8, ".tool-versions")
    assert npm_major(reader({"package.json": "{}", ".tool-versions": "nodejs 20.1.0\n"}), "package-lock.json") == (None, None)


def lock_version(version):
    return json.dumps({"lockfileVersion": version})


def test_npm_major_sources_in_order_each_named_the_lock_version_last():
    pm = lambda v: json.dumps({"packageManager": v})
    assert npm_major(reader({"package.json": pm("npm@9.8.1+sha512.abc")}), "package-lock.json") == (9, "packageManager")
    assert npm_major(reader({"svc/package.json": pm("npm@8.19.4"), "package.json": pm("npm@10.2.0")}), "svc/package-lock.json") == (8, "packageManager")
    assert npm_major(reader({"svc/package.json": "{}", "package.json": pm("npm@10.2.0")}), "svc/package-lock.json") == (10, "packageManager")
    assert npm_major(reader({"package.json": pm("pnpm@9.1.0"), "package-lock.json": lock_version(2)}), "package-lock.json") == (8, "lockfileVersion")  # another tool is no npm source
    everything = {"package.json": json.dumps({"engines": {"npm": "10.x"}, "packageManager": "npm@9.0.0"}), ".tool-versions": "npm 8.1.0", "package-lock.json": lock_version(1)}
    assert npm_major(reader(everything), "package-lock.json") == (10, "engines.npm")
    del everything["package.json"]
    assert npm_major(reader({**everything, "package.json": pm("npm@9.0.0")}), "package-lock.json") == (9, "packageManager")
    assert npm_major(reader(everything), "package-lock.json") == (8, ".tool-versions")
    del everything[".tool-versions"]
    assert npm_major(reader(everything), "package-lock.json") == (6, "lockfileVersion")
    assert npm_major(reader({"package-lock.json": lock_version(2)}), "package-lock.json") == (8, "lockfileVersion")
    assert npm_major(reader({"package-lock.json": lock_version(3)}), "package-lock.json") == (solver.NEWEST, "lockfileVersion")
    assert [npm_major(reader(files), "package-lock.json") for files in ({"package-lock.json": lock_version(4)}, {"package-lock.json": "{"}, {})] == [(None, None)] * 3


def test_lockfile_version_3_takes_the_newest_installed_npm_from_9_never_a_lower_one_and_the_missing_toolchain_is_a_visible_error(tmp_path):
    root = tree(tmp_path, {"package.json": "{}", "package-lock.json": NPM_LOCK})
    assert Locks(Runner({"npm": "11.6.2\n"})).tool("npm", root, "package-lock.json", reader({"package-lock.json": NPM_LOCK})) == 11
    assert Locks(Runner({"npm": "9.9.3\n"})).regenerate(root, "package-lock.json") is None
    other = Runner({"npm": "8.19.4\n"})
    assert "npm 9 or later is required (lockfileVersion 3), found: 8.19.4" in Locks(other).regenerate(root, "package-lock.json") and other.commands() == []
    for text, wanted in ((lock_version(1), 6), (lock_version(2), 8)):  # the mapped major is not installed: said so, no other major is used
        with pytest.raises(solver.ToolError, match=f"npm {wanted} is required \\(lockfileVersion\\), found: 10.9.2"):
            Locks(Runner({"npm": "10.9.2"})).tool("npm", root, "package-lock.json", reader({"package-lock.json": text}))
    assert Locks(Runner({"npm": "8.19.4"})).tool("npm", root, "package-lock.json", reader({"package-lock.json": lock_version(2)})) == 8


def test_npm_regeneration_is_lock_only_with_the_major_of_the_base_tree(tmp_path):
    root = npm_tree(tmp_path)
    runner = Runner({"npm": "10.9.2\n"})
    assert Locks(runner).regenerate(root, "package-lock.json") is None
    assert runner.commands() == ["npm install --package-lock-only --ignore-scripts --no-audit --no-fund"]
    assert runner.calls[-1][1] == root
    other = Runner({"npm": "11.6.2\n"})  # never another major
    assert "npm 10 is required" in Locks(other).regenerate(root, "package-lock.json")
    assert other.commands() == []
    assert Locks(Runner({"npm": "10.0.0"})).regenerate(npm_tree(tmp_path / "u", ""), "package-lock.json") is None  # no engines: the lock version 3 takes the installed npm
    with pytest.raises(solver.ToolError, match="npm major unknown"):
        Locks(Runner({"npm": "10.0.0"})).tool("npm", tmp_path, "package-lock.json", reader({"package-lock.json": lock_version(4)}))


def test_failed_regeneration_returns_the_command(tmp_path):
    runner = Runner({"npm": "10.1.0"}, {"npm install": lambda cwd: 1})
    assert "npm install --package-lock-only" in Locks(runner).regenerate(npm_tree(tmp_path), "package-lock.json")


def test_poetry_major_of_the_lock_header_picks_the_command(tmp_path):
    for name, major, command in (("poetry-1.lock", 1, "poetry lock --no-update"), ("poetry-2.lock", 2, "poetry lock")):
        root = tree(tmp_path / name, {"pyproject.toml": "", "poetry.lock": (DATA / name).read_text("utf-8")})
        runner = Runner({"poetry": f"Poetry (version {major}.4.0)"})
        assert Locks(runner).regenerate(root, "poetry.lock") is None
        assert runner.commands() == [command]
        assert "poetry 1 is required" in Locks(Runner({"poetry": "Poetry (version 2.1.0)"})).regenerate(
            tree(tmp_path / (name + "x"), {"poetry.lock": (DATA / "poetry-1.lock").read_text("utf-8")}), "poetry.lock")


def test_uv_runs_with_the_python_of_the_line_in_the_lock_directory(tmp_path):
    root = tree(tmp_path, {"svc/uv.lock": (DATA / "uv.lock").read_text("utf-8")})
    runner = Runner()
    assert Locks(runner, python="3.12", env={"PATH": "x"}).regenerate(root, "svc/uv.lock") is None
    cmd, cwd, env = runner.calls[0]
    assert (cmd, cwd, env["UV_PYTHON"]) == (["uv", "lock"], root / "svc", "3.12")
    assert Locks(Runner(), env={}).go(["npm", "x"], root)[0] == 0


def test_npm_check_runs_in_a_copy_and_compares_entry_keys_not_bytes(tmp_path):
    root = npm_tree(tmp_path / "wc")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "keep").write_text("x")

    def churn(cwd):  # the regeneration rewrites metadata only: keys unchanged
        assert cwd != root and not (cwd / "node_modules").exists() and not (cwd / ".git").exists()
        data = json.loads((cwd / "package-lock.json").read_text("utf-8"))
        for entry in data["packages"].values():
            entry["dev"] = True
        (cwd / "package-lock.json").write_text(json.dumps(data), "utf-8")

    runner = Runner({"npm": "10.9.2"}, {"npm install": churn})
    before = (root / "package-lock.json").read_bytes()
    assert Locks(runner).check(root, "package-lock.json") is None
    assert runner.commands()[0] == "npm ci --dry-run --ignore-scripts --no-audit --no-fund"
    assert runner.commands()[1].startswith("npm install --package-lock-only")
    assert (root / "package-lock.json").read_bytes() == before and not list(root.glob("*.tmp"))


def test_npm_check_fails_on_changed_keys_and_on_a_failing_ci(tmp_path):
    root = npm_tree(tmp_path)

    def drop(cwd):
        data = json.loads((cwd / "package-lock.json").read_text("utf-8"))
        del data["packages"]["node_modules/evil"]
        (cwd / "package-lock.json").write_text(json.dumps(data), "utf-8")

    assert "the lock changes: 1 entries differ" in Locks(Runner({"npm": "10.1.0"}, {"npm install": drop})).check(root, "package-lock.json")
    failing = Runner({"npm": "10.1.0"}, {"npm ci": lambda cwd: 1})
    assert "npm ci --dry-run" in Locks(failing).check(root, "package-lock.json")
    assert len(failing.commands()) == 1  # the regeneration does not run after a failed ci


def test_uv_check_is_the_lock_check_and_poetry_checks_then_regenerates(tmp_path):
    uv = tree(tmp_path / "uv", {"uv.lock": (DATA / "uv.lock").read_text("utf-8")})
    runner = Runner(effects={"uv lock --check": lambda cwd: 2})
    assert "uv lock --check" in Locks(runner).check(uv, "uv.lock")
    assert runner.commands() == ["uv lock --check"]
    poetry = tree(tmp_path / "po", {"poetry.lock": (DATA / "poetry-2.lock").read_text("utf-8")})
    runner = Runner({"poetry": "Poetry (version 2.1.0)"})
    assert Locks(runner).check(poetry, "poetry.lock") is None
    assert runner.commands() == ["poetry check --lock", "poetry lock"]


def test_the_base_tree_decides_the_npm_major_not_the_working_tree(tmp_path):
    root = npm_tree(tmp_path, ">=11")  # the working tree says 11, Base says 10
    base = reader({"package.json": json.dumps({"engines": {"npm": "10.x"}})})
    assert Locks(Runner({"npm": "10.9.2"})).regenerate(root, "package-lock.json", base) is None


def test_poetry_without_a_header_is_an_unknown_major_not_a_guess(tmp_path):
    text = (DATA / "poetry-2.lock").read_text("utf-8").splitlines()[1:]
    root = tree(tmp_path, {"poetry.lock": "\n".join(text)})
    runner = Runner({"poetry": "Poetry (version 2.1.0)"})
    assert "poetry major unknown" in Locks(runner).regenerate(root, "poetry.lock")
    assert runner.commands() == []


def test_tools_get_an_allowlisted_environment_and_an_empty_home(tmp_path, monkeypatch):
    for name, value in (("GITHUB_TOKEN", "secret"), ("NPM_TOKEN", "s"), ("AWS_SECRET_ACCESS_KEY", "s"), ("GPR_USER", "me"), ("HTTPS_PROXY", "http://p"), ("UV_PYTHON", "3.11")):
        monkeypatch.setenv(name, value)
    root = npm_tree(tmp_path)
    runner = Runner({"npm": "10.9.2"})
    assert Locks(runner, env={"EXTRA": "1"}).regenerate(root, "package-lock.json") is None
    env = runner.calls[-1][2]
    assert not {"GITHUB_TOKEN", "NPM_TOKEN", "AWS_SECRET_ACCESS_KEY"} & env.keys()
    assert (env["GPR_USER"], env["HTTPS_PROXY"], env["EXTRA"]) == ("me", "http://p", "1") and "PATH" in env
    assert env["HOME"] == env["USERPROFILE"] and Path(env["HOME"]) != Path.home() and not Path(env["HOME"]).exists()  # a temp dir, removed after the call


def test_poetry_never_creates_a_virtualenv(tmp_path):
    root = tree(tmp_path, {"poetry.lock": (DATA / "poetry-2.lock").read_text("utf-8")})
    runner = Runner({"poetry": "Poetry (version 2.1.0)"})
    Locks(runner).regenerate(root, "poetry.lock")
    assert [c[2]["POETRY_VIRTUALENVS_CREATE"] for c in runner.calls] == ["false", "false"]


def links(monkeypatch, *paths):
    """Make these paths (relative to the tree, as posix) count as symlinks: symlinks cannot be made everywhere (Windows)."""
    monkeypatch.setattr(solver, "linked", lambda p: Path(p).as_posix().endswith(tuple(paths)))


@pytest.mark.parametrize("link", ["package-lock.json", "package.json", ".npmrc"])
def test_a_symlinked_lock_manifest_or_config_fails_closed(tmp_path, monkeypatch, link):
    root = npm_tree(tmp_path)
    (root / ".npmrc").write_text("x=1")
    runner = Runner({"npm": "10.9.2"})
    links(monkeypatch, "/" + link)
    assert f"{link} is a symlink" in Locks(runner).regenerate(root, "package-lock.json")
    assert f"{link} is a symlink" in Locks(runner).check(root, "package-lock.json")
    assert runner.commands() == []


def test_a_symlinked_parent_directory_fails_closed(tmp_path, monkeypatch):
    links(monkeypatch, "/svc")
    assert "svc is a symlink" in solver.symlink(tmp_path, "svc/sub/package-lock.json")
    monkeypatch.undo()
    assert solver.symlink(tmp_path, "svc/sub/package-lock.json") is None


def test_a_real_symlink_is_detected(tmp_path):
    root = npm_tree(tmp_path / "wc")
    try:
        (root / "link").symlink_to(root / "package.json")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available")
    assert solver.linked(root / "link") and not solver.linked(root / "package.json")


def test_a_symlink_inside_the_copied_set_fails_the_check_and_the_copy_has_only_what_the_tool_needs(tmp_path, monkeypatch):
    root = npm_tree(tmp_path / "wc")
    (root / "src").mkdir()
    (root / "src" / "big.js").write_text("x")
    (root / "libs" / "m").mkdir(parents=True)
    (root / "libs" / "m" / "package.json").write_text("{}")
    seen = []
    runner = Runner({"npm": "10.9.2"}, {"npm ci": lambda cwd: seen.append(sorted(p.relative_to(cwd).as_posix() for p in cwd.rglob("*") if p.is_file())) and 0})
    assert Locks(runner).check(root, "package-lock.json") is None
    assert seen == [["libs/m/package.json", "package-lock.json", "package.json"]]  # no sources, workspace members kept
    links(monkeypatch, "/libs/m")  # a symlinked workspace directory is skipped, not a reason (D4); a symlinked copied file is one
    assert Locks(runner).check(root, "package-lock.json") is None and seen[-1] == ["package-lock.json", "package.json"]
    links(monkeypatch, "/package.json")
    assert "package.json is a symlink" in Locks(runner).check(root, "package-lock.json")


# -- E1: the readme of a pyproject in the solver copy -------------------------------------------------------------------------------------------
class Poetry:
    """A fake Poetry whose ``check --lock`` fails like the real one when a declared readme is missing from the working directory."""

    def __init__(self):
        self.calls = []

    def __call__(self, cmd, cwd, env):
        self.calls.append(" ".join(cmd))
        if cmd[1:] == ["--version"]:
            return 0, "Poetry (version 2.1.0)"
        if cmd[1:3] == ["check", "--lock"] and not (cwd / "README.md").is_file():
            return 1, "Declared README file does not exist: README.md"
        return 0, ""


def poetry_tree(root, readme=True, pyproject='[tool.poetry]\nname = "x"\nreadme = "README.md"\n'):
    return tree(root, {"pyproject.toml": pyproject, "poetry.lock": (DATA / "poetry-2.lock").read_text("utf-8"), **({"README.md": "# x\n"} if readme else {})})


def test_the_solver_copy_holds_the_readme_the_pyproject_declares_so_the_poetry_check_passes(tmp_path):
    assert Locks(Poetry()).check(poetry_tree(tmp_path / "a"), "poetry.lock") is None
    why = Locks(Poetry()).check(poetry_tree(tmp_path / "b", readme=False), "poetry.lock")  # absent at Base: still fails, with the Poetry message
    assert why.startswith("poetry check --lock: ") and "Declared README file does not exist" in why


def test_readmes_are_what_the_pyproject_declares_in_every_form():
    assert solver.readmes('[project]\nreadme = "A.md"\n[tool.poetry]\nreadme = ["B.md", "C.md"]\n') == ["A.md", "B.md", "C.md"]
    assert solver.readmes('[project]\nreadme = {file = "docs/R.rst", content-type = "text/x-rst"}\n') == ["docs/R.rst"]
    assert solver.readmes('[project]\nreadme = {text = "inline", content-type = "text/plain"}\n[tool.poetry]\nreadme = "A.md"\n') == ["A.md"]
    assert solver.readmes("not toml [") == [] and solver.readmes("[project]\nname = 'x'\n") == []


def readme_tree(tmp_path, declared):
    return tree(tmp_path / "r", {"svc/pyproject.toml": f"[project]\nreadme = {declared}\n", "svc/docs/R.md": "r\n", "svc/poetry.lock": "x", "svc/build.sh": "evil\n", "outside.md": "o\n"})


def copied(tmp_path, root):
    copy = tmp_path / "copy"
    copy.mkdir()
    return solver.snapshot(root, "svc/poetry.lock", copy), sorted(p.relative_to(copy).as_posix() for p in copy.rglob("*") if p.is_file())


def test_a_declared_readme_is_copied_with_the_manifest_and_the_lock_and_nothing_else(tmp_path):
    assert copied(tmp_path, readme_tree(tmp_path, '"docs/R.md"')) == (None, ["svc/docs/R.md", "svc/poetry.lock", "svc/pyproject.toml"])  # no build script


@pytest.mark.parametrize("declared", ['"../outside.md"', '"../../etc/passwd"', '"/etc/passwd"', '"missing.md"', '"docs"', '["../outside.md", "docs/R.md"]'])
def test_a_readme_that_is_outside_the_tree_absolute_absent_or_not_a_file_is_not_copied(tmp_path, declared):
    why, files = copied(tmp_path, readme_tree(tmp_path, declared))
    assert why is None and files == (["svc/docs/R.md", "svc/poetry.lock", "svc/pyproject.toml"] if "docs/R.md" in declared else ["svc/poetry.lock", "svc/pyproject.toml"])


def test_a_readme_that_is_a_symlink_or_under_one_is_a_reason_and_the_check_fails_with_it(tmp_path):
    root = readme_tree(tmp_path, '"docs/R.md"')
    try:
        (root / "svc" / "docs" / "R.md").unlink()
        (root / "svc" / "docs" / "R.md").symlink_to(root / "outside.md")
    except OSError:
        pytest.skip("no symlinks here")
    assert copied(tmp_path, root)[0] == "svc/docs/R.md is a symlink"
    (root / "svc" / "docs" / "R.md").unlink()
    (root / "svc" / "docs").rmdir()
    (root / "elsewhere").mkdir()
    (root / "svc" / "docs").symlink_to(root / "elsewhere")
    shutil.rmtree(tmp_path / "copy")
    assert copied(tmp_path, root)[0] == "svc/docs is a symlink"
    pyproject = root / "svc" / "pyproject.toml"
    pyproject.write_text('[tool.poetry]\nname = "x"\nreadme = "docs/R.md"\n', "utf-8")  # the solver check itself fails with that reason
    (root / "svc" / "poetry.lock").write_text((DATA / "poetry-2.lock").read_text("utf-8"), "utf-8")
    assert Locks(Poetry()).check(root, "svc/poetry.lock") == "svc/docs is a symlink"


# -- D4, D5 --------------------------------------------------------------------------------------------------------------------------------------
def test_a_symlinked_directory_is_skipped_not_a_reason_and_a_symlinked_lock_directory_still_is(tmp_path):
    root = tree(tmp_path / "r", {"package.json": "{}", "package-lock.json": NPM_LOCK, "other/keep.txt": "k\n"})
    try:
        (root / ".agents").mkdir()
        (root / ".agents" / "skills").symlink_to(root / "other")
        (root / "lib").symlink_to(root / "other")
    except OSError:
        pytest.skip("no symlinks here")
    copy = tmp_path / "copy"
    copy.mkdir()
    assert solver.snapshot(root, "package-lock.json", copy) is None
    assert sorted(p.name for p in copy.rglob("*") if p.is_file()) == ["package-lock.json", "package.json"]
    (root / "svc").symlink_to(root / "other")
    assert solver.symlink(root, "svc/package-lock.json") == "svc is a symlink"


def test_npm_runs_with_the_update_notifier_off_and_its_error_lines_come_first_within_the_tail():
    runner = Runner({"npm": "10.9.2"})
    Locks(runner).go(["npm", "install"], Path("."))
    Locks(runner).go(["uv", "lock"], Path("."))
    assert runner.calls[0][2]["NPM_CONFIG_UPDATE_NOTIFIER"] == "false" and "NPM_CONFIG_UPDATE_NOTIFIER" not in runner.calls[1][2]
    noise = "npm notice New major version of npm available! 10.9.2 -> 11.6.2\n" * 80
    text = "npm error code ERESOLVE\nnpm error Could not resolve dependency\n" + noise + "npm ERR! last line\n"
    kept = solver.trimmed(text)
    assert kept.startswith("npm error code ERESOLVE\nnpm error Could not resolve dependency\nnpm ERR! last line\n") and len(kept) <= solver.TAIL and "npm notice" in kept
    assert solver.brief(kept).startswith("npm error code") and solver.trimmed("a\n" * 2000) == ("a\n" * 2000)[-solver.TAIL:] and solver.brief("x" * 500) == "x" * 300


# -- D3: the Python of Poetry and uv lockfiles ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("spec, minor", [(">=3.11,<3.12", "3.11"), ("^3.11", "3.11"), ("~3.12", "3.12"), ("~=3.11", "3.11"), ("==3.12.*", "3.12"), (">3.10", "3.11"),
                                         ("!=3.11.*,>=3.11", "3.12"), (">=3.11.5,<3.12", "3.11"), (">=3.9 <3.14", "3.11"), ("^3.12 || ^3.9", "3.11"), (">=3.9", "3.11"), ("3.13.*", "3.13")])
def test_the_lowest_supported_minor_the_constraint_admits(spec, minor):
    assert solver.lowest_python(spec, "requires-python") == minor


@pytest.mark.parametrize("spec", ["<3.11", ">=3.9,<3.10", "^0.1", ">=3.15", "~=2.7"])
def test_a_constraint_no_supported_minor_satisfies_is_a_visible_error_naming_it(spec):
    with pytest.raises(solver.ToolError, match="no supported Python .* satisfies " + re.escape(repr(spec))):
        solver.lowest_python(spec, "requires-python")
    with pytest.raises(solver.ToolError, match="not understood"):
        solver.lowest_python("latest", "requires-python")


def test_the_python_comes_from_python_version_then_requires_python_then_poetry_each_in_the_lock_directory_then_the_root():
    toml = lambda text: {"pyproject.toml": text}
    pv = {".python-version": "3.12.4\n"}
    both = {**pv, **toml('[project]\nrequires-python = ">=3.11,<3.12"\n')}
    assert solver.python_version(reader(both), "poetry.lock") == ("3.12.4", ".python-version")
    assert solver.python_version(reader(toml('[project]\nrequires-python = ">=3.11,<3.12"\n[tool.poetry.dependencies]\npython = "^3.13"\n')), "poetry.lock") == ("3.11", "requires-python")
    assert solver.python_version(reader(toml('[tool.poetry.dependencies]\npython = "^3.13"\n')), "poetry.lock") == ("3.13", "tool.poetry.dependencies.python")
    assert solver.python_version(reader({"svc/.python-version": "3.13", **pv}), "svc/poetry.lock") == ("3.13", ".python-version")
    assert solver.python_version(reader({"svc/pyproject.toml": "[project]\nname = 'x'\n", **pv}), "svc/poetry.lock") == ("3.12.4", ".python-version")
    assert solver.python_version(reader({"svc/pyproject.toml": "[project]\nname = 'x'\n", **toml('[project]\nrequires-python = ">=3.12"\n')}), "svc/poetry.lock") == ("3.12", "requires-python")
    assert solver.python_version(reader({".python-version": "pypy3.10\n", **toml("not toml [")}), "poetry.lock") == (None, None)
    assert [solver.python_source(reader(both), "poetry.lock", policy) for policy in (None, "3.13")] == [".python-version", "policy"]
    assert solver.python_source(reader(toml('[project]\nrequires-python = "<3.11"\n')), "poetry.lock") is None


def test_a_star_python_is_no_constraint_and_the_alternatives_split_on_one_or_two_bars():
    toml = lambda spec: {"pyproject.toml": f'[tool.poetry.dependencies]\npython = "{spec}"\n'}
    assert [solver.python_version(reader(toml(spec)), "poetry.lock") for spec in ("*", "", " ")] == [(None, None)] * 3
    assert solver.python_version(reader(toml("^3.12 | ^3.11")), "poetry.lock") == ("3.11", "tool.poetry.dependencies.python")
    assert solver.python_version(reader(toml("^3.13 || ^3.12")), "poetry.lock") == ("3.12", "tool.poetry.dependencies.python")


RAG = '[tool.poetry.dependencies]\npython = ">=3.11,<3.12"\n'


class Pythons(Poetry):
    """The Poetry fake with a Python on PATH."""

    def __init__(self, python="Python 3.12.3"):
        super().__init__()
        self.python = python

    def __call__(self, cmd, cwd, env):
        if cmd[:2] == ["python", "--version"]:
            self.calls.append(" ".join(cmd))
            return 0, self.python
        return super().__call__(cmd, cwd, env)


def test_poetry_runs_on_the_python_the_constraint_admits_another_minor_is_a_visible_error(tmp_path):
    root = poetry_tree(tmp_path / "a", pyproject='[tool.poetry]\nreadme = "README.md"\n' + RAG)
    why = Locks(Pythons("Python 3.12.3")).check(root, "poetry.lock")
    assert why == "python >=3.11,<3.12 is required (tool.poetry.dependencies.python), found: Python 3.12.3"
    assert Locks(Pythons("Python 3.11.9")).check(root, "poetry.lock") is None
    caret = poetry_tree(tmp_path / "c", pyproject='[tool.poetry]\nreadme = "README.md"\n[tool.poetry.dependencies]\npython = "^3.11"\n')
    assert Locks(Pythons("Python 3.12.3")).check(caret, "poetry.lock") is None  # any Python the constraint admits, not only the lowest
    pinned = poetry_tree(tmp_path / "d", pyproject='[tool.poetry]\nreadme = "README.md"\n[tool.poetry.dependencies]\npython = "^3.11"\n')
    (pinned / ".python-version").write_text("3.11\n")
    assert "python 3.11 is required (.python-version)" in Locks(Pythons("Python 3.12.3")).check(pinned, "poetry.lock")
    assert Locks(Pythons("Python 3.12.3"), python="3.12").check(root, "poetry.lock") is None  # the policy wins and is not judged
    bad = poetry_tree(tmp_path / "b", pyproject='[project]\nrequires-python = "<3.11"\n')
    assert "no supported Python" in Locks(Pythons()).check(bad, "poetry.lock") and "'<3.11'" in Locks(Pythons()).check(bad, "poetry.lock")


def test_uv_gets_the_derived_python_unless_the_policy_has_one(tmp_path):
    root = tree(tmp_path / "u", {"pyproject.toml": '[project]\nrequires-python = ">=3.12,<3.13"\n', "uv.lock": 'version = 1\nrequires-python = ">=3.12"\n'})
    runner = Runner()
    assert Locks(runner).check(root, "uv.lock") is None
    assert runner.calls[-1][2]["UV_PYTHON"] == "3.12"
    assert Locks(Runner(), python="3.14").check(root, "uv.lock") is None


def test_a_poetry_targeted_update_is_checked_against_the_target_like_npm_and_uv(tmp_path):
    lock = (DATA / "poetry-2.lock").read_text("utf-8")
    versions = {"poetry": "Poetry (version 2.1.0)"}

    def lands(version):  # what ``poetry update aiohttp --lock`` locks
        def write(cwd):
            (cwd / "poetry.lock").write_text(lock.replace('name = "aiohttp"\nversion = "3.14.3"', f'name = "aiohttp"\nversion = "{version}"'), "utf-8")

        return write

    for version, ok in (("3.14.4", True), ("3.15.0", False), ("3.14.3", False)):
        root = tree(tmp_path / version, {"pyproject.toml": "", "poetry.lock": lock})
        runner = Runner(versions, {"poetry update aiohttp --lock": lands(version)})
        why = Locks(runner).update(root, "poetry.lock", "aiohttp", "3.14.4")
        assert runner.commands() == ["poetry update aiohttp --lock"]
        assert (why is None) if ok else (why == f"aiohttp is locked at {version}, not 3.14.4")
