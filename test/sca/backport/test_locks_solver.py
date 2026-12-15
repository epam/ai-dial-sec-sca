import json
from pathlib import Path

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


def test_npm_major_from_engines_then_tool_versions(tmp_path):
    assert npm_major(npm_tree(tmp_path / "a", "^10.2.0")) == 10
    assert npm_major(tree(tmp_path / "b", {"package.json": "{}", ".tool-versions": "nodejs 20.1.0\nnpm 9.8.1\n"})) == 9
    assert npm_major(tree(tmp_path / "c", {"package.json": "{}", ".tool-versions": "nodejs 20.1.0\n"})) is None


def test_npm_regeneration_is_lock_only_with_the_major_of_the_base_tree(tmp_path):
    root = npm_tree(tmp_path)
    runner = Runner({"npm": "10.9.2\n"})
    assert Locks(runner).regenerate(root, "package-lock.json") is None
    assert runner.commands() == ["npm install --package-lock-only --ignore-scripts --no-audit --no-fund"]
    assert runner.calls[-1][1] == root
    other = Runner({"npm": "11.6.2\n"})  # never another major
    assert "npm 10 is required" in Locks(other).regenerate(root, "package-lock.json")
    assert other.commands() == []
    assert "major of the line is unknown" in Locks(Runner({"npm": "10.0.0"})).regenerate(npm_tree(tmp_path / "u", ""), "package-lock.json")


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
