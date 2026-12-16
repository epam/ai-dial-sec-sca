"""Lint of the two composite actions of the backport (``actions/sca_backport``, ``actions/sca_backport_publish``): the App key and the
token are in the write side only, the read side holds no write credential, the credentials go to the steps that need them, every
third-party action is pinned by sha."""

import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ACTIONS = Path(__file__).resolve().parents[3] / "actions"
READ, WRITE = "sca_backport", "sca_backport_publish"
PINNED = re.compile(r"[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}")


def load(name: str) -> dict:
    return yaml.safe_load((ACTIONS / name / "action.yml").read_text("utf-8"))


def steps(name: str) -> list[dict]:
    return load(name)["runs"]["steps"]


def text(name: str) -> str:
    return (ACTIONS / name / "action.yml").read_text("utf-8")


def where(name: str, key: str) -> set[str]:
    """The ids (or names) of the steps whose ``env`` or ``with`` has a key that starts with ``key``."""
    return {s.get("id") or s["name"] for s in steps(name) for k in {**s.get("env", {}), **s.get("with", {})} if k.startswith(key)}


def test_the_app_key_and_the_token_minting_are_in_the_write_side_only():
    for path in sorted(ACTIONS.glob("*/action.yml")):
        body = path.read_text("utf-8")
        assert ("app-private-key" in body or "create-github-app-token" in body) == (path.parent.name == WRITE), path.parent.name
    assert "SCA_APP_TOKEN" not in text(READ) and "app-client-id" not in text(READ)


def test_the_write_side_installs_nothing_and_checks_nothing_out():
    forbidden = ("actions/checkout", "actions/setup-node", "actions/setup-java", "actions/cache", "sca tools", "pipx", "npm", "toolchain")
    assert not [word for word in forbidden if word in text(WRITE)]
    assert [s["uses"].split("@")[0] for s in steps(WRITE) if "uses" in s] == ["actions/setup-python", "actions/create-github-app-token"]


def test_the_token_is_scoped_to_the_repo_and_two_permissions_and_reaches_the_publish_step_only():
    (mint,) = [s for s in steps(WRITE) if s.get("id") == "mint"]
    assert set(mint["with"]) == {"client-id", "private-key", "permission-contents", "permission-pull-requests"}
    assert mint["with"]["permission-contents"] == mint["with"]["permission-pull-requests"] == "write" and mint["if"] == "inputs.dry-run != 'true'"
    assert where(WRITE, "SCA_APP_TOKEN") == {"publish"} and "mint" not in str(load(WRITE)["outputs"]) and "token" not in str(load(WRITE)["outputs"])


def test_the_credentials_go_to_the_steps_that_need_them():
    assert where(READ, "GPR_") == {"run"} and where(WRITE, "GPR_") == set()
    assert where(READ, "BASE_REGISTRY_") == {"evaluate", "run"} and where(WRITE, "BASE_REGISTRY_") == set()


@pytest.mark.parametrize("name", [READ, WRITE])
def test_every_used_action_is_pinned_by_sha_with_a_version_comment(name):
    uses = [line for line in text(name).splitlines() if re.match(r"\s*(- )?uses:", line)]
    assert uses and all(PINNED.fullmatch(line.split("uses:")[1].split("#")[0].strip()) and re.search(r"# v\d+\.\d+\.\d+$", line) for line in uses), uses
    assert [s["uses"] for s in steps(name) if "uses" in s and not PINNED.fullmatch(s["uses"])] == []


@pytest.mark.parametrize("name", [READ, WRITE])
def test_a_command_step_keeps_the_exit_code_and_renders_the_outputs(name):
    for step in (s for s in steps(name) if "sca backport" in s.get("run", "")):
        assert "rc=0" in step["run"] and "|| rc=$?" in step["run"] and step["run"].rstrip().endswith("exit $rc") and "github_adapter.py\" render" in step["run"], step["id"]
