"""No ``git push`` anywhere but in the one place that is the write path of a push adapter (the ``write_branch`` of the GitLab writer); GitHub writes through its API. A grep
over ``src/**/*.py`` and the ``action.yml`` files for a git write command in a git command position, and a run of ``publish`` whose scratch clone has no usable remote."""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
from pathlib import Path

import pytest
from sim import APP, READ, REPO, Sim, allowed
from worlds import forge_of, writer_of

from sca.backport import cli
from sca.backport.publish import PublishGit

ROOT = Path(__file__).resolve().parents[3]
WRITES = ("push", "send-pack", "receive-pack", "remote-ext")
# A git write command: ``git ... push`` on one line, or the command as a quoted argument of a ``git`` call list (``["git", "push"]``, ``g.raw("push")``).
POSITION = re.compile(rf"""\bgit\b[^\n]*?[\s"'](?:{"|".join(WRITES)})\b|[\[(,]\s*["'](?:{"|".join(WRITES)})["']""")
# word -> (file, function): a git write word that may appear in a git command position, and where (the price of adding one is a line here)
ALLOWED: dict[str, tuple[str, str]] = {"push": ("src/sca/backport/forge/gitlab.py", "write_branch")}


def span(file: Path, function: str) -> range:
    """The lines of the function ``function`` of the Python file (any depth), empty when there is none."""
    for node in ast.walk(ast.parse(file.read_text("utf-8"))):
        if isinstance(node, ast.FunctionDef) and node.name == function:
            return range(node.lineno, node.end_lineno + 1)
    return range(0)


def push_allowed(root: Path, file: Path, number: int, found: str) -> bool:
    return any(word in found and file.relative_to(root).as_posix() == path and number in span(file, function) for word, (path, function) in ALLOWED.items())


def hits(root: Path) -> list[str]:
    files = [*root.joinpath("src").rglob("*.py"), *root.joinpath("actions").rglob("action.yml"), *root.joinpath("gitlab").rglob("*.yml")]
    return [f"{f.relative_to(root)}:{n}: {line.strip()[:100]}" for f in files for n, line in enumerate(f.read_text("utf-8").splitlines(), 1)
            if (m := POSITION.search(line)) and not push_allowed(root, f, n, m.group(0))]


def test_no_git_write_command_in_src_or_the_action_files():
    assert hits(ROOT) == []


@pytest.mark.parametrize("line", ['git push origin x', 'run: git -C d push --force', 'g.raw("push", "origin")', 'subprocess.run(["git", "push"])', 'g.raw("send-pack", url)',
                                  "git -c a=b receive-pack"])
def test_the_grep_sees_a_write_in_a_git_command_position(line, tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "x.py").write_text(line + "\n")
    assert len(hits(tmp_path)) == 1


def test_a_push_is_allowed_in_the_write_branch_of_the_gitlab_writer_and_nowhere_else(tmp_path):
    path, function = ALLOWED["push"]
    file = tmp_path / path
    file.parent.mkdir(parents=True)
    file.write_text(f"def {function}(self):\n    return run(repo, \"push\", url)\n\n\ndef other():\n    return run(repo, \"push\", url)\n")
    assert [h.split(":")[1] for h in hits(tmp_path)] == ["6"]  # the call in ``other`` is a hit, the one in ``write_branch`` is not
    (tmp_path / "src" / "sca" / "backport" / "forge" / "github.py").write_text(f"def {function}(self):\n    return run(repo, \"push\", url)\n")
    assert len(hits(tmp_path)) == 2  # the same function of another file is a hit too
    file.write_text(f"def {function}(self):\n    return run(repo, \"send-pack\", url)\n")
    assert len(hits(tmp_path)) == 2  # only the push word is allowed


@pytest.mark.parametrize("line", ['"""push the button"""', "# the push of a lever", 'name = "pushover"', "git fetch origin main", 'x = ["pull", "fetch"]'])
def test_the_grep_leaves_prose_and_reads_alone(line, tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "x.py").write_text(line + "\n")
    assert hits(tmp_path) == []


def test_publish_with_a_scratch_clone_that_cannot_write_to_its_remote_succeeds(tmp_path):
    (tmp_path / "a").mkdir()
    w = Sim(tmp_path / "a")
    w.dev("4.17.21")
    w.run()
    before = w.origin.git("for-each-ref", "--format=%(refname) %(objectname)")
    gone = tmp_path / "no" / "remote"  # a path that fails on any access: a push (or a fetch) would fail

    def clone(dest):
        g = PublishGit.clone(str(w.origin.path), dest, protected=())
        for key in ("url", "pushurl"):
            g.raw("config", f"remote.origin.{key}", str(gone))
        return g

    calls = len(w.fake.calls)
    out = tmp_path / "publish"
    args = argparse.Namespace(forge="github", artifact_dir=w.root, repo=REPO, app_slug="app", app_user_id=42, dev_branch="development", dry_run=False, policy=None, output_dir=out,
                              line="1.2", min_release_age_days=3)
    read = forge_of(w.fake, READ, sleep=lambda s: None)
    assert cli.publish_job(args, read, writer_of(read, w.fake, APP, lambda s: None), clone, sleep=lambda s: None, registry=w.registry, now=w.now) == 0
    allowed(w.fake, calls)
    assert w.fake.refs["heads/sca-backport/deps/release-1.2"] and len(w.fake.prs) == 1 and not gone.exists()
    assert w.origin.git("for-each-ref", "--format=%(refname) %(objectname)") == before  # the local origin was never written
    assert subprocess.run(["git", "push", str(gone), "HEAD"], cwd=w.origin.path, capture_output=True).returncode != 0  # the path really fails on write
