"""The GitLab launch of the backport: ``gitlab/sca-backport.gitlab-ci.yml`` and the child pipeline of ``sca gitlab pipeline``, checked locally (no GitLab call)."""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

import pytest

from sca import gitlab_pipeline as launch

yaml = pytest.importorskip("yaml")

TEMPLATE = Path(__file__).resolve().parents[2] / "gitlab" / "sca-backport.gitlab-ci.yml"
ARGS = ["--image", "img@sha256:" + "a" * 64, "--tags", '["AWS","DockerExecutor"]', "--engine", "ai-dial-sec-sca @ git+https://example.test/e@v1", "--engine-ref", "v1",
        "--commit-identity", "Bot <bot@example.test>", "--gitlab-bot", "backport-bot", "--dev-branch", "development", "--scan-ref", "sca-daily", "--scan-job", "sca-scan"]
MATRIX = [{"line": "1.2", "toolchain": {"node": "20", "poetry": "2"}}, {"line": "1.1", "toolchain": {}}]
PROTECTED = '$CI_COMMIT_REF_PROTECTED == "true"'


def template() -> tuple[dict, dict, str]:
    """The spec, the jobs (the inputs filled with placeholders) and the text."""
    text = TEMPLATE.read_text("utf-8")
    spec, jobs = text.split("\n---\n", 1)
    return yaml.safe_load(spec)["spec"], yaml.safe_load(re.sub(r"\$\[\[ inputs\.\w+ \]\]", "X", jobs)), text


def child(tmp_path: Path, *extra: str, matrix=MATRIX) -> tuple[dict, str]:
    (tmp_path / "ev").mkdir(exist_ok=True)
    (tmp_path / "ev" / "outputs.json").write_text(json.dumps({"outputs": {"matrix": matrix}}))
    assert launch.main(["pipeline", "--evaluate-dir", str(tmp_path / "ev"), "--output", str(tmp_path / "child.yml"), "--output-dir", str(tmp_path / "o"), *ARGS, *extra]) == 0
    text = (tmp_path / "child.yml").read_text("utf-8")
    return yaml.safe_load(text), text


def test_the_template_has_the_inputs_it_uses_and_the_two_parent_jobs():
    spec, jobs, text = template()
    assert set(re.findall(r"inputs\.(\w+)", text)) <= set(spec["inputs"])
    assert set(jobs) == {"sca-backport-evaluate", "sca-backport"}
    assert "default" not in spec["inputs"]["commit_identity"] and "default" not in spec["inputs"]["gitlab_bot"]
    assert re.search(r"@sha256:[0-9a-f]{64}", spec["inputs"]["image"]["default"]) and "--hash" in text


def test_the_parent_runs_for_schedule_web_api_on_a_protected_ref_only():
    _, jobs, _ = template()
    for job in jobs.values():
        (rule,) = job["rules"]
        assert rule["if"] == f"$CI_PIPELINE_SOURCE =~ /^(schedule|web|api)$/ && {PROTECTED}"


def test_the_trigger_job_holds_the_lock_and_runs_the_child_pipeline_from_the_artifact():
    _, jobs, _ = template()
    trigger = jobs["sca-backport"]
    assert trigger["resource_group"] == "sca-backport-$CI_PROJECT_ID" and trigger["needs"] == ["sca-backport-evaluate"]
    assert trigger["trigger"] == {"include": [{"artifact": "child.yml", "job": "sca-backport-evaluate"}], "strategy": "depend"}
    assert "resource_group" not in jobs["sca-backport-evaluate"] and trigger["variables"] == {"PARENT_PIPELINE_ID": "$CI_PIPELINE_ID"}
    assert jobs["sca-backport-evaluate"]["needs"] == [] and "child.yml" in jobs["sca-backport-evaluate"]["artifacts"]["paths"]


def test_no_parent_job_has_an_environment_or_a_token():
    _, jobs, text = template()
    assert not [name for name, job in jobs.items() if "environment" in job]
    assert "WRITE_TOKEN" not in text and "READ_TOKEN" not in text  # the adapter reads them from the environment of the job that has them
    assert jobs["sca-backport-evaluate"]["variables"]["GIT_STRATEGY"] == "none"  # no checkout of the repo into the job


def test_the_child_job_graph(tmp_path):
    jobs, _ = child(tmp_path)
    assert jobs["stages"] == ["backport", "publish", "summary"]
    assert set(jobs) - {"stages"} == {"backport-1.2", "publish-1.2", "backport-1.1", "publish-1.1", "summary"}
    for line in ("1.2", "1.1"):
        assert jobs[f"backport-{line}"]["needs"] == [] and jobs[f"backport-{line}"]["timeout"] == "30m"
        assert jobs[f"publish-{line}"]["needs"] == [{"job": f"backport-{line}", "artifacts": True}]
    assert jobs["summary"]["needs"][0] == {"pipeline": "$PARENT_PIPELINE_ID", "job": "sca-backport-evaluate", "artifacts": True}
    assert {n["job"] for n in jobs["summary"]["needs"][1:]} == {"backport-1.2", "publish-1.2", "backport-1.1", "publish-1.1"}
    assert jobs["summary"]["rules"][0]["when"] == "always" and jobs["summary"]["artifacts"]["expose_as"]
    assert jobs["summary"]["artifacts"]["paths"] == ["summary-out/summary.md"]


def test_only_the_publish_jobs_declare_the_environment_and_all_jobs_need_a_container_and_a_protected_ref(tmp_path):
    jobs, text = child(tmp_path)
    jobs.pop("stages")
    assert {name for name, job in jobs.items() if "environment" in job} == {"publish-1.2", "publish-1.1"}
    assert all(job["environment"] == {"name": "sca-backport-publish"} for name, job in jobs.items() if "environment" in job)
    for job in jobs.values():
        assert job["image"].startswith("img@sha256:") and job["tags"] == ["AWS", "DockerExecutor"] and PROTECTED in job["rules"][0]["if"]
        assert launch.EXECUTOR_CHECK in job["script"] and job["variables"]["GIT_STRATEGY"] == "none"
    assert "WRITE_TOKEN" not in text and "READ_TOKEN" not in text


def test_publish_runs_no_repo_code_and_installs_no_toolchain(tmp_path):
    jobs, _ = child(tmp_path)
    publish, backport = " ".join(jobs["publish-1.2"]["script"]), " ".join(jobs["backport-1.2"]["script"])
    assert "toolchain" not in publish and "tools install" not in publish and "sca db" not in publish and "sca backport publish" in publish and "--gitlab-bot backport-bot" in publish
    assert "sca toolchain install" in backport and "sca backport run" in backport and "--gitlab-bot" not in backport and "publish" not in backport
    assert "--artifact-dir backport-out/1.2" in publish and "--output-dir backport-out/1.2" in backport


def test_the_toolchain_of_the_line_is_one_quoted_argument(tmp_path):
    jobs, _ = child(tmp_path, matrix=[{"line": "1.2", "toolchain": {"node": "20'; id; '"}}])
    (line,) = [s for s in jobs["backport-1.2"]["script"] if s.startswith("sca toolchain install")]
    words = shlex.split(line.split(" && ")[0])
    assert json.loads(words[words.index("--toolchain") + 1]) == {"node": "20'; id; '"} and "id;" not in words


def test_a_line_that_is_not_x_y_is_refused(tmp_path):
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "outputs.json").write_text(json.dumps({"outputs": {"matrix": [{"line": "1.2\nx: y", "toolchain": {}}]}}))
    assert launch.main(["pipeline", "--evaluate-dir", str(tmp_path / "ev"), "--output", str(tmp_path / "c.yml"), "--output-dir", str(tmp_path / "o"), *ARGS]) == 1


def test_no_line_still_gives_a_pipeline_with_the_summary(tmp_path):
    jobs, _ = child(tmp_path, matrix=[])
    assert set(jobs) == {"stages", "summary"}


def test_the_line_variable_narrows_and_forces(tmp_path):
    jobs, _ = child(tmp_path, "--lines", "1.2")
    assert "--lines 1.2 --force" in " ".join(jobs["backport-1.2"]["script"])
    assert "--lines" not in " ".join(child(tmp_path)[0]["backport-1.2"]["script"])
    assert launch.main(["pipeline", "--evaluate-dir", str(tmp_path / "ev"), "--output", str(tmp_path / "c.yml"), "--output-dir", str(tmp_path / "o"), *ARGS, "--lines", "1.2; id"]) == 2


def test_the_shared_steps_are_the_same_text_as_the_template(tmp_path):
    """The template repeats the executor check and the engine install of the child jobs: they must not drift."""
    _, jobs, _ = template()
    parent = jobs["sca-backport-evaluate"]["script"]
    steps = launch.engine_steps("X")
    assert steps[0] in parent and steps[1] in parent and steps[2] in parent and steps[4] in parent and steps[5] in parent


@pytest.mark.parametrize("text", ['["AWS","DockerExecutor"]', '["AWS", "DockerExecutor"]', "AWS,DockerExecutor", "AWS DockerExecutor"])
def test_runner_tags_from_the_string_of_an_array_input(text):
    assert launch.parse_tags(text) == ["AWS", "DockerExecutor"]


def test_values_are_quoted_scalars_that_cannot_break_the_yaml(tmp_path):
    args = list(ARGS)
    args[args.index("--gitlab-bot") + 1] = "bot\n  evil: true"
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "outputs.json").write_text(json.dumps({"outputs": {"matrix": MATRIX}}))
    assert launch.main(["pipeline", "--evaluate-dir", str(tmp_path / "ev"), "--output", str(tmp_path / "c.yml"), "--output-dir", str(tmp_path / "o"), *args]) == 0
    jobs = yaml.safe_load((tmp_path / "c.yml").read_text("utf-8"))
    assert "evil" not in jobs["publish-1.2"] and "evil" not in jobs
