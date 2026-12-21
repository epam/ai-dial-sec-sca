"""The GitLab launch of the backport: ``gitlab/sca-backport.gitlab-ci.yml`` and the child pipeline of ``sca gitlab pipeline``, checked locally (no GitLab call)."""

from __future__ import annotations

import json
import re
import shlex
import subprocess
from pathlib import Path

import pytest

from sca import gitlab_pipeline as launch

yaml = pytest.importorskip("yaml")

TEMPLATE = Path(__file__).resolve().parents[2] / "gitlab" / "sca-backport.gitlab-ci.yml"
ARGS = ["--evaluate-job", "sca-backport-evaluate", "--repo", "123", "--image", "img@sha256:" + "a" * 64, "--tags", '["AWS","DockerExecutor"]', "--engine", "ai-dial-sec-sca @ git+https://example.test/e@v1", "--engine-ref", "v1",
        "--commit-identity", "Bot <bot@example.test>", "--gitlab-bot", "backport-bot", "--dev-branch", "development", "--scan-ref", "sca-daily", "--scan-job", "sca-scan"]
MATRIX = [{"line": "1.2", "toolchain": {"node": "20", "poetry": "2"}}, {"line": "1.1", "toolchain": {}}]
PROTECTED = '$CI_COMMIT_REF_PROTECTED == "true"'


def template(name: str = "sca-backport") -> tuple[dict, dict, str]:
    """The spec, the jobs (the inputs filled with placeholders, `name` with the given value) and the text."""
    text = TEMPLATE.read_text("utf-8")
    spec, jobs = text.split("\n---\n", 1)
    jobs = jobs.replace("$[[ inputs.name ]]", name)
    return yaml.safe_load(spec)["spec"], yaml.safe_load(re.sub(r"\$\[\[ inputs\.\w+(?: \| \w+)? \]\]", "X", jobs)), text


def child(tmp_path: Path, *extra: str, matrix=MATRIX) -> tuple[dict, str]:
    (tmp_path / "ev").mkdir(exist_ok=True)
    (tmp_path / "ev" / "outputs.json").write_text(json.dumps({"outputs": {"matrix": matrix}}))
    assert launch.main(["pipeline", "--evaluate-dir", str(tmp_path / "ev"), "--output", str(tmp_path / "child.yml"), "--output-dir", str(tmp_path / "o"), *ARGS, *extra]) == 0
    text = (tmp_path / "child.yml").read_text("utf-8")
    return yaml.safe_load(text), text


def test_the_template_body_is_yaml_before_the_inputs_are_filled():
    """GitLab parses the YAML first and fills the inputs into the parsed values: an input inside a flow sequence breaks it."""
    assert yaml.safe_load(TEMPLATE.read_text("utf-8").split("\n---\n", 1)[1])


def test_the_template_has_the_inputs_it_uses_and_the_two_parent_jobs():
    spec, jobs, text = template()
    assert set(re.findall(r"inputs\.(\w+)", text)) <= set(spec["inputs"])
    assert set(jobs) == {"sca-backport-evaluate", "sca-backport"}
    assert "default" not in spec["inputs"]["commit_identity"] and "default" not in spec["inputs"]["gitlab_bot"]
    assert re.search(r"@sha256:[0-9a-f]{64}", spec["inputs"]["image"]["default"]) and "--hash" in text


def test_the_parent_runs_for_its_schedule_or_a_manual_line_on_a_protected_ref_only():
    _, jobs, text = template()
    for job in jobs.values():
        schedule, manual = job["rules"]
        assert schedule["if"] == f'$CI_PIPELINE_SOURCE == "schedule" && $CI_PIPELINE_SCHEDULE_DESCRIPTION == "X" && {PROTECTED}'
        assert manual["if"] == f"$CI_PIPELINE_SOURCE =~ /^(web|api)$/ && $SCA_BACKPORT_LINE && {PROTECTED}"
    assert 'CI_PIPELINE_SCHEDULE_DESCRIPTION == "$[[ inputs.schedule ]]"' in text and template()[0]["inputs"]["schedule"]["default"] == "sca-backport"


def test_the_scan_template_stays_off_the_backport_runs_and_is_otherwise_unchanged():
    scan = yaml.safe_load((TEMPLATE.parent / "sca.gitlab-ci.yml").read_text("utf-8").split("\n---\n", 1)[1])["sca-scan"]["rules"]
    assert scan[0] == {"if": '$CI_PIPELINE_SCHEDULE_DESCRIPTION == "sca-backport" || $SCA_BACKPORT_LINE', "when": "never"}
    assert scan[1:] == [{"if": "$CI_PIPELINE_SOURCE =~ /^(schedule|web|api)$/"}, {"if": '$CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'},
                        {"if": '$CI_PIPELINE_SOURCE == "merge_request_event"', "when": "manual"}]


def test_inputs_go_into_the_scripts_shell_escaped_and_the_child_tags_are_a_string_input():
    spec, _, text = template()
    for name in ("commit_identity", "gitlab_bot", "dev_branch", "scan_ref", "scan_job", "engine", "engine_ref", "image", "child_tags"):
        assert f"inputs.{name} | posix_escape" in text and f"'$[[ inputs.{name} ]]'" not in text
    assert spec["inputs"]["child_tags"]["type"] == "string" and "inputs.runner_tags ]]'" not in text and "--tags $[[ inputs.child_tags | posix_escape ]]" in text


def test_the_trigger_job_holds_the_lock_and_runs_the_child_pipeline_from_the_artifact():
    _, jobs, _ = template()
    trigger = jobs["sca-backport"]
    assert trigger["resource_group"] == "sca-backport-X" and trigger["needs"] == ["sca-backport-evaluate"]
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
    assert jobs["summary"]["needs"][0] == {"pipeline": "$PARENT_PIPELINE_ID", "job": "sca-backport-evaluate"}
    assert {n["job"] for n in jobs["summary"]["needs"][1:]} == {"backport-1.2", "publish-1.2", "backport-1.1", "publish-1.1"}
    assert jobs["summary"]["rules"][0]["when"] == "always" and jobs["summary"]["artifacts"]["expose_as"]
    assert jobs["summary"]["artifacts"]["paths"] == ["summary-out/"] and jobs["summary"]["artifacts"]["expire_in"] == "14 days"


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


@pytest.mark.parametrize("text", ['["AWS","Docker Executor"]', '["AWS", "Docker Executor"]', "AWS,Docker Executor", "AWS, Docker Executor"])
def test_runner_tags_are_a_json_or_comma_list_and_a_space_inside_a_tag_stays(text):
    assert launch.parse_tags(text) == ["AWS", "Docker Executor"]


@pytest.mark.parametrize("text", ["", "[", '["a", 1]', "a;b", "[]"])
def test_unusable_runner_tags_are_a_usage_error(text):
    with pytest.raises(launch.UsageError):
        launch.parse_tags(text)


def run_go_step(tmp_path, go_document: str | None) -> subprocess.CompletedProcess:
    """The first steps of publish-1.2 in a shell, in a directory with (or without) the outputs.json of the backport job."""
    jobs, _ = child(tmp_path)
    out = tmp_path / "work" / "backport-out" / "1.2"
    out.mkdir(parents=True, exist_ok=True)
    (out / "outputs.json").unlink(missing_ok=True)
    if go_document is not None:
        (out / "outputs.json").write_text(go_document)
    steps = jobs["publish-1.2"]["script"]
    assert steps[0] == "set -eu" and steps[1].startswith("go=$(") and steps[2].startswith('[ "$go" = true ]')
    return subprocess.run(["sh", "-c", "\n".join([*steps[:3], "echo continued"])], cwd=tmp_path / "work", capture_output=True, text=True, check=False)


def test_publish_stops_with_success_when_the_line_has_no_writes(tmp_path):
    done = run_go_step(tmp_path, json.dumps({"outputs": {"go": "false"}}))
    assert done.returncode == 0 and "no writes planned" in done.stdout and "continued" not in done.stdout


def test_publish_goes_on_when_the_line_has_writes(tmp_path):
    done = run_go_step(tmp_path, json.dumps({"outputs": {"go": "true"}}))
    assert done.returncode == 0 and done.stdout.strip() == "continued"


@pytest.mark.parametrize("document", [None, "not json", "{}"])
def test_publish_fails_when_the_result_of_the_backport_is_missing_or_bad(tmp_path, document):
    done = run_go_step(tmp_path, document)
    assert done.returncode != 0 and "continued" not in done.stdout


def test_values_are_quoted_scalars_that_cannot_break_the_yaml(tmp_path):
    args = list(ARGS)
    args[args.index("--gitlab-bot") + 1] = "bot\n  evil: true"
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "outputs.json").write_text(json.dumps({"outputs": {"matrix": MATRIX}}))
    assert launch.main(["pipeline", "--evaluate-dir", str(tmp_path / "ev"), "--output", str(tmp_path / "c.yml"), "--output-dir", str(tmp_path / "o"), *args]) == 0
    jobs = yaml.safe_load((tmp_path / "c.yml").read_text("utf-8"))
    assert "evil" not in jobs["publish-1.2"] and "evil" not in jobs


def test_central_launch_inputs_repo_and_policy_in_the_template():
    spec, _, text = template()
    repo = spec["inputs"]["repo"]
    assert repo["default"] == "$CI_PROJECT_ID" and spec["inputs"]["policy"]["default"] == ""
    assert "resource_group: sca-backport-$[[ inputs.repo ]]" in text and "inputs.policy | posix_escape" in text and "inputs.repo | posix_escape" not in text
    assert '--repo "$[[ inputs.repo ]]" $policy' in text and '--repo "$[[ inputs.repo ]]" --policy-file /tmp/policy.toml' in text


@pytest.mark.parametrize("value, ok", [("$CI_PROJECT_ID", True), ("123", True), ("group/sub/name", True), ("a.b-c_d/e", True), ("a;b", False), ("a b", False),
                                       ('a"b', False), ("a'b", False), ("$(x)", False), ("$CI_PROJECT_ID;x", False), ("a/", False), ("", False), ("a`x`", False)])
def test_the_repo_input_admits_an_id_a_path_or_the_default_only(value, ok):
    assert bool(re.fullmatch(template()[0]["inputs"]["repo"]["regex"], value)) is ok


def test_the_child_targets_its_repo_as_a_quoted_literal_and_has_no_policy_by_default(tmp_path):
    jobs, text = child(tmp_path)
    assert "policy" not in text and "$CI_PROJECT_ID" not in text
    assert "--repo 123 " in jobs["backport-1.2"]["script"][-1] and "--repo 123 " in jobs["publish-1.2"]["script"][-1]


POLICY = 'enabled = true\nnote = "it\'s \\"q\\" $HOME `x`"\n'


def test_a_path_repo_and_a_policy_are_shell_literals_in_both_child_jobs(tmp_path):
    (tmp_path / "p.toml").write_text(POLICY, encoding="utf-8")
    jobs, _ = child(tmp_path, "--repo", "group/sub/name", "--policy-file", str(tmp_path / "p.toml"))
    for name in ("backport-1.2", "publish-1.2"):
        script = jobs[name]["script"]
        write, run = script[-2], script[-1]
        assert "--repo group/sub/name " in run and "--policy /tmp/policy.toml" in run and "$CI_PROJECT_ID" not in run
        assert shlex.split(write) == ["printf", "%s", POLICY, ">", "/tmp/policy.toml"]


def test_an_empty_policy_file_changes_nothing(tmp_path):
    (tmp_path / "e.toml").write_text("")
    assert child(tmp_path, "--policy-file", str(tmp_path / "e.toml"))[0] == child(tmp_path)[0]


@pytest.mark.parametrize("name", ["sca-backport", "sca-backport-b", "a1"])
def test_the_name_input_names_every_parent_job_and_every_reference(name):
    spec, jobs, text = template(name)
    assert set(jobs) == {f"{name}-evaluate", name}
    assert jobs[name]["needs"] == [f"{name}-evaluate"]
    assert jobs[name]["trigger"]["include"][0]["job"] == f"{name}-evaluate"
    assert not re.findall(r"(?m)^\s*(?:job:|needs:).*sca-backport-evaluate", text.replace("$[[ inputs.name ]]", name)) or name == "sca-backport"
    assert spec["inputs"]["name"]["default"] == "sca-backport"
    assert f'--evaluate-job "{name}-evaluate"' in " ".join(jobs[f"{name}-evaluate"]["script"]).replace('"X-evaluate"', f'"{name}-evaluate"')


def test_every_child_job_takes_the_artifacts_of_the_named_parent_evaluate_job(tmp_path):
    doc, _ = child(tmp_path, "--evaluate-job", "bp-a-evaluate")
    needs = [n for job in doc.values() if isinstance(job, dict) for n in job.get("needs", []) if isinstance(n, dict) and "pipeline" in n]
    assert needs and all(n["job"] == "bp-a-evaluate" for n in needs)


def test_every_job_name_and_reference_in_the_template_comes_from_the_name_input():
    _, _, text = template()
    body = text.split("\n---\n", 1)[1]
    assert not re.search(r"(?m)^sca-backport(-evaluate)?:|needs: \[sca-backport|job: sca-backport", body)


@pytest.mark.parametrize("name,ok", [("sca-backport", True), ("a", True), ("0x-1", True), ("", False), ("-a", False), ("A", False), ("a_b", False), ("a b", False), ("a.b", False)])
def test_the_name_regex_accepts_job_names_only(name, ok):
    regex = template()[0]["inputs"]["name"]["regex"]
    assert bool(re.fullmatch(regex, name)) is ok
