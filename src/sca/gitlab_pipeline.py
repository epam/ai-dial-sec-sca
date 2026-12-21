"""``sca gitlab pipeline``: the child pipeline of ``gitlab/sca-backport.gitlab-ci.yml``. It reads the ``matrix`` of ``sca backport evaluate`` and
writes the GitLab CI file with a ``backport`` and a ``publish`` job per line and one ``summary`` job. Every value of the template (engine,
image, tags, identity, the toolchain of the line) is written into the script as a quoted literal: a pipeline variable of a manual run cannot replace it.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sca.lib.context import CommandError, UsageError
from sca.lib.outputs import Annotations, execute

LINE = re.compile(r"\d+\.\d+")
PROJECT_ID = "$CI_PROJECT_ID"
POLICY = "/tmp/policy.toml"
ENVIRONMENT = "sca-backport-publish"  # the protected environment that holds the write token: only the publish job declares it
# a shell executor ignores `image:` and runs repo-controlled steps on the runner host: refuse unless the job runs in a container or a pod
EXECUTOR_CHECK = (
    '[ -f /.dockerenv ] || [ -f /run/.containerenv ] || [ -n "${KUBERNETES_SERVICE_HOST:-}" ] || '
    '{ echo "refused: no container executor (a shell executor ignores image:); use a Docker or Kubernetes runner" >&2; exit 1; }'
)
APT = "apt-get -o Acquire::Retries=3 update -qq && apt-get -o Acquire::Retries=3 install -y -qq --no-install-recommends git ca-certificates > /dev/null"
DATABASES = {"TRIVY_DB_REPOSITORY": "mirror.gcr.io/aquasec/trivy-db:2,public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2",
             "TRIVY_JAVA_DB_REPOSITORY": "mirror.gcr.io/aquasec/trivy-java-db:1,public.ecr.aws/aquasecurity/trivy-java-db:1,ghcr.io/aquasecurity/trivy-java-db:1"}
RUN_CONTEXT = {"SCA_RUN_HOST": "$CI_SERVER_HOST", "SCA_RUN_REPO": "$CI_PROJECT_PATH", "SCA_RUN_ID": "$CI_PIPELINE_ID", "SCA_RUN_URL": "$CI_PIPELINE_URL",
               "SCA_RUN_EVENT": "$CI_PIPELINE_SOURCE", "SCA_RUN_ACTOR": "$GITLAB_USER_LOGIN"}


def parse_tags(text: str) -> list[str]:
    """Runner tags from a JSON list or a comma separated list; a space inside a tag stays."""
    try:
        tags = json.loads(text) if text.lstrip().startswith("[") else [t.strip() for t in text.split(",")]
    except ValueError:
        tags = []
    if not isinstance(tags, list) or not tags or not all(isinstance(t, str) and re.fullmatch(r"[\w.:/ -]+", t) for t in tags):
        raise UsageError(f"--tags: no usable runner tags in {text!r}")
    return tags


def engine_steps(engine: str) -> list[str]:
    """Check the executor, install git and the engine into /tmp/venv (hash checked when the requirement line has ``--hash=``)."""
    return [
        "set -eu",
        EXECUTOR_CHECK,
        APT,
        f"python -m venv /tmp/venv && printf '%s\\n' {shlex.quote(engine)} > /tmp/engine.txt",
        'case "$(cat /tmp/engine.txt)" in *--hash=*) pin=--require-hashes;; *) pin=;; esac; /tmp/venv/bin/pip install -q $pin --no-deps -r /tmp/engine.txt',
        "export PATH=/tmp/venv/bin:$PATH TMPDIR=/tmp/sca-tmp && mkdir -p \"$TMPDIR\"",
    ]


def command(*parts: str) -> str:
    return " ".join(parts)


def pipeline(matrix: list[dict[str, Any]], a: argparse.Namespace) -> dict[str, Any]:
    tags = parse_tags(a.tags)
    repo = '"$CI_PROJECT_ID"' if a.repo == PROJECT_ID else shlex.quote(a.repo)  # the default expands at runtime, a target is a literal
    policy = a.policy_file.read_text(encoding="utf-8") if a.policy_file else ""
    write_policy = [f"printf '%s' {shlex.quote(policy)} > {POLICY}"] if policy else []  # an explicit policy wins over the file of the repo
    use_policy = ["--policy", POLICY] if policy else []
    forge = ["--forge", "gitlab", "--repo", repo, "--gitlab-api", '"$CI_API_V4_URL"', "--commit-identity", shlex.quote(a.commit_identity)]
    narrow = ["--lines", shlex.quote(a.lines), "--force"] if a.lines else []
    base = {"tags": tags, "image": a.image, "rules": [{"if": '$CI_PIPELINE_SOURCE == "parent_pipeline" && $CI_COMMIT_REF_PROTECTED == "true"'}]}
    variables = {"GIT_STRATEGY": "none", "SCA_RUN_ENGINE_REF": a.engine_ref, **RUN_CONTEXT}
    jobs: dict[str, Any] = {"stages": ["backport", "publish", "summary"]}
    needs: list[Any] = [{"pipeline": "$PARENT_PIPELINE_ID", "job": "sca-backport-evaluate"}]  # the artifacts of this form are always downloaded
    for entry in matrix:
        line, toolchain = entry["line"], entry["toolchain"]
        if not LINE.fullmatch(line):
            raise CommandError(f"the line {line!r} of the matrix is not X.Y")
        out = f"backport-out/{line}"
        jobs[f"backport-{line}"] = {
            **base, "stage": "backport", "needs": [], "timeout": "30m", "variables": {**variables, **DATABASES},
            "script": [
                *engine_steps(a.engine),
                "sca tools install --tools trivy,crane --dir /tmp/sca-tools --output-dir /tmp/sca-step && export PATH=/tmp/sca-tools/bin:$PATH",
                command("sca toolchain install --toolchain", shlex.quote(json.dumps(toolchain)), "--dir /tmp/sca-toolchain --output-dir /tmp/sca-toolchain-out && . /tmp/sca-toolchain/env.sh"),
                "sca db --cache-dir /tmp/trivy-cache --output-dir /tmp/sca-db",
                *write_policy,
                command("sca backport run", *forge, *use_policy, "--line", line, *narrow, "--dev-branch", shlex.quote(a.dev_branch), "--gitlab-scan-ref", shlex.quote(a.scan_ref),
                        "--gitlab-scan-job", shlex.quote(a.scan_job), "--min-release-age-days", str(a.min_release_age_days), "--cache-dir /tmp/trivy-cache --output-dir", out),
            ],
            "artifacts": {"when": "always", "expire_in": "14 days", "paths": [out + "/"]},
        }
        jobs[f"publish-{line}"] = {
            **base, "stage": "publish", "needs": [{"job": f"backport-{line}", "artifacts": True}], "environment": {"name": ENVIRONMENT}, "variables": variables,
            "script": [
                "set -eu",
                # parity with the GitHub `go == 'true'`: no writes planned, nothing to publish (a missing or bad outputs.json fails here)
                f"go=$(python -I -c 'import json, sys; print(json.load(open(sys.argv[1]))[\"outputs\"][\"go\"])' {out}/outputs.json)",
                f'[ "$go" = true ] || {{ echo "no writes planned for line {line}"; exit 0; }}',
                *engine_steps(a.engine)[1:],
                *write_policy,
                command("sca backport publish", *forge, *use_policy, "--gitlab-bot", shlex.quote(a.gitlab_bot), "--artifact-dir", out, "--line", line, "--dev-branch", shlex.quote(a.dev_branch),
                        "--min-release-age-days", str(a.min_release_age_days), "--output-dir", f"publish-out/{line}"),
            ],
            "artifacts": {"when": "always", "expire_in": "14 days", "paths": [f"publish-out/{line}/"]},
        }
        needs += [{"job": f"backport-{line}", "artifacts": True}, {"job": f"publish-{line}", "artifacts": True}]
    jobs["summary"] = {
        **base, "stage": "summary", "needs": needs, "variables": variables, "rules": [{**base["rules"][0], "when": "always"}],  # red lines still get their table
        "script": [*engine_steps(a.engine), "sca backport summary evaluate-out backport-out publish-out --output-dir summary-out"],
        "artifacts": {"when": "always", "expire_in": "14 days", "expose_as": "SCA backport summary", "paths": ["summary-out/"]},
    }
    return jobs


def scalar(value: Any) -> str:
    return json.dumps(value)  # a JSON scalar is a YAML scalar, whatever the text holds


def emit(value: Any, indent: int = 0) -> list[str]:
    """Block YAML of dicts, lists and scalars."""
    pad = "  " * indent
    lines: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, (dict, list)) and item:
                lines += [f"{pad}{key}:", *emit(item, indent + 1)]
            else:
                lines.append(f"{pad}{key}: {scalar(item)}")
    else:
        for item in value:
            if isinstance(item, (dict, list)) and item:
                head, *rest = emit(item, indent + 1)
                lines += [f"{pad}- {head.lstrip()}", *rest]
            else:
                lines.append(f"{pad}- {scalar(item)}")
    return lines


def parse_args(argv: Sequence[str] | None, prog: str | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("pipeline", description="Write the child pipeline file from the evaluate outputs.")
    p.add_argument("--evaluate-dir", required=True, type=Path, help="the output dir of `sca backport evaluate` (outputs.json: matrix)")
    p.add_argument("--output", default=Path("child.yml"), type=Path)
    p.add_argument("--output-dir", default=Path("out"), type=Path, help="outputs.json of this command")
    for name in ("image", "tags", "engine", "engine-ref", "commit-identity", "gitlab-bot", "dev-branch", "scan-ref", "scan-job"):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--repo", default=PROJECT_ID, help="the target project id or path (default: the project of the pipeline, expanded at runtime)")
    p.add_argument("--policy-file", type=Path, help="TOML policy text for every job (a central launch); empty or missing file: the policy file of the target repo")
    p.add_argument("--lines", default="", help="comma list of X.Y (SCA_BACKPORT_LINE): the lines are narrowed and the run is forced")
    p.add_argument("--min-release-age-days", type=int, default=3)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None, prog: str | None = None) -> int:
    args = parse_args(argv, prog)

    def body(_notes: Annotations) -> tuple[str, dict[str, Any]]:
        if args.lines and not re.fullmatch(r"\d+\.\d+(,\d+\.\d+)*", args.lines):
            raise UsageError(f"SCA_BACKPORT_LINE must be X.Y or a comma list of them, got {args.lines!r}")
        try:
            matrix = json.loads((args.evaluate_dir / "outputs.json").read_text(encoding="utf-8"))["outputs"]["matrix"]
        except (OSError, ValueError, KeyError) as error:
            raise CommandError(f"no matrix in {args.evaluate_dir / 'outputs.json'}: {error!r}") from error
        args.output.write_text("\n".join(emit(pipeline(matrix, args))) + "\n", encoding="utf-8")
        return "ok", {"lines": [e["line"] for e in matrix], "file": str(args.output)}

    return execute("gitlab-pipeline", args.output_dir, body)
