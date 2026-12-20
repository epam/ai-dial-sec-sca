"""``sca backport <job>``: one subcommand per job of the backport workflow."""

from __future__ import annotations

import argparse
import base64
import dataclasses
import functools
import json
import os
import sys
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from sca.lib import dump_json
from sca.lib.outputs import CONTRACT

from . import baseimage, evaluate, findings, gitrepo, image, job, ownscan, policy, publish, render, resolve
from .ghapi import GitHub, GitHubError
from .locks.solver import Locks
from .registry import Registry
from .verify import Identity

MATRIX = (evaluate.RUN, evaluate.OWN_SCAN, evaluate.REFRESH_BODY, evaluate.CLOSE_PR)  # the effects whose line goes on to ``run``
JOBS = {
    "evaluate": "decide whether the lanes of a line need a run (need hash, triggers, evaluate.json)",
    "run": "build the backport of a line, one directory per lane: deps/, image/ (backport.json, pr-body.md, stack.bundle)",
    "publish": "verify the result and write the branch and the draft PR of each lane (reads with GITHUB_TOKEN, writes with SCA_APP_TOKEN, which a dry run does not need)",
    "summary": "one row per line for the job summary",
}


def add_inputs(parser: argparse.ArgumentParser) -> None:
    """The inputs of RK1 that decide the evaluation; the token comes from ``GH_TOKEN`` or ``GITHUB_TOKEN``."""
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"), help="owner/name (default $GITHUB_REPOSITORY)")
    parser.add_argument("--lines", help="comma list of X.Y: narrows the window, never extends it")
    parser.add_argument("--force", action="store_true", help="on-demand: act at once")
    parser.add_argument("--dev-branch", default="development")
    parser.add_argument("--scan-workflow", default="sca-scan.yml")
    parser.add_argument("--scan-artifact", default="sca-report")
    parser.add_argument("--scan-max-age-hours", type=float, default=48)
    parser.add_argument("--app-slug", help="slug of the App: its commits are the fixer's own (login <slug>[bot])")
    parser.add_argument("--policy", type=Path, help=f"a local policy file instead of {policy.PATH} at Dev")
    parser.add_argument("--clone-url", help="where to clone from (default https://github.com/<repo>.git)")


def add_evaluate_arguments(parser: argparse.ArgumentParser) -> None:
    add_inputs(parser)
    parser.add_argument("--output-dir", type=Path, default=Path("evaluate-out"), help="evaluate.json and outputs.json (matrix, codes)")
    parser.add_argument("--output", type=Path, help="the path of evaluate.json instead of <output-dir>/evaluate.json")


def add_run_arguments(parser: argparse.ArgumentParser) -> None:
    add_inputs(parser)
    parser.add_argument("--line", required=True, help="the line X.Y to build")
    parser.add_argument("--output-dir", type=Path, default=Path("backport-out"), help="deps/ and image/ with stack.bundle, backport.json, pr-body.md (RK6), and outputs.json (go, status)")
    parser.add_argument("--dry-run", action="store_true", help="compute everything, write the planned writes into backport.json, write nothing to GitHub")
    parser.add_argument("--min-release-age-days", type=int, default=3)
    parser.add_argument("--trivy-version", default=ownscan.PINNED)
    parser.add_argument("--cache-dir", type=Path, help="the Trivy cache with the databases of `sca db`: every Trivy call of the run (own scan, prediction, images) reads this one snapshot")


def add_publish_arguments(parser: argparse.ArgumentParser) -> None:
    """Reads (and the scratch clone) use ``GITHUB_TOKEN``, writes only ``SCA_APP_TOKEN`` (the App installation token)."""
    parser.add_argument("--artifact-dir", type=Path, required=True, help="the output of `sca backport run`: deps/ and image/ with backport.json, pr-body.md, stack.bundle")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"), help="owner/name (default $GITHUB_REPOSITORY); the document must be of it")
    parser.add_argument("--line", required=True, help="the line X.Y the run built; the documents must be of it")
    parser.add_argument("--app-slug", required=True, help="slug of the App: the published commits are authored by <slug>[bot]")
    parser.add_argument("--app-user-id", type=int, help="user id of <slug>[bot] (the noreply email of the commits); default: read from GitHub with the read token")
    parser.add_argument("--dev-branch", default="development", help="the dev sha of the document must be on it")
    parser.add_argument("--dry-run", action="store_true", help="verify and list the planned writes in publish.json, write nothing")
    parser.add_argument("--policy", type=Path, help=f"a local policy file instead of {policy.PATH} at the dev branch tip")
    parser.add_argument("--min-release-age-days", type=int, default=3, help="as given to `sca backport run`: the min-age hold is judged again")
    parser.add_argument("--output-dir", type=Path, default=Path("publish-out"), help="publish.json of each lane (deps/, image/) and outputs.json (status, pr-urls)")


def write_outputs(directory: Path, job_name: str, code: int, message: str | None = None, **outputs: Any) -> None:
    """``outputs.json`` of the command (``schema/outputs.schema.json``), for the adapter of the action; ``message`` is the error text."""
    directory.mkdir(parents=True, exist_ok=True)
    dump_json(directory / "outputs.json", {"contract": CONTRACT, "command": f"backport-{job_name}", "status": "ok" if code == 0 else "error",
                                           "engine": os.environ.get("SCA_RUN_ENGINE_REF") or None, "message": message, "outputs": outputs})


class Stop(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def prepare(args: argparse.Namespace, gh: GitHub | None, now: datetime | None, registry: Any = None) -> tuple[policy.Policy, evaluate.Run | None, GitHub, Registry]:
    """The policy and, when it is enabled, the inputs of the evaluation (findings, the base images read before the clone)."""
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if gh is None and not token:
        raise Stop(2, "no token, set GH_TOKEN or GITHUB_TOKEN")
    if not args.repo:
        raise Stop(2, "no repo, give --repo or set GITHUB_REPOSITORY")
    gh, now = gh or GitHub(token), now or datetime.now(UTC)
    try:
        dev = gh.get(f"repos/{args.repo}/git/ref/heads/{args.dev_branch}")["object"]["sha"]
    except GitHubError as error:
        raise Stop(1, f"dev branch {args.dev_branch}: {error}") from error
    try:
        if args.policy:
            text = args.policy.read_text()
        else:
            try:
                text = base64.b64decode(gh.get(f"repos/{args.repo}/contents/{policy.PATH}?ref={dev}")["content"]).decode()
            except GitHubError as error:
                if error.status != 404:
                    raise
                text = ""  # no policy file: not opted in
        pol = policy.parse(text)
    except (policy.PolicyError, GitHubError) as error:
        raise Stop(1, str(error)) from error
    registry = registry or Registry(base_registry=pol.base_registry, env=os.environ)
    if not pol.enabled:
        return pol, None, gh, registry
    found = findings.fetch(gh, args.repo, args.scan_workflow, args.scan_artifact, args.dev_branch, timedelta(hours=args.scan_max_age_hours), now)
    lines = tuple(args.lines.split(",")) if args.lines else None
    fetch = gitrepo.partial(args.clone_url or f"https://github.com/{args.repo}.git", token)
    return pol, evaluate.Run(gh, args.repo, pol, found, args.dev_branch, dev, now, fetch, lines, args.force, args.app_slug,
                             base_images=lambda base, images, own: baseimage.fill(gh, args.repo, base, images, registry, own)), gh, registry


def run_evaluate(args: argparse.Namespace, gh: GitHub | None = None, now: datetime | None = None) -> int:
    try:
        code = evaluate_command(args, gh, now)
    except (Stop, GitHubError) as error:
        print(f"failed: {error}", file=sys.stderr)
        code = error.code if isinstance(error, Stop) else 1
        write_outputs(args.output_dir, "evaluate", code, str(error), matrix=[], codes={})
    return code


def evaluate_command(args: argparse.Namespace, gh: GitHub | None, now: datetime | None) -> int:
    """Read-only: writes ``evaluate.json`` (one entry per line and lane with its code and, for a lane that goes on, the ``toolchain`` of the line) and the
    outputs ``matrix`` (``{line, toolchain}`` of the lines where a lane goes on) and ``codes`` (line -> lane -> code); prints ``line lane code``."""
    pol, run, gh, _ = prepare(args, gh, now)
    document = {"repo": args.repo, "dev": {"ref": args.dev_branch, "sha": run.dev_sha if run else ""}, "enabled": pol.enabled, "lines": []}
    if run:
        document["findings"] = {"state": run.findings.state, "run_id": run.findings.run_id}
        document["lines"] = [{**dataclasses.asdict(r), "toolchain": evaluate.toolchain(gh, args.repo, r.base_sha, pol.lines.get(r.line)) if r.effect in MATRIX else {}}
                             for r in evaluate.evaluate(run)]
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output or args.output_dir / "evaluate.json").write_text(json.dumps(document, indent=2) + "\n")
    matrix: dict[str, dict] = {}
    for e in document["lines"]:
        if e["effect"] in MATRIX:
            matrix.setdefault(e["line"], {"line": e["line"], "toolchain": e["toolchain"]})
    codes: dict[str, dict[str, str]] = {}
    for e in document["lines"]:
        codes.setdefault(e["line"], {})[e["lane"]] = e["code"] or e["effect"]
    write_outputs(args.output_dir, "evaluate", 0, matrix=list(matrix.values()), codes=codes)
    if not pol.enabled:
        print("policy missing or not enabled: repo not touched", file=sys.stderr)
    for entry in document["lines"]:
        print(f"{entry['line']}\t{entry['lane']}\t{entry['code'] or entry['effect']}")
    return 0


def run_job(args: argparse.Namespace, gh: GitHub | None = None, now: datetime | None = None, registry: Any = None, clone: Any = None,
            runner: Any = None, scan_image: Any = None, locks: Locks | None = None, gradle: Any = None) -> int:
    """``sca backport run``: the lanes of one line; the artifact contents go to ``--output-dir``. The hooks are for the tests."""
    try:
        pol, run, gh, registry = prepare(args, gh, now, registry)
    except (Stop, GitHubError) as error:
        print(f"failed: {error}", file=sys.stderr)
        code = error.code if isinstance(error, Stop) else 1
        write_outputs(args.output_dir, "run", code, str(error), go="false", status="failed")
        return code
    if run is None:
        print("policy missing or not enabled: repo not touched", file=sys.stderr)
        write_outputs(args.output_dir, "run", 0, go="false", status="ok")
        return 0
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    url = args.clone_url or f"https://github.com/{args.repo}.git"
    entry = pol.lines.get(args.line)
    gpr = {k: v for k, v in os.environ.items() if k.startswith("GPR_")}
    locks = locks or Locks(python=(entry.toolchain.get("python") if entry else None), env=gpr)
    gradle = gradle or resolve.script_generator(gpr)
    docs = job.execute(job.Job(gh, args.repo, args.line, run, clone or (lambda dest: gitrepo.clone(url, dest, token)), registry,
                               runner or ownscan.trivy_runner(args.cache_dir, version=args.trivy_version), scan_image or functools.partial(image.trivy_scan, cache_dir=args.cache_dir), args.output_dir, locks,
                               args.min_release_age_days, args.trivy_version, args.dry_run, gradle, gitrepo.auth(token)))
    for doc in docs:
        lane = doc["lanes"].get("deps") or doc["lanes"]["image"]
        print(f"{args.line}\t{doc['lane']}\t{', '.join(doc['triggers']) or next((c for c in doc['codes'] if c.startswith(('skip', 'line', 'pr', 'noop', 'failed'))), 'none')}"
              f"\tpr={doc['pr']['action']} branch={doc['branch']['action']} closed={len(lane.get('closed', ()))} expected={len(lane.get('expected', ()))} leftovers={len(doc['leftovers'])}")
    failed = any("failed" in doc["codes"] for doc in docs)
    write_outputs(args.output_dir, "run", int(failed), "a lane failed" if failed else None, go=str(any(doc["planned_writes"] for doc in docs)).lower(), status="failed" if failed else "ok")
    return int(failed)


def publish_job(args: argparse.Namespace, read: GitHub | None = None, write: GitHub | None = None, clone: Any = None, sleep: Any = time.sleep,
                registry: Any = None, now: datetime | None = None) -> int:
    """``sca backport publish``: verify the artifact and write the branch and the PR; ``publish.json`` says what was done. The hooks are for
    the tests (two clients over one fake, a clone of a local origin)."""
    token, app = os.environ.get("GITHUB_TOKEN"), os.environ.get("SCA_APP_TOKEN")
    if read is None and not token:  # no SCA_APP_TOKEN is no failure here: the action mints none for a dry run, and a lane that must write then fails
        print("failed: set GITHUB_TOKEN (reads)", file=sys.stderr)
        write_outputs(args.output_dir, "publish", 2, "no GITHUB_TOKEN", status="failed", **{"pr-urls": ""})
        return 2
    if not args.repo:
        print("failed: no repo, give --repo or set GITHUB_REPOSITORY", file=sys.stderr)
        write_outputs(args.output_dir, "publish", 2, "no repo", status="failed", **{"pr-urls": ""})
        return 2
    url = f"https://github.com/{args.repo}.git"
    read = read or GitHub(token)
    try:
        user_id = args.app_user_id or read.get(f"users/{quote(args.app_slug + '[bot]', safe='')}")["id"]
    except GitHubError as error:
        print(f"failed: the user id of {args.app_slug}[bot]: {error}", file=sys.stderr)
        write_outputs(args.output_dir, "publish", 1, f"the user id of {args.app_slug}[bot]: {error}", status="failed", **{"pr-urls": ""})
        return 1
    args.output_dir.mkdir(parents=True, exist_ok=True)
    can_write = bool(app) or write is not None
    write = write or GitHub(app or "")
    outs = []
    for lane in policy.LANES:  # deps, then image: a failure of one lane leaves the other published
        (args.output_dir / lane).mkdir(parents=True, exist_ok=True)
        outs.append(publish.run(publish.Publish(read, write, args.repo, args.artifact_dir / lane, Identity(args.app_slug, user_id), args.output_dir / lane / "publish.json",
                                                args.line, lane, clone=clone or (lambda dest: publish.PublishGit.clone(url, dest, token)), sleep=sleep,
                                                dev_branch=args.dev_branch, dry_run=args.dry_run, can_write=can_write, policy=args.policy, registry=registry or Registry(),
                                                min_age_days=args.min_release_age_days, now=now or datetime.now(UTC))))
    for out in outs:
        print(f"{out['line']}\t{out['lane']}\t{', '.join(out['codes']) or 'none'}\tbranch={out['branch']['action']} pr={out['pr']['action']}"
              f"{' refusal=' + out['refusal']['rule'] if out['refusal'] else ''}{' error=' + out['error'] if out['error'] else ''}")
    code = max(publish.exit_code(out) for out in outs)
    failed, refused = any("failed" in out["codes"] for out in outs), any(out["refusal"] for out in outs)
    status = "failed" if failed else "refused" if refused else "dry-run" if any("dry-run" in out["codes"] for out in outs) else "ok"
    write_outputs(args.output_dir, "publish", code, status=status, **{"pr-urls": ",".join(out["pr"]["url"] for out in outs if out["pr"]["url"])})
    return code


def summary_rows(paths: Sequence[Path]) -> list[dict]:
    """The ``backport.json`` documents under ``paths`` (files or directories); the entries of an ``evaluate.json`` stand in for lines that
    ended in the evaluation and have no ``backport.json``."""
    docs: list[dict] = []
    evaluations: list[dict] = []
    published: dict[tuple[str, str, str], list[str]] = {}  # the codes of a ``publish.json``, shown on the row of its lane
    for path in paths:
        for file in sorted(path.rglob("*.json")) if path.is_dir() else [path]:
            data = json.loads(file.read_text("utf-8"))
            if not isinstance(data, dict):  # annotations.json
                continue
            if data.get("schema") == 4:
                docs.append(data)
            elif data.get("schema") == 2 and "writes" in data:
                published[(data["repo"], data["line"], data["lane"])] = data["codes"]
            elif "lines" in data:
                evaluations.append(data)
    have = {(d["repo"], d["line"], d["lane"]) for d in docs}  # a backport.json wins whatever the order of the files
    for data in evaluations:
        for entry in data["lines"]:
            if (data["repo"], entry["line"], entry["lane"]) not in have:
                have.add((data["repo"], entry["line"], entry["lane"]))
                docs.append(skeleton_of(data, entry))
    for doc in docs:
        if extra := published.get((doc["repo"], doc["line"], doc["lane"])):
            doc["codes"] = [*doc["codes"], *(c for c in extra if c not in doc["codes"])]
    return docs


def skeleton_of(data: dict, entry: dict) -> dict:
    """A ``backport.json``-shaped row for an ``evaluate.json`` entry (a lane)."""
    return {"repo": data["repo"], "line": entry["line"], "lane": entry["lane"], "triggers": entry["triggers"], "stack": [],
            "codes": entry["codes"] or [entry["code"] or entry["effect"]], "lanes": {entry["lane"]: {}}, "leftovers": [], "pr": {"action": "none"}, "branch": {"action": "noop"}}


def run_summary(args: argparse.Namespace) -> int:
    """The table to stdout and ``--output-dir``; red when a line is ``failed`` (the run or the publish)."""
    docs = summary_rows(args.paths)
    text = render.summary(docs)
    print(text, end="")
    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        (args.output_dir / "summary.md").write_text(text, "utf-8")
    return int(any("failed" in d["codes"] for d in docs))


def main(argv: Sequence[str] | None = None, prog: str = "sca backport") -> int:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    jobs = parser.add_subparsers(dest="job", metavar="job", required=True)
    for name, what in JOBS.items():
        job_parser = jobs.add_parser(name, help=what, description=what)
        if name == "evaluate":
            add_evaluate_arguments(job_parser)
        elif name == "run":
            add_run_arguments(job_parser)
        elif name == "publish":
            add_publish_arguments(job_parser)
        elif name == "summary":
            job_parser.add_argument("paths", nargs="+", type=Path, help="backport.json, publish.json or evaluate.json files, or directories of them")
            job_parser.add_argument("--output-dir", type=Path, help="also write summary.md here (for the step summary of the action)")
    args = parser.parse_args(argv)
    if args.job == "evaluate":
        return run_evaluate(args)
    if args.job == "run":
        return run_job(args)
    if args.job == "publish":
        return publish_job(args)
    return run_summary(args)
