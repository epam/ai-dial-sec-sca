"""``sca backport <job>``: one subcommand per job of the backport workflow."""

from __future__ import annotations

import argparse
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

from sca.lib import dump_json
from sca.lib.outputs import CONTRACT

from . import baseimage, evaluate, gitrepo, image, job, ownscan, policy, publish, render, resolve
from .forge import Forge, ForgeError, Setup, github, gitlab
from .locks.solver import Locks
from .registry import Registry

ADAPTERS = {"github": github, "gitlab": gitlab}  # the hosts: ``--forge`` names one, nothing is detected from the environment

MATRIX = (evaluate.RUN, evaluate.OWN_SCAN, evaluate.REFRESH_BODY, evaluate.CLOSE_PR)  # the effects whose line goes on to ``run``
JOBS = {
    "evaluate": "decide whether the lanes of a line need a run (need hash, triggers, evaluate.json)",
    "run": "build the backport of a line, one directory per lane: deps/, image/ (backport.json, pr-body.md, stack.bundle)",
    "publish": "verify the result and write the branch and the draft PR of each lane (the credentials are those of the forge adapter)",
    "summary": "one row per line for the job summary",
}


def add_forge(parser: argparse.ArgumentParser, publish: bool = False) -> None:
    """``--forge`` and ``--repo``; every adapter registers the arguments of its own (its identity, its credentials) next to them."""
    parser.add_argument("--forge", required=True, choices=sorted(ADAPTERS), help="the host of the repo")
    parser.add_argument("--repo", required=True, help="the repo of the host: owner/name on GitHub, the project id or path on GitLab")
    for adapter in ADAPTERS.values():
        adapter.add_arguments(parser, publish)


def add_inputs(parser: argparse.ArgumentParser) -> None:
    """The inputs of RK1 that decide the evaluation; the credential comes from the environment of the forge adapter."""
    add_forge(parser)
    parser.add_argument("--lines", help="comma list of X.Y: narrows the window, never extends it")
    parser.add_argument("--force", action="store_true", help="on-demand: act at once")
    parser.add_argument("--dev-branch", default="development")
    parser.add_argument("--scan-workflow", default="sca-scan.yml")
    parser.add_argument("--scan-artifact", default="sca-report")
    parser.add_argument("--scan-max-age-hours", type=float, default=48)
    parser.add_argument("--policy", type=Path, help="a local policy file (a central launch) as the base; the policy file of the repo at Dev can only restrict it (enabled = false, dry_run = true)")
    parser.add_argument("--clone-url", help="where to clone from (default: the repo on the host)")


def add_evaluate_arguments(parser: argparse.ArgumentParser) -> None:
    add_inputs(parser)
    parser.add_argument("--output-dir", type=Path, default=Path("evaluate-out"), help="evaluate.json and outputs.json (matrix, codes)")
    parser.add_argument("--output", type=Path, help="the path of evaluate.json instead of <output-dir>/evaluate.json")


def add_run_arguments(parser: argparse.ArgumentParser) -> None:
    add_inputs(parser)
    parser.add_argument("--line", required=True, help="the line X.Y to build")
    parser.add_argument("--output-dir", type=Path, default=Path("backport-out"), help="deps/ and image/ with stack.bundle, backport.json, pr-body.md (RK6), and outputs.json (go, status)")
    parser.add_argument("--dry-run", action="store_true", help="compute everything, write the planned writes into backport.json, write nothing to the forge")
    parser.add_argument("--min-release-age-days", type=int, default=3)
    parser.add_argument("--trivy-version", default=ownscan.PINNED)
    parser.add_argument("--cache-dir", type=Path, help="the Trivy cache with the databases of `sca db`: every Trivy call of the run (own scan, prediction, images) reads this one snapshot")


def add_publish_arguments(parser: argparse.ArgumentParser) -> None:
    """Reads (and the scratch clone) use the read credential, writes only the write credential (the adapter says which in its help)."""
    parser.add_argument("--artifact-dir", type=Path, required=True, help="the output of `sca backport run`: deps/ and image/ with backport.json, pr-body.md, stack.bundle")
    add_forge(parser, publish=True)
    parser.add_argument("--line", required=True, help="the line X.Y the run built; the documents must be of it")
    parser.add_argument("--dev-branch", default="development", help="the dev sha of the document must be on it")
    parser.add_argument("--dry-run", action="store_true", help="verify and list the planned writes in publish.json, write nothing")
    parser.add_argument("--policy", type=Path, help="a local policy file (a central launch) as the base; the policy file of the repo at the dev branch tip can only restrict it (enabled = false, dry_run = true)")
    parser.add_argument("--min-release-age-days", type=int, default=3, help="as given to `sca backport run`: the min-age hold is judged again")
    parser.add_argument("--output-dir", type=Path, default=Path("publish-out"), help="publish.json of each lane (deps/, image/) and outputs.json (status, pr-urls)")


def write_outputs(directory: Path, job_name: str, code: int, message: str | None = None, **outputs: Any) -> None:
    """``outputs.json`` of the command (``sca/schema/outputs.schema.json``), for the adapter of the action; ``message`` is the error text."""
    directory.mkdir(parents=True, exist_ok=True)
    dump_json(directory / "outputs.json", {"contract": CONTRACT, "command": f"backport-{job_name}", "status": "ok" if code == 0 else "error",
                                           "engine": os.environ.get("SCA_RUN_ENGINE_REF") or None, "message": message, "outputs": outputs})


class Stop(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def prepare(args: argparse.Namespace, forge: Forge | None, now: datetime | None, registry: Any = None) -> tuple[policy.Policy, evaluate.Run | None, Forge, Registry]:
    """The policy and, when it is enabled, the inputs of the evaluation (findings, the base images read before the clone)."""
    if forge is None:
        try:
            forge = ADAPTERS[args.forge].reader(args)
        except Setup as error:
            raise Stop(2, str(error)) from error
    now = now or datetime.now(UTC)
    try:
        dev = forge.branch_tip(args.dev_branch)
    except ForgeError as error:
        raise Stop(1, f"dev branch {args.dev_branch}: {error}") from error
    try:
        central, repo = args.policy.read_text() if args.policy else None, forge.read_file(dev, forge.limits().policy_path)  # no repo file: not opted in
        pol = policy.load(central, repo)
        if extra := policy.ignored(central, repo):
            print(f"note: the policy file of the repo can only restrict the central policy, ignored keys: {', '.join(extra)}", file=sys.stderr)
    except (policy.PolicyError, ForgeError) as error:
        raise Stop(1, str(error)) from error
    registry = registry or Registry(base_registry=pol.base_registry, env=os.environ)
    if not pol.enabled:
        return pol, None, forge, registry
    found = forge.scan_findings(timedelta(hours=args.scan_max_age_hours), now)
    lines = tuple(args.lines.split(",")) if args.lines else None
    fetch = gitrepo.partial(*forge.remote(), protected=forge.limits().protected_paths)
    return pol, evaluate.Run(forge, pol, found, args.dev_branch, dev, now, fetch, lines, args.force,
                             base_images=lambda base, images, own: baseimage.fill(forge, base, images, registry, own)), forge, registry


def run_evaluate(args: argparse.Namespace, forge: Forge | None = None, now: datetime | None = None) -> int:
    try:
        code = evaluate_command(args, forge, now)
    except (Stop, ForgeError) as error:
        print(f"failed: {error}", file=sys.stderr)
        code = error.code if isinstance(error, Stop) else 1
        write_outputs(args.output_dir, "evaluate", code, str(error), matrix=[], codes={})
    return code


def evaluate_command(args: argparse.Namespace, forge: Forge | None, now: datetime | None) -> int:
    """Read-only: writes ``evaluate.json`` (one entry per line and lane with its code and, for a lane that goes on, the ``toolchain`` of the line) and the
    outputs ``matrix`` (``{line, toolchain}`` of the lines where a lane goes on) and ``codes`` (line -> lane -> code); prints ``line lane code``."""
    pol, run, forge, _ = prepare(args, forge, now)
    document = {"repo": forge.repo, "dev": {"ref": args.dev_branch, "sha": run.dev_sha if run else ""}, "enabled": pol.enabled, "lines": []}
    if run:
        document["findings"] = {"state": run.findings.state, "run_id": run.findings.run_id}
        document["lines"] = [{**dataclasses.asdict(r), "toolchain": evaluate.toolchain(forge, r.base_sha, pol.lines.get(r.line)) if r.effect in MATRIX else {}}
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


def run_job(args: argparse.Namespace, forge: Forge | None = None, now: datetime | None = None, registry: Any = None, clone: Any = None,
            runner: Any = None, scan_image: Any = None, locks: Locks | None = None, gradle: Any = None) -> int:
    """``sca backport run``: the lanes of one line; the artifact contents go to ``--output-dir``. The hooks are for the tests."""
    try:
        pol, run, forge, registry = prepare(args, forge, now, registry)
    except (Stop, ForgeError) as error:
        print(f"failed: {error}", file=sys.stderr)
        code = error.code if isinstance(error, Stop) else 1
        write_outputs(args.output_dir, "run", code, str(error), go="false", status="failed")
        return code
    if run is None:
        print("policy missing or not enabled: repo not touched", file=sys.stderr)
        write_outputs(args.output_dir, "run", 0, go="false", status="ok")
        return 0
    url, auth = forge.remote()
    entry = pol.lines.get(args.line)
    gpr = {k: v for k, v in os.environ.items() if k.startswith("GPR_")}
    locks = locks or Locks(python=(entry.toolchain.get("python") if entry else None), env=gpr)
    gradle = gradle or resolve.script_generator(gpr)
    docs = job.execute(job.Job(forge, args.line, run, clone or (lambda dest: gitrepo.clone(url, dest, auth, protected=forge.limits().protected_paths)), registry,
                               runner or ownscan.trivy_runner(args.cache_dir, version=args.trivy_version), scan_image or functools.partial(image.trivy_scan, cache_dir=args.cache_dir), args.output_dir, locks,
                               args.min_release_age_days, args.trivy_version, args.dry_run, gradle, auth))
    for doc in docs:
        lane = doc["lanes"].get("deps") or doc["lanes"]["image"]
        print(f"{args.line}\t{doc['lane']}\t{', '.join(doc['triggers']) or next((c for c in doc['codes'] if c.startswith(('skip', 'line', 'pr', 'noop', 'failed'))), 'none')}"
              f"\tpr={doc['pr']['action']} branch={doc['branch']['action']} closed={len(lane.get('closed', ()))} expected={len(lane.get('expected', ()))} leftovers={len(doc['leftovers'])}")
    failed = any("failed" in doc["codes"] for doc in docs)
    write_outputs(args.output_dir, "run", int(failed), "a lane failed" if failed else None, go=str(any(doc["planned_writes"] for doc in docs)).lower(), status="failed" if failed else "ok")
    return int(failed)


def publish_job(args: argparse.Namespace, read: Forge | None = None, write: Any = None, clone: Any = None, sleep: Any = time.sleep,
                registry: Any = None, now: datetime | None = None) -> int:
    """``sca backport publish``: verify the artifact and write the branch and the PR; ``publish.json`` says what was done. The hooks are for
    the tests (two forge sides over one fake, a clone of a local origin)."""
    if read is None:
        try:
            read = ADAPTERS[args.forge].reader(args, publish=True)
        except Setup as error:
            print(f"failed: {error}", file=sys.stderr)
            write_outputs(args.output_dir, "publish", 2, error.short, status="failed", **{"pr-urls": ""})
            return 2
    url, auth = read.remote()
    try:
        read.identity()
    except ForgeError as error:
        print(f"failed: {error}", file=sys.stderr)
        write_outputs(args.output_dir, "publish", 1, str(error), status="failed", **{"pr-urls": ""})
        return 1
    args.output_dir.mkdir(parents=True, exist_ok=True)
    can_write = True
    if write is None:  # no write credential is no failure here: the action mints none for a dry run, and a lane that must write then fails
        write, can_write = ADAPTERS[args.forge].writer(read)
    outs = []
    for lane in policy.LANES:  # deps, then image: a failure of one lane leaves the other published
        (args.output_dir / lane).mkdir(parents=True, exist_ok=True)
        outs.append(publish.run(publish.Publish(read, write, args.artifact_dir / lane, args.output_dir / lane / "publish.json",
                                                args.line, lane, clone=clone or (lambda dest: publish.PublishGit.clone(url, dest, auth, protected=read.limits().protected_paths)), sleep=sleep,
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
