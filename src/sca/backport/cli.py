"""``sca backport <job>``: one subcommand per job of the backport workflow."""

from __future__ import annotations

import argparse
import base64
import dataclasses
import json
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import evaluate, findings, policy
from .ghapi import GitHub, GitHubError

JOBS = {
    "evaluate": "decide whether a line needs a run (need hash, triggers, evaluate.json)",
    "run": "build the backport of a line (backport.json, pr-body.md, stack.bundle)",
    "publish": "verify the result and write the branch and the draft PR",
    "summary": "one row per line for the job summary",
}


def add_evaluate_arguments(parser: argparse.ArgumentParser) -> None:
    """The inputs of RK1 that decide the evaluation; the token comes from ``GH_TOKEN`` or ``GITHUB_TOKEN``."""
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"), help="owner/name (default $GITHUB_REPOSITORY)")
    parser.add_argument("--lines", help="comma list of X.Y: narrows the window, never extends it")
    parser.add_argument("--force", action="store_true", help="on-demand: act at once")
    parser.add_argument("--dev-branch", default="development")
    parser.add_argument("--scan-workflow", default="sca-scan.yml")
    parser.add_argument("--scan-artifact", default="sca-report")
    parser.add_argument("--scan-max-age-hours", type=float, default=48)
    parser.add_argument("--ci-stale-hours", type=float, default=24)
    parser.add_argument("--app-slug", help="slug of the App: its commits are the fixer's own (login <slug>[bot])")
    parser.add_argument("--policy", type=Path, help=f"a local policy file instead of {policy.PATH} at Dev")
    parser.add_argument("--output", type=Path, default=Path("evaluate.json"))


def run_evaluate(args: argparse.Namespace, gh: GitHub | None = None, now: datetime | None = None) -> int:
    try:
        return evaluate_command(args, gh, now)
    except GitHubError as error:
        print(f"failed: {error}", file=sys.stderr)
        return 1


def evaluate_command(args: argparse.Namespace, gh: GitHub | None, now: datetime | None) -> int:
    """Read-only: writes ``evaluate.json`` (one entry per line with its code), prints ``line code``."""
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if gh is None and not token:
        print("failed: no token, set GH_TOKEN or GITHUB_TOKEN", file=sys.stderr)
        return 2
    if not args.repo:
        print("failed: no repo, give --repo or set GITHUB_REPOSITORY", file=sys.stderr)
        return 2
    gh = gh or GitHub(token)
    now = now or datetime.now(UTC)
    try:
        dev = gh.get(f"repos/{args.repo}/git/ref/heads/{args.dev_branch}")["object"]["sha"]
    except GitHubError as error:
        print(f"failed: dev branch {args.dev_branch}: {error}", file=sys.stderr)
        return 1
    try:
        if args.policy:
            text = args.policy.read_text()
        else:
            try:
                answer = gh.get(f"repos/{args.repo}/contents/{policy.PATH}?ref={dev}")
                text = base64.b64decode(answer["content"]).decode()
            except GitHubError as error:
                if error.status != 404:
                    raise
                text = ""  # no policy file: not opted in
        pol = policy.parse(text)
    except policy.PolicyError as error:
        print(f"failed: {error}", file=sys.stderr)
        return 1
    document = {"repo": args.repo, "dev": {"ref": args.dev_branch, "sha": dev}, "enabled": pol.enabled, "lines": []}
    if pol.enabled:
        found = findings.fetch(gh, args.repo, args.scan_workflow, args.scan_artifact, args.dev_branch, timedelta(hours=args.scan_max_age_hours), now)
        document["findings"] = {"state": found.state, "run_id": found.run_id}
        lines = tuple(args.lines.split(",")) if args.lines else None
        results = evaluate.evaluate(evaluate.Run(
            gh, args.repo, pol, found, args.dev_branch, dev, now, timedelta(hours=args.ci_stale_hours), lines, args.force, args.app_slug))
        document["lines"] = [dataclasses.asdict(r) for r in results]
    args.output.write_text(json.dumps(document, indent=2) + "\n")
    if not pol.enabled:
        print("policy missing or not enabled: repo not touched", file=sys.stderr)
    for entry in document["lines"]:
        print(f"{entry['line']}\t{entry['code'] or entry['effect']}")
    return 0


def main(argv: Sequence[str] | None = None, prog: str = "sca backport") -> int:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    jobs = parser.add_subparsers(dest="job", metavar="job", required=True)
    for name, what in JOBS.items():
        job_parser = jobs.add_parser(name, help=what, description=what)
        if name == "evaluate":
            add_evaluate_arguments(job_parser)
    args = parser.parse_args(argv)
    if args.job == "evaluate":
        return run_evaluate(args)
    print(f"{prog} {args.job}: not implemented yet", file=sys.stderr)
    return 1
