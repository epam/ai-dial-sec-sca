"""``sca snyk plan`` and ``sca snyk run``: the Snyk scan of the central job (ai-dial-sec-scan)."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from sca.lib.context import CommandError

from . import plan, scan
from .hosts import Hosts

PLAN = """Which repos and versions to scan, as plan.json. REPOS is snyk-repos.json: {"repos": [{"repo": "owner/name", "host": "github.com",
"ref": "<gitlab branch>", "job": "<gitlab scan job, default sca-scan>", "versions": ["dev", "rel", "rel-1", "rc"]}]}; host defaults to
github.com (any other host is GitLab), versions to all four. Per repo the counted versions of its latest engine report, each at the commit
of its fs target. Tokens: SCA_GITHUB_TOKEN (github.com), SCA_GITLAB_TOKEN (every other host). Exit: 0 plan written (also with failed or
skipped repos), 2 bad request (unreadable list, a missing token, --strict with an id that is not listed), 1 unexpected error."""
RUN = """Scan every planned version of PLAN with the Snyk CLI of TOOLS (sca tools install --tools snyk,node,uv,snyk-to-html), write run.json
(and report.json when a version is ok) per repo under OUT; a repo or version that fails is in its run.json only. Per version: the checkout and
the JDK as the current user, then `snyk test --all-projects --json` in the tree under `env -i` with only PATH, HOME, JAVA_HOME, SNYK_TOKEN,
SNYK_DISABLE_ANALYTICS, GPR_USERNAME and GPR_PASSWORD, then snyk-to-html and `sca import snyk`. With --build-user (run as root) the Snyk step runs
as that user (`runuser -u NAME -- env -i ...`) on a tree owned by it, and after each version its processes are killed and its home, its files in
/tmp and the tree are wiped; without it (local and test use) the Snyk step runs as the current user, and only the tree is removed. Before each repo
the Snyk CLI, node and uv are checked against the sha256 pinned in the engine: a mismatch fails the remaining repos and exits 3. Env: SNYK_TOKEN,
SCA_GITLAB_TOKEN (GitLab archives; a GitHub checkout is anonymous), GPR_USERNAME, GPR_PASSWORD, REFRESH_ID (named in run.json). Exit: 0 after
the plan was read, 2 bad plan or arguments, 3 tool integrity."""


def parse_args(argv: Sequence[str], prog: str | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("plan", description=PLAN)
    p.add_argument("--repos", required=True, type=Path, help="snyk-repos.json")
    p.add_argument("--mode", required=True, choices=("daily", "latest"), help="daily: the latest scheduled engine run; latest: the newest run of any event")
    p.add_argument("--only", help="comma separated repo ids, or all (default); an id not in the list is skipped; empty: nothing to scan")
    p.add_argument("--strict", action="store_true", help="an id of --only that is not in the list is an error")
    p.add_argument("--out", required=True, type=Path, help="plan.json to write")
    r = commands.add_parser("run", description=RUN)
    r.add_argument("--plan", required=True, type=Path)
    r.add_argument("--tools", required=True, type=Path, help="the directory of sca tools install")
    r.add_argument("--out", required=True, type=Path, help="the output directory, out/snyk")
    r.add_argument("--build-user", help="run the Snyk step as this user (needs root)")
    r.add_argument("--version-timeout", type=float, default=20, help="minutes for one version, default 20")
    r.add_argument("--deadline", type=float, default=160, help="minutes for the whole run, default 160: later versions are failed 'time budget'")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None, prog: str | None = None) -> int:
    args = parse_args(list(argv or []), prog)
    try:
        hosts = Hosts(os.environ)
        if args.command == "plan":
            args.out.parent.mkdir(parents=True, exist_ok=True)
            return plan.run(args, hosts)
        return scan.run(args, os.environ, hosts)
    except CommandError as error:
        print(f"error: {error}", file=sys.stderr)
        return error.code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
