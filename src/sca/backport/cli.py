"""``sca backport <job>``: one subcommand per job of the backport workflow."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

JOBS = {
    "evaluate": "decide whether a line needs a run (need hash, triggers, evaluate.json)",
    "run": "build the backport of a line (backport.json, pr-body.md, stack.bundle)",
    "publish": "verify the result and write the branch and the draft PR",
    "summary": "one row per line for the job summary",
}


def main(argv: Sequence[str] | None = None, prog: str = "sca backport") -> int:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    jobs = parser.add_subparsers(dest="job", metavar="job", required=True)
    for name, what in JOBS.items():
        jobs.add_parser(name, help=what, description=what)
    job = parser.parse_args(argv).job
    print(f"{prog} {job}: not implemented yet", file=sys.stderr)
    return 1
