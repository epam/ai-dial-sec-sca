"""The ``sca`` command: ``sca <command> [arguments]``, each command is a module with a
``main(argv, prog) -> int`` of its own (``sca <command> --help`` shows its arguments).
"""

from __future__ import annotations

import signal
import sys
from collections.abc import Sequence
from importlib import import_module

COMMANDS = {
    "targets": ("sca.targets.resolve_targets", "resolve the scan targets (targets.json)"),
    "db": ("sca.trivy.db", "download the Trivy databases (db-info)"),
    "scan": ("sca.trivy.scan", "scan one target with Trivy (the Trivy parts)"),
    "osv": ("sca.osv.query_osv", "query OSV for the packages Trivy found"),
    "merge": ("sca.merge.merge_results", "merge the scan parts into report.json"),
    "import": ("sca.imports.cli", "convert the report of another scanner (import snyk)"),
    "java": ("sca.java", "choose the JDK that runs the Gradle wrapper of a checkout"),
    "snyk": ("sca.snyk.cli", "the Snyk scan of the central job (plan, run)"),
    "tools": ("sca.tools.cli", "install the tools of the scan (tools install)"),
    "toolchain": ("sca.toolchain.cli", "install the toolchain of a backport line (toolchain install)"),
    "gitlab": ("sca.gitlab_pipeline", "the GitLab launch of the backport (gitlab pipeline)"),
    "backport": ("sca.backport.cli", "security backport to the release lines (evaluate, run, publish, summary)"),
}


def usage() -> str:
    rows = "\n".join(f"  {name:<10}{what}" for name, (_, what) in COMMANDS.items())
    return f"usage: sca <command> [arguments]\n\ncommands:\n{rows}\n"


def terminate(signum: int, _frame: object) -> None:
    """SIGTERM (a cancelled job) ends the command like an exit, so ``finally`` blocks
    (the cleanup of its temporary directories) run."""
    raise SystemExit(128 + signum)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(usage(), end="")
        return 0 if args else 2
    if args[0] not in COMMANDS:
        print(f"sca: unknown command {args[0]!r}\n\n{usage()}", end="", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, terminate)
    return import_module(COMMANDS[args[0]][0]).main(args[1:], prog=f"sca {args[0]}")


if __name__ == "__main__":
    sys.exit(main())
