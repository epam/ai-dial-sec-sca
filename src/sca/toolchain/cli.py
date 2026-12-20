"""Provision the toolchain of a backport line: ``sca toolchain install --toolchain JSON --dir DIR``."""

from __future__ import annotations

import argparse
import json
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sca.lib.context import UsageError
from sca.lib.outputs import Annotations, execute
from sca.tools import cli as downloads

from . import kinds

KEYS = ("node", "npm", "python", "poetry", "uv", "java", "gradle")


def validate(toolchain: Any) -> dict[str, str]:
    """The toolchain object of evaluate: known kinds, string values of the forms the installers take; anything else is an error here, never an
    approximation. The values come from the policy and the Base tree of the repo."""
    if not isinstance(toolchain, dict) or not all(isinstance(v, str) for v in toolchain.values()):
        raise UsageError("--toolchain must be a JSON object of strings")
    if unknown := sorted(set(toolchain) - set(KEYS)):
        raise UsageError(f"unknown toolchain kinds {', '.join(unknown)}; known: {', '.join(KEYS)}")
    forms = {"node": kinds.NODE_SPEC, "npm": kinds.MAJOR, "poetry": kinds.MAJOR, "java": kinds.MAJOR, "python": kinds.PYTHON_SPEC}
    for kind, value in toolchain.items():
        if (kind in forms and not forms[kind].fullmatch(value)) or (kind in ("uv", "gradle") and value not in ("latest", "true")):
            raise UsageError(f"toolchain {kind}: unsupported value {value!r}")
    return dict(toolchain)


def install(toolchain: dict[str, str], directory: Path, system: str) -> tuple[list[Path], dict[str, str], dict[str, str]]:
    """Install the kinds of ``toolchain``; the directories for ``PATH`` (first wins), the environment variables and the version of each kind.
    Node.js is always installed, ``lts/*`` unless the line names one (as ``setup-node`` of the action); ``gradle`` adds the JDKs of Gradle and makes
    the last of them the default ``JAVA_HOME``, as the action ends up."""
    cache, bin_dir = directory / downloads.DOWNLOADS, directory / downloads.BIN
    cache.mkdir(parents=True, exist_ok=True)
    for stale in (bin_dir, *(directory / sub for sub in ("uv", "python", "poetry", "node", "java"))):  # only what this run places from verified artifacts
        downloads.clear(stale)
    bin_dir.mkdir(parents=True)
    path, env, versions = [bin_dir], {}, {}
    interpreter = None
    if "python" in toolchain or "uv" in toolchain:
        uv_bin = kinds.uv(system, directory / "uv", cache)
        if "uv" in toolchain:
            kinds.link(uv_bin, "uv", bin_dir)
            versions["uv"] = kinds.UV_VERSION
    if "python" in toolchain:
        interpreter = kinds.python(toolchain["python"], uv_bin, directory / "python")
        for name in ("python", "python3"):
            kinds.link(interpreter, name, bin_dir)
        versions["python"] = toolchain["python"]
    if "poetry" in toolchain:
        kinds.link(kinds.poetry(toolchain["poetry"], interpreter, directory / "poetry"), "poetry", bin_dir)
        versions["poetry"] = toolchain["poetry"] + ".*"
    versions["node"] = kinds.node(toolchain.get("node", "lts/*"), system, directory / "node", cache)
    path.append(directory / "node" / "bin")
    if "npm" in toolchain:
        kinds.npm(toolchain["npm"], directory / "node")
        versions["npm"] = toolchain["npm"] + ".*"
    arch = "X64" if system.endswith("amd64") else "ARM64"
    for version in dict.fromkeys([*([toolchain["java"]] if "java" in toolchain else []), *(kinds.GRADLE_JDKS if "gradle" in toolchain else ())]):
        versions[f"java-{version}"] = kinds.java(version, system, directory / "java" / version, cache)
        env[f"JAVA_HOME_{version}_{arch}"] = str(directory / "java" / version)
    default = kinds.GRADLE_JDKS[-1] if "gradle" in toolchain else toolchain.get("java")
    if default:
        env["JAVA_HOME"] = str(directory / "java" / default)
        path.append(directory / "java" / default / "bin")
    return path, env, versions


def env_file(path: list[Path], env: dict[str, str]) -> str:
    """POSIX shell to ``.`` (source): the ``PATH`` with the directories in front and the variables."""
    lines = [f"export PATH={shlex.quote(':'.join(map(str, path)))}:\"$PATH\""]
    lines += [f"export {name}={shlex.quote(value)}" for name, value in sorted(env.items())]
    return "\n".join(lines) + "\n"


def parse_args(argv: Sequence[str] | None, prog: str | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    install_parser = commands.add_parser(
        "install",
        description="Install the toolchain that `sca backport evaluate` decided for a line (the `toolchain` of its matrix entry) on Linux amd64 or arm64: "
        "verified downloads in DIR/downloads, symlinks in DIR/bin, DIR/env.sh to source (PATH, JAVA_HOME*).",
    )
    install_parser.add_argument("--toolchain", required=True, help='JSON object {"node","npm","python","poetry","uv","java","gradle"}, e.g. "{}" for the defaults')
    install_parser.add_argument("--dir", required=True, type=Path, help="the install directory; resolved to an absolute path")
    install_parser.add_argument("--output-dir", default=Path("out"), type=Path)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None, prog: str | None = None) -> int:
    args = parse_args(argv, prog)

    def body(_notes: Annotations) -> tuple[str, dict[str, Any]]:
        try:
            toolchain = validate(json.loads(args.toolchain))
        except ValueError:
            raise UsageError("--toolchain is not JSON") from None
        directory = args.dir.resolve()
        path, env, versions = install(toolchain, directory, downloads.current_platform())
        (directory / "env.sh").write_text(env_file(path, env), encoding="utf-8")
        return "ok", {"dir": str(directory), "env-file": str(directory / "env.sh"), "path": ":".join(map(str, path)), "versions": versions}

    return execute("toolchain-install", args.output_dir, body)
