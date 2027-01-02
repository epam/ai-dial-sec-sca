"""The tools of the Snyk scan beyond the pin table: Node.js, uv and snyk-to-html (``sca tools install --tools``), and the re-check of
the single-binary tools against the pins of the engine (``verify``, rule H4)."""

from __future__ import annotations

import hashlib
import os
import shutil
from collections.abc import Sequence
from importlib import resources
from pathlib import Path

from sca.lib.context import CommandError
from sca.toolchain import kinds
from sca.tools import cli as downloads
from sca.tools import pins

SNYK_TO_HTML = "3.7.11"
NODE_DIR, MODULES = "node", "snyk-to-html"
CLI = Path(MODULES) / "node_modules" / "snyk-to-html" / "dist" / "index.js"  # relative to the tools dir
NPM = ("npm", "npm-cli.js"), ("npx", "npx-cli.js")  # the scripts of the npm of Node.js, linked in bin


def lock_files() -> dict[str, bytes]:
    """``package.json`` and ``package-lock.json`` of snyk-to-html (integrity hashes), shipped with the engine."""
    base = resources.files("sca.snyk") / "npm"
    return {name: (base / name).read_bytes() for name in ("package.json", "package-lock.json")}


def resolve(name: str, system: str) -> tuple[str, str, str]:
    """``(tag, sha256, url)`` of an extra tool as ``tools.cli.resolve`` gives them; snyk-to-html: the sha256 of its lock file, no url."""
    if name == "node":
        return kinds.NODE_VERSION, kinds.NODE[system][0], kinds.NODE_URL.format(version=kinds.NODE_VERSION, arch=kinds.NODE_ARCH[system])
    if name == "uv":
        arch, sha256 = kinds.UV[system]
        return kinds.UV_VERSION, sha256, kinds.UV_URL.format(version=kinds.UV_VERSION, arch=arch)
    return SNYK_TO_HTML, hashlib.sha256(lock_files()["package-lock.json"]).hexdigest(), "npm"


def install(names: Sequence[str], system: str, directory: Path) -> None:
    """Install the extra tools ``names`` into ``directory``: Node.js in ``node`` (links ``node``, ``npm``, ``npx`` in ``bin``), uv in ``bin``,
    snyk-to-html in ``snyk-to-html`` (``npm ci --ignore-scripts``, the lock file checks every package)."""
    cache, binaries = directory / downloads.DOWNLOADS, directory / downloads.BIN
    if "node" in names:
        downloads.clear(directory / NODE_DIR)
        kinds.node_pinned(system, directory / NODE_DIR, cache)
        kinds.link(directory / NODE_DIR / "bin" / "node", "node", binaries)
        for name, script in NPM:
            kinds.link(directory / NODE_DIR / "lib" / "node_modules" / "npm" / "bin" / script, name, binaries)
    if "uv" in names:
        kinds.uv(system, binaries, cache)
    if "snyk-to-html" in names:
        if not (directory / NODE_DIR / "bin" / "node").is_file():
            raise CommandError("snyk-to-html is installed with the pinned Node.js: name node in --tools")
        project = directory / MODULES
        downloads.clear(project)
        project.mkdir()
        for name, data in lock_files().items():
            (project / name).write_bytes(data)
        kinds.run([str(binaries / "npm"), "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--prefix", str(project)], {"PATH": f"{binaries}:{os.environ['PATH']}"})
        if not (directory / CLI).is_file():
            shutil.rmtree(project)
            raise CommandError("npm ci did not install snyk-to-html")


def sha256_of(path: Path) -> str | None:
    """The sha256 of the file ``path`` (links followed); None when there is none."""
    try:
        with path.open("rb") as f:
            return downloads.sha256_of(f)
    except OSError:
        return None


def verify(directory: Path, system: str) -> list[str]:
    """The single-binary tools in ``directory`` (Snyk CLI, ``node``, ``uv``) whose sha256 is not the one pinned in the engine: the pin table and
    ``toolchain.kinds`` are the root-owned wheel, the tools dir is not trusted (rule H4)."""
    snyk = pins.TOOLS["snyk"]
    pinned = {
        "snyk": (directory / downloads.BIN / "snyk", snyk.sha256[snyk.default][system]),
        "node": (directory / NODE_DIR / "bin" / "node", kinds.NODE[system][1]),
        "uv": (directory / downloads.BIN / "uv", kinds.UV_BINARY[system]),
    }
    return [name for name, (path, sha256) in pinned.items() if sha256_of(path) != sha256]


def writable(directory: Path) -> list[str]:
    """The tools dir, its ``bin`` and its Node.js that group or others can write to: what the build user could swap (rule H4)."""
    return [str(path) for path in (directory, directory / downloads.BIN, directory / NODE_DIR) if path.exists() and path.stat().st_mode & 0o022]
