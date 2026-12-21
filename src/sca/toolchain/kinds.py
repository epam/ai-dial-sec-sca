"""One installer per kind of the line's toolchain. Every download is checked against a sha256: the engine's own pin (uv), or the checksum the
vendor publishes for the version picked at run time (Node.js ``SHASUMS256.txt``, the Adoptium API). Python is a download of uv, which checks
it against the checksums it ships with; npm and Poetry come from their registries through the package manager, which checks the registry's
integrity data (npm) or only TLS (pip, no hashes published for a version range).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import BinaryIO

from sca.lib.context import CommandError, UsageError
from sca.tools import cli as downloads

UV_VERSION = "0.13.17"
UV_URL = "https://github.com/astral-sh/uv/releases/download/{version}/uv-{arch}-unknown-linux-gnu.tar.gz"
UV = {  # platform -> (arch in the url, sha256 of the artifact)
    "linux-amd64": ("x86_64", "aed32e5d7f83da8d91dc5cd266791282eb2c4d0393ae825d26786d1cf72ac55c"),
    "linux-arm64": ("aarch64", "2eefc2d3869caf3d37b709ac7c06b5edf41fedae286a0c0d98f62ee20f8980b4"),
}
UV_BINARY = {  # platform -> sha256 of the uv binary in the artifact (re-checked by sca snyk run)
    "linux-amd64": "0a0d172cc9167018d012b0e13f05046a25b7993c5aaf6bb95de3c8a3bcec60e3",
    "linux-arm64": "72de6d41a8fd3a45f766f9912d1298a208ab43815fc024c7809e617acbc4d779",
}
NODE_VERSION = "v22.23.5"  # the pinned Node.js of the Snyk scan (sca tools install --tools node)
NODE_URL = "https://nodejs.org/dist/{version}/node-{version}-linux-{arch}.tar.xz"
NODE = {  # platform -> (sha256 of the artifact, sha256 of its bin/node); the artifact sums are the SHASUMS256.txt of the release
    "linux-amd64": ("cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8", "2f822d544601dfff107f57d945b649d15c5bf6302595735a6bd9cdc7ee9669bd"),
    "linux-arm64": ("2babb9eb5264860d540849f4b064a6fbdebcdc323657d9d382ce23d313fd5e09", "bb71f797d1b3d156d012c59b152c413cf7d4940156cafcde28f1731201ceaf1c"),
}
NODE_ARCH = {"linux-amd64": "x64", "linux-arm64": "arm64"}
JAVA_ARCH = {"linux-amd64": "x64", "linux-arm64": "aarch64"}
GRADLE_JDKS = ("11", "17", "21", "25")  # as the JDKs of the action: the generator picks the one of the wrapper
NODE_SPEC = re.compile(r"(?:v?(\d+)(?:\.(\d+|x))?(?:\.(\d+|x))?|lts/(\*|[a-z]+)|latest|current|\*)", re.IGNORECASE)
PYTHON_SPEC = re.compile(r"\d+\.\d+(?:\.\d+)?")
MAJOR = re.compile(r"\d+")


def get(url: str) -> bytes:
    """The body of ``url`` (a few attempts, as every download)."""
    with tempfile.TemporaryDirectory() as scratch:
        part = Path(scratch) / "body"
        downloads.fetch(url, part)
        return part.read_bytes()


def run(command: list[str], env: dict[str, str] | None = None) -> None:
    result = subprocess.run(command, env={**os.environ, **(env or {})}, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
    if result.returncode:
        raise CommandError(f"{' '.join(command[:3])} failed ({result.returncode}): {(result.stderr or result.stdout).strip()[-500:]}")


def unpack(artifact: BinaryIO, destination: Path) -> None:
    """The tar.gz ``artifact`` without its first path component (the version directory) in ``destination``, links that leave it refused."""
    destination.mkdir(parents=True, exist_ok=True)
    try:
        with artifact, tarfile.open(fileobj=artifact) as archive:
            members = []
            for member in archive.getmembers():
                parts = member.name.split("/", 1)
                if len(parts) < 2 or not parts[1]:
                    continue
                link = member.linkname.split("/", 1)[1] if member.islnk() and "/" in member.linkname else member.linkname
                members.append(member.replace(name=parts[1], linkname=link, deep=False))
            archive.extractall(destination, members=members, filter="data")
    except tarfile.TarError as error:
        raise CommandError(f"cannot unpack the archive: {error}") from error


def link(target: Path, name: str, directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).unlink(missing_ok=True)
    (directory / name).symlink_to(target)


def node_entry(spec: str, index: list[dict]) -> str:
    """The version of the Node.js ``index`` the spec of ``setup-node`` names: ``lts/*``, ``lts/<codename>``, ``X``, ``X.Y``, ``X.x``, ``X.Y.Z``, ``latest``."""
    if not NODE_SPEC.fullmatch(spec):
        raise UsageError(f"node {spec!r}: expected lts/*, lts/<codename>, X, X.Y, X.Y.Z or latest")
    want = spec.lower()
    for entry in index:  # newest first
        version = entry["version"]
        if want.startswith("lts/"):
            if entry["lts"] and (want == "lts/*" or str(entry["lts"]).lower() == want[4:]):
                return version
        elif want in ("latest", "current", "*"):
            return version
        else:
            have, wanted = version.lstrip("v").split("."), [p for p in want.lstrip("v").split(".") if p != "x"]
            if have[: len(wanted)] == wanted:
                return version
    raise CommandError(f"no Node.js release for {spec!r}")


def node(spec: str, system: str, directory: Path, cache: Path) -> str:
    """Node.js (with its npm) into ``directory``: the version of ``spec`` from the release index, the archive checked against ``SHASUMS256.txt`` of the release."""
    version = node_entry(spec, json.loads(get("https://nodejs.org/dist/index.json")))
    name = f"node-{version}-linux-{NODE_ARCH[system]}.tar.gz"
    base = f"https://nodejs.org/dist/{version}"
    sums = {line.split()[1]: line.split()[0] for line in get(f"{base}/SHASUMS256.txt").decode().splitlines() if len(line.split()) == 2}
    if not (sha256 := sums.get(name)) or not downloads.SHA256.fullmatch(sha256):
        raise CommandError(f"SHASUMS256.txt of Node.js {version} has no checksum for {name}")
    unpack(downloads.verified_download(f"{base}/{name}", sha256, cache), directory)
    return version


def node_pinned(system: str, directory: Path, cache: Path) -> str:
    """The pinned Node.js (with its npm) into ``directory``; the version."""
    url = NODE_URL.format(version=NODE_VERSION, arch=NODE_ARCH[system])
    unpack(downloads.verified_download(url, NODE[system][0], cache), directory)
    return NODE_VERSION


def npm(major: str, node_dir: Path) -> None:
    """``npm@<major>`` over the npm of Node.js (as ``npm install -g npm@<major>`` of the action); npm checks the integrity of what it fetches."""
    run([str(node_dir / "bin" / "npm"), "install", "-g", f"npm@{major}", "--prefix", str(node_dir), "--ignore-scripts", "--no-audit", "--no-fund"],
        {"PATH": f"{node_dir / 'bin'}:{os.environ['PATH']}"})


def java(version: str, system: str, directory: Path, cache: Path) -> str:
    """Temurin JDK ``version`` (a feature release) into ``directory``: the latest GA, its archive checked against the checksum of the Adoptium API."""
    url = f"https://api.adoptium.net/v3/assets/latest/{version}/hotspot?architecture={JAVA_ARCH[system]}&image_type=jdk&os=linux&vendor=eclipse"
    try:
        release = json.loads(get(url))[0]
        link_, sha256, name = release["binary"]["package"]["link"], release["binary"]["package"]["checksum"], release["release_name"]
    except (ValueError, LookupError, TypeError):
        raise CommandError(f"no Temurin JDK {version} for {system} from the Adoptium API") from None
    if not downloads.SHA256.fullmatch(sha256):
        raise CommandError(f"the Adoptium checksum of JDK {version} is not a sha256")
    unpack(downloads.verified_download(link_, sha256, cache), directory)
    return name


def uv(system: str, directory: Path, cache: Path) -> Path:
    """The pinned uv binary in ``directory``."""
    arch, sha256 = UV[system]
    directory.mkdir(parents=True, exist_ok=True)
    downloads.place("uv", f"uv-{arch}-unknown-linux-gnu/uv", downloads.verified_download(UV_URL.format(version=UV_VERSION, arch=arch), sha256, cache), directory)
    return directory / "uv"


def python(spec: str, uv_bin: Path, directory: Path) -> Path:
    """Python ``spec`` (X.Y or X.Y.Z) as a uv managed download (uv checks it against the checksums it ships with); the interpreter."""
    env = {"UV_PYTHON_INSTALL_DIR": str(directory), "UV_PYTHON_BIN_DIR": str(directory / "shims"), "UV_NO_CONFIG": "1", "UV_PYTHON_DOWNLOADS": "automatic"}
    run([str(uv_bin), "python", "install", spec], env)
    found = subprocess.run([str(uv_bin), "python", "find", "--managed-python", "--no-project", spec], env={**os.environ, **env}, capture_output=True, text=True, check=False)
    path = Path(found.stdout.strip())
    if found.returncode or not path.is_file():
        raise CommandError(f"uv installed Python {spec} but cannot find it: {found.stderr.strip()[-300:]}")
    return path


def poetry(major: str, interpreter: Path | None, directory: Path) -> Path:
    """``poetry==<major>.*`` in its own venv on ``interpreter`` (the engine's Python when the line has none); the executable."""
    run([str(interpreter or sys.executable), "-m", "venv", str(directory)])
    run([str(directory / "bin" / "python"), "-m", "pip", "install", "--disable-pip-version-check", "--quiet", f"poetry=={major}.*"])
    return directory / "bin" / "poetry"
