"""``sca toolchain install`` with fake downloads (no network, no real package managers)."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest

from sca import cli
from sca.lib import retry
from sca.toolchain import cli as toolchain_cli
from sca.toolchain import kinds
from sca.tools import cli as tools_cli

SYSTEM = "linux-amd64"
NODE_INDEX = [
    {"version": "v25.1.0", "lts": False},
    {"version": "v24.2.0", "lts": "Krypton"},
    {"version": "v22.5.1", "lts": "Jod"},
    {"version": "v22.5.0", "lts": "Jod"},
    {"version": "v20.9.0", "lts": "Iron"},
]


def tar(top: str, members: dict[str, bytes], links: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(f"{top}/{name}")
            info.type, info.linkname = tarfile.SYMTYPE, target
            archive.addfile(info)
    return buffer.getvalue()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class World:
    """The served files, the commands that ran, the downloads."""

    def __init__(self, monkeypatch, tmp_path: Path) -> None:
        self.files: dict[str, bytes] = {}
        self.fetched: list[str] = []
        self.commands: list[list[str]] = []
        self.tmp_path = tmp_path
        monkeypatch.setattr(tools_cli, "current_platform", lambda: SYSTEM)
        monkeypatch.setattr(tools_cli, "fetch", self.fetch)
        monkeypatch.setattr(retry, "pause", lambda *a: None)
        monkeypatch.setattr(kinds.subprocess, "run", self.run)

    def fetch(self, url: str, target: Path) -> None:
        self.fetched.append(url)
        if url not in self.files:
            raise tools_cli.CommandError(f"cannot download {url}")
        target.write_bytes(self.files[url])

    def run(self, command, **kwargs):
        self.commands.append([str(c) for c in command])
        if command[1:3] == ["python", "find"]:
            python = self.tmp_path / "tc" / "python" / "cpython" / "bin" / "python3.12"
            python.parent.mkdir(parents=True, exist_ok=True)
            python.write_text("#!python")
            return subprocess.CompletedProcess(command, 0, f"{python}\n", "")
        if command[1:3] == ["-m", "venv"]:
            (Path(command[3]) / "bin").mkdir(parents=True)
            (Path(command[3]) / "bin" / "python").write_text("#!venv-python")
            (Path(command[3]) / "bin" / "poetry").write_text("#!poetry")
        return subprocess.CompletedProcess(command, 0, "", "")

    def node(self, version: str = "v22.5.1", sums: str | None = None) -> None:
        if version != "v24.2.0" and sums is None:
            self.node("v24.2.0")  # the default of a line without node: lts/*
        archive = tar(f"node-{version}-linux-x64", {"bin/node": b"#!node", "lib/node_modules/npm/bin/npm-cli.js": b"x"}, {"bin/npm": "../lib/node_modules/npm/bin/npm-cli.js"})
        self.files["https://nodejs.org/dist/index.json"] = json.dumps(NODE_INDEX).encode()
        name = f"node-{version}-linux-x64.tar.gz"
        self.files[f"https://nodejs.org/dist/{version}/{name}"] = archive
        self.files[f"https://nodejs.org/dist/{version}/SHASUMS256.txt"] = f"{sums or sha(archive)}  {name}\n{'0' * 64}  other.tar.gz\n".encode()

    def java(self, major: str, checksum: str | None = None) -> None:
        archive = tar(f"jdk-{major}", {"bin/java": b"#!java"})
        name = f"OpenJDK{major}U-jdk_x64_linux_hotspot.tar.gz"
        api = f"https://api.adoptium.net/v3/assets/latest/{major}/hotspot?architecture=x64&image_type=jdk&os=linux&vendor=eclipse"
        self.files[api] = json.dumps([{"release_name": f"jdk-{major}.0.1+1", "binary": {"package": {"link": f"https://example.test/{name}", "checksum": checksum or sha(archive)}}}]).encode()
        self.files[f"https://example.test/{name}"] = archive

    def uv(self, monkeypatch) -> None:
        archive = tar("uv-x86_64-unknown-linux-gnu", {"uv": b"#!uv", "uvx": b"#!uvx"})
        monkeypatch.setattr(kinds, "UV", {SYSTEM: ("x86_64", sha(archive))})
        self.files[kinds.UV_URL.format(version=kinds.UV_VERSION, arch="x86_64")] = archive

    def install(self, toolchain: dict | str) -> tuple[int, dict]:
        argv = ["toolchain", "install", "--toolchain", toolchain if isinstance(toolchain, str) else json.dumps(toolchain), "--dir", str(self.tmp_path / "tc"), "--output-dir", str(self.tmp_path / "out")]
        code = cli.main(argv)
        return code, json.loads((self.tmp_path / "out" / "outputs.json").read_text())


@pytest.fixture
def world(monkeypatch, tmp_path):
    return World(monkeypatch, tmp_path)


@pytest.mark.parametrize(("spec", "version"), [("lts/*", "v24.2.0"), ("lts/jod", "v22.5.1"), ("lts/Iron", "v20.9.0"), ("22", "v22.5.1"), ("22.5", "v22.5.1"), ("22.x", "v22.5.1"),
                                               ("22.5.0", "v22.5.0"), ("v20", "v20.9.0"), ("latest", "v25.1.0")])
def test_node_versions_resolve_like_setup_node(spec, version):
    assert kinds.node_entry(spec, NODE_INDEX) == version


@pytest.mark.parametrize("spec", ["lts/nothing", "18", "22.9"])
def test_a_node_version_with_no_release_is_an_error(spec):
    with pytest.raises(kinds.CommandError):
        kinds.node_entry(spec, NODE_INDEX)


def test_the_default_is_node_lts_with_its_path_and_env_file(world):
    world.node("v24.2.0")
    code, out = world.install({})
    assert code == 0 and out["outputs"]["versions"] == {"node": "v24.2.0"}
    root = world.tmp_path / "tc"
    assert (root / "node" / "bin" / "node").read_bytes() == b"#!node" and (root / "node" / "bin" / "npm").is_symlink()
    assert out["outputs"]["path"] == f"{root / 'bin'}:{root / 'node' / 'bin'}"
    text = (root / "env.sh").read_text()
    assert text.startswith("export PATH=") and text.endswith(':"$PATH"\n') and "JAVA_HOME" not in text


def test_a_checksum_that_does_not_match_fails_and_installs_nothing(world):
    world.node(sums="1" * 64)
    code, out = world.install({"node": "22"})
    assert code == 1 and out["status"] == "error" and "sha256" in out["message"]
    assert not (world.tmp_path / "tc" / "node" / "bin" / "node").exists()


def test_a_release_without_a_checksum_line_fails(world):
    world.node()
    world.files["https://nodejs.org/dist/v22.5.1/SHASUMS256.txt"] = b"abc  other.tar.gz\n"
    assert world.install({"node": "22"})[0] == 1


def test_a_download_is_verified_again_from_the_cache(world):
    world.node()
    assert world.install({"node": "22"})[0] == 0
    world.fetched.clear()
    next(iter((world.tmp_path / "tc" / "downloads").glob("node-*.tar.gz"))).write_bytes(b"tampered")
    assert world.install({"node": "22"})[0] == 0
    assert [u for u in world.fetched if u.endswith(".tar.gz")]


def test_npm_runs_over_the_installed_node(world):
    world.node()
    assert world.install({"node": "22", "npm": "11"})[1]["outputs"]["versions"]["npm"] == "11.*"
    install = world.commands[-1]
    assert install[0].endswith("node/bin/npm") and install[1:4] == ["install", "-g", "npm@11"] and "--ignore-scripts" in install


def test_java_is_checked_against_the_adoptium_checksum(world):
    world.node()
    world.java("21", checksum="2" * 64)
    code, out = world.install({"java": "21"})
    assert code == 1 and "sha256" in out["message"]
    world.java("21")
    code, out = world.install({"java": "21"})
    root = world.tmp_path / "tc"
    assert code == 0 and (root / "java" / "21" / "bin" / "java").is_file()
    assert out["outputs"]["path"].endswith(str(root / "java" / "21" / "bin"))
    text = (root / "env.sh").read_text()
    assert f"export JAVA_HOME={root / 'java' / '21'}\n" in text and "JAVA_HOME_21_X64" in text


def test_gradle_installs_the_four_jdks_and_the_last_is_the_default(world):
    world.node()
    for major in kinds.GRADLE_JDKS:
        world.java(major)
    code, out = world.install({"gradle": "true", "java": "17"})
    root = world.tmp_path / "tc"
    assert code == 0 and sorted(k for k in out["outputs"]["versions"] if k.startswith("java")) == ["java-11", "java-17", "java-21", "java-25"]
    text = (root / "env.sh").read_text()
    assert f"export JAVA_HOME={root / 'java' / '25'}\n" in text and all(f"JAVA_HOME_{m}_X64" in text for m in kinds.GRADLE_JDKS)


def test_python_poetry_and_uv(world, monkeypatch):
    world.node()
    world.uv(monkeypatch)
    code, out = world.install({"python": "3.12", "poetry": "2", "uv": "latest"})
    root = world.tmp_path / "tc"
    assert code == 0, out
    assert out["outputs"]["versions"] == {"uv": kinds.UV_VERSION, "python": "3.12", "poetry": "2.*", "node": "v24.2.0"}
    assert (root / "bin" / "uv").resolve() == (root / "uv" / "uv").resolve() and (root / "bin" / "python").is_symlink() and (root / "bin" / "poetry").is_symlink()
    assert ["python", "install", "3.12"] == world.commands[0][1:4]
    assert any(c[-1] == "poetry==2.*" and c[1:3] == ["-m", "pip"] for c in world.commands)
    assert any(c[1:3] == ["-m", "venv"] and c[0].endswith("python3.12") for c in world.commands)  # Poetry runs on the Python of the line


def test_python_without_uv_in_the_toolchain_keeps_uv_off_the_path(world, monkeypatch):
    world.node()
    world.uv(monkeypatch)
    assert world.install({"python": "3.11.4"})[0] == 0
    assert not (world.tmp_path / "tc" / "bin" / "uv").exists() and (world.tmp_path / "tc" / "bin" / "python3").is_symlink()


def test_the_pinned_uv_is_verified(world, monkeypatch):
    world.node()
    world.uv(monkeypatch)
    monkeypatch.setattr(kinds, "UV", {SYSTEM: ("x86_64", "3" * 64)})
    assert world.install({"uv": "latest"})[0] == 1
    assert not (world.tmp_path / "tc" / "uv" / "uv").exists()


@pytest.mark.parametrize("toolchain", [{"ruby": "3"}, {"python": ">=3.10"}, {"java": "21.0.1"}, {"npm": "x"}, {"poetry": "2.1"}, {"node": "lts/*;id"}, {"gradle": "yes"}, {"uv": "0.1"}, {"node": 20}, []])
def test_what_no_installer_takes_is_a_usage_error_before_any_download(world, toolchain):
    code, out = world.install(toolchain)
    assert code == 2 and out["status"] == "error" and not world.fetched


def test_a_toolchain_that_is_not_json_is_a_usage_error(world):
    assert world.install("{")[0] == 2


def test_a_link_out_of_the_archive_is_refused(world):
    world.node()
    bad = tar("node-v22.5.1-linux-x64", {"bin/node": b"x"}, {"evil": "../../../outside"})
    world.files["https://nodejs.org/dist/v22.5.1/node-v22.5.1-linux-x64.tar.gz"] = bad
    world.files["https://nodejs.org/dist/v22.5.1/SHASUMS256.txt"] = f"{sha(bad)}  node-v22.5.1-linux-x64.tar.gz\n".encode()
    code, out = world.install({"node": "22"})
    assert code == 1 and "unpack" in out["message"]


def test_the_env_file_quotes_what_it_exports():
    text = toolchain_cli.env_file([Path("/a b"), Path("/c")], {"X": "it's"})
    assert text == "export PATH='/a b:/c':\"$PATH\"\nexport X='it'\"'\"'s'\n"


def test_the_command_is_listed_in_the_usage(capsys):
    assert cli.main([]) == 2 and "toolchain" in capsys.readouterr().out + ""
