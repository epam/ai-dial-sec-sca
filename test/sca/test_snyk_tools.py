"""The tools of the Snyk scan: the pins, ``sca tools install --tools snyk,node,uv,snyk-to-html`` and the cache key."""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest

from sca import cli
from sca.lib import retry
from sca.snyk import tools as snyk_tools
from sca.toolchain import kinds
from sca.tools import cli as tools_cli
from sca.tools import pins

SYSTEM = "linux-amd64"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tar(path: str, members: dict[str, bytes], mode: str) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def test_the_pins_are_sha256_values_for_every_platform() -> None:
    snyk = pins.TOOLS["snyk"]
    assert snyk.member is None and snyk.optional and set(snyk.sha256[snyk.default]) == set(snyk.arch) == set(pins.PLATFORMS)
    assert all(re.fullmatch(r"[0-9a-f]{64}", h) for pair in kinds.NODE.values() for h in pair) and set(kinds.UV_BINARY) == set(kinds.UV) == set(kinds.NODE) == set(pins.PLATFORMS)


def test_uv_is_new_enough_for_snyk() -> None:
    assert tuple(int(n) for n in kinds.UV_VERSION.split(".")) >= (0, 9, 29)  # Snyk uv support needs it


def test_snyk_to_html_comes_from_a_lock_file_with_an_integrity_hash_per_package() -> None:
    files = snyk_tools.lock_files()
    assert json.loads(files["package.json"])["dependencies"] == {"snyk-to-html": snyk_tools.SNYK_TO_HTML}
    packages = {name: p for name, p in json.loads(files["package-lock.json"])["packages"].items() if name}
    assert "node_modules/snyk-to-html" in packages and packages["node_modules/snyk-to-html"]["version"] == "3.7.11"
    assert all(p["integrity"].startswith("sha512-") and p["resolved"].startswith("https://registry.npmjs.org/") for p in packages.values())


def test_the_extras_resolve_like_the_pinned_tools_and_a_changed_lock_is_a_new_cache_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    resolved = tools_cli.resolve(["snyk", "node", "uv", "snyk-to-html"], None, None, SYSTEM)
    assert resolved["snyk"][0] == "v1.1308.4" and resolved["node"][0] == "v22.23.5" and resolved["uv"][0] == kinds.UV_VERSION
    assert resolved["snyk-to-html"][0] == "3.7.11" and resolved["snyk-to-html"][1] == digest(snyk_tools.lock_files()["package-lock.json"])
    before = tools_cli.cache_key(resolved, SYSTEM)
    monkeypatch.setattr(snyk_tools, "lock_files", lambda: {"package-lock.json": b"changed"})
    assert tools_cli.cache_key(tools_cli.resolve(["snyk", "node", "uv", "snyk-to-html"], None, None, SYSTEM), SYSTEM) != before


def test_the_default_tools_are_the_four_and_an_unknown_one_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools_cli, "current_platform", lambda: SYSTEM)
    assert cli.main(["tools", "key", "--dir", str(tmp_path / "t"), "--output-dir", str(tmp_path / "o")]) == 0
    key = json.loads((tmp_path / "o" / "outputs.json").read_text(encoding="utf-8"))["outputs"]["key"]
    assert cli.main(["tools", "key", "--tools", "snyk", "--dir", str(tmp_path / "t"), "--output-dir", str(tmp_path / "o")]) == 0
    assert json.loads((tmp_path / "o" / "outputs.json").read_text(encoding="utf-8"))["outputs"]["key"] != key
    assert cli.main(["tools", "install", "--tools", "snyk,nope", "--dir", str(tmp_path / "t"), "--output-dir", str(tmp_path / "o")]) == 2


@pytest.mark.skipif(sys.platform == "win32", reason="links in bin")
def test_install_places_snyk_node_uv_and_snyk_to_html(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    snyk = b"#!snyk\n"
    node_tar = tar("n", {"node-v22.23.5-linux-x64/bin/node": b"node", "node-v22.23.5-linux-x64/lib/node_modules/npm/bin/npm-cli.js": b"npm", "node-v22.23.5-linux-x64/lib/node_modules/npm/bin/npx-cli.js": b"npx"}, "w:xz")
    uv_tar = tar("u", {"uv-x86_64-unknown-linux-gnu/uv": b"uv"}, "w:gz")
    files = {"https://downloads.snyk.io/cli/v1.1308.4/snyk-linux": snyk, kinds.NODE_URL.format(version=kinds.NODE_VERSION, arch="x64"): node_tar, kinds.UV_URL.format(version=kinds.UV_VERSION, arch="x86_64"): uv_tar}
    tool = pins.TOOLS["snyk"]
    monkeypatch.setitem(pins.TOOLS, "snyk", pins.Tool(tool.url, tool.arch, tool.default, {tool.default: {SYSTEM: digest(snyk)}}, None, True))
    monkeypatch.setitem(kinds.NODE, SYSTEM, (digest(node_tar), digest(b"node")))
    monkeypatch.setitem(kinds.UV, SYSTEM, ("x86_64", digest(uv_tar)))
    monkeypatch.setitem(kinds.UV_BINARY, SYSTEM, digest(b"uv"))
    monkeypatch.setattr(tools_cli, "current_platform", lambda: SYSTEM)
    monkeypatch.setattr(tools_cli, "fetch", lambda url, target: target.write_bytes(files[url]))
    commands: list[Any] = []

    def run(command: list[str], env: dict[str, str] | None = None) -> None:
        commands.append((command, env))
        index = Path(command[command.index("--prefix") + 1]) / "node_modules" / "snyk-to-html" / "dist" / "index.js"
        index.parent.mkdir(parents=True)
        index.write_text("", encoding="utf-8")

    monkeypatch.setattr(kinds, "run", run)
    assert cli.main(["tools", "install", "--tools", "snyk,uv,snyk-to-html,node", "--dir", str(tmp_path / "t"), "--output-dir", str(tmp_path / "o")]) == 0
    tools = (tmp_path / "t").resolve()
    assert (tools / "bin" / "snyk").read_bytes() == snyk and (tools / "bin" / "uv").read_bytes() == b"uv"
    assert (tools / "node" / "bin" / "node").read_bytes() == b"node" and (tools / "bin" / "node").resolve() == tools / "node" / "bin" / "node"
    assert (tools / "bin" / "npm").resolve().name == "npm-cli.js" and (tools / "bin" / "npx").resolve().name == "npx-cli.js"
    (command, env), = commands
    assert command[1:-1] == ["ci", "--ignore-scripts", "--no-audit", "--no-fund", "--prefix"] and env["PATH"].startswith(f"{tools / 'bin'}:")
    assert (tools / "snyk-to-html" / "package-lock.json").read_bytes() == snyk_tools.lock_files()["package-lock.json"]
    assert snyk_tools.verify(tools, SYSTEM) == []
    versions = json.loads((tmp_path / "o" / "outputs.json").read_text(encoding="utf-8"))["outputs"]["versions"]
    assert versions == {"snyk": "v1.1308.4", "uv": kinds.UV_VERSION, "snyk-to-html": "3.7.11", "node": "v22.23.5"}
    assert cli.main(["tools", "install", "--tools", "snyk-to-html", "--dir", str(tmp_path / "t"), "--output-dir", str(tmp_path / "o")]) == 0  # only its own entries are replaced
    assert snyk_tools.verify(tools, SYSTEM) == [] and (tools / "bin" / "npm").resolve().name == "npm-cli.js" and (tools / "bin" / "uv").read_bytes() == b"uv"


def test_snyk_to_html_needs_the_pinned_node(tmp_path: Path) -> None:
    with pytest.raises(tools_cli.CommandError, match="name node"):
        snyk_tools.install(["snyk-to-html"], SYSTEM, tmp_path)


def test_a_snyk_that_does_not_match_its_pin_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools_cli, "current_platform", lambda: SYSTEM)
    monkeypatch.setattr(tools_cli, "fetch", lambda url, target: target.write_bytes(b"tampered"))
    monkeypatch.setattr(retry, "pause", lambda *a: None)
    assert cli.main(["tools", "install", "--tools", "snyk", "--dir", str(tmp_path / "t"), "--output-dir", str(tmp_path / "o")]) == 1
    assert not (tmp_path / "t" / "bin" / "snyk").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="modes")
def test_a_tools_dir_that_others_can_write_is_named(tmp_path: Path) -> None:
    (tmp_path / "bin").mkdir()
    tmp_path.chmod(0o755)
    (tmp_path / "bin").chmod(0o775)
    assert snyk_tools.writable(tmp_path) == [str(tmp_path / "bin")]
    (tmp_path / "bin").chmod(0o755)
    assert snyk_tools.writable(tmp_path) == []
