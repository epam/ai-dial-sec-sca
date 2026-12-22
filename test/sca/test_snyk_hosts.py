"""The checkout of a commit for the Snyk scan: GitHub without credentials, GitLab by archive."""

from __future__ import annotations

import io
import subprocess
import tarfile
from pathlib import Path

import pytest
from snykfakes import SHA, Transport, ok

from sca.backport.transport import Response
from sca.lib.context import CommandError
from sca.snyk import hosts as snyk_hosts

ARCHIVE = "https://gl.test/api/v4/projects/g%2Fdoc/repository/archive.tar.gz?sha="


def tgz(members: dict[str, bytes], links: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            archive.addfile(info)
    return buffer.getvalue()


def hosts(transport: Transport) -> snyk_hosts.Hosts:
    return snyk_hosts.Hosts({"SCA_GITLAB_TOKEN": "gl-secret", "SCA_GITHUB_TOKEN": "gh-secret"}, transport, sleep=lambda _: None)


def test_a_github_commit_is_fetched_shallow_without_credentials_and_lfs_files_are_pulled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], dict]] = []

    def run(command: list[str], **kw: object) -> subprocess.CompletedProcess:
        calls.append((command, kw))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(snyk_hosts.subprocess, "run", run)
    monkeypatch.setenv("SNYK_TOKEN", "s3cret")
    tree = tmp_path / "tree"
    hosts(Transport({})).checkout("github.com", "epam/ai-dial-core", SHA["development"], tree, 60)
    assert [c[0][:3] for c in calls] == [["git", "init", "-q"], ["git", "lfs", "install"], ["git", "fetch", "-q"], ["git", "checkout", "-q"], ["git", "lfs", "pull"]]
    assert calls[2][0][-2:] == ["https://github.com/epam/ai-dial-core", SHA["development"]] and "--depth" in calls[2][0]
    assert all(kw["cwd"] == tree and set(kw["env"]) == {"PATH", "HOME", "GIT_TERMINAL_PROMPT"} for _, kw in calls)  # no token of the job reaches git


def test_a_git_step_gets_what_is_left_of_the_timeout_and_a_hung_one_raises_timeout_expired(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[float] = []

    def run(command: list[str], **kw: object) -> subprocess.CompletedProcess:
        seen.append(float(kw["timeout"]))  # type: ignore[arg-type]
        if command[1] == "fetch":
            raise subprocess.TimeoutExpired(command, kw["timeout"])  # type: ignore[arg-type]
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(snyk_hosts.subprocess, "run", run)
    with pytest.raises(subprocess.TimeoutExpired):
        hosts(Transport({})).checkout("github.com", "o/a", SHA["development"], tmp_path / "tree", 0.5)
    assert seen == [1, 1, 1]  # init, lfs install, fetch: at least a second each


def test_a_failed_git_step_is_an_error_with_its_stderr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(snyk_hosts.subprocess, "run", lambda command, **kw: subprocess.CompletedProcess(command, 128 if command[1] == "fetch" else 0, "", "fatal: no such commit"))
    with pytest.raises(CommandError, match="git fetch failed: fatal: no such commit"):
        hosts(Transport({})).checkout("github.com", "o/a", SHA["development"], tmp_path / "tree", 60)


def test_a_gitlab_commit_is_the_archive_without_its_top_folder(tmp_path: Path) -> None:
    transport = Transport({ARCHIVE + SHA["development"]: ok(tgz({"doc-abc/": b"", "doc-abc/uv.lock": b"a\r\nb", "doc-abc/src/x.py": b"x"}))})
    hosts(transport).checkout("gl.test", "g/doc", SHA["development"], tmp_path / "tree", 60)
    assert (tmp_path / "tree" / "uv.lock").read_bytes() == b"a\r\nb"  # byte for byte
    assert (tmp_path / "tree" / "src" / "x.py").read_bytes() == b"x"


@pytest.mark.parametrize("archive", [tgz({"doc/../../evil": b"x"}), tgz({"doc/ok": b"x"}, {"doc/link": "../../outside"}), tgz({"doc//abs": b"x"}, {"doc/abs": "/etc/passwd"}), b"not a tar"])
def test_an_unsafe_archive_is_refused(tmp_path: Path, archive: bytes) -> None:
    with pytest.raises(CommandError, match="cannot unpack"):
        hosts(Transport({ARCHIVE: ok(archive)})).checkout("gl.test", "g/doc", SHA["development"], tmp_path / "tree", 60)
    assert not (tmp_path / "evil").exists()


@pytest.mark.parametrize("status", [401, 403, 404])
def test_a_gitlab_token_that_cannot_read_the_repo_is_named(tmp_path: Path, status: int) -> None:
    with pytest.raises(CommandError, match=rf"SCA_GITLAB_TOKEN cannot read g/doc \(HTTP {status}\)"):
        hosts(Transport({ARCHIVE: Response(status, b"{}")})).checkout("gl.test", "g/doc", SHA["development"], tmp_path / "tree", 60)


def test_a_github_checkout_needs_no_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(snyk_hosts.subprocess, "run", lambda command, **kw: subprocess.CompletedProcess(command, 0, "", ""))
    snyk_hosts.Hosts({}).checkout("github.com", "o/a", SHA["development"], tmp_path / "tree", 60)


def test_no_time_left_is_a_timeout_before_any_download_and_a_socket_timeout_of_gitlab_is_a_named_error(tmp_path: Path) -> None:
    with pytest.raises(subprocess.TimeoutExpired):
        hosts(Transport({})).checkout("gl.test", "g/doc", SHA["development"], tmp_path / "tree", 0)
    assert not (tmp_path / "tree").exists()

    def hung(method: str, url: str, headers: object, body: object) -> Response:
        raise TimeoutError("timed out")

    with pytest.raises(CommandError, match="no answer from gl.test for the archive of g/doc: timed out"):
        snyk_hosts.Hosts({"SCA_GITLAB_TOKEN": "t"}, hung, sleep=lambda _: None).checkout("gl.test", "g/doc", SHA["development"], tmp_path / "tree2", 60)
