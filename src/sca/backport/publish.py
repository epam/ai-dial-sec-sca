"""``sca backport publish``: the only write path. Git runs here through ``PublishGit`` only (the run and the writes follow in later steps)."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from . import gitrepo
from .gitrepo import Git
from .verify import InfraError

# no hooks, no fsmonitor, every received object checked, no transport unless a call allows one; ``gitrepo.CONFIG`` (of ``run``) stays as is
CONFIG = [*gitrepo.CONFIG, "-c", "core.hooksPath=", "-c", "core.fsmonitor=false", "-c", "transfer.fsckObjects=true", "-c", "protocol.allow=never",
          "-c", "core.useReplaceRefs=false"]


def environment() -> dict[str, str]:
    """The caller's environment without any ``GIT_*`` variable (config, alternates, index, dirs) or token; no global or system config."""
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_") and "TOKEN" not in k.upper()}
    return {**clean, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


class PublishGit(Git):
    """The scratch clone of ``publish``: plumbing only, no checkout. ``token`` (the read token) goes as an HTTP header into the one call that
    passes ``auth=True``; ``allow`` names the one transport (``file`` or ``https``) a call may use."""

    def __init__(self, path: Path | str, token: str | None = None) -> None:
        super().__init__(path)
        self.token = token

    def raw(self, *args: str, input: bytes | None = None, check: bool = True, allow: str | None = None, auth: bool = False,
            cwd: Path | None = None) -> subprocess.CompletedProcess:
        config = [*CONFIG, *(["-c", f"protocol.{allow}.allow=always"] if allow else [])]
        env = {**environment(), **(gitrepo.auth(self.token) if auth else {})}
        done = subprocess.run(["git", *config, *args], cwd=cwd or self.path, env=env, input=input, capture_output=True, check=False)
        if check and done.returncode:
            raise RuntimeError(f"git {' '.join(args)}: {done.stderr.decode('utf-8', 'replace')[-500:]}")
        return done

    def have(self, *shas: str) -> None:
        """Fetch from origin by sha each commit the clone lacks (Base, the anchored dev sha), before any bundle is unpacked; a commit origin
        does not give is an ``InfraError``."""
        url = self.raw("remote", "get-url", "origin", check=False).stdout.decode().strip()
        for sha in shas:
            if not re.fullmatch(r"[0-9a-f]{40}", sha):
                raise InfraError(f"not a commit sha: {sha[:60]!r}")
            if self.raw("cat-file", "-e", f"{sha}^{{commit}}", check=False).returncode:
                self.raw("fetch", "-q", "--no-tags", "--no-recurse-submodules", "origin", sha, check=False, auth=True,
                         allow="https" if url.startswith("https://") else "file")
            if self.raw("cat-file", "-e", f"{sha}^{{commit}}", check=False).returncode:
                raise InfraError(f"{sha} is not in origin")

    @classmethod
    def clone(cls, url: str, path: Path | str, token: str | None = None) -> PublishGit:
        """A clone without checkout over ``https`` (with the read token) or of a local path (the test seam)."""
        g = cls(path, token)
        done = g.raw("clone", "-q", "--no-checkout", str(url), str(path), check=False, allow="https" if str(url).startswith("https://") else "file",
                     auth=True, cwd=Path(path).parent)
        if done.returncode:
            raise InfraError(f"git clone failed: {done.stderr.decode('utf-8', 'replace')[-300:]}")
        return g
