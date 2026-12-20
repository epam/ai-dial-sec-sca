"""The own scan (3 Findings source, 8 Prediction): ``trivy fs --scanners vuln`` with the engine's pinned Trivy over the dependency files of a
tree (a manifest and lockfile scan: only those files are exported, so no ignore file, no ``trivy.yaml`` and no repo code is there, and
no build runs), repo ignore files disabled, language-class ids only. The runner is injected (a tree -> the Trivy JSON); the default
runs ``trivy`` through ``sca.trivy`` with its scan profile, against the databases of one cache directory (one DB snapshot per run)."""

from __future__ import annotations

import io
import json
import re
import tarfile
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import NamedTuple

from sca.merge.normalize import normalize_trivy
from sca.rules import norm
from sca.tools.pins import TOOLS
from sca.trivy import SCAN_ENV, isolated, trivy

from .files import is_dep
from .findings import SEVERITIES, LineFindings, Record
from .gitrepo import Git

Runner = Callable[[Path], Mapping]
CHUNK = 200  # paths per ``git archive``
PINNED = TOOLS["trivy"].default  # the engine's pinned Trivy, ``vX.Y.Z``; the ``trivy-version`` input overrides it


class ScanError(RuntimeError):
    """Trivy failed or is not the pinned version."""


class Found(NamedTuple):
    id: str
    pkg: str  # normalized
    version: str
    severity: str
    fixed: str  # the fixed versions as the engine's merge spells them (comma separated)


def trivy_runner(cache_dir: Path | None = None, version: str = PINNED, env: Mapping[str, str] | None = None) -> Runner:
    """The real run: ``trivy fs`` of the tree with the engine's scan profile (``SCAN_ENV``: ignore file ``/dev/null``, unfixed kept, all
    severities, dev dependencies kept), language packages only, the pinned ``version`` required. ``env`` overrides the profile."""
    def run(tree: Path) -> Mapping:
        have = trivy(["--version"], {}, capture=True).stdout
        if f"Version: {version.lstrip('v')}" not in have:
            raise ScanError(f"Trivy {version} is required, found: {have.strip()[:80]}")
        with tempfile.TemporaryDirectory() as out, isolated() as apart:
            result = Path(out) / "trivy.json"
            profile = SCAN_ENV | {"TRIVY_PKG_TYPES": "library"} | ({"TRIVY_CACHE_DIR": str(cache_dir.resolve())} if cache_dir else {}) | dict(env or {})
            done = trivy(["fs", "--format", "json", "--output", str(result), "."], profile | apart, tree, capture=True)
            if done.returncode:
                raise ScanError(f"trivy fs failed: {done.stderr.strip()[-300:]}")
            return json.loads(result.read_text("utf-8"))

    return run


REPOSITORIES = re.compile(r"<(repositories|pluginRepositories)\b.*?</\1\s*>", re.S)


def export(g: Git, rev: str, dest: Path) -> None:
    """The dependency files of ``rev`` (5.1) in ``dest``; nothing else of the tree. Symlinks are skipped, and a ``pom.xml`` loses its
    ``<repositories>`` and ``<pluginRepositories>`` so that Trivy does not fetch from a repository the repo names."""
    paths = []
    for line in g.lines("ls-tree", "-r", "--full-tree", rev):
        info, _, path = line.partition("\t")
        if info.split()[0] != "120000" and is_dep(path.strip('"'), g.protected):
            paths.append(path.strip('"'))
    for i in range(0, len(paths), CHUNK):
        data = g.raw("archive", "--format=tar", rev, "--", *(f":(literal){p}" for p in paths[i : i + CHUNK])).stdout
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            archive.extractall(dest, filter="data")
    for pom in dest.rglob("pom.xml"):
        if not pom.is_symlink():
            pom.write_text(REPOSITORIES.sub("", pom.read_text("utf-8", "replace")), "utf-8", newline="")


def found(native: Mapping) -> list[Found]:
    """The language-class findings of a Trivy result, through the engine's own normalization."""
    findings: dict = {}
    normalize_trivy("own", native, findings, {})
    return sorted(Found(f["id"], norm(f["pkg"]), f["version"], f["severity"], f["fixed_version"]) for f in findings.values() if f["class"] == "lang")


class Scanner:
    """Scans the dependency files of a revision once (cached by commit). ``extra(g, rev)`` gives more files of the tree as path -> text: the
    Gradle lockfiles generated for it (RD16), so that Trivy sees the packages a Gradle build resolves."""

    def __init__(self, runner: Runner, extra: Callable[[Git, str], Mapping[str, str]] | None = None) -> None:
        self.runner, self.extra, self.cache = runner, extra, {}

    def scan(self, g: Git, rev: str) -> list[Found]:
        sha = g("rev-parse", f"{rev}^{{commit}}")
        if sha not in self.cache:
            with tempfile.TemporaryDirectory(prefix="sca-ownscan-") as tree:
                export(g, sha, Path(tree))
                for path, text in (self.extra(g, sha) if self.extra else {}).items():
                    (Path(tree) / path).parent.mkdir(parents=True, exist_ok=True)
                    (Path(tree) / path).write_text(text, "utf-8", newline="")
                self.cache[sha] = found(self.runner(Path(tree)))
        return self.cache[sha]


def records(scan: list[Found]) -> tuple[Record, ...]:
    """The records of an own scan: one per (id, package), language class only, severities with SLA days, nothing accepted (acceptance is the
    artifact's), fixable when a fixed version is known. ``upgrades`` stay empty: the bump applies the shared rule to ``fixed``."""
    groups: dict[tuple[str, str], list[Found]] = {}
    for f in scan:
        if f.severity in SEVERITIES:
            groups.setdefault((f.id, f.pkg), []).append(f)
    out = []
    for (vid, pkg), rows in sorted(groups.items()):
        fixed = next((r.fixed for r in rows if r.fixed), "")
        out.append(Record(vid, pkg, "lang", rows[0].severity, False, bool(fixed), fixed, tuple(sorted({r.version for r in rows}))))
    return tuple(out)


def line_findings(scan: list[Found], ref: str) -> LineFindings:
    """The own scan as the findings of a line (``ref``: the label of the tree; there are no image digests, section 3)."""
    return LineFindings(ref, records(scan), {})
