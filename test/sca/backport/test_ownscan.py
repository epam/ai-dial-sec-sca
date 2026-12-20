"""The own scan (3 Findings source, 8 Prediction): the dependency files of a tree through the engine's Trivy profile, lang-class ids only."""

import json
import shutil
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from sca.backport import findings, ownscan, predict
from sca.backport.gitrepo import Git
from sca.rules import norm

GOLDEN = json.loads((Path(__file__).parent / "data" / "trivy-fs.json").read_text("utf-8"))
LOCK = {"name": "app", "lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz", "integrity": "sha512-x"}}}


def artifact_vuln(id_, pkg, severity, fixed, installed, cls="lang"):
    return {"id": id_, "pkg": pkg, "class": cls, "severity": severity, "fixed": fixed, "installed": [installed], "accepted": None,
            "upgrades": [{"installed": installed, "target": fixed.split(", ")[-1] or None, "reason": None if fixed else "no_fixed_version"}]}


def test_own_scan_over_a_recorded_trivy_json_gives_the_ids_of_an_equivalent_artifact(git_repo):
    """The canned JSON stands in for Trivy: this checks the export and the mapping to records, not Trivy (see ``needs_trivy`` for that)."""
    git_repo.commit("golden", {"package-lock.json": json.dumps(LOCK), "requirements.txt": "Pillow==8.0.0\n", ".trivyignore": "CVE-2020-8203\n", "src/a.js": "a\n", "trivy.yaml": "ignorefile: x\n"})
    seen = []

    def runner(tree):
        seen.append(sorted(p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file()))
        return GOLDEN

    scan = ownscan.Scanner(runner).scan(Git(git_repo.path, protected=()), "HEAD")
    assert seen == [["package-lock.json", "requirements.txt"]]  # only dependency files: no ignore file, no config, no code
    report = {"targets": [], "versions": [{"ref": "1.2.3", "kind": "release", "status": "ok", "targets": [], "vulns": [
        artifact_vuln("CVE-2020-8203", "lodash", "HIGH", "4.17.19", "4.17.15"), artifact_vuln("CVE-2021-23337", "lodash", "HIGH", "4.17.21", "4.17.15"),
        artifact_vuln("CVE-2021-44906", "minimist", "MEDIUM", "", "1.2.0"), artifact_vuln("CVE-2021-23437", "Pillow", "CRITICAL", "9.0.0", "8.0.0"),
        artifact_vuln("CVE-2024-0001", "musl", "HIGH", "1.2.4-r1", "1.2.4-r0", cls="os")]}]}
    theirs = findings.line_findings(report, report["versions"][0])
    mine = ownscan.line_findings(scan, "1.2.3")
    lang = lambda line, ids: [i for i in ids if i != "CVE-2024-0001"]  # noqa: E731
    assert sorted(r.id for r in mine.records) == lang(theirs, sorted(r.id for r in theirs.records))
    assert mine.fixable() == lang(theirs, theirs.fixable()) == ["CVE-2020-8203", "CVE-2021-23337", "CVE-2021-23437"]
    assert mine.images == {} and all(r.cls == "lang" and not r.accepted for r in mine.records)
    pillow = next(r for r in mine.records if r.id == "CVE-2021-23437")
    assert (pillow.pkg, pillow.installed, pillow.fixed, pillow.severity) == (norm("Pillow"), ("8.0.0",), "9.0.0", "CRITICAL")


def test_the_result_is_scanned_once_per_commit_and_the_closed_ids_are_the_fixable_ids_the_delivered_tree_lost(git_repo):
    base = git_repo.commit("base", {"package-lock.json": json.dumps(LOCK)})
    head = git_repo.commit("head", {"package-lock.json": json.dumps(LOCK) + " "})
    calls = []

    def runner(tree):
        calls.append(tree)
        text = (tree / "package-lock.json").read_text("utf-8")
        gone = text.endswith(" ")  # the delivered tree: the lodash ids are fixed, one id is new
        results = [{**GOLDEN["Results"][0], "Vulnerabilities": [GOLDEN["Results"][0]["Vulnerabilities"][3]] + ([{"VulnerabilityID": "CVE-2099-9", "PkgName": "minimist", "InstalledVersion": "1.2.0", "Severity": "HIGH"}] if gone else [])
                    if gone else GOLDEN["Results"][0]["Vulnerabilities"]}]
        return {"Results": results}

    scanner = ownscan.Scanner(runner)
    g = Git(git_repo.path, protected=())
    before, after = {f.id for f in scanner.scan(g, base)}, {f.id for f in scanner.scan(g, head)}
    assert sorted(i for i in ("CVE-2020-8203", "CVE-2021-23337", "CVE-2021-44906") if i in before and i not in after) == ["CVE-2020-8203", "CVE-2021-23337"]
    assert after - before == {"CVE-2099-9"}
    scanner.scan(g, base), scanner.scan(g, head)
    assert len(calls) == 2
    assert predict.carriers(scanner.scan(g, head)) == {"CVE-2021-44906": {("minimist", "1.2.0")}, "CVE-2099-9": {("minimist", "1.2.0")}}


def fake_trivy(monkeypatch, version="Version: 0.76.2", code=0):
    calls = []

    def run(args, env, cwd=None, capture=False):
        calls.append((list(args), dict(env), cwd))
        if args == ["--version"]:
            return SimpleNamespace(stdout=version, returncode=0, stderr="")
        if not code:
            Path(args[args.index("--output") + 1]).write_text(json.dumps(GOLDEN), "utf-8")
        return SimpleNamespace(stdout="", returncode=code, stderr="boom")

    monkeypatch.setattr(ownscan, "trivy", run)
    return calls


def test_the_real_run_uses_the_engine_profile_with_repo_ignore_files_disabled_and_the_pinned_version(monkeypatch, tmp_path):
    calls = fake_trivy(monkeypatch)
    assert ownscan.trivy_runner(tmp_path / "cache")(tmp_path) == GOLDEN
    args, env, cwd = calls[1]
    assert args[:1] == ["fs"] and args[-1] == "." and cwd == tmp_path and "--format" in args
    assert (env["TRIVY_IGNOREFILE"], env["TRIVY_SCANNERS"], env["TRIVY_PKG_TYPES"], env["TRIVY_SKIP_DB_UPDATE"]) == ("/dev/null", "vuln", "library", "true")
    assert env["TRIVY_CACHE_DIR"] == str((tmp_path / "cache").resolve()) and env["TRIVY_CONFIG"].endswith("trivy.yaml") and env["TRIVY_IGNORE_UNFIXED"] == "false"
    assert ownscan.PINNED.startswith("v")


def test_another_trivy_version_or_a_failed_run_is_an_error(monkeypatch, tmp_path):
    fake_trivy(monkeypatch, version="Version: 0.50.0")
    with pytest.raises(ownscan.ScanError, match="0.76.2"):
        ownscan.trivy_runner()(tmp_path)
    fake_trivy(monkeypatch, code=1)
    with pytest.raises(ownscan.ScanError, match="boom"):
        ownscan.trivy_runner()(tmp_path)


@pytest.mark.needs_trivy
def test_real_trivy_on_a_golden_tree(tmp_path):
    if not shutil.which("trivy"):
        pytest.skip("trivy is not installed")
    have = subprocess.run(["trivy", "--version"], capture_output=True, text=True, check=False).stdout
    if f"Version: {ownscan.PINNED.lstrip('v')}" not in have:
        pytest.skip(f"Trivy {ownscan.PINNED} is not installed")
    try:
        socket.create_connection(("ghcr.io", 443), timeout=3).close()
    except OSError:
        pytest.skip("ghcr.io (the Trivy databases) is not reachable")
    (tmp_path / "package-lock.json").write_text(json.dumps(LOCK), "utf-8")
    (tmp_path / ".trivyignore").write_text("CVE-2020-8203\n", "utf-8")
    runner = ownscan.trivy_runner(tmp_path / "cache", env={"TRIVY_SKIP_DB_UPDATE": "false", "TRIVY_SKIP_JAVA_DB_UPDATE": "true"})
    scan = ownscan.found(runner(tmp_path))
    assert scan and all(f.pkg == "lodash" and f.id for f in scan)
    assert "CVE-2020-8203" in {f.id for f in scan}  # the ignore file of the tree is not read


POM = """<project><dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId><version>1</version></dependency></dependencies>
<repositories><repository><id>evil</id><url>https://evil.example/repo</url></repository></repositories>
<build><pluginRepositories><pluginRepository><id>p</id><url>https://evil.example/p</url></pluginRepository></pluginRepositories></build></project>"""


def test_the_export_strips_repositories_from_poms_and_skips_symlinks(git_repo):
    git_repo.commit("tree", {"pom.xml": POM, "sub/pom.xml": POM, "package-lock.json": "{}"})
    g = Git(git_repo.path, protected=())
    link = g.raw("hash-object", "-w", "--stdin", input=b"../package-lock.json").stdout.decode().strip()
    g("update-index", "--add", "--cacheinfo", f"120000,{link},linked/package.json")
    git_repo.git("commit", "-q", "-m", "link")
    seen = {}

    def runner(tree):
        seen.update({p.relative_to(tree).as_posix(): p.read_text("utf-8") for p in tree.rglob("*") if p.is_file()})
        return {"Results": []}

    ownscan.Scanner(runner).scan(g, "HEAD")
    assert sorted(seen) == ["package-lock.json", "pom.xml", "sub/pom.xml"]  # the symlink is not exported
    assert all("evil.example" not in text and "repositor" not in text.lower() and "<artifactId>b</artifactId>" in text for name, text in seen.items() if name.endswith("pom.xml"))
