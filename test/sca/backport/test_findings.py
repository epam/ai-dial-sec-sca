import json
from datetime import timedelta
from pathlib import Path

import pytest
from worlds import NOW, REPO, World, report, vuln

from sca.backport import findings
from sca.backport.ghapi import GitHub, GitHubError

GOLDEN = Path(__file__).resolve().parents[1] / "golden"


def fetch(w, hours=48):
    return findings.fetch(GitHub("t", w.fake), REPO, "sca-scan.yml", "sca-report", "development", timedelta(hours=hours), NOW)


def test_the_artifact_is_downloaded_without_the_token_and_the_line_records_are_read():
    w = World(vulns=(vuln("CVE-1", severity="CRITICAL"), vuln("CVE-2", cls="os", fixed="1.2", pkg="openssl"),
                     vuln("CVE-3", severity="LOW"), vuln("CVE-4", accepted={"until": "2099-01-01"}),
                     vuln("CVE-5", fixed="", upgrades=[{"installed": "1", "target": None, "reason": "needs_major"}])))
    found = fetch(w)
    assert (found.state, found.run_id) == ("ok", 7) and w.fake.signed_headers == [{}]
    line = found.line("1.2")
    assert line.version == "1.2.3"
    assert {r.id for r in line.records} == {"CVE-1", "CVE-2", "CVE-4", "CVE-5"}  # LOW has no SLA days
    assert line.fixable() == ["CVE-1", "CVE-2"] and line.fixable("lang") == ["CVE-1"]
    assert {r.id: r.fixed for r in line.records} == {"CVE-1": "2.0.0", "CVE-2": "1.2", "CVE-4": "2.0.0", "CVE-5": ""}
    assert found.line("1.9") is None


def test_stale_and_missing():
    w = World()
    assert fetch(w, hours=0).state == "stale" and fetch(w, hours=0).line("1.2") is None
    w.fake.runs = []
    assert fetch(w).state == "missing"
    w.set_report()
    w.fake.run_artifacts[7] = []
    assert fetch(w).state == "missing"
    w.fake.run_artifacts[7] = [{"name": "sca-report", "files": {"report.json": json.dumps(report(schema=3))}}]
    assert fetch(w).state == "missing"


def test_a_line_takes_the_newest_ok_release_version_only():
    w = World()
    data = report(("1.2.4", [vuln("CVE-1")]), ("1.2.3", [vuln("CVE-9")]), ("1.2.5-rc.1", [vuln("CVE-8")]))
    data["versions"][2]["kind"] = "candidate"
    data["versions"][0]["status"] = "failed"
    w.fake.run_artifacts[7] = [{"name": "sca-report", "files": {"report.json": json.dumps(data)}}]
    assert fetch(w).line("1.2").version == "1.2.3"


def test_a_line_takes_the_highest_version_not_the_first_in_the_report():
    w = World()
    w.set_report(("1.2.3", [vuln("CVE-3")]), ("1.2.10", [vuln("CVE-10")]), ("1.2.9", [vuln("CVE-9")]))
    assert fetch(w).line("1.2").version == "1.2.10"


def test_scan_runs_of_pull_requests_and_other_branches_are_not_the_source():
    w = World()
    good = w.fake.runs[0] | {"id": 7, "event": "schedule", "head_branch": "development"}
    w.fake.runs = [{"id": 9, "conclusion": "success", "updated_at": good["updated_at"], "event": "pull_request", "head_branch": "development"},
                   {"id": 8, "conclusion": "success", "updated_at": good["updated_at"], "event": "push", "head_branch": "feature"}, good]
    assert fetch(w).run_id == 7


def test_a_broken_artifact_is_missing():
    w = World()
    w.fake.run_artifacts[7] = [{"name": "sca-report", "files": {"other.json": "{}"}}]
    assert fetch(w).state == "missing"
    w.fake.run_artifacts[7] = [{"name": "sca-report", "files": {"report.json": "not json"}}]
    assert fetch(w).state == "missing"


def test_image_digests_of_the_version_targets():
    data = json.loads((GOLDEN / "report_scan_tag.json").read_text())
    data["targets"][0].update(id="image-1", kind="image", image="ghcr.io/o/app", image_digest="sha256:abc")
    data["versions"][0]["targets"] = ["image-1"]
    assert findings.line_findings(data, data["versions"][0]).images == {"ghcr.io/o/app": "sha256:abc"}


def test_golden_report_records_parse():
    data = json.loads((GOLDEN / "report.json").read_text())
    for version in data["versions"]:
        line = findings.line_findings(data, version)
        assert all(r.severity in findings.SEVERITIES for r in line.records)


def test_a_repo_without_the_scan_workflow_is_missing_so_the_own_scan_runs_and_other_errors_stay_errors():
    w = World()
    w.fake.inject("actions/workflows", 404)  # no such workflow in the repo
    found = fetch(w)
    assert (found.state, found.run_id, found.line("1.2")) == ("missing", None, None)
    w = World()
    w.fake.inject("actions/workflows", *[500] * 6)
    with pytest.raises(GitHubError, match="HTTP 500"):
        fetch(w)
    w = World()
    w.fake.inject("/artifacts", 404)  # a 404 of any other call is no missing workflow
    with pytest.raises(GitHubError, match="HTTP 404"):
        fetch(w)
