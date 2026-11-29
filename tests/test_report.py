"""Tests for the JSON and SARIF reporters."""
from __future__ import annotations

import json

from s3mbura import __version__
from s3mbura.findings import FindingBus
from s3mbura.models import Finding, Severity
from s3mbura.report import json_summary, sarif_report, write_sarif


def _bus() -> FindingBus:
    bus = FindingBus()
    bus.emit(Finding("bucket.acl", "Public ACL", Severity.HIGH, "b",
                     evidence={"x": 1}, remediation="fix it",
                     references=["AWS FSBP S3.2"]))
    bus.emit(Finding("bucket.acl", "Public ACL again", Severity.HIGH, "b"))  # same rule
    bus.emit(Finding("object.secrets.aws-verified", "Live key", Severity.CRITICAL, "b"))
    bus.emit(Finding("bucket.listing", "Listable", Severity.INFO, "b"))
    return bus


def test_json_summary_uses_package_version() -> None:
    assert json_summary(_bus())["version"] == __version__


def test_sarif_shape() -> None:
    doc = sarif_report(_bus())
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "s3mbura"
    assert run["tool"]["driver"]["version"] == __version__
    # One rule per distinct check_id (acl appears twice -> one rule).
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert rule_ids == {"bucket.acl", "object.secrets.aws-verified", "bucket.listing"}
    # One result per finding.
    assert len(run["results"]) == 4


def test_sarif_level_and_score_mapping() -> None:
    results = {r["ruleId"]: r for r in sarif_report(_bus())["runs"][0]["results"]}
    assert results["object.secrets.aws-verified"]["level"] == "error"
    assert results["bucket.listing"]["level"] == "note"
    rules = {r["id"]: r for r in sarif_report(_bus())["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["object.secrets.aws-verified"]["properties"]["security-severity"] == "9.5"
    assert rules["bucket.listing"]["properties"]["security-severity"] == "0.0"


def test_sarif_remediation_in_message_and_location() -> None:
    res = next(r for r in sarif_report(_bus())["runs"][0]["results"]
              if r["ruleId"] == "bucket.acl")
    assert "Remediation: fix it" in res["message"]["text"]
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "s3://b"


def test_write_sarif_is_valid_json(tmp_path) -> None:
    path = tmp_path / "out.sarif"
    write_sarif(_bus(), str(path))
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0" and len(doc["runs"][0]["results"]) == 4
