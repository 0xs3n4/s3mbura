"""Tests for the end-of-run console summary."""
from __future__ import annotations

import io

from s3mbura.findings import FindingBus
from s3mbura.models import Finding, Severity
from s3mbura.registry import CheckContext, RunOptions
from s3mbura.report import ConsoleReporter, _tree_lines, print_summary
from s3mbura.target import Target


def _ctx(bus: FindingBus) -> CheckContext:
    return CheckContext(Target(bucket="dev.example.com"), bus, RunOptions())


def _render(ctx: CheckContext, bus: FindingBus) -> str:
    buf = io.StringIO()
    print_summary(ctx, bus, buf)
    return buf.getvalue()


def test_tree_groups_keys_into_folders_and_marks_denied() -> None:
    keys = ["index.html", "static/", "static/logo.png", "shared/a/b.zip"]
    assert _tree_lines(keys, ["admin/"]) == [
        "admin/  (access denied)",
        "shared/",
        "  a/",
        "    b.zip",
        "static/",
        "  logo.png",
        "index.html",
    ]


def test_summary_shows_region_listing_and_objects() -> None:
    bus = FindingBus()
    ctx = _ctx(bus)
    bus.emit(Finding("bucket.existence", "exists", Severity.INFO, "dev.example.com", evidence={
        "http_status": 403,
        "region": "us-east-1",
        "region_source": "x-amz-bucket-region header",
        "region_dns": {"cname": {"region": "us-east-1", "chain": []},
                       "endpoint": {"region": "us-east-1", "chain": [], "ambiguous": True}},
    }))
    bus.emit(Finding("bucket.listing", "listable", Severity.HIGH, "dev.example.com", evidence={
        "required_request_shape": {"Delimiter": "/", "Prefix": ""},
        "denied_prefixes": ["admin/"],
        "truncated": False,
    }))
    ctx.shared.update(exists=True, region="us-east-1",
                      keys=["index.html", "static/", "static/logo.png", "shared/a/b.zip"])

    out = _render(ctx, bus)
    assert "=== dev.example.com ===" in out
    assert "exists, access denied (HTTP 403)" in out
    assert "us-east-1 (x-amz-bucket-region header; DNS cname agrees)" in out
    assert "3 file(s) in 3 folder(s) via delimiter='/', prefix=''" in out
    assert "Denied prefixes  admin/" in out
    assert "      logo.png" in out
    assert "1 HIGH, 1 INFO" in out


def test_summary_for_missing_bucket_is_short() -> None:
    bus = FindingBus()
    ctx = _ctx(bus)
    bus.emit(Finding("bucket.existence", "nope", Severity.INFO, "dev.example.com",
                     evidence={"http_status": 404}))
    ctx.shared["exists"] = False
    out = _render(ctx, bus)
    assert "does not exist (HTTP 404)" in out
    assert "Region" not in out
    assert "Objects:" not in out


def test_actionable_findings_show_fix_without_verbose() -> None:
    buf = io.StringIO()
    reporter = ConsoleReporter(buf)
    reporter(Finding("x", "bad", Severity.HIGH, "b", remediation="lock it down"))
    reporter(Finding("y", "meh", Severity.INFO, "b", remediation="optional"))
    out = buf.getvalue()
    assert "fix: lock it down" in out
    assert "optional" not in out
