"""Tests for the existence check's interpretation of HeadBucket statuses.

The network call is replaced with a fake ProbeResult so we test the decision
logic deterministically, without touching AWS.
"""
from __future__ import annotations

import pytest

import s3mbura.checks.existence as existence_mod
from s3mbura.checks.existence import ExistenceCheck
from s3mbura.findings import FindingBus
from s3mbura.http_probe import ProbeResult
from s3mbura.registry import CheckContext, RunOptions
from s3mbura.target import Target


def _run(monkeypatch, status: int, region: str | None = "us-east-1"):
    def fake_head(bucket, *, credentials=None, timeout=15):
        return ProbeResult(status=status, region=region, headers={})

    monkeypatch.setattr(existence_mod, "head_bucket", fake_head)
    bus = FindingBus()
    ctx = CheckContext(Target(bucket="b"), bus, RunOptions())
    ExistenceCheck().run(ctx)
    return bus, ctx


@pytest.mark.parametrize("status", [200, 403, 301, 307])
def test_existing_statuses_mark_exists_true(monkeypatch, status: int) -> None:
    bus, ctx = _run(monkeypatch, status)
    assert ctx.shared["exists"] is True
    assert ctx.shared["region"] == "us-east-1"
    assert len(bus) == 1


def test_404_marks_not_exists(monkeypatch) -> None:
    bus, ctx = _run(monkeypatch, 404)
    assert ctx.shared["exists"] is False


def test_region_is_shared_for_later_checks(monkeypatch) -> None:
    _, ctx = _run(monkeypatch, 403, region="eu-west-2")
    assert ctx.shared["region"] == "eu-west-2"


def test_network_error_is_reported_not_raised(monkeypatch) -> None:
    def boom(bucket, *, credentials=None, timeout=15):
        raise OSError("connection reset")

    monkeypatch.setattr(existence_mod, "head_bucket", boom)
    bus = FindingBus()
    ctx = CheckContext(Target(bucket="b"), bus, RunOptions())
    ExistenceCheck().run(ctx)  # must not raise
    assert len(bus) == 1
    assert "exists" not in ctx.shared
