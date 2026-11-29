"""Tests for the Finding model and the streaming FindingBus."""
from __future__ import annotations

from s3audit.findings import FindingBus
from s3audit.models import Finding, Severity


def _finding(sev: Severity) -> Finding:
    return Finding(check_id="t", title="x", severity=sev, resource="b")


def test_bus_streams_to_subscribers_immediately() -> None:
    bus = FindingBus()
    seen: list[Finding] = []
    bus.subscribe(seen.append)

    f = _finding(Severity.LOW)
    bus.emit(f)

    assert seen == [f]          # delivered synchronously on emit
    assert list(bus) == [f]     # also retained
    assert len(bus) == 1


def test_max_severity() -> None:
    bus = FindingBus()
    assert bus.max_severity() is None
    for sev in (Severity.INFO, Severity.HIGH, Severity.LOW):
        bus.emit(_finding(sev))
    assert bus.max_severity() is Severity.HIGH


def test_finding_to_dict_serialises_severity_as_str() -> None:
    d = _finding(Severity.CRITICAL).to_dict()
    assert d["severity"] == "critical"
    assert d["check_id"] == "t"


def test_severity_order() -> None:
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank
    assert Severity.MEDIUM.rank > Severity.LOW.rank > Severity.INFO.rank
