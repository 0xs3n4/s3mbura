"""Reporters: turn the stream of Findings into output.

Two reporters ship in Phase 0:

  * ConsoleReporter -- prints each finding live as it is emitted (streaming).
  * json_summary    -- serialises the full result set at the end.

Both subscribe to / read from the FindingBus, so they stay decoupled from the
checks that produce the data. Richer output (colour, SARIF) arrives in a later
phase.
"""
from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from .findings import FindingBus
from .models import Finding, Severity

# Plain ASCII tags keep output portable across terminals (no ANSI assumptions).
_TAG = {
    Severity.INFO: "[INFO]",
    Severity.LOW: "[LOW ]",
    Severity.MEDIUM: "[MED ]",
    Severity.HIGH: "[HIGH]",
    Severity.CRITICAL: "[CRIT]",
}


class ConsoleReporter:
    """Prints findings to a stream the moment they are emitted."""

    def __init__(self, stream: TextIO | None = None, *, verbose: bool = False) -> None:
        self.stream = stream or sys.stdout
        self.verbose = verbose

    def __call__(self, finding: Finding) -> None:
        tag = _TAG.get(finding.severity, "[????]")
        print(f"{tag} {finding.resource}  {finding.title}", file=self.stream)
        if self.verbose and finding.evidence:
            for key, value in finding.evidence.items():
                print(f"        {key}: {value}", file=self.stream)
        if self.verbose and finding.remediation:
            print(f"        fix: {finding.remediation}", file=self.stream)

    def attach(self, bus: FindingBus) -> None:
        bus.subscribe(self)


def json_summary(bus: FindingBus) -> dict[str, Any]:
    """Build the final structured result object."""
    counts: dict[str, int] = {s.value: 0 for s in Severity}
    for finding in bus:
        counts[finding.severity.value] += 1
    max_sev = bus.max_severity()
    return {
        "tool": "s3audit",
        "version": "0.1.0",
        "summary": {
            "total": len(bus),
            "by_severity": counts,
            "max_severity": max_sev.value if max_sev else None,
        },
        "findings": [f.to_dict() for f in bus],
    }


def write_json(bus: FindingBus, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(json_summary(bus), fh, indent=2)
