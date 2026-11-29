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

from . import __version__
from .findings import FindingBus
from .models import Finding, Severity

_REPO_URL = "https://github.com/0xs3n4/s3mbura"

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
        "tool": "s3mbura",
        "version": __version__,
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


# --- SARIF 2.1.0 ------------------------------------------------------------ #
# Lets findings flow into GitHub code scanning, DefectDojo, etc. The numeric
# "security-severity" is what those tools use to bucket results.
_SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}
_SARIF_SCORE = {
    Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0", Severity.INFO: "0.0",
}


def sarif_report(bus: FindingBus) -> dict[str, Any]:
    """Serialise findings as a SARIF 2.1.0 document."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in bus:
        if f.check_id not in rules:
            rules[f.check_id] = {
                "id": f.check_id,
                "name": f.check_id.replace(".", "-"),
                "shortDescription": {"text": f.title},
                "helpUri": _REPO_URL,
                "properties": {
                    "security-severity": _SARIF_SCORE[f.severity],
                    "tags": ["security", "s3", *f.references],
                },
            }
        text = f.title
        if f.remediation:
            text += f"  Remediation: {f.remediation}"
        results.append({
            "ruleId": f.check_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": text},
            "properties": {"severity": f.severity.value, "evidence": f.evidence},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f"s3://{f.resource}"}}
            }],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "s3mbura",
                "version": __version__,
                "informationUri": _REPO_URL,
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


def write_sarif(bus: FindingBus, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sarif_report(bus), fh, indent=2)
