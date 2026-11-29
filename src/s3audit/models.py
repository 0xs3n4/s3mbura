"""Core data model: the Finding and its severity scale.

Everything the tool discovers is expressed as a Finding and pushed onto the
FindingBus (see ``findings.py``). Keeping a single, well-defined result object
is what lets checks stay independent of how results are printed or stored.
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Ordered severity scale. Inherits from ``str`` so it serialises cleanly."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self.value]


_SEVERITY_ORDER: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(slots=True)
class Finding:
    """A single result emitted by a check.

    Attributes:
        check_id:    stable identifier of the check that produced it
                     (e.g. ``bucket.acl.public-read``).
        title:       short human-readable summary.
        severity:    see :class:`Severity`.
        resource:    the thing the finding is about (bucket name / ARN / URL).
        evidence:    structured proof (headers, API response fragments, keys).
        remediation: how to fix it, one or two sentences.
        references:  external anchors (CIS AWS Benchmark / AWS FSBP ids, docs).
        timestamp:   unix epoch when the finding was created.
    """

    check_id: str
    title: str
    severity: Severity
    resource: str
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data
