"""Phase-0 check: report the resolved target.

This does no network I/O yet. Its purpose is to prove the whole chain works --
target resolver -> check -> FindingBus -> reporters -- and to record how the
input was interpreted (which is itself useful context in a report). Later
phases (existence, permissions, listing, ...) plug in alongside it.
"""
from __future__ import annotations

from ..models import Finding, Severity
from ..registry import CheckContext, register


class TargetInfoCheck:
    id = "target.resolved"
    order = 10

    def run(self, ctx: CheckContext) -> None:
        t = ctx.target
        evidence = {
            "bucket": t.bucket,
            "region_hint": t.region,
            "website_endpoint": t.website,
            "input": t.source,
        }
        # Share the detected region so later checks can reuse it.
        if t.region:
            ctx.shared["region"] = t.region

        notes = []
        if t.website:
            notes.append(
                "Input points at the S3 *website* endpoint: it serves HTML, "
                "does not support TLS, and never lists objects. REST-endpoint "
                "checks will use s3.amazonaws.com instead."
            )

        ctx.bus.emit(
            Finding(
                check_id=self.id,
                title=f"Resolved target: {t.bucket}",
                severity=Severity.INFO,
                resource=t.bucket,
                evidence=evidence,
                remediation="",
                references=[],
            )
        )


register(TargetInfoCheck())
