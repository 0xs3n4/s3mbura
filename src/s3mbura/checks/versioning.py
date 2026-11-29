"""Phase 5 check: versioning & recovery of "deleted" objects.

Enumerates object versions and finds keys whose latest version is a delete
marker but which still have recoverable content underneath -- i.e. objects an
operator believes are gone. For a sample it confirms recoverability with
``HeadObject`` on the old ``VersionId`` (metadata only, no download). The
recoverable ``(key, version_id)`` pairs are stashed for Phase 6 content scanning.
"""
from __future__ import annotations

import logging

from botocore.exceptions import ClientError

from ..models import Finding, Severity
from ..registry import CheckContext, register
from ..versions import collect_versions, recoverable_deleted, version_stats

log = logging.getLogger("s3mbura")

_DENIED = {"AccessDenied", "AllAccessDisabled", "Forbidden"}
_VERIFY_SAMPLE = 10


def _emit(ctx, check_id, title, severity, **kw):
    ctx.bus.emit(Finding(check_id=check_id, title=title, severity=severity,
                         resource=ctx.target.bucket, **kw))


class VersionRecoveryCheck:
    id = "bucket.versioning-recovery"
    order = 60

    def run(self, ctx: CheckContext) -> None:
        if ctx.shared.get("exists") is False:
            return

        region = ctx.shared.get("region") or ctx.target.region
        bucket = ctx.target.bucket
        try:
            client = ctx.s3_client(region)
            versions = collect_versions(client, bucket)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code not in _DENIED:
                _emit(ctx, self.id, f"Object versions not enumerable ({code})",
                      Severity.INFO, evidence={"error": code})
            return
        except Exception as exc:  # noqa: BLE001
            log.warning("versioning check failed: %s", exc)
            return

        if not versions:
            return  # versioning off or empty; Phase 2 already reported the config

        stats = version_stats(versions)
        recoverable = recoverable_deleted(versions)

        if recoverable:
            confirmed = self._verify(client, bucket, recoverable[:_VERIFY_SAMPLE])
            ctx.shared["recoverable_versions"] = recoverable
            auth = "signed" if ctx.options.signed else "anonymous"
            _emit(
                ctx, self.id,
                f"{len(recoverable)} 'deleted' object(s) are recoverable via prior versions",
                Severity.HIGH if auth == "anonymous" else Severity.MEDIUM,
                evidence={
                    "recoverable_count": len(recoverable),
                    "verified_recoverable": confirmed,
                    "sample": [{"key": k, "version_id": v} for k, v in recoverable[:_VERIFY_SAMPLE]],
                    "auth": auth,
                    **stats,
                },
                remediation=("A delete marker does not erase data. Permanently delete "
                             "sensitive versions, or disable public access to versions."),
                references=["AWS FSBP S3.14"],
            )
        elif stats["delete_markers"] or stats["total_versions"] > stats["distinct_keys"]:
            _emit(
                ctx, self.id,
                "Historical object versions are retained",
                Severity.INFO,
                evidence=stats,
            )

    @staticmethod
    def _verify(client, bucket, sample) -> int:
        """Confirm recoverability with HeadObject on the old VersionId (no download)."""
        confirmed = 0
        for key, version_id in sample:
            try:
                client.head_object(Bucket=bucket, Key=key, VersionId=version_id)
                confirmed += 1
            except ClientError:
                pass
        return confirmed


register(VersionRecoveryCheck())
