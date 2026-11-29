"""Phase 1 check: does the bucket exist, can we reach it, and where does it live?

Interprets a single ``HEAD /<bucket>`` against the global endpoint:

  * 200            -> exists and HeadBucket is permitted (public-ish signal).
  * 403            -> exists, but access is denied (the normal locked-bucket case).
  * 301 / 307 / 400 -> exists, in another region; the redirect carries the region.
  * 404            -> does not exist (stop; later checks can skip).

Region is taken from the ``x-amz-bucket-region`` response header and stashed in
``ctx.shared['region']`` so every later check reuses it. DNS (the bucket's own
CNAME and ``<bucket>.s3.amazonaws.com``, see :mod:`s3mbura.dns_region`) is kept
as evidence, used as a fallback when the header is missing, and reported when it
disagrees with the header. Existence is stashed in ``ctx.shared['exists']``.
"""
from __future__ import annotations

from ..dns_region import best_region
from ..dns_region import lookup as dns_lookup
from ..http_probe import head_bucket
from ..models import Finding, Severity
from ..registry import CheckContext, register
from ..sigv4 import Credentials


class ExistenceCheck:
    id = "bucket.existence"
    order = 20

    def run(self, ctx: CheckContext) -> None:
        credentials = _resolve_credentials(ctx) if ctx.options.signed else None
        auth_label = "hand-signed SigV4" if credentials else "anonymous"

        try:
            result = head_bucket(ctx.target.bucket, credentials=credentials)
        except Exception as exc:  # noqa: BLE001 - surface network errors as a finding
            ctx.bus.emit(
                Finding(
                    check_id=self.id,
                    title=f"Could not reach S3 for {ctx.target.bucket}",
                    severity=Severity.INFO,
                    resource=ctx.target.bucket,
                    evidence={"error": str(exc), "auth": auth_label},
                )
            )
            return

        dns = dns_lookup(ctx.target.bucket)
        dns_region = best_region(dns)

        if result.region:
            region, region_source = result.region, "x-amz-bucket-region header"
        elif ctx.target.region:
            region, region_source = ctx.target.region, "target URL"
        elif dns_region:
            region, region_source = dns_region, "DNS"
        else:
            region, region_source = None, None
        if region:
            ctx.shared["region"] = region

        status = result.status
        base_evidence = {
            "http_status": status,
            "region": region,
            "region_source": region_source,
            "auth": auth_label,
        }
        if dns:
            base_evidence["region_dns"] = {d.source: d.as_evidence() for d in dns}
        where = f" in {region}" if region else ""

        mismatched = [
            d for d in dns
            if result.region and not d.ambiguous and d.region != result.region
        ]
        if mismatched:
            ctx.bus.emit(
                Finding(
                    check_id=self.id,
                    title=(
                        f"Region sources disagree: header says {result.region}, DNS "
                        + ", ".join(f"{d.source} says {d.region}" for d in mismatched)
                    ),
                    severity=Severity.INFO,
                    resource=ctx.target.bucket,
                    evidence={
                        "header_region": result.region,
                        "region_dns": {d.source: d.as_evidence() for d in mismatched},
                    },
                    remediation=(
                        "A CNAME pointing at an S3 endpoint in another region can be "
                        "stale; check the DNS record still targets the intended bucket."
                    ),
                )
            )

        if status == 404:
            ctx.shared["exists"] = False
            ctx.bus.emit(
                Finding(
                    check_id=self.id,
                    title="Bucket does not exist",
                    severity=Severity.INFO,
                    resource=ctx.target.bucket,
                    evidence=base_evidence,
                )
            )
            return

        ctx.shared["exists"] = True

        if status == 200:
            ctx.bus.emit(
                Finding(
                    check_id=self.id,
                    title=f"Bucket exists{where}; HeadBucket succeeded ({auth_label})",
                    # Anonymous HeadBucket succeeding is a mild openness signal.
                    severity=Severity.LOW if credentials is None else Severity.INFO,
                    resource=ctx.target.bucket,
                    evidence=base_evidence,
                    remediation=(
                        "If anonymous HeadBucket is unintended, review the bucket "
                        "policy and enable S3 Block Public Access."
                    ),
                    references=["AWS Foundational Security Best Practices: S3 public access"],
                )
            )
        elif status == 403:
            ctx.bus.emit(
                Finding(
                    check_id=self.id,
                    title=f"Bucket exists{where} but access is denied (locked bucket)",
                    severity=Severity.INFO,
                    resource=ctx.target.bucket,
                    evidence=base_evidence,
                )
            )
        elif status in (301, 307, 400):
            ctx.bus.emit(
                Finding(
                    check_id=self.id,
                    title=f"Bucket exists; region redirect resolved to {region}",
                    severity=Severity.INFO,
                    resource=ctx.target.bucket,
                    evidence=base_evidence,
                )
            )
        else:
            ctx.bus.emit(
                Finding(
                    check_id=self.id,
                    title=f"Bucket exists{where}; unexpected HeadBucket status {status}",
                    severity=Severity.INFO,
                    resource=ctx.target.bucket,
                    evidence=base_evidence,
                )
            )


def _resolve_credentials(ctx: CheckContext) -> Credentials | None:
    """Pull static credentials from the configured profile / environment.

    boto3 is used only to *locate* credentials; the actual request is then signed
    by our own SigV4 code in :mod:`s3mbura.sigv4`.
    """
    try:
        import boto3

        session = boto3.Session(profile_name=ctx.options.profile)
        resolved = session.get_credentials()
        if resolved is None:
            return None
        frozen = resolved.get_frozen_credentials()
        return Credentials(frozen.access_key, frozen.secret_key, frozen.token)
    except Exception:  # noqa: BLE001 - missing creds is not fatal, fall back to anon
        return None


register(ExistenceCheck())
