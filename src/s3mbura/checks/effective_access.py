"""Phase 3 check: effective access -- what can an outsider *actually* do?

The Phase 2 sweep reads configuration (ACL, policy, Block Public Access). But
configuration is a promise; this check measures reality. It answers the one
question an auditor cares about most:

    "With no credentials, what can someone actually read or write here?"

It does that two ways, and reconciles them:

  * **Empirically** -- with an anonymous (unsigned) client it tries to *list*
    the bucket and to *read* one sampled object via ``HeadObject`` (metadata
    only, so nothing is downloaded). Success is proof, not inference.
  * **From configuration** -- it folds the Phase 2 signals together, honouring
    the real precedence rule: **Block Public Access overrides** public ACLs and
    policies. So "the policy looks public" plus "BPA is fully on" means *not*
    publicly reachable, and the check says so.

Write access is only ever tested under ``--active``: a canary ``PutObject`` with
a random key. Per the tool's ethics, **s3mbura never deletes** -- not even its
own canary -- so on success it reports the key it left behind for the operator
to remove.
"""
from __future__ import annotations

import logging
import secrets

from botocore.exceptions import ClientError

from ..aws_client import make_s3_client
from ..models import Finding, Severity
from ..registry import CheckContext, register

_DENIED_CODES = {"AccessDenied", "AllAccessDisabled", "Forbidden"}

log = logging.getLogger("s3mbura")


def _anonymous_client(region: str | None):
    """An unsigned client -- indirected so tests can substitute a fake."""
    return make_s3_client(region, signed=False)


def _emit(
    ctx: CheckContext,
    check_id: str,
    title: str,
    severity: Severity,
    *,
    evidence: dict | None = None,
    remediation: str = "",
    references: list[str] | None = None,
) -> None:
    ctx.bus.emit(
        Finding(
            check_id=check_id,
            title=title,
            severity=severity,
            resource=ctx.target.bucket,
            evidence=evidence or {},
            remediation=remediation,
            references=references or [],
        )
    )


class EffectiveAccessCheck:
    id = "bucket.effective-access"
    order = 40

    def run(self, ctx: CheckContext) -> None:
        if ctx.shared.get("exists") is False:
            return

        region = ctx.shared.get("region") or ctx.target.region
        caps: set[str] = set()

        self._anonymous_read_probe(ctx, region, caps)
        if ctx.options.active:
            self._write_probe(ctx, region, caps)

        self._verdict(ctx, caps)

    # -- empirical: anonymous read ----------------------------------------- #
    def _anonymous_read_probe(self, ctx: CheckContext, region, caps: set[str]) -> None:
        bucket = ctx.target.bucket
        try:
            anon = _anonymous_client(region)
        except Exception as exc:  # noqa: BLE001 - client build failure is non-fatal
            log.warning("could not build anonymous client: %s", exc)
            return

        # 1) Can an anonymous user LIST the bucket?
        sample_key = None
        try:
            resp = anon.list_objects_v2(Bucket=bucket, MaxKeys=1)
            caps.add("list")
            contents = resp.get("Contents", [])
            sample_key = contents[0]["Key"] if contents else None
            _emit(
                ctx, "bucket.anon-list",
                "Bucket is anonymously listable",
                Severity.HIGH,
                evidence={"key_count_hint": resp.get("KeyCount"), "sample_key": sample_key},
                remediation="Remove public list permission and enable Block Public Access.",
                references=["CIS AWS Foundations 2.1.5", "AWS FSBP S3.2"],
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code not in _DENIED_CODES:
                log.debug("anon list returned %s", code)

        # 2) Can an anonymous user READ an object? HeadObject = metadata only,
        #    so this confirms read access without downloading content.
        if sample_key is not None:
            try:
                anon.head_object(Bucket=bucket, Key=sample_key)
                caps.add("read")
                _emit(
                    ctx, "bucket.anon-read",
                    "Objects are anonymously readable",
                    Severity.HIGH,
                    evidence={"sample_key": sample_key},
                    remediation="Remove public read permission; enable Block Public Access.",
                    references=["AWS FSBP S3.2"],
                )
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code not in _DENIED_CODES:
                    log.debug("anon head_object returned %s", code)

    # -- empirical: write probe (gated by --active) ------------------------ #
    def _write_probe(self, ctx: CheckContext, region, caps: set[str]) -> None:
        bucket = ctx.target.bucket
        anon = not ctx.options.signed
        key = f"s3mbura-canary-{secrets.token_hex(8)}.txt"
        try:
            client = ctx.s3_client(region)
            client.put_object(
                Bucket=bucket, Key=key,
                Body=b"s3mbura write-probe canary; safe to delete",
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code not in _DENIED_CODES:
                log.debug("write probe returned %s", code)
            return  # denied -> not writable, which is the healthy outcome
        except Exception as exc:  # noqa: BLE001 - never let the probe crash the run
            log.warning("write probe failed: %s", exc)
            return

        # PutObject succeeded. We deliberately do NOT delete the canary.
        if anon:
            caps.add("write")
        _emit(
            ctx, "bucket.anon-write" if anon else "bucket.auth-write",
            "Bucket accepts anonymous object writes" if anon
            else "Bucket accepts authenticated object writes (your credentials)",
            Severity.CRITICAL if anon else Severity.INFO,
            evidence={"canary_key": key, "auth": "anonymous" if anon else "signed",
                      "note": "object left in place; s3mbura never deletes"},
            remediation=(
                f"Delete the canary object '{key}', remove public/overbroad "
                "s3:PutObject, and enable Block Public Access."
            ),
            references=["CIS AWS Foundations 2.1.5", "AWS FSBP S3.3"],
        )

    # -- reconcile config with empirical results --------------------------- #
    def _verdict(self, ctx: CheckContext, caps: set[str]) -> None:
        signals = ctx.shared.get("access_signals", {})
        notes: list[str] = []

        bpa = signals.get("bpa")
        config_says_public = bool(
            signals.get("acl_public")
            or signals.get("policy_public") == "unconditioned"
            or signals.get("policy_status_public")
        )

        if bpa == "full" and config_says_public:
            notes.append(
                "Public ACL/policy grants are present but Block Public Access is "
                "fully enabled, which overrides them -- not publicly reachable."
            )
        elif bpa == "full":
            notes.append("Block Public Access fully enabled.")

        if signals.get("policy_public") == "conditional":
            notes.append(
                "Policy grants conditional public access; plain listing is denied "
                "but a condition-aware probe (later phase) may still read it."
            )

        if caps:
            label = "+".join(sorted(caps))
            _emit(
                ctx, self.id,
                f"Effective anonymous access: {label}",
                Severity.INFO,  # roll-up; the discrete findings carry the severity
                evidence={"capabilities": sorted(caps), "config_notes": notes},
            )
        else:
            _emit(
                ctx, self.id,
                "No anonymous access confirmed empirically",
                Severity.INFO,
                evidence={"capabilities": [], "config_notes": notes},
            )


register(EffectiveAccessCheck())
