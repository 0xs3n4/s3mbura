"""Phase 4 check: condition-aware object listing.

Builds on Phase 3's finding that plain listing is denied. It discovers whether
the bucket policy allows listing *for a particular request shape* (the
``s3:delimiter`` case and friends), and if so recovers the readable key tree,
reporting the inferred policy shape. The recovered keys are stashed in
``ctx.shared['keys']`` for Phase 5/6 to consume.
"""
from __future__ import annotations

import logging

from botocore.exceptions import ClientError

from ..listing import probe_condition, walk_tree
from ..models import Finding, Severity
from ..registry import CheckContext, register

log = logging.getLogger("s3mbura")

_SAMPLE = 20       # how many keys to show in evidence
_MAX_KEYS = 100_000  # safety cap so a huge bucket can't exhaust memory

# ListObjectsV2 argument -> the S3 policy condition key it maps to.
_SHAPE_TO_CONDITION = {"Delimiter": "s3:delimiter", "Prefix": "s3:prefix",
                       "MaxKeys": "s3:max-keys"}


def _describe_shape(shape: dict) -> str:
    """Human description of the policy shape inferred from a working request."""
    parts = [f"{_SHAPE_TO_CONDITION.get(k, k)}={v!r}" for k, v in sorted(shape.items())]
    return (
        "s3:ListBucket is allowed only for requests carrying "
        + ", ".join(parts)
        + " (a condition-key restriction, not a bypass)"
    )


def _emit(ctx, check_id, title, severity, **kw):
    ctx.bus.emit(Finding(check_id=check_id, title=title, severity=severity,
                         resource=ctx.target.bucket, **kw))


class ConditionAwareListCheck:
    id = "bucket.listing"
    order = 50

    def run(self, ctx: CheckContext) -> None:
        if ctx.shared.get("exists") is False:
            return

        region = ctx.shared.get("region") or ctx.target.region
        bucket = ctx.target.bucket
        try:
            client = ctx.s3_client(region)
        except Exception as exc:  # noqa: BLE001
            log.warning("listing: could not build client: %s", exc)
            return

        try:
            shape = probe_condition(client, bucket)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            _emit(ctx, self.id, f"Listing probe returned {code}", Severity.INFO,
                  evidence={"error": code})
            return

        if shape is None:
            _emit(ctx, self.id, "Object listing denied under all probed request shapes",
                  Severity.INFO, evidence={"auth": self._auth(ctx)})
            return

        conditioned = shape != {}
        auth = self._auth(ctx)

        # A delimiter-shaped grant lets us recover the whole tree by recursion.
        if "Delimiter" in shape:
            walk = walk_tree(client, bucket, delimiter=shape["Delimiter"],
                             prefix=shape.get("Prefix", ""))
            keys = walk.keys
            ctx.shared["keys"] = keys
            ctx.shared.setdefault("anon_access", set())
            if auth == "anonymous":
                ctx.shared["anon_access"].add("list")
            _emit(
                ctx, self.id,
                (f"Objects listable via conditioned request "
                 f"(delimiter={shape['Delimiter']!r}); recovered {len(keys)} key(s)"),
                Severity.HIGH,
                evidence={
                    "required_request_shape": shape,
                    "inferred_policy": _describe_shape(shape),
                    "key_count": len(keys),
                    "sample_keys": keys[:_SAMPLE],
                    "denied_prefixes": walk.denied_prefixes,
                    "truncated": walk.truncated,
                    "auth": auth,
                },
                remediation=("Confirm the conditional public listing is intended; "
                             "conditional public access is still public."),
                references=["AWS FSBP S3.2"],
            )
            return

        # Permitted without a delimiter: stream the flat listing.
        from ..listing import iter_keys
        keys = []
        try:
            for key in iter_keys(client, bucket, **shape):
                keys.append(key)
                if len(keys) >= _MAX_KEYS:
                    break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            _emit(ctx, self.id, f"Listing failed mid-stream ({code})", Severity.INFO,
                  evidence={"error": code, "partial_key_count": len(keys)})
            return

        ctx.shared["keys"] = keys
        if auth == "anonymous":
            ctx.shared.setdefault("anon_access", set()).add("list")
        _emit(
            ctx, self.id,
            f"Objects are listable{' (conditioned)' if conditioned else ''}; "
            f"{len(keys)} key(s)",
            Severity.HIGH if auth == "anonymous" else Severity.MEDIUM,
            evidence={"required_request_shape": shape or "none (plain list)",
                      "key_count": len(keys), "sample_keys": keys[:_SAMPLE], "auth": auth},
            remediation="Restrict s3:ListBucket to intended principals.",
            references=["AWS FSBP S3.2"],
        )

    @staticmethod
    def _auth(ctx: CheckContext) -> str:
        return "signed" if ctx.options.signed else "anonymous"


register(ConditionAwareListCheck())
