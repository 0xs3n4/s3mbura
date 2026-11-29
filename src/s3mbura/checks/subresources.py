"""Phase 2 check: the sub-resource sweep -- the "complete" part of s3mbura.

A bucket is not just data; it carries a dozen-plus *sub-resources* that each
answer a separate ``GET /<bucket>?<subresource>`` call: its ACL, its policy, the
Public Access Block, default encryption, versioning, logging, CORS, website
config, ownership controls, and more. Mature auditors read every one of them;
BucketLoot reads none and S3Scanner reads only a few. This check reads them all.

Design
------
Each sub-resource is a tiny *probe* -- one function that maps to exactly one S3
API call, so the code reads like the API itself. Every probe goes through a
single ``_call`` helper that normalises the three outcomes that matter:

  * **readable**        -> the config came back; interpret it, emit a finding.
  * **not configured**  -> a specific "...NotFound / NoSuch..." error, which is
                           itself meaningful (e.g. *no default encryption set*).
  * **access denied**   -> normal for a locked bucket; recorded once as a summary
                           rather than fifteen noisy findings.

Severities are anchored to the CIS AWS Foundations Benchmark and the AWS
Foundational Security Best Practices (FSBP) S3 controls, so a finding means the
same thing an auditor using those frameworks would expect.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from botocore.exceptions import ClientError

from ..models import Finding, Severity
from ..registry import CheckContext, register

# --- AWS canonical group URIs used in ACL grants ---------------------------
_ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
_AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
_PUBLIC_GROUPS = {
    _ALL_USERS: "AllUsers (anyone on the internet)",
    _AUTH_USERS: "AuthenticatedUsers (any authenticated AWS principal)",
}

# Error codes that mean "access denied" rather than "feature not configured".
_DENIED_CODES = {"AccessDenied", "AllAccessDisabled", "Forbidden", "MethodNotAllowed"}

# Concurrency for the independent sub-resource probes.
_SWEEP_WORKERS = 8


@dataclass(slots=True)
class ApiResult:
    """Normalised outcome of one GetBucket* call."""

    method: str
    ok: bool
    data: dict[str, Any] | None = None
    error_code: str | None = None
    http_status: int | None = None

    @property
    def denied(self) -> bool:
        return self.error_code in _DENIED_CODES


def _call(client: Any, method: str, bucket: str) -> ApiResult:
    """Invoke ``client.<method>(Bucket=bucket)`` and classify the result.

    Never raises for an AWS-level error: a ClientError is folded into an
    ``ApiResult`` so each probe can decide what the error *means* for security.
    """
    try:
        data = getattr(client, method)(Bucket=bucket)
        return ApiResult(method=method, ok=True, data=data)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        meta = exc.response.get("ResponseMetadata", {})
        return ApiResult(
            method=method,
            ok=False,
            error_code=err.get("Code"),
            http_status=meta.get("HTTPStatusCode"),
        )


# --------------------------------------------------------------------------- #
# Emit helpers
# --------------------------------------------------------------------------- #
def _emit(
    ctx: CheckContext,
    check_id: str,
    title: str,
    severity: Severity,
    *,
    evidence: dict[str, Any] | None = None,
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


def _note_denied(ctx: CheckContext, result: ApiResult) -> None:
    ctx.shared.setdefault("subresource_denied", []).append(result.method)


def _signal(ctx: CheckContext, key: str, value: Any) -> None:
    """Stash a structured access signal for the Phase 3 effective-access check."""
    ctx.shared.setdefault("access_signals", {})[key] = value


def _emit_unexpected(ctx: CheckContext, check_id: str, result: ApiResult) -> None:
    _emit(
        ctx,
        check_id,
        f"Unexpected error reading {result.method}: {result.error_code}",
        Severity.INFO,
        evidence={"method": result.method, "error": result.error_code,
                  "http_status": result.http_status},
    )


# --------------------------------------------------------------------------- #
# Individual probes -- one per S3 sub-resource API
# --------------------------------------------------------------------------- #
def probe_acl(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_acl", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.acl", r)

    grants = (r.data or {}).get("Grants", [])
    public = []
    for g in grants:
        grantee = g.get("Grantee", {})
        uri = grantee.get("URI")
        if grantee.get("Type") == "Group" and uri in _PUBLIC_GROUPS:
            public.append({"group": _PUBLIC_GROUPS[uri], "permission": g.get("Permission")})

    _signal(ctx, "acl_public", public or False)

    if not public:
        # ACL readable but no public grants. Reading it anonymously is itself a
        # (mild) signal, so note the access mode.
        _emit(
            ctx, "bucket.acl",
            "Bucket ACL readable; no public grants",
            Severity.LOW if not ctx.options.signed else Severity.INFO,
            evidence={"auth": "anonymous" if not ctx.options.signed else "signed",
                      "grant_count": len(grants)},
        )
        return

    # A public WRITE-type grant is far worse than a public READ.
    write_perms = {"WRITE", "WRITE_ACP", "FULL_CONTROL"}
    worst = Severity.CRITICAL if any(p["permission"] in write_perms for p in public) else Severity.HIGH
    _emit(
        ctx, "bucket.acl",
        "Bucket ACL grants public access",
        worst,
        evidence={"public_grants": public},
        remediation=(
            "Remove the AllUsers/AuthenticatedUsers grants, enable S3 Block "
            "Public Access, and prefer BucketOwnerEnforced (ACLs disabled)."
        ),
        references=["CIS AWS Foundations 2.1.5", "AWS FSBP S3.2 / S3.3"],
    )


def probe_policy(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_policy", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if r.error_code == "NoSuchBucketPolicy":
        return _emit(ctx, "bucket.policy", "No bucket policy attached", Severity.INFO)
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.policy", r)

    raw = (r.data or {}).get("Policy", "{}")
    try:
        doc = json.loads(raw)
    except (TypeError, ValueError):
        return _emit(ctx, "bucket.policy", "Bucket policy present (unparseable)",
                     Severity.INFO, evidence={"raw": raw[:500]})

    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    unconditioned, conditioned = [], []
    for stmt in statements:
        if not _is_public_allow(stmt):
            continue
        summary = {"actions": stmt.get("Action"), "conditioned": "Condition" in stmt}
        (conditioned if "Condition" in stmt else unconditioned).append(summary)

    _signal(ctx, "policy_public",
            "unconditioned" if unconditioned else "conditional" if conditioned else False)

    if unconditioned:
        _emit(
            ctx, "bucket.policy",
            "Bucket policy grants public access (unconditioned)",
            Severity.HIGH,
            evidence={"public_statements": unconditioned},
            remediation="Scope the Principal, add conditions, or enable Block Public Access.",
            references=["AWS FSBP S3.6"],
        )
    elif conditioned:
        # Exactly the lab's shape: public Principal, but gated by a condition
        # (e.g. s3:delimiter). Public, yet only for requests of a certain form.
        _emit(
            ctx, "bucket.policy",
            "Bucket policy grants conditional public access",
            Severity.MEDIUM,
            evidence={"conditional_statements": conditioned},
            remediation="Confirm the condition is intended; conditional public access is still public.",
            references=["AWS FSBP S3.6"],
        )
    else:
        _emit(ctx, "bucket.policy", "Bucket policy present; no public statements",
              Severity.INFO, evidence={"statement_count": len(statements)})


def _is_public_allow(stmt: dict[str, Any]) -> bool:
    if stmt.get("Effect") != "Allow":
        return False
    principal = stmt.get("Principal")
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        if aws == "*" or (isinstance(aws, list) and "*" in aws):
            return True
    return False


def probe_policy_status(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_policy_status", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if r.error_code == "NoSuchBucketPolicy":
        return  # already reported by probe_policy
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.policy-status", r)

    is_public = (r.data or {}).get("PolicyStatus", {}).get("IsPublic", False)
    _signal(ctx, "policy_status_public", bool(is_public))
    if is_public:
        _emit(
            ctx, "bucket.policy-status",
            "S3 reports the bucket policy as PUBLIC",
            Severity.HIGH,
            evidence={"is_public": True},
            remediation="Review the policy and enable Block Public Access.",
            references=["AWS FSBP S3.1"],
        )


def probe_public_access_block(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_public_access_block", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if r.error_code == "NoSuchPublicAccessBlockConfiguration":
        _signal(ctx, "bpa", "missing")
        return _emit(
            ctx, "bucket.public-access-block",
            "Block Public Access is NOT configured on the bucket",
            Severity.MEDIUM,
            remediation="Enable all four Block Public Access settings on the bucket.",
            references=["CIS AWS Foundations 2.1.5", "AWS FSBP S3.8"],
        )
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.public-access-block", r)

    cfg = (r.data or {}).get("PublicAccessBlockConfiguration", {})
    keys = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
    disabled = [k for k in keys if not cfg.get(k, False)]
    _signal(ctx, "bpa", "partial" if disabled else "full")
    if disabled:
        _emit(
            ctx, "bucket.public-access-block",
            "Block Public Access is only partially enabled",
            Severity.MEDIUM,
            evidence={"disabled_settings": disabled, "config": cfg},
            remediation="Enable all four Block Public Access settings.",
            references=["CIS AWS Foundations 2.1.5", "AWS FSBP S3.8"],
        )
    else:
        _emit(ctx, "bucket.public-access-block",
              "Block Public Access fully enabled", Severity.INFO, evidence={"config": cfg})


def probe_encryption(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_encryption", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if r.error_code == "ServerSideEncryptionConfigurationNotFoundError":
        # Since Jan 2023 S3 encrypts new objects with SSE-S3 by default, so this
        # is "no *explicit* policy" rather than "plaintext" -- hence LOW.
        return _emit(
            ctx, "bucket.encryption",
            "No explicit default-encryption configuration set",
            Severity.LOW,
            remediation="Set an explicit default encryption rule (SSE-S3 or SSE-KMS).",
            references=["AWS FSBP S3.4"],
        )
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.encryption", r)

    rules = (r.data or {}).get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
    algo = None
    if rules:
        algo = rules[0].get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
    _emit(ctx, "bucket.encryption", f"Default encryption enabled ({algo})",
          Severity.INFO, evidence={"algorithm": algo, "rules": rules})


def probe_versioning(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_versioning", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.versioning", r)

    status = (r.data or {}).get("Status")  # "Enabled" | "Suspended" | None
    mfa = (r.data or {}).get("MFADelete")   # "Enabled" | "Disabled" | None
    ctx.shared["versioning"] = status
    if status == "Enabled":
        _emit(ctx, "bucket.versioning", "Object versioning enabled", Severity.INFO,
              evidence={"status": status, "mfa_delete": mfa})
    else:
        _emit(
            ctx, "bucket.versioning",
            "Object versioning is not enabled",
            Severity.LOW,
            evidence={"status": status or "Disabled"},
            remediation="Enable versioning to protect against overwrite/deletion.",
            references=["AWS FSBP S3.14"],
        )


def probe_logging(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_logging", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.logging", r)

    enabled = (r.data or {}).get("LoggingEnabled")
    if enabled:
        _emit(ctx, "bucket.logging", "Server access logging enabled", Severity.INFO,
              evidence={"target_bucket": enabled.get("TargetBucket"),
                        "target_prefix": enabled.get("TargetPrefix")})
    else:
        _emit(
            ctx, "bucket.logging",
            "Server access logging is disabled",
            Severity.MEDIUM,
            remediation="Enable server access logging to a dedicated log bucket.",
            references=["CIS AWS Foundations 2.6", "AWS FSBP S3.9"],
        )


def probe_cors(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_cors", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if r.error_code == "NoSuchCORSConfiguration":
        return  # no CORS is the safe default; nothing to report
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.cors", r)

    rules = (r.data or {}).get("CORSRules", [])
    wildcard = [rule for rule in rules if "*" in rule.get("AllowedOrigins", [])]
    if wildcard:
        _emit(
            ctx, "bucket.cors",
            "CORS allows any origin (*)",
            Severity.MEDIUM,
            evidence={"wildcard_rules": wildcard},
            remediation="Restrict AllowedOrigins to the specific origins that need access.",
        )
    else:
        _emit(ctx, "bucket.cors", "CORS configured (no wildcard origin)",
              Severity.INFO, evidence={"rule_count": len(rules)})


def probe_website(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_website", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if r.error_code == "NoSuchWebsiteConfiguration":
        return
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.website", r)

    _emit(
        ctx, "bucket.website",
        "Static website hosting is enabled",
        Severity.LOW,
        evidence={"index": (r.data or {}).get("IndexDocument"),
                  "error": (r.data or {}).get("ErrorDocument")},
        remediation="Website hosting usually implies public objects; confirm that is intended.",
    )


def probe_ownership(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_ownership_controls", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if r.error_code == "OwnershipControlsNotFoundError":
        return _emit(ctx, "bucket.ownership", "No object-ownership controls set",
                     Severity.INFO)
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.ownership", r)

    rules = (r.data or {}).get("OwnershipControls", {}).get("Rules", [])
    setting = rules[0].get("ObjectOwnership") if rules else None
    if setting == "BucketOwnerEnforced":
        _emit(ctx, "bucket.ownership", "Object Ownership = BucketOwnerEnforced (ACLs disabled)",
              Severity.INFO, evidence={"object_ownership": setting})
    else:
        _emit(
            ctx, "bucket.ownership",
            f"Object Ownership = {setting} (ACLs still in effect)",
            Severity.LOW,
            evidence={"object_ownership": setting},
            remediation="Prefer BucketOwnerEnforced to disable ACLs entirely.",
        )


def probe_tagging(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_tagging", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if r.error_code == "NoSuchTagSet":
        return
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.tagging", r)
    tags = (r.data or {}).get("TagSet", [])
    _emit(ctx, "bucket.tagging", f"Bucket has {len(tags)} tag(s)", Severity.INFO,
          evidence={"tags": tags})


def probe_lifecycle(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_lifecycle_configuration", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if r.error_code == "NoSuchLifecycleConfiguration":
        return
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.lifecycle", r)
    rules = (r.data or {}).get("Rules", [])
    _emit(ctx, "bucket.lifecycle", f"Lifecycle configured ({len(rules)} rule(s))",
          Severity.INFO, evidence={"rule_count": len(rules)})


def probe_replication(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_replication", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if r.error_code == "ReplicationConfigurationNotFoundError":
        return
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.replication", r)
    cfg = (r.data or {}).get("ReplicationConfiguration", {})
    _emit(ctx, "bucket.replication",
          f"Replication configured ({len(cfg.get('Rules', []))} rule(s))",
          Severity.INFO)


def probe_notifications(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_notification_configuration", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.notifications", r)
    data = r.data or {}
    targets = {k: len(v) for k in
               ("TopicConfigurations", "QueueConfigurations", "LambdaFunctionConfigurations")
               if (v := data.get(k))}
    if targets:
        _emit(ctx, "bucket.notifications", "Event notifications configured",
              Severity.INFO, evidence={"targets": targets})


def probe_request_payment(ctx: CheckContext, client: Any) -> None:
    r = _call(client, "get_bucket_request_payment", ctx.target.bucket)
    if r.denied:
        return _note_denied(ctx, r)
    if not r.ok:
        return _emit_unexpected(ctx, "bucket.request-payment", r)
    payer = (r.data or {}).get("Payer")
    if payer == "Requester":
        _emit(ctx, "bucket.request-payment", "Requester Pays is enabled",
              Severity.INFO, evidence={"payer": payer})


# Order matters only for readable output: permissions first, then config.
PROBES: list[Callable[[CheckContext, Any], None]] = [
    probe_acl,
    probe_policy,
    probe_policy_status,
    probe_public_access_block,
    probe_ownership,
    probe_encryption,
    probe_versioning,
    probe_logging,
    probe_cors,
    probe_website,
    probe_lifecycle,
    probe_tagging,
    probe_replication,
    probe_notifications,
    probe_request_payment,
]


class SubResourceSweepCheck:
    """Reads every bucket sub-resource and turns each into a finding."""

    id = "bucket.subresources"
    order = 30

    def run(self, ctx: CheckContext) -> None:
        if ctx.shared.get("exists") is False:
            return  # existence check already said 404; nothing to sweep

        region = ctx.shared.get("region") or ctx.target.region
        client = ctx.s3_client(region)

        import logging
        from concurrent.futures import ThreadPoolExecutor

        log = logging.getLogger("s3mbura")

        # Pre-create the shared containers the probes append to, so concurrent
        # probes never race to initialise them (per-op append/assign is atomic
        # under the GIL; the bus is lock-guarded).
        ctx.shared.setdefault("access_signals", {})
        ctx.shared.setdefault("subresource_denied", [])

        def _safe(probe):
            try:
                probe(ctx, client)
            except Exception as exc:  # noqa: BLE001 - isolate one bad probe
                log.warning("sub-resource probe %s failed: %s", probe.__name__, exc)

        # The 15 probes are independent I/O-bound calls on a thread-safe boto3
        # client, so they run concurrently -- roughly an order of magnitude
        # faster than serial on a reachable bucket.
        workers = min(_SWEEP_WORKERS, len(PROBES))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(_safe, PROBES))

        denied = ctx.shared.get("subresource_denied", [])
        if denied:
            # One concise line instead of a dozen "access denied" findings.
            _emit(
                ctx, "bucket.subresources",
                f"{len(denied)} sub-resource(s) not readable (access denied)",
                Severity.INFO,
                evidence={"denied_methods": denied,
                          "auth": "anonymous" if not ctx.options.signed else "signed"},
            )


register(SubResourceSweepCheck())
