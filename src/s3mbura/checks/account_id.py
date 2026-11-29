"""Phase 8 (extra) check: owner-account-ID enumeration.

Opt-in and noisy. Runs only under ``--account-id`` with signed credentials and a
``--account-id-role`` to assume. Picks a readable probe key from the listing
(or ``--account-id-key``) and recovers the owner account ID via the
``s3:ResourceAccount`` brute force in :mod:`s3mbura.account_id`.
"""
from __future__ import annotations

import logging

from ..account_id import enumerate_account_id
from ..models import Finding, Severity
from ..registry import CheckContext, register

log = logging.getLogger("s3mbura")


def _emit(ctx, title, severity, **kw):
    ctx.bus.emit(Finding(check_id="bucket.account-id", title=title, severity=severity,
                         resource=ctx.target.bucket, **kw))


def _probe_factory(region):
    """Return a factory: temp Credentials dict -> an S3 client signed with them."""
    import boto3
    from botocore.client import Config

    def factory(creds):
        return boto3.client(
            "s3", region_name=region,
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            config=Config(signature_version="s3v4"),
        )

    return factory


class AccountIdCheck:
    id = "bucket.account-id"
    order = 55  # after listing (50) so a readable key is available

    def run(self, ctx: CheckContext) -> None:
        if not ctx.options.account_id or ctx.shared.get("exists") is False:
            return

        role = ctx.options.account_id_role
        if not role:
            return _emit(ctx, "Account-ID enumeration needs --account-id-role ROLE_ARN",
                         Severity.INFO)
        if not ctx.options.signed:
            return _emit(ctx, "Account-ID enumeration needs credentials (--signed)",
                         Severity.INFO)

        key = ctx.options.account_id_key or next(iter(ctx.shared.get("keys", [])), None)
        if not key:
            return _emit(ctx,
                         "Account-ID enumeration needs a readable object key "
                         "(none found by listing; pass --account-id-key)",
                         Severity.INFO)

        region = ctx.shared.get("region") or ctx.target.region
        try:
            import boto3
            sts = boto3.Session(profile_name=ctx.options.profile).client("sts")
            account = enumerate_account_id(
                sts, _probe_factory(region),
                bucket=ctx.target.bucket, key=key, role_arn=role,
            )
        except Exception as exc:  # noqa: BLE001 - surface, never crash the run
            log.warning("account-id enumeration failed: %s", exc)
            return _emit(ctx, f"Account-ID enumeration errored: {exc}", Severity.INFO)

        if account:
            ctx.shared["owner_account_id"] = account
            _emit(
                ctx, f"Owner AWS account ID recovered: {account}",
                Severity.MEDIUM,
                evidence={"account_id": account, "probe_key": key, "method": "s3:ResourceAccount"},
                remediation=("Account ID is useful recon for an attacker. You cannot hide it "
                             "fully, but restrict public access so the probe object is not readable."),
                references=["Ben Bridts, s3:ResourceAccount enumeration (2021)"],
            )
        else:
            _emit(ctx, "Account-ID enumeration did not resolve (role, key or permissions)",
                  Severity.INFO, evidence={"probe_key": key})


register(AccountIdCheck())
