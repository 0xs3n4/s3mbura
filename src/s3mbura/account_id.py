"""Recover the AWS account ID that owns a bucket, via the ``s3:ResourceAccount``
condition key (Ben Bridts, 2021).

The idea: an identity-based policy can be conditioned on ``s3:ResourceAccount``,
and the operators allow wildcards. So we assume a role in *our own* account while
attaching an inline **session policy** that permits reading the target object
only when the owner account ``StringLike``-matches a pattern such as ``"12*"``.
We then make the request:

  * if the owner account matches the pattern -> our session policy allows it ->
    the request succeeds (the object is readable);
  * if it does not match -> implicit deny -> ``AccessDenied``.

Brute-forcing one digit at a time recovers all 12 digits in at most ~120
requests. This is deliberately noisy; it only runs when explicitly enabled, and
only against a bucket you are authorised to test.

Prerequisites (provided by the caller):
  * your own AWS credentials (``--signed``), able to ``sts:AssumeRole`` the role;
  * a role in your account (``--account-id-role``) broad enough that only the
    session policy constrains it (i.e. it allows ``s3:GetObject`` on the target);
  * a readable object key on the target (auto-picked from listing, or given).
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

from botocore.exceptions import ClientError

log = logging.getLogger("s3mbura")

_DENY_CODES = {"AccessDenied", "Forbidden", "403"}
ACCOUNT_ID_LENGTH = 12


def build_session_policy(bucket: str, key: str, pattern: str) -> str:
    """Inline session policy allowing GetObject only for a matching owner account."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/{key}",
            "Condition": {"StringLike": {"s3:ResourceAccount": pattern}},
        }],
    })


def _probe_allowed(s3_client: Any, bucket: str, key: str) -> bool:
    """True if HeadObject is permitted (our session policy's condition matched)."""
    try:
        s3_client.head_object(Bucket=bucket, Key=key)
        return True
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code"))
        # A deny means the pattern did not match the owner account. Any other
        # outcome means our policy allowed it and the bucket answered otherwise.
        return code not in _DENY_CODES


def enumerate_account_id(
    sts_client: Any,
    probe_factory: Callable[[dict[str, Any]], Any],
    *,
    bucket: str,
    key: str,
    role_arn: str,
    duration: int = 900,
    session_name: str = "s3mbura-acctid",
    on_progress: Callable[[str], None] | None = None,
) -> str | None:
    """Recover the owner account ID digit by digit, or ``None`` on failure.

    ``sts_client`` must expose ``assume_role``; ``probe_factory`` turns a
    Credentials dict into an S3 client used for the HeadObject probe. Both are
    injected so the logic is testable without AWS.
    """
    known = ""
    for _ in range(ACCOUNT_ID_LENGTH):
        for digit in "0123456789":
            pattern = f"{known}{digit}*"
            try:
                resp = sts_client.assume_role(
                    RoleArn=role_arn,
                    RoleSessionName=session_name,
                    DurationSeconds=duration,
                    Policy=build_session_policy(bucket, key, pattern),
                )
            except ClientError as exc:
                log.warning("assume_role failed during account-id enum: %s", exc)
                return None
            if _probe_allowed(probe_factory(resp["Credentials"]), bucket, key):
                known += digit
                if on_progress:
                    on_progress(known)
                break
        else:
            # No digit matched at this position: the technique cannot continue.
            return None
    return known
