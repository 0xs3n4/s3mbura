"""S3 client factory.

Two modes, both of which a real auditor needs:

  * anonymous  -> botocore UNSIGNED signer, to probe what the *public* sees.
  * signed     -> normal SigV4 using a named profile / default credentials.

Adaptive retry is enabled from the start (not left as "polish"): S3 answers
``503 SlowDown`` under load, and a scanner that ignores that is simply wrong.
botocore's adaptive mode handles exponential backoff with jitter for us.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

import boto3
from botocore import UNSIGNED
from botocore.client import Config

if TYPE_CHECKING:  # pragma: no cover - typing only
    from mypy_boto3_s3 import S3Client
else:
    S3Client = object

DEFAULT_REGION = "us-east-1"
_MAX_ATTEMPTS = 5


def make_s3_client(
    region: str | None = None,
    *,
    signed: bool = False,
    profile: str | None = None,
) -> "S3Client":
    """Build an S3 client.

    Args:
        region:  AWS region; falls back to us-east-1 (the global endpoint).
        signed:  if False (default) requests are sent unsigned/anonymous.
        profile: named AWS profile to use when ``signed`` is True.
    """
    config_kwargs: dict = {
        "region_name": region or DEFAULT_REGION,
        "retries": {"max_attempts": _MAX_ATTEMPTS, "mode": "adaptive"},
        "user_agent_extra": "s3mbura",
    }
    if not signed:
        config_kwargs["signature_version"] = UNSIGNED

    config = Config(**config_kwargs)
    session = boto3.Session(profile_name=profile) if signed else boto3.Session()
    return session.client("s3", config=config)
