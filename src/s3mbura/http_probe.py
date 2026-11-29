"""Low-level HTTP probe of an S3 bucket endpoint (Phase 1).

We deliberately speak the raw REST protocol here (stdlib ``http.client``) instead
of boto3, to *see* what an S3 request and response actually look like: a HEAD to
the path-style global endpoint, and the all-important ``x-amz-bucket-region``
response header that S3 returns even when it denies you.

Why path-style (``s3.amazonaws.com/<bucket>``) and not virtual-hosted:
  * The TLS certificate is for ``s3.amazonaws.com``, so dotted bucket names do
    not trip the cert-mismatch error that bites the virtual-hosted endpoint.
  * S3 still returns ``x-amz-bucket-region`` here, including on 301/403/404, so
    region is discoverable without access.

From Phase 2 on, boto3 handles this for the typed sub-resource APIs. This module
is where we learn the protocol by hand.
"""
from __future__ import annotations

import datetime as dt
import http.client
from dataclasses import dataclass, field

from .sigv4 import Credentials, authorization_header

GLOBAL_HOST = "s3.amazonaws.com"
DEFAULT_TIMEOUT = 15


@dataclass
class ProbeResult:
    status: int
    region: str | None
    headers: dict[str, str] = field(default_factory=dict)


def head_bucket(
    bucket: str,
    *,
    credentials: Credentials | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> ProbeResult:
    """Send ``HEAD /<bucket>`` to the global endpoint and read the result.

    Anonymous by default. If ``credentials`` are given, the request is signed by
    hand with :mod:`s3mbura.sigv4` -- proving our own signer works against real
    AWS, exactly as boto3 would.
    """
    path = f"/{bucket}"
    headers = {"Host": GLOBAL_HOST}

    if credentials is not None:
        amz_date = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        authorization, signed_headers, _ = authorization_header(
            method="HEAD",
            url=f"https://{GLOBAL_HOST}{path}",
            region="us-east-1",
            service="s3",
            credentials=credentials,
            amz_date=amz_date,
        )
        for name, value in signed_headers.items():
            headers[name] = value
        headers["Authorization"] = authorization

    conn = http.client.HTTPSConnection(GLOBAL_HOST, timeout=timeout)
    try:
        conn.request("HEAD", path, headers=headers)
        response = conn.getresponse()
        response.read()  # drain so the connection can be reused/closed cleanly
        received = {k.lower(): v for k, v in response.getheaders()}
        return ProbeResult(
            status=response.status,
            region=received.get("x-amz-bucket-region"),
            headers=received,
        )
    finally:
        conn.close()
