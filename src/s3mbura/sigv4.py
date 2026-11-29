"""A from-scratch AWS Signature Version 4 signer.

This module exists to *learn* how AWS authenticates a request instead of letting
boto3 hide it. Phase 1 signs requests by hand with this code; from Phase 2 on we
use boto3's typed clients for the richer bucket sub-resource APIs.

The whole algorithm is four stages:

  1. Canonical request  -- a deterministic text form of the HTTP request.
  2. String to sign      -- algorithm + timestamp + scope + hash(canonical req).
  3. Signing key         -- HMAC chain that scopes your secret to date/region/service.
  4. Signature           -- HMAC(signing key, string to sign).

Correctness is pinned in tests against AWS's official SigV4 test vectors, so the
implementation is verifiable, not just plausible.

Reference: AWS General Reference, "Signing AWS API requests".
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, urlsplit

ALGORITHM = "AWS4-HMAC-SHA256"
# SHA-256 of the empty string -- the payload hash for any body-less request.
EMPTY_PAYLOAD_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@dataclass(frozen=True)
class Credentials:
    access_key: str
    secret_key: str
    session_token: str | None = None


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def derive_signing_key(secret_key: str, date_stamp: str, region: str, service: str) -> bytes:
    """Stage 3: the four-step HMAC chain.

    Each step narrows the key to a date, then region, then service, then the
    fixed string 'aws4_request'. This is *why* a captured signature cannot be
    replayed against another day, region, or service.
    """
    k_date = _hmac(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    return _hmac(k_service, "aws4_request")


def _canonical_headers(headers: dict[str, str]) -> tuple[str, str]:
    # Lowercase names, collapse internal whitespace in values, sort by name.
    norm = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    signed_headers = ";".join(sorted(norm))
    canonical = "".join(f"{name}:{norm[name]}\n" for name in sorted(norm))
    return canonical, signed_headers


def build_canonical_request(
    method: str,
    uri_path: str,
    query: dict[str, str],
    headers: dict[str, str],
    payload_hash: str,
) -> tuple[str, str]:
    """Stage 1. Returns (canonical_request, signed_headers)."""
    canonical_uri = quote(uri_path or "/", safe="/-_.~")
    canonical_query = "&".join(
        f"{quote(key, safe='-_.~')}={quote(query[key], safe='-_.~')}"
        for key in sorted(query)
    )
    canonical_headers, signed_headers = _canonical_headers(headers)
    # The six lines below ARE the AWS SigV4 canonical request, in spec order;
    # the explicit list documents that structure better than an f-string would.
    canonical_request = "\n".join(  # noqa: FLY002
        [
            method.upper(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )
    return canonical_request, signed_headers


def build_string_to_sign(amz_date: str, scope: str, canonical_request: str) -> str:
    """Stage 2."""
    return "\n".join(
        [ALGORITHM, amz_date, scope, _sha256_hex(canonical_request.encode("utf-8"))]
    )


def authorization_header(
    *,
    method: str,
    url: str,
    region: str,
    service: str,
    credentials: Credentials,
    amz_date: str,
    payload: bytes = b"",
    extra_headers: dict[str, str] | None = None,
) -> tuple[str, dict[str, str], str]:
    """High-level signer for S3 requests.

    Returns ``(authorization_value, headers_to_send, signature)``. The caller
    must send *every* header in ``headers_to_send`` plus ``Authorization``, and
    the request must match exactly (same host, path, query, body).

    ``amz_date`` is 'YYYYMMDDTHHMMSSZ' in UTC. S3 requires the
    ``x-amz-content-sha256`` header, which this adds for you.
    """
    split = urlsplit(url)
    uri_path = split.path or "/"
    query = dict(parse_qsl(split.query, keep_blank_values=True))

    date_stamp = amz_date[:8]
    payload_hash = _sha256_hex(payload) if payload else EMPTY_PAYLOAD_SHA256

    headers = {
        "host": split.netloc,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
    }
    if credentials.session_token:
        headers["x-amz-security-token"] = credentials.session_token
    if extra_headers:
        headers.update({k.lower(): v for k, v in extra_headers.items()})

    canonical_request, signed_headers = build_canonical_request(
        method, uri_path, query, headers, payload_hash
    )
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = build_string_to_sign(amz_date, scope, canonical_request)

    signing_key = derive_signing_key(credentials.secret_key, date_stamp, region, service)
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    authorization = (
        f"{ALGORITHM} Credential={credentials.access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return authorization, headers, signature
