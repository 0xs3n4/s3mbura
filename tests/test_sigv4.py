"""SigV4 correctness.

The strong proof is the *oracle test*: for real S3 requests, our hand-rolled
signer must produce byte-for-byte the same Authorization header as botocore --
the reference implementation that AWS itself accepts. If they match, our
canonical request, string-to-sign, signing-key chain and signature are all
correct. The remaining tests pin structural details (header order, query
encoding) and one universally-known constant.
"""
from __future__ import annotations

import hashlib

import botocore.auth as ba
import pytest
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials as BotoCredentials

from s3mbura.sigv4 import (
    EMPTY_PAYLOAD_SHA256,
    Credentials,
    authorization_header,
    build_canonical_request,
)

ACCESS = "AKIDEXAMPLE"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Requests without a query string: our dict-based query encoding and botocore's
# raw-URL path differ only in how a pre-encoded URL query is treated, which never
# arises here (we always build query from params, like boto3 does).
ORACLE_CASES = [
    ("HEAD", "https://s3.amazonaws.com/dev.huge-logistics.com"),
    ("GET", "https://s3.amazonaws.com/my.bucket.with.dots"),
    ("HEAD", "https://s3.us-east-1.amazonaws.com/bucket"),
]


@pytest.mark.parametrize("method, url", ORACLE_CASES)
def test_matches_botocore_reference(method: str, url: str) -> None:
    # Let botocore sign first, then reuse the exact timestamp it chose so the
    # two signatures are comparable.
    req = AWSRequest(method=method, url=url)
    ba.S3SigV4Auth(BotoCredentials(ACCESS, SECRET), "s3", "us-east-1").add_auth(req)
    amz_date = req.headers["X-Amz-Date"]

    mine, _, _ = authorization_header(
        method=method,
        url=url,
        region="us-east-1",
        service="s3",
        credentials=Credentials(ACCESS, SECRET),
        amz_date=amz_date,
    )
    assert mine == req.headers["Authorization"]


def test_empty_payload_constant_is_sha256_of_empty() -> None:
    assert EMPTY_PAYLOAD_SHA256 == hashlib.sha256(b"").hexdigest()


def test_signed_headers_are_lowercased_and_sorted() -> None:
    _, signed = build_canonical_request(
        "GET",
        "/",
        {},
        {"X-Amz-Date": "20150830T123600Z", "Host": "s3.amazonaws.com"},
        EMPTY_PAYLOAD_SHA256,
    )
    assert signed == "host;x-amz-date"


def test_canonical_query_is_sorted_and_percent_encoded() -> None:
    # Phase 4 signs listing requests; lock the params-style encoding now:
    # keys sorted, reserved characters (/ and space) percent-encoded.
    cr, _ = build_canonical_request(
        "GET",
        "/",
        {"prefix": "a b/", "delimiter": "/"},
        {"host": "s3.amazonaws.com"},
        EMPTY_PAYLOAD_SHA256,
    )
    canonical_query = cr.splitlines()[2]
    assert canonical_query == "delimiter=%2F&prefix=a%20b%2F"
