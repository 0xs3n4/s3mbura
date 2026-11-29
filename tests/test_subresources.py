"""Tests for the Phase 2 sub-resource sweep.

Two layers:

* **FakeS3** -- a stand-in client that returns canned responses or raises the
  exact ``ClientError`` codes S3 uses. This exercises every interpretation
  branch (public ACL, conditional policy, missing BPA, denied summary, ...)
  deterministically, with no network and no mocking framework.
* **moto smoke test** -- runs the whole sweep against a real botocore client
  backed by moto, proving the probes drive the actual boto3 API without crashing.
"""
from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

import s3mbura.checks.subresources as sub
from s3mbura.checks.subresources import _ALL_USERS, _AUTH_USERS, SubResourceSweepCheck
from s3mbura.findings import FindingBus
from s3mbura.models import Severity
from s3mbura.registry import CheckContext, RunOptions
from s3mbura.target import Target


# --------------------------------------------------------------------------- #
# Test doubles / helpers
# --------------------------------------------------------------------------- #
def _client_error(code: str, op: str = "GetBucket", status: int = 403) -> ClientError:
    return ClientError(
        {"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": status}},
        op,
    )


class FakeS3:
    """Returns canned values per method name; anything unset -> AccessDenied."""

    def __init__(self, responses: dict[str, object]) -> None:
        self._responses = responses

    def __getattr__(self, name: str):
        def method(**_kwargs):
            if name not in self._responses:
                raise _client_error("AccessDenied", name)
            val = self._responses[name]
            if isinstance(val, Exception):
                raise val
            return val

        return method


def _ctx(signed: bool = False) -> tuple[FindingBus, CheckContext]:
    bus = FindingBus()
    ctx = CheckContext(Target(bucket="b"), bus, RunOptions(signed=signed))
    return bus, ctx


def _by_id(bus: FindingBus, check_id: str):
    return [f for f in bus if f.check_id == check_id]


def _grant(uri: str, perm: str) -> dict:
    return {"Grantee": {"Type": "Group", "URI": uri}, "Permission": perm}


# --------------------------------------------------------------------------- #
# _call classification
# --------------------------------------------------------------------------- #
def test_call_ok() -> None:
    r = sub._call(FakeS3({"get_bucket_acl": {"Grants": []}}), "get_bucket_acl", "b")
    assert r.ok and r.data == {"Grants": []}


def test_call_access_denied_is_flagged() -> None:
    r = sub._call(FakeS3({}), "get_bucket_acl", "b")
    assert not r.ok and r.denied and r.error_code == "AccessDenied"


def test_call_not_configured_is_not_denied() -> None:
    fake = FakeS3({"get_bucket_cors": _client_error("NoSuchCORSConfiguration")})
    r = sub._call(fake, "get_bucket_cors", "b")
    assert not r.ok and not r.denied and r.error_code == "NoSuchCORSConfiguration"


# --------------------------------------------------------------------------- #
# ACL
# --------------------------------------------------------------------------- #
def test_public_read_acl_is_high() -> None:
    bus, ctx = _ctx()
    sub.probe_acl(ctx, FakeS3({"get_bucket_acl": {"Grants": [_grant(_ALL_USERS, "READ")]}}))
    (f,) = _by_id(bus, "bucket.acl")
    assert f.severity is Severity.HIGH


def test_public_write_acl_is_critical() -> None:
    bus, ctx = _ctx()
    sub.probe_acl(ctx, FakeS3({"get_bucket_acl": {"Grants": [_grant(_ALL_USERS, "WRITE")]}}))
    (f,) = _by_id(bus, "bucket.acl")
    assert f.severity is Severity.CRITICAL


def test_authenticated_users_grant_detected() -> None:
    bus, ctx = _ctx()
    sub.probe_acl(ctx, FakeS3({"get_bucket_acl": {"Grants": [_grant(_AUTH_USERS, "READ")]}}))
    (f,) = _by_id(bus, "bucket.acl")
    assert f.severity is Severity.HIGH


def test_private_acl_no_public_grants() -> None:
    bus, ctx = _ctx(signed=True)
    owner = {"Grantee": {"Type": "CanonicalUser", "ID": "x"}, "Permission": "FULL_CONTROL"}
    sub.probe_acl(ctx, FakeS3({"get_bucket_acl": {"Grants": [owner]}}))
    (f,) = _by_id(bus, "bucket.acl")
    assert f.severity is Severity.INFO


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #
def test_unconditioned_public_policy_is_high() -> None:
    bus, ctx = _ctx()
    policy = '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject"}]}'
    sub.probe_policy(ctx, FakeS3({"get_bucket_policy": {"Policy": policy}}))
    (f,) = _by_id(bus, "bucket.policy")
    assert f.severity is Severity.HIGH


def test_conditional_public_policy_is_medium() -> None:
    # The lab's shape: public Principal, gated by s3:delimiter.
    bus, ctx = _ctx()
    policy = (
        '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:ListBucket",'
        '"Condition":{"StringEquals":{"s3:delimiter":"/"}}}]}'
    )
    sub.probe_policy(ctx, FakeS3({"get_bucket_policy": {"Policy": policy}}))
    (f,) = _by_id(bus, "bucket.policy")
    assert f.severity is Severity.MEDIUM


def test_no_bucket_policy_is_info() -> None:
    bus, ctx = _ctx()
    sub.probe_policy(ctx, FakeS3({"get_bucket_policy": _client_error("NoSuchBucketPolicy")}))
    (f,) = _by_id(bus, "bucket.policy")
    assert f.severity is Severity.INFO


def test_policy_status_public_is_high() -> None:
    bus, ctx = _ctx()
    sub.probe_policy_status(
        ctx, FakeS3({"get_bucket_policy_status": {"PolicyStatus": {"IsPublic": True}}})
    )
    (f,) = _by_id(bus, "bucket.policy-status")
    assert f.severity is Severity.HIGH


# --------------------------------------------------------------------------- #
# Public Access Block
# --------------------------------------------------------------------------- #
def test_bpa_missing_is_medium() -> None:
    bus, ctx = _ctx()
    sub.probe_public_access_block(
        ctx, FakeS3({"get_public_access_block":
                     _client_error("NoSuchPublicAccessBlockConfiguration")})
    )
    (f,) = _by_id(bus, "bucket.public-access-block")
    assert f.severity is Severity.MEDIUM


def test_bpa_partial_is_medium() -> None:
    bus, ctx = _ctx()
    cfg = {"PublicAccessBlockConfiguration": {
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": False, "RestrictPublicBuckets": False}}
    sub.probe_public_access_block(ctx, FakeS3({"get_public_access_block": cfg}))
    (f,) = _by_id(bus, "bucket.public-access-block")
    assert f.severity is Severity.MEDIUM
    assert set(f.evidence["disabled_settings"]) == {"BlockPublicPolicy", "RestrictPublicBuckets"}


def test_bpa_full_is_info() -> None:
    bus, ctx = _ctx()
    cfg = {"PublicAccessBlockConfiguration": {
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True}}
    sub.probe_public_access_block(ctx, FakeS3({"get_public_access_block": cfg}))
    (f,) = _by_id(bus, "bucket.public-access-block")
    assert f.severity is Severity.INFO


# --------------------------------------------------------------------------- #
# Encryption / versioning / logging / cors / website
# --------------------------------------------------------------------------- #
def test_encryption_set_is_info() -> None:
    bus, ctx = _ctx()
    data = {"ServerSideEncryptionConfiguration":
            {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]}}
    sub.probe_encryption(ctx, FakeS3({"get_bucket_encryption": data}))
    (f,) = _by_id(bus, "bucket.encryption")
    assert f.severity is Severity.INFO and f.evidence["algorithm"] == "aws:kms"


def test_encryption_missing_is_low() -> None:
    bus, ctx = _ctx()
    sub.probe_encryption(
        ctx, FakeS3({"get_bucket_encryption":
                     _client_error("ServerSideEncryptionConfigurationNotFoundError")})
    )
    (f,) = _by_id(bus, "bucket.encryption")
    assert f.severity is Severity.LOW


def test_versioning_enabled_shares_state() -> None:
    bus, ctx = _ctx()
    sub.probe_versioning(ctx, FakeS3({"get_bucket_versioning": {"Status": "Enabled"}}))
    (f,) = _by_id(bus, "bucket.versioning")
    assert f.severity is Severity.INFO and ctx.shared["versioning"] == "Enabled"


def test_versioning_disabled_is_low() -> None:
    bus, ctx = _ctx()
    sub.probe_versioning(ctx, FakeS3({"get_bucket_versioning": {}}))
    (f,) = _by_id(bus, "bucket.versioning")
    assert f.severity is Severity.LOW


def test_logging_disabled_is_medium() -> None:
    bus, ctx = _ctx()
    sub.probe_logging(ctx, FakeS3({"get_bucket_logging": {}}))
    (f,) = _by_id(bus, "bucket.logging")
    assert f.severity is Severity.MEDIUM


def test_cors_wildcard_is_medium() -> None:
    bus, ctx = _ctx()
    data = {"CORSRules": [{"AllowedOrigins": ["*"], "AllowedMethods": ["GET"]}]}
    sub.probe_cors(ctx, FakeS3({"get_bucket_cors": data}))
    (f,) = _by_id(bus, "bucket.cors")
    assert f.severity is Severity.MEDIUM


def test_website_enabled_is_low() -> None:
    bus, ctx = _ctx()
    sub.probe_website(ctx, FakeS3({"get_bucket_website": {"IndexDocument": {"Suffix": "index.html"}}}))
    (f,) = _by_id(bus, "bucket.website")
    assert f.severity is Severity.LOW


# --------------------------------------------------------------------------- #
# Full run: denied summary + not-exists skip
# --------------------------------------------------------------------------- #
def test_denied_summary_collapses_noise() -> None:
    bus, ctx = _ctx()
    ctx.s3_client = lambda region=None: FakeS3({})  # every probe -> AccessDenied
    SubResourceSweepCheck().run(ctx)
    summary = _by_id(bus, "bucket.subresources")
    assert len(summary) == 1
    assert summary[0].evidence["denied_methods"]  # non-empty list
    # No per-sub-resource findings leaked through.
    assert _by_id(bus, "bucket.acl") == []


def test_sweep_skips_when_bucket_absent() -> None:
    bus, ctx = _ctx()
    ctx.shared["exists"] = False
    called = False

    def _should_not_run(region=None):
        nonlocal called
        called = True
        return FakeS3({})

    ctx.s3_client = _should_not_run
    SubResourceSweepCheck().run(ctx)
    assert called is False and len(bus) == 0


# --------------------------------------------------------------------------- #
# moto smoke test: real botocore client, whole sweep, no crash
# --------------------------------------------------------------------------- #
@pytest.fixture
def _aws_creds(monkeypatch):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SECURITY_TOKEN",
              "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(k, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


def test_moto_full_sweep_runs(_aws_creds) -> None:
    with mock_aws():
        boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="smoke-bucket")

        bus = FindingBus()
        ctx = CheckContext(
            Target(bucket="smoke-bucket", region="us-east-1"),
            bus,
            RunOptions(signed=True),
        )
        ctx.shared["exists"] = True
        SubResourceSweepCheck().run(ctx)

        # A fresh bucket: versioning off (LOW) and access logging off (MEDIUM).
        assert _by_id(bus, "bucket.versioning")[0].severity is Severity.LOW
        assert _by_id(bus, "bucket.logging")[0].severity is Severity.MEDIUM
        # And nothing public on a default bucket.
        assert _by_id(bus, "bucket.acl")[0].severity is not Severity.HIGH
