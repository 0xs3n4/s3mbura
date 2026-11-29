"""Tests for the Phase 6 content & verified-secrets check.

moto serves the objects; AWS credential verification is monkeypatched so no
real STS call is made.
"""
from __future__ import annotations

import io
import zipfile

import boto3
import pytest
from moto import mock_aws

import s3mbura.checks.content as content_mod
from s3mbura.checks.content import ContentSecretsCheck
from s3mbura.findings import FindingBus
from s3mbura.models import Severity
from s3mbura.registry import CheckContext, RunOptions
from s3mbura.target import Target

AKIA = "AKIAIOSFODNN7EXAMPLE"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
LEAK = f"AWS_ACCESS_KEY_ID={AKIA}\naws_secret_access_key={SECRET}\n"


@pytest.fixture
def _creds(monkeypatch):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SECURITY_TOKEN",
              "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(k, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


def _ctx(client, keys, **opts):
    bus = FindingBus()
    ctx = CheckContext(Target(bucket="scan-bucket", region="us-east-1"), bus,
                       RunOptions(**opts))
    ctx.shared["exists"] = True
    ctx.shared["keys"] = keys
    ctx.s3_client = lambda region=None: client
    return bus, ctx


def _ids(bus):
    return [f.check_id for f in bus]


def test_download_off_emits_skip(_creds) -> None:
    with mock_aws():
        c = boto3.client("s3", region_name="us-east-1")
        c.create_bucket(Bucket="scan-bucket")
        c.put_object(Bucket="scan-bucket", Key="a.env", Body=LEAK.encode())
        bus, ctx = _ctx(c, ["a.env"])  # download defaults False
        ContentSecretsCheck().run(ctx)
        assert any("off" in f.title for f in bus)
        assert not any("aws-verified" in i for i in _ids(bus))


def test_verified_aws_key_is_critical(_creds, monkeypatch) -> None:
    monkeypatch.setattr(content_mod, "verify_aws_credentials",
                        lambda ak, sk: {"arn": "arn:aws:iam::111:user/leaked", "account": "111"})
    with mock_aws():
        c = boto3.client("s3", region_name="us-east-1")
        c.create_bucket(Bucket="scan-bucket")
        c.put_object(Bucket="scan-bucket", Key="config.env", Body=LEAK.encode())
        bus, ctx = _ctx(c, ["config.env"], download=True)
        ContentSecretsCheck().run(ctx)

        verified = [f for f in bus if f.check_id == "object.secrets.aws-verified"]
        assert verified and verified[0].severity is Severity.CRITICAL
        assert verified[0].evidence["caller_arn"].endswith("leaked")


def test_unverified_key_stays_high_not_critical(_creds, monkeypatch) -> None:
    monkeypatch.setattr(content_mod, "verify_aws_credentials", lambda ak, sk: None)
    with mock_aws():
        c = boto3.client("s3", region_name="us-east-1")
        c.create_bucket(Bucket="scan-bucket")
        c.put_object(Bucket="scan-bucket", Key="config.env", Body=LEAK.encode())
        bus, ctx = _ctx(c, ["config.env"], download=True)
        ContentSecretsCheck().run(ctx)

        assert not any(i == "object.secrets.aws-verified" for i in _ids(bus))
        assert any(i == "object.secrets.aws-access-key-id" for i in _ids(bus))


def test_scans_inside_zip(_creds, monkeypatch) -> None:
    monkeypatch.setattr(content_mod, "verify_aws_credentials", lambda ak, sk: None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("nested/creds.txt", LEAK)
    with mock_aws():
        c = boto3.client("s3", region_name="us-east-1")
        c.create_bucket(Bucket="scan-bucket")
        c.put_object(Bucket="scan-bucket", Key="archive.zip", Body=buf.getvalue())
        bus, ctx = _ctx(c, ["archive.zip"], download=True)
        ContentSecretsCheck().run(ctx)

        hits = [f for f in bus if f.check_id == "object.secrets.aws-access-key-id"]
        assert hits and "archive.zip!nested/creds.txt" in hits[0].evidence["source"]


def test_clean_object_reports_none(_creds) -> None:
    with mock_aws():
        c = boto3.client("s3", region_name="us-east-1")
        c.create_bucket(Bucket="scan-bucket")
        c.put_object(Bucket="scan-bucket", Key="readme.md", Body=b"# hello\nnothing secret here")
        bus, ctx = _ctx(c, ["readme.md"], download=True)
        ContentSecretsCheck().run(ctx)
        assert any("No secrets found" in f.title for f in bus)
