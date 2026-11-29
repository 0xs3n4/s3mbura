"""Tests for Phase 5 versioning & recovery.

moto emulates versioning, delete markers and GetObjectVersion, so the recovery
logic is tested end to end against a real boto3 client. A fake covers the
access-denied path.
"""
from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from s3mbura.checks.versioning import VersionRecoveryCheck
from s3mbura.findings import FindingBus
from s3mbura.models import Severity
from s3mbura.registry import CheckContext, RunOptions
from s3mbura.target import Target
from s3mbura.versions import collect_versions, recoverable_deleted, version_stats


@pytest.fixture
def _creds(monkeypatch):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SECURITY_TOKEN",
              "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(k, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


def _versioned_bucket_with_deleted_secret(c):
    c.create_bucket(Bucket="vers-bucket")
    c.put_bucket_versioning(Bucket="vers-bucket", VersioningConfiguration={"Status": "Enabled"})
    c.put_object(Bucket="vers-bucket", Key="secret.txt", Body=b"v1-password")
    c.put_object(Bucket="vers-bucket", Key="secret.txt", Body=b"v2-password")
    c.delete_object(Bucket="vers-bucket", Key="secret.txt")  # lays a delete marker on top
    c.put_object(Bucket="vers-bucket", Key="keep.txt", Body=b"still here")


def test_collect_and_recoverable(_creds) -> None:
    with mock_aws():
        c = boto3.client("s3", region_name="us-east-1")
        _versioned_bucket_with_deleted_secret(c)

        versions = collect_versions(c, "vers-bucket")
        stats = version_stats(versions)
        assert stats["delete_markers"] == 1

        recoverable = recoverable_deleted(versions)
        keys = {k for k, _ in recoverable}
        assert keys == {"secret.txt"}  # keep.txt is not deleted

        # The recovered version id really fetches the old bytes.
        _, vid = recoverable[0]
        body = c.get_object(Bucket="vers-bucket", Key="secret.txt", VersionId=vid)["Body"].read()
        assert body == b"v2-password"


def test_check_reports_recoverable_deleted(_creds) -> None:
    with mock_aws():
        c = boto3.client("s3", region_name="us-east-1")
        _versioned_bucket_with_deleted_secret(c)

        bus = FindingBus()
        ctx = CheckContext(Target(bucket="vers-bucket", region="us-east-1"), bus,
                           RunOptions(signed=True))
        ctx.shared["exists"] = True
        ctx.s3_client = lambda region=None: c
        VersionRecoveryCheck().run(ctx)

        finding = next(f for f in bus if f.check_id == "bucket.versioning-recovery")
        assert finding.severity is Severity.MEDIUM  # signed run
        assert finding.evidence["recoverable_count"] == 1
        assert finding.evidence["verified_recoverable"] == 1  # HeadObject confirmed
        assert ctx.shared["recoverable_versions"]


def test_no_versions_emits_nothing(_creds) -> None:
    with mock_aws():
        c = boto3.client("s3", region_name="us-east-1")
        c.create_bucket(Bucket="plain")
        c.put_object(Bucket="plain", Key="a.txt", Body=b"x")

        bus = FindingBus()
        ctx = CheckContext(Target(bucket="plain", region="us-east-1"), bus,
                           RunOptions(signed=True))
        ctx.shared["exists"] = True
        ctx.s3_client = lambda region=None: c
        VersionRecoveryCheck().run(ctx)
        # Non-versioned bucket: no recovery finding.
        assert [f for f in bus if f.check_id == "bucket.versioning-recovery"] == []


def test_access_denied_is_silent() -> None:
    class Denied:
        def list_object_versions(self, **_kw):
            raise ClientError(
                {"Error": {"Code": "AccessDenied"}, "ResponseMetadata": {"HTTPStatusCode": 403}},
                "ListObjectVersions")

    bus = FindingBus()
    ctx = CheckContext(Target(bucket="b"), bus, RunOptions())
    ctx.shared["exists"] = True
    ctx.s3_client = lambda region=None: Denied()
    VersionRecoveryCheck().run(ctx)
    assert len(bus) == 0
