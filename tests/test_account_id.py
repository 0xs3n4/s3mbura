"""Tests for owner-account-ID enumeration (s3:ResourceAccount brute force).

The STS and S3 calls are faked, so the whole digit-by-digit search is exercised
deterministically with no AWS. The fake S3 allows HeadObject exactly when the
candidate pattern StringLike-matches a chosen target account.
"""
from __future__ import annotations

import fnmatch
import json

from botocore.exceptions import ClientError

from s3mbura.account_id import build_session_policy, enumerate_account_id
from s3mbura.checks.account_id import AccountIdCheck
from s3mbura.findings import FindingBus
from s3mbura.registry import CheckContext, RunOptions
from s3mbura.target import Target

TARGET = "123456789012"


def _deny() -> ClientError:
    return ClientError({"Error": {"Code": "AccessDenied"},
                        "ResponseMetadata": {"HTTPStatusCode": 403}}, "HeadObject")


class FakeSTS:
    """assume_role echoes the policy's pattern back through the session token."""

    def __init__(self):
        self.calls = 0

    def assume_role(self, *, RoleArn, RoleSessionName, DurationSeconds, Policy):
        self.calls += 1
        pattern = json.loads(Policy)["Statement"][0]["Condition"]["StringLike"]["s3:ResourceAccount"]
        return {"Credentials": {"AccessKeyId": "A", "SecretAccessKey": "S",
                                "SessionToken": pattern}}


def _probe_factory(target=TARGET):
    def factory(creds):
        pattern = creds["SessionToken"]

        class FakeS3:
            def head_object(self, *, Bucket, Key):
                if fnmatch.fnmatch(target, pattern):
                    return {}
                raise _deny()

        return FakeS3()

    return factory


def test_build_session_policy_has_condition() -> None:
    doc = json.loads(build_session_policy("b", "k", "12*"))
    stmt = doc["Statement"][0]
    assert stmt["Condition"]["StringLike"]["s3:ResourceAccount"] == "12*"
    assert stmt["Resource"] == "arn:aws:s3:::b/k"


def test_enumerate_recovers_account_id() -> None:
    sts = FakeSTS()
    acct = enumerate_account_id(sts, _probe_factory(), bucket="b", key="k", role_arn="r")
    assert acct == TARGET
    assert sts.calls <= 120  # at most 10 digits x 12 positions


def test_enumerate_returns_none_when_no_match() -> None:
    # Target is only 11 digits -> the 12th position never matches.
    acct = enumerate_account_id(FakeSTS(), _probe_factory("12345678901"),
                                bucket="b", key="k", role_arn="r")
    assert acct is None


def test_enumerate_handles_assume_role_failure() -> None:
    class BadSTS:
        def assume_role(self, **_kw):
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "AssumeRole")

    assert enumerate_account_id(BadSTS(), _probe_factory(), bucket="b", key="k",
                                role_arn="r") is None


# --- check-level gating ----------------------------------------------------- #
def _ctx(**opts):
    bus = FindingBus()
    ctx = CheckContext(Target(bucket="b"), bus, RunOptions(**opts))
    ctx.shared["exists"] = True
    return bus, ctx


def test_check_disabled_by_default() -> None:
    bus, ctx = _ctx()
    AccountIdCheck().run(ctx)
    assert len(bus) == 0


def test_check_requires_role() -> None:
    bus, ctx = _ctx(account_id=True, signed=True)
    AccountIdCheck().run(ctx)
    assert any("--account-id-role" in f.title for f in bus)


def test_check_requires_key() -> None:
    bus, ctx = _ctx(account_id=True, signed=True, account_id_role="arn:aws:iam::1:role/r")
    # no keys stashed by listing
    AccountIdCheck().run(ctx)
    assert any("readable object key" in f.title for f in bus)
