"""Tests for Phase 4 condition-aware listing.

* **moto** validates the real mechanics: streaming/pagination and delimiter
  recursion against a genuine boto3 client.
* **Fake clients** validate the condition logic moto cannot (it does not
  evaluate policy conditions): plain list denied but a delimiter-shaped request
  permitted, and per-prefix denial during the tree walk.
"""
from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from s3mbura.checks.listing import ConditionAwareListCheck
from s3mbura.findings import FindingBus
from s3mbura.listing import iter_keys, probe_condition, stream_pages, walk_tree
from s3mbura.models import Severity
from s3mbura.registry import CheckContext, RunOptions
from s3mbura.target import Target


def _client_error(code: str = "AccessDenied") -> ClientError:
    return ClientError({"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": 403}},
                       "ListObjectsV2")


# --------------------------------------------------------------------------- #
# Fakes for the condition logic
# --------------------------------------------------------------------------- #
class PlainDeniedFake:
    """Denies any list without a Delimiter; serves a tree when Delimiter is set."""

    def __init__(self, tree, denied_prefixes=()):
        self.tree = tree
        self.denied = set(denied_prefixes)

    def list_objects_v2(self, **kw):
        if "Delimiter" not in kw:
            raise _client_error("AccessDenied")
        prefix = kw.get("Prefix", "")
        if prefix in self.denied:
            raise _client_error("AccessDenied")
        contents, cps = self.tree.get(prefix, ([], []))
        return {
            "Contents": [{"Key": k} for k in contents],
            "CommonPrefixes": [{"Prefix": p} for p in cps],
            "IsTruncated": False,
        }


def test_probe_finds_delimiter_shape() -> None:
    fake = PlainDeniedFake({"": ([], [])})
    assert probe_condition(fake, "b") == {"Delimiter": "/"}


def test_probe_returns_none_when_all_denied() -> None:
    class AllDenied:
        def list_objects_v2(self, **_kw):
            raise _client_error("AccessDenied")

    assert probe_condition(AllDenied(), "b") is None


def test_probe_plain_allowed_returns_empty_shape() -> None:
    class Open:
        def list_objects_v2(self, **_kw):
            return {"Contents": [], "IsTruncated": False}

    assert probe_condition(Open(), "b") == {}


def test_walk_tree_recurses_and_skips_denied_prefixes() -> None:
    tree = {
        "": (["index.html"], ["admin/", "static/"]),
        "static/": (["static/app.js"], []),
        # "admin/" is denied
    }
    fake = PlainDeniedFake(tree, denied_prefixes=["admin/"])
    result = walk_tree(fake, "b", delimiter="/")
    assert set(result.keys) == {"index.html", "static/app.js"}
    assert result.denied_prefixes == ["admin/"]


# --------------------------------------------------------------------------- #
# moto: real pagination + delimiter recursion
# --------------------------------------------------------------------------- #
@pytest.fixture
def _creds(monkeypatch):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SECURITY_TOKEN",
              "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(k, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


def test_moto_iter_keys_and_pagination(_creds) -> None:
    with mock_aws():
        c = boto3.client("s3", region_name="us-east-1")
        c.create_bucket(Bucket="data")
        for key in ("index.html", "a/1.txt", "a/2.txt", "b/1.txt"):
            c.put_object(Bucket="data", Key=key, Body=b"x")

        assert set(iter_keys(c, "data")) == {"index.html", "a/1.txt", "a/2.txt", "b/1.txt"}

        # MaxKeys=1 forces continuation-token paging; all keys still returned.
        pages = list(stream_pages(c, "data", MaxKeys=1))
        assert len(pages) == 4

        # Delimiter recursion recovers the same full set.
        walk = walk_tree(c, "data", delimiter="/")
        assert set(walk.keys) == {"index.html", "a/1.txt", "a/2.txt", "b/1.txt"}


# --------------------------------------------------------------------------- #
# Check-level: the conditioned-listing finding
# --------------------------------------------------------------------------- #
def _ctx(**opts):
    bus = FindingBus()
    ctx = CheckContext(Target(bucket="b"), bus, RunOptions(**opts))
    ctx.shared["exists"] = True
    return bus, ctx


def _by_id(bus, cid):
    return [f for f in bus if f.check_id == cid]


def test_check_reports_conditioned_listing() -> None:
    tree = {
        "": (["index.html"], ["admin/", "static/"]),
        "static/": (["static/app.js"], []),
    }
    fake = PlainDeniedFake(tree, denied_prefixes=["admin/"])
    bus, ctx = _ctx()
    ctx.s3_client = lambda region=None: fake

    ConditionAwareListCheck().run(ctx)

    (f,) = _by_id(bus, "bucket.listing")
    assert f.severity is Severity.HIGH
    assert f.evidence["required_request_shape"] == {"Delimiter": "/"}
    assert "delimiter" in f.evidence["inferred_policy"]
    assert set(ctx.shared["keys"]) == {"index.html", "static/app.js"}
    assert f.evidence["denied_prefixes"] == ["admin/"]
    assert "list" in ctx.shared["anon_access"]  # anonymous run


def test_check_reports_all_denied() -> None:
    class AllDenied:
        def list_objects_v2(self, **_kw):
            raise _client_error("AccessDenied")

    bus, ctx = _ctx()
    ctx.s3_client = lambda region=None: AllDenied()
    ConditionAwareListCheck().run(ctx)
    (f,) = _by_id(bus, "bucket.listing")
    assert f.severity is Severity.INFO
    assert "denied" in f.title.lower()


def test_check_skips_when_absent() -> None:
    bus, ctx = _ctx()
    ctx.shared["exists"] = False
    ctx.s3_client = lambda region=None: pytest.fail("should not build a client")
    ConditionAwareListCheck().run(ctx)
    assert len(bus) == 0
