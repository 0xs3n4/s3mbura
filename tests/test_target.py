"""Tests for the target resolver -- the four S3 addressing styles."""
from __future__ import annotations

import pytest

from s3mbura.target import Target, TargetParseError, resolve_target

BUCKET = "dev.huge-logistics.com"


@pytest.mark.parametrize(
    "raw, expected",
    [
        # 1. bare name
        (BUCKET, Target(bucket=BUCKET)),
        # 2. virtual-hosted, global
        (f"http://{BUCKET}.s3.amazonaws.com", Target(bucket=BUCKET)),
        # 2b. virtual-hosted, regional
        (
            f"https://{BUCKET}.s3.us-east-1.amazonaws.com",
            Target(bucket=BUCKET, region="us-east-1"),
        ),
        # 3. path-style, global
        (f"https://s3.amazonaws.com/{BUCKET}", Target(bucket=BUCKET)),
        # 3b. path-style, regional + trailing object path
        (
            f"https://s3.us-east-1.amazonaws.com/{BUCKET}/static/app.js",
            Target(bucket=BUCKET, region="us-east-1"),
        ),
        # 4. website endpoint (dash-region form)
        (
            f"http://{BUCKET}.s3-website-us-east-1.amazonaws.com",
            Target(bucket=BUCKET, region="us-east-1", website=True),
        ),
        # 4b. website endpoint (dot-region form)
        (
            f"http://{BUCKET}.s3-website.us-east-1.amazonaws.com",
            Target(bucket=BUCKET, region="us-east-1", website=True),
        ),
    ],
)
def test_resolve_styles(raw: str, expected: Target) -> None:
    got = resolve_target(raw)
    assert got.bucket == expected.bucket
    assert got.region == expected.region
    assert got.website == expected.website


def test_scheme_less_host_is_parsed_as_url() -> None:
    got = resolve_target(f"{BUCKET}.s3.amazonaws.com")
    assert got.bucket == BUCKET
    assert got.website is False


def test_bare_name_with_prefix_keeps_only_bucket() -> None:
    assert resolve_target("my-bucket/some/key").bucket == "my-bucket"


def test_empty_raises() -> None:
    with pytest.raises(TargetParseError):
        resolve_target("   ")


def test_path_style_without_bucket_raises() -> None:
    with pytest.raises(TargetParseError):
        resolve_target("https://s3.amazonaws.com/")
