"""Tests for DNS-based region discovery (no real DNS: a fake resolver)."""
from __future__ import annotations

import pytest

from s3mbura.dns_region import best_region, lookup, region_from_hostname


def _resolver(table: dict[str, tuple[str, list[str]]]):
    def resolve(name: str):
        if name not in table:
            raise OSError("getaddrinfo failed")
        canonical, aliases = table[name]
        return canonical, aliases, ["16.15.0.1"]
    return resolve


@pytest.mark.parametrize(
    ("host", "region"),
    [
        ("dev.example.com.s3-website-us-east-1.amazonaws.com", "us-east-1"),
        ("s3-website.eu-west-2.amazonaws.com", "eu-west-2"),
        ("s3-us-west-2-w.amazonaws.com", "us-west-2"),
        ("s3-r-w.ap-southeast-1.amazonaws.com", "ap-southeast-1"),
        ("s3.us-gov-west-1.amazonaws.com", "us-gov-west-1"),
        ("s3.cn-north-1.amazonaws.com.cn", "cn-north-1"),
        ("s3-1-w.amazonaws.com", None),
        ("us-east-1.example.com", None),  # not an AWS host
    ],
)
def test_region_from_hostname(host, region) -> None:
    assert region_from_hostname(host) == region


def test_custom_domain_cname_gives_region() -> None:
    # Shape of `dev.huge-logistics.com` as seen in the wild.
    resolve = _resolver({
        "dev.example.com": (
            "s3-website.us-east-1.amazonaws.com",
            ["dev.example.com", "dev.example.com.s3-website-us-east-1.amazonaws.com"],
        ),
        "dev.example.com.s3.amazonaws.com": (
            "s3-w.us-east-1.amazonaws.com",
            ["dev.example.com.s3.amazonaws.com", "s3-1-w.amazonaws.com"],
        ),
    })
    results = {r.source: r for r in lookup("dev.example.com", resolve)}
    assert results["cname"].region == "us-east-1"
    assert results["endpoint"].ambiguous is True
    assert best_region(list(results.values())) == "us-east-1"


def test_endpoint_lookup_non_default_region_is_trusted() -> None:
    resolve = _resolver({
        "logs-bucket.s3.amazonaws.com": ("s3-us-west-2-w.amazonaws.com",
                                         ["logs-bucket.s3.amazonaws.com"]),
    })
    results = lookup("logs-bucket", resolve)
    assert [r.source for r in results] == ["endpoint"]
    assert results[0].ambiguous is False
    assert best_region(results) == "us-west-2"


def test_endpoint_us_east_1_alone_is_not_trusted() -> None:
    # S3 answers us-east-1 even for names that do not exist.
    resolve = _resolver({
        "ghost.s3.amazonaws.com": ("s3-w.us-east-1.amazonaws.com",
                                   ["ghost.s3.amazonaws.com", "s3-1-w.amazonaws.com"]),
    })
    assert best_region(lookup("ghost", resolve)) is None


def test_region_in_bucket_name_is_ignored() -> None:
    resolve = _resolver({
        "eu-west-1-logs.s3.amazonaws.com": (
            "s3-w.us-east-1.amazonaws.com",
            ["eu-west-1-logs.s3.amazonaws.com", "s3-1-w.amazonaws.com"],
        ),
    })
    (result,) = lookup("eu-west-1-logs", resolve)
    assert result.region == "us-east-1"


def test_dns_failure_returns_nothing() -> None:
    assert lookup("dev.example.com", _resolver({})) == []
