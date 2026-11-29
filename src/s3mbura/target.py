"""Target resolver: turn any user-supplied string into a canonical bucket.

S3 can be addressed four ways, and a complete tool must accept all of them:

  1. Bare name          dev.huge-logistics.com
  2. Virtual-hosted URL http://dev.huge-logistics.com.s3.amazonaws.com
  3. Path-style URL      https://s3.amazonaws.com/dev.huge-logistics.com
  4. Website endpoint    http://bucket.s3-website-us-east-1.amazonaws.com

This module normalises all of them to a :class:`Target` holding the bucket
name, an optional region hint, and whether the input pointed at the (non-REST,
no-TLS, non-listing) website endpoint.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

_AWS_SUFFIX = "amazonaws.com"
# AWS region token, e.g. us-east-1, eu-west-2, ap-southeast-1.
_REGION_RE = re.compile(r"[a-z]{2}-[a-z]+-\d")


class TargetParseError(ValueError):
    """Raised when a string cannot be understood as an S3 target."""


@dataclass(slots=True)
class Target:
    bucket: str
    region: str | None = None
    website: bool = False
    source: str = ""

    def __str__(self) -> str:
        bits = [self.bucket]
        if self.region:
            bits.append(f"region={self.region}")
        if self.website:
            bits.append("website-endpoint")
        return " ".join(bits)


def resolve_target(raw: str) -> Target:
    """Parse *raw* into a :class:`Target`. Raises :class:`TargetParseError`."""
    raw = raw.strip()
    if not raw:
        raise TargetParseError("empty target")

    work = raw
    if "://" not in work:
        # No scheme: either a bare bucket name or a scheme-less AWS host.
        if _AWS_SUFFIX in work.lower():
            work = "http://" + work
        else:
            # Treat as a plain bucket name; drop any trailing /prefix for now.
            return Target(bucket=work.split("/", 1)[0], source=raw)

    parsed = urlparse(work)
    host = parsed.netloc.split(":", 1)[0].lower()  # strip any :port
    path = parsed.path.lstrip("/")

    if _AWS_SUFFIX not in host:
        raise TargetParseError(f"not an S3/AWS host: {host!r}")

    website = "s3-website" in host
    region = _extract_region(host)
    labels = host.split(".")

    # Locate the 's3' marker label ('s3', 's3-website-...', 's3-us-east-1', ...).
    s3_index = next(
        (i for i, lab in enumerate(labels) if lab == "s3" or lab.startswith("s3-")),
        None,
    )
    if s3_index is None:
        raise TargetParseError(f"no S3 endpoint marker in host: {host!r}")

    if s3_index > 0:
        # Virtual-hosted style: everything before the marker is the bucket.
        bucket = ".".join(labels[:s3_index])
    else:
        # Path-style: the bucket is the first path segment.
        if not path:
            raise TargetParseError(f"path-style URL without a bucket: {raw!r}")
        bucket = path.split("/", 1)[0]

    if not bucket:
        raise TargetParseError(f"could not extract a bucket from: {raw!r}")

    return Target(bucket=bucket, region=region, website=website, source=raw)


def _extract_region(host: str) -> str | None:
    match = _REGION_RE.search(host)
    return match.group(0) if match else None
