"""Region discovery from DNS, a second opinion next to ``x-amz-bucket-region``.

Two lookups, both stdlib only (``socket.gethostbyname_ex`` returns the CNAME
chain as aliases plus the canonical name):

  * ``cname``    -- resolve the bucket name itself. A bucket named after a domain
    (``dev.example.com``) is often CNAMEd to its S3 endpoint, e.g.
    ``dev.example.com.s3-website-us-east-1.amazonaws.com``, which spells out the
    region.
  * ``endpoint`` -- resolve ``<bucket>.s3.amazonaws.com``. S3's DNS answers with
    a regional host (``s3-us-west-2-w.amazonaws.com``). Caveat: names S3 does not
    know (and legacy us-east-1 buckets) fall back to us-east-1, so a us-east-1
    answer here is *ambiguous*; any other region is meaningful.

The HTTP header stays authoritative; DNS is evidence, a cross-check, and a
fallback for when the header is missing.
"""
from __future__ import annotations

import re
import socket
from collections.abc import Callable
from dataclasses import dataclass, field

# us-east-1, eu-west-2, us-gov-west-1, cn-north-1, us-iso-east-1, ...
_REGION_RE = re.compile(r"(?<![a-z0-9])([a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-\d+)(?![a-z0-9])")
_AWS_SUFFIXES = (".amazonaws.com", ".amazonaws.com.cn")

AMBIGUOUS_DEFAULT_REGION = "us-east-1"

Resolver = Callable[[str], tuple[str, list[str], list[str]]]


@dataclass(slots=True)
class DnsRegion:
    source: str                     # "cname" or "endpoint"
    region: str | None
    chain: list[str] = field(default_factory=list)
    ambiguous: bool = False         # endpoint lookup answered the us-east-1 default

    def as_evidence(self) -> dict:
        out: dict = {"region": self.region, "chain": self.chain}
        if self.ambiguous:
            out["ambiguous"] = True
        return out


def region_from_hostname(host: str) -> str | None:
    """Extract a region from an AWS hostname, or None if it carries none."""
    host = host.lower().rstrip(".")
    if not host.endswith(_AWS_SUFFIXES):
        return None
    match = _REGION_RE.search(host)
    return match.group(1) if match else None


def _chain(query: str, resolver: Resolver) -> list[str]:
    """CNAME chain after ``query``: intermediate aliases, then the canonical name."""
    try:
        canonical, aliases, _ = resolver(query)
    except (OSError, UnicodeError):
        return []
    hops = [a for a in aliases if a.lower().rstrip(".") != query.lower()]
    if canonical.lower().rstrip(".") != query.lower():
        hops.append(canonical)
    return hops


def _first_region(hops: list[str], bucket: str) -> str | None:
    prefix = f"{bucket.lower()}."
    for host in hops:
        host = host.lower()
        # Ignore the bucket-name label itself: "eu-west-1-logs.s3-website-us-east-1"
        # lives in us-east-1, whatever its name says.
        host = host.removeprefix(prefix)
        region = region_from_hostname(host)
        if region:
            return region
    return None


def lookup(bucket: str, resolver: Resolver = socket.gethostbyname_ex) -> list[DnsRegion]:
    """Return what DNS says about the bucket's region (only sources that answered)."""
    results: list[DnsRegion] = []

    # Only a domain-shaped bucket name can have its own CNAME.
    if "." in bucket:
        hops = _chain(bucket, resolver)
        region = _first_region(hops, bucket)
        if region:
            results.append(DnsRegion("cname", region, hops))

    hops = _chain(f"{bucket}.s3.amazonaws.com", resolver)
    region = _first_region(hops, bucket)
    if region:
        results.append(
            DnsRegion("endpoint", region, hops,
                      ambiguous=region == AMBIGUOUS_DEFAULT_REGION)
        )
    return results


def best_region(results: list[DnsRegion]) -> str | None:
    """Pick the most trustworthy DNS answer: cname, then a non-ambiguous endpoint."""
    for r in results:
        if r.source == "cname":
            return r.region
    for r in results:
        if not r.ambiguous:
            return r.region
    return None
