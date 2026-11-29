"""S3-only bucket discovery by name permutation.

Given one or more keywords (a company, product or project name), generate the
bucket names an organisation is likely to have used and probe each with a HEAD
request -- the same ``head_bucket`` the existence check uses, which tells
exists-vs-not even when access is denied. This is reconnaissance against a
*namespace*, so it is deliberately bounded and concurrency-limited to stay
polite; use it only where you are authorised to enumerate.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from .dns_region import best_region
from .dns_region import lookup as dns_lookup
from .http_probe import head_bucket

# Common environment / purpose affixes seen in real bucket names.
AFFIXES = [
    "dev", "development", "staging", "stage", "prod", "production", "test",
    "qa", "uat", "backup", "backups", "bak", "data", "assets", "static",
    "media", "logs", "log", "archive", "internal", "private", "public", "www",
    "cdn", "files", "uploads", "images", "config", "s3", "storage",
]
SEPARATORS = ["-", ".", ""]

_VALID = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")


def _valid_bucket_name(name: str) -> bool:
    return bool(_VALID.match(name)) and ".." not in name


def candidate_names(keywords: Iterable[str], affixes: list[str] | None = None) -> list[str]:
    """Return a de-duplicated, valid list of candidate bucket names."""
    affixes = affixes if affixes is not None else AFFIXES
    out: list[str] = []
    seen: set[str] = set()

    def add(name: str) -> None:
        name = name.lower()
        if name not in seen and _valid_bucket_name(name):
            seen.add(name)
            out.append(name)

    for raw in keywords:
        kw = raw.strip().lower()
        if not kw:
            continue
        add(kw)
        for affix in affixes:
            for sep in SEPARATORS:
                add(f"{kw}{sep}{affix}")
                add(f"{affix}{sep}{kw}")
    return out


@dataclass(slots=True)
class Discovery:
    bucket: str
    status: int
    region: str | None
    access: str  # "open" (200) or "exists" (403/redirect)


# HEAD statuses that prove a bucket name is taken.
_EXISTS = {200, 403, 301, 307, 400}


def discover(
    keywords: Iterable[str],
    *,
    affixes: list[str] | None = None,
    workers: int = 16,
    timeout: int = 10,
) -> Iterator[Discovery]:
    """Yield a Discovery for each candidate name that resolves to a real bucket."""
    names = candidate_names(keywords, affixes)

    def probe(name: str) -> Discovery | None:
        try:
            r = head_bucket(name, timeout=timeout)
        except Exception:  # noqa: BLE001 - network error: treat as not found
            return None
        if r.status in _EXISTS:
            access = "open" if r.status == 200 else "exists"
            # Header missing (rare): ask DNS before giving up on the region.
            region = r.region or best_region(dns_lookup(name))
            return Discovery(name, r.status, region, access)
        return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe, n) for n in names]
        for fut in as_completed(futures):
            result = fut.result()
            if result is not None:
                yield result
