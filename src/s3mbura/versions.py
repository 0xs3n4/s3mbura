"""Object-version enumeration and the "deleted object" recovery analysis.

On a versioned bucket, deleting an object does not erase it: S3 just lays a
*delete marker* on top as the new latest version. The real bytes sit underneath,
still fetchable by their ``VersionId``. So "we deleted that secret" is often
false -- and this module proves it.

``collect_versions`` streams ``ListObjectVersions`` (paginated by key and version
markers). ``recoverable_deleted`` finds keys whose latest version is a delete
marker but which still have an older, readable version beneath it.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class ObjectVersion:
    key: str
    version_id: str
    is_latest: bool
    is_delete_marker: bool
    size: int | None = None


def stream_version_pages(client: Any, bucket: str, **shape: Any) -> Iterator[dict[str, Any]]:
    """Yield each ListObjectVersions page, following key/version markers."""
    key_marker: str | None = None
    ver_marker: str | None = None
    while True:
        kwargs = {"Bucket": bucket, **shape}
        if key_marker:
            kwargs["KeyMarker"] = key_marker
        if ver_marker:
            kwargs["VersionIdMarker"] = ver_marker
        resp = client.list_object_versions(**kwargs)
        yield resp
        if not resp.get("IsTruncated"):
            return
        key_marker = resp.get("NextKeyMarker")
        ver_marker = resp.get("NextVersionIdMarker")


def collect_versions(client: Any, bucket: str, *, max_total: int = 100_000) -> list[ObjectVersion]:
    """Flatten version pages into a capped list of ObjectVersion records."""
    out: list[ObjectVersion] = []
    for page in stream_version_pages(client, bucket):
        for v in page.get("Versions", []):
            out.append(ObjectVersion(v["Key"], v["VersionId"], v.get("IsLatest", False),
                                     False, v.get("Size")))
        for d in page.get("DeleteMarkers", []):
            out.append(ObjectVersion(d["Key"], d["VersionId"], d.get("IsLatest", False), True))
        if len(out) >= max_total:
            break
    return out


def recoverable_deleted(versions: list[ObjectVersion]) -> list[tuple[str, str]]:
    """Keys whose latest version is a delete marker but have recoverable content.

    Returns ``(key, version_id)`` of the most recent non-marker version beneath
    the delete marker. ListObjectVersions returns newest-first, so the first
    non-marker version in a key's group is the one to recover.
    """
    by_key: dict[str, list[ObjectVersion]] = defaultdict(list)
    for v in versions:
        by_key[v.key].append(v)

    recoverable: list[tuple[str, str]] = []
    for key, group in by_key.items():
        latest_is_marker = any(v.is_latest and v.is_delete_marker for v in group)
        content = [v for v in group if not v.is_delete_marker]
        if latest_is_marker and content:
            recoverable.append((key, content[0].version_id))
    return recoverable


def version_stats(versions: list[ObjectVersion]) -> dict[str, int]:
    markers = sum(v.is_delete_marker for v in versions)
    return {
        "total_versions": sum(not v.is_delete_marker for v in versions),
        "distinct_keys": len({v.key for v in versions}),
        "delete_markers": markers,
    }
