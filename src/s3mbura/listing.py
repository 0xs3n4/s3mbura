"""Streaming object listing, and the condition-aware probe that is s3mbura's
signature trick.

Two ideas live here:

1. **Streaming.** A bucket can hold millions of objects, so keys are produced
   through generators (page by page) and never buffered whole. ``stream_pages``
   yields one ``ListObjectsV2`` response at a time, following continuation
   tokens; ``iter_keys`` flattens that to keys.

2. **Condition-aware listing.** When a plain ``ListObjectsV2`` is denied, the
   bucket policy may still allow listing *for requests of a particular shape*.
   The classic case (and the pwnedlabs lab) conditions ``s3:ListBucket`` on
   ``s3:delimiter == "/"`` -- which is exactly why ``aws s3 ls`` works while a
   bare SDK list fails: the CLI sends ``delimiter=/`` by default. This is **not
   a bypass**; it is sending the request shape the policy already requires.
   ``probe_condition`` discovers that shape, and ``walk_tree`` then recurses
   through ``CommonPrefixes`` to recover the whole readable tree, skipping any
   sub-prefix that is itself denied.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from botocore.exceptions import ClientError

_DENIED_CODES = {"AccessDenied", "AllAccessDisabled", "Forbidden"}

# Request shapes to try, in order, when a plain list is denied. Each is a set of
# ListObjectsV2 keyword arguments. ``delimiter="/"`` is first because it is by
# far the most common conditioned shape.
CONDITION_SHAPES: list[dict[str, Any]] = [
    {"Delimiter": "/"},
    {"MaxKeys": 1},
    {"Prefix": ""},
    {"Delimiter": "/", "Prefix": ""},
]


def _is_denied(exc: ClientError) -> bool:
    return exc.response.get("Error", {}).get("Code") in _DENIED_CODES


def stream_pages(client: Any, bucket: str, **shape: Any) -> Iterator[dict[str, Any]]:
    """Yield each ListObjectsV2 page for ``shape``, following continuation tokens.

    Raises ClientError on the first page if the request is not permitted; the
    caller decides what a denial means.
    """
    token: str | None = None
    while True:
        kwargs = {"Bucket": bucket, **shape}
        if token:
            kwargs["ContinuationToken"] = token
        resp = client.list_objects_v2(**kwargs)
        yield resp
        if not resp.get("IsTruncated"):
            return
        token = resp.get("NextContinuationToken")


def iter_keys(client: Any, bucket: str, **shape: Any) -> Iterator[str]:
    """Flatten ``stream_pages`` to object keys."""
    for page in stream_pages(client, bucket, **shape):
        for obj in page.get("Contents", []):
            yield obj["Key"]


def probe_condition(client: Any, bucket: str) -> dict[str, Any] | None:
    """Return the first request shape that is permitted, or ``None``.

    Tries a plain list first (empty shape). On denial, walks CONDITION_SHAPES
    and returns the first that S3 accepts. A non-deny error is re-raised.
    """
    for shape in [{}, *CONDITION_SHAPES]:
        try:
            # One page is enough to know the shape is permitted.
            next(stream_pages(client, bucket, **shape))
            return shape
        except ClientError as exc:
            if _is_denied(exc):
                continue
            raise
        except StopIteration:  # pragma: no cover - empty bucket, still permitted
            return shape
    return None


@dataclass(slots=True)
class WalkResult:
    keys: list[str] = field(default_factory=list)
    denied_prefixes: list[str] = field(default_factory=list)
    truncated: bool = False


def walk_tree(
    client: Any,
    bucket: str,
    *,
    delimiter: str = "/",
    prefix: str = "",
    max_keys_total: int = 100_000,
) -> WalkResult:
    """Recover the readable key tree using delimiter recursion.

    Lists ``prefix`` with ``delimiter``; collects its objects and descends into
    every ``CommonPrefixes`` entry. A sub-prefix that is itself denied is
    recorded in ``denied_prefixes`` and skipped, so one locked folder never
    aborts the walk. Stops after ``max_keys_total`` keys and flags truncation.
    """
    result = WalkResult()
    stack: list[str] = [prefix]
    seen: set[str] = set()

    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        try:
            for page in stream_pages(client, bucket, Prefix=current, Delimiter=delimiter):
                for obj in page.get("Contents", []):
                    result.keys.append(obj["Key"])
                    if len(result.keys) >= max_keys_total:
                        result.truncated = True
                        return result
                for cp in page.get("CommonPrefixes", []):
                    nxt = cp.get("Prefix")
                    if nxt and nxt not in seen:
                        stack.append(nxt)
        except ClientError as exc:
            if _is_denied(exc):
                result.denied_prefixes.append(current)
                continue
            raise

    return result
