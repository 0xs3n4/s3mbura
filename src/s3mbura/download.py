"""Download named objects to disk -- the ``--get`` action.

Enumeration tells you a key *exists*; ``--get`` fetches it. This is distinct
from the content check (``--scan``), which streams objects through memory to
scan for secrets and writes nothing to disk. Here the bytes land in a file you
choose, so you can inspect the real artifact -- a backup, a zip, a config.

Authorised use only. Naming an explicit key is itself an explicit request to
download that object; the run's anonymous/signed auth applies unchanged.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from botocore.exceptions import ClientError

from .aws_client import make_s3_client
from .dns_region import best_region
from .dns_region import lookup as dns_lookup
from .http_probe import head_bucket

log = logging.getLogger("s3mbura")

_CHUNK = 1 << 16  # 64 KiB streaming writes keep memory flat on large objects


@dataclass(slots=True)
class DownloadResult:
    key: str
    ok: bool
    path: str | None = None
    size: int | None = None
    error: str | None = None


def resolve_region(bucket: str, hint: str | None = None) -> str | None:
    """Best-known region for the bucket: HTTP header, then DNS, then the hint."""
    try:
        header = head_bucket(bucket).region
    except Exception:  # noqa: BLE001 - network error: fall through to DNS/hint
        header = None
    return header or best_region(dns_lookup(bucket)) or hint


def safe_destination(out_dir: Path, key: str) -> Path:
    """Map an object key to a path strictly inside ``out_dir``.

    Object keys are server-controlled, so an absolute key (``/etc/passwd``) or
    one containing ``..`` must never let the write escape the output directory.
    """
    parts = [p for p in PurePosixPath(key).parts if p not in ("", "/", ".", "..")]
    if not parts:
        parts = ["object"]
    root = out_dir.resolve()
    dest = root.joinpath(*parts).resolve()
    if dest != root and root not in dest.parents:
        raise ValueError(f"object key escapes output directory: {key!r}")
    return dest


def download_key(
    client, bucket: str, key: str, out_dir: Path, version_id: str | None = None
) -> DownloadResult:
    """Fetch one object and stream it to disk under ``out_dir``."""
    # S3 object keys have no leading slash, and s3mbura prints them without one,
    # so "/shared/x" would otherwise request a different (missing) key and get a
    # misleading AccessDenied. Match the keys we display.
    key = key.lstrip("/")

    try:
        dest = safe_destination(out_dir, key)
    except ValueError as exc:
        return DownloadResult(key, False, error=str(exc))

    kwargs: dict = {"Bucket": bucket, "Key": key}
    if version_id:
        kwargs["VersionId"] = version_id
    try:
        body = client.get_object(**kwargs)["Body"]
        dest.parent.mkdir(parents=True, exist_ok=True)
        size = 0
        with open(dest, "wb") as fh:
            for chunk in iter(lambda: body.read(_CHUNK), b""):
                fh.write(chunk)
                size += len(chunk)
        return DownloadResult(key, True, str(dest), size)
    except ClientError as exc:
        return DownloadResult(key, False, error=exc.response.get("Error", {}).get("Code", "Error"))
    except OSError as exc:
        return DownloadResult(key, False, error=str(exc))


def download_keys(
    bucket: str,
    keys: list[str],
    out_dir: str | Path,
    *,
    signed: bool = False,
    profile: str | None = None,
    region: str | None = None,
    client=None,
) -> tuple[str | None, list[DownloadResult]]:
    """Download each key in ``keys`` into ``out_dir``.

    Returns the region used and a result per key. ``client`` is injectable for
    testing; otherwise one is built from the auth options.
    """
    region = resolve_region(bucket, region) if client is None else region
    if client is None:
        client = make_s3_client(region, signed=signed, profile=profile)
    out = Path(out_dir)
    return region, [download_key(client, bucket, key, out) for key in keys]
