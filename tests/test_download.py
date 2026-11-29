"""Tests for the --get object download action."""
from __future__ import annotations

from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from s3mbura.download import download_key, download_keys, safe_destination


@pytest.fixture
def _creds(monkeypatch):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SECURITY_TOKEN",
              "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(k, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


def _bucket(objects: dict[str, bytes]):
    c = boto3.client("s3", region_name="us-east-1")
    c.create_bucket(Bucket="loot")
    for key, body in objects.items():
        c.put_object(Bucket="loot", Key=key, Body=body)
    return c


def test_safe_destination_keeps_key_structure(tmp_path: Path) -> None:
    dest = safe_destination(tmp_path, "shared/inner/report.zip")
    assert dest == (tmp_path / "shared" / "inner" / "report.zip").resolve()


@pytest.mark.parametrize("key", ["../../etc/passwd", "/etc/passwd", "a/../../b"])
def test_safe_destination_rejects_traversal(tmp_path: Path, key: str) -> None:
    # Absolute or ..-escaping keys must either stay inside or be refused.
    try:
        dest = safe_destination(tmp_path, key)
    except ValueError:
        return
    assert tmp_path.resolve() in dest.parents or dest == tmp_path.resolve()


def test_download_key_writes_file(_creds, tmp_path: Path) -> None:
    with mock_aws():
        c = _bucket({"shared/report.zip": b"PK\x03\x04payload"})
        result = download_key(c, "loot", "shared/report.zip", tmp_path)
    assert result.ok
    saved = tmp_path / "shared" / "report.zip"
    assert saved.read_bytes() == b"PK\x03\x04payload"
    assert result.size == len(b"PK\x03\x04payload")
    assert result.path == str(saved.resolve())


def test_download_key_missing_object_fails_cleanly(_creds, tmp_path: Path) -> None:
    with mock_aws():
        c = _bucket({"a.txt": b"hi"})
        result = download_key(c, "loot", "does-not-exist.txt", tmp_path)
    assert not result.ok
    assert result.error == "NoSuchKey"
    assert not any(tmp_path.iterdir())


def test_download_keys_reports_each(_creds, tmp_path: Path) -> None:
    with mock_aws():
        c = _bucket({"one.txt": b"1", "two.txt": b"22"})
        region, results = download_keys(
            "loot", ["one.txt", "missing.txt", "two.txt"], tmp_path, client=c, region="us-east-1",
        )
    assert region == "us-east-1"
    ok = {r.key: r for r in results if r.ok}
    assert set(ok) == {"one.txt", "two.txt"}
    assert (tmp_path / "one.txt").read_bytes() == b"1"
    assert next(r for r in results if r.key == "missing.txt").error == "NoSuchKey"


def test_leading_slash_in_key_is_stripped(_creds, tmp_path: Path) -> None:
    # The real key is "shared/report.zip"; passing "/shared/report.zip" (as a
    # user naturally would from the listing) must still hit the same object.
    with mock_aws():
        c = _bucket({"shared/report.zip": b"payload"})
        result = download_key(c, "loot", "/shared/report.zip", tmp_path)
    assert result.ok
    assert result.key == "shared/report.zip"
    assert (tmp_path / "shared" / "report.zip").read_bytes() == b"payload"


def test_download_key_runs_under_moto(_creds, tmp_path: Path) -> None:
    with mock_aws():
        c = _bucket({"nested/a/b/c.bin": b"\x00\x01\x02"})
        result = download_key(c, "loot", "nested/a/b/c.bin", tmp_path)
    assert result.ok
    assert (tmp_path / "nested" / "a" / "b" / "c.bin").read_bytes() == b"\x00\x01\x02"
