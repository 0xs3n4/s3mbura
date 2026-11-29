"""Tests for Phase 8 bucket-name discovery."""
from __future__ import annotations

import s3mbura.discovery as disco
from s3mbura.discovery import candidate_names, discover
from s3mbura.http_probe import ProbeResult


def test_candidate_names_include_keyword_and_affixes() -> None:
    names = candidate_names(["acme"])
    assert "acme" in names
    assert "acme-dev" in names
    assert "dev-acme" in names
    assert "acme.backup" in names
    assert "acmebackup" in names


def test_candidate_names_are_unique_and_valid() -> None:
    names = candidate_names(["acme"])
    assert len(names) == len(set(names))
    assert all(3 <= len(n) <= 63 for n in names)
    assert all(n == n.lower() for n in names)


def test_invalid_names_filtered() -> None:
    from s3mbura.discovery import _valid_bucket_name

    # Too short (<3), uppercase and double-dot names are all rejected.
    assert not _valid_bucket_name("ab")
    assert not _valid_bucket_name("ACME")
    assert not _valid_bucket_name("a..b")
    assert _valid_bucket_name("acme-dev")

    # A 2-char keyword never yields the bare (invalid) 2-char name.
    names = candidate_names(["ab"])
    assert "ab" not in names
    assert all(".." not in n and 3 <= len(n) <= 63 for n in names)


def test_discover_yields_only_existing(monkeypatch) -> None:
    existing = {"acme", "acme-dev", "acme-prod"}

    def fake_head(name, *, credentials=None, timeout=15):
        if name == "acme":
            return ProbeResult(status=200, region="us-east-1", headers={})
        if name in existing:
            return ProbeResult(status=403, region="eu-west-1", headers={})
        return ProbeResult(status=404, region=None, headers={})

    monkeypatch.setattr(disco, "head_bucket", fake_head)
    results = {d.bucket: d for d in discover(["acme"])}

    assert set(results) == existing
    assert results["acme"].access == "open"       # 200
    assert results["acme-dev"].access == "exists"  # 403
    assert results["acme-prod"].region == "eu-west-1"


def test_discover_swallows_network_errors(monkeypatch) -> None:
    def boom(name, *, credentials=None, timeout=15):
        raise OSError("connection reset")

    monkeypatch.setattr(disco, "head_bucket", boom)
    assert list(discover(["acme"])) == []  # no crash, nothing found
