"""Tests for the Phase 3 effective-access check.

Covers the empirical anonymous probes (list / read via HeadObject), the
``--active`` write canary (including the invariant that it is NEVER deleted),
and the config-vs-reality reconciliation in the verdict.
"""
from __future__ import annotations

from botocore.exceptions import ClientError

import s3mbura.checks.effective_access as ea
from s3mbura.checks.effective_access import EffectiveAccessCheck
from s3mbura.findings import FindingBus
from s3mbura.models import Severity
from s3mbura.registry import CheckContext, RunOptions, all_checks
from s3mbura.target import Target


def _client_error(code: str, op: str = "Op", status: int = 403) -> ClientError:
    return ClientError(
        {"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": status}}, op
    )


class FakeS3:
    def __init__(self, *, contents=None, list_error=None, head_error=None, put_error=None):
        self.contents = contents or []
        self.list_error = list_error
        self.head_error = head_error
        self.put_error = put_error
        self.put_calls: list[dict] = []
        self.deleted: list[dict] = []

    def list_objects_v2(self, **_kw):
        if self.list_error:
            raise self.list_error
        return {"Contents": self.contents, "KeyCount": len(self.contents)}

    def head_object(self, **_kw):
        if self.head_error:
            raise self.head_error
        return {"ContentLength": 10}

    def put_object(self, **kw):
        self.put_calls.append(kw)
        if self.put_error:
            raise self.put_error
        return {}

    def delete_object(self, **kw):  # must never be called
        self.deleted.append(kw)
        return {}


def _ctx(**opts) -> tuple[FindingBus, CheckContext]:
    bus = FindingBus()
    ctx = CheckContext(Target(bucket="b"), bus, RunOptions(**opts))
    ctx.shared["exists"] = True
    return bus, ctx


def _by_id(bus, check_id):
    return [f for f in bus if f.check_id == check_id]


def _run(monkeypatch, ctx, read_fake, write_fake=None):
    monkeypatch.setattr(ea, "_anonymous_client", lambda region: read_fake)
    if write_fake is not None:
        ctx.s3_client = lambda region=None: write_fake  # type: ignore[assignment]
    EffectiveAccessCheck().run(ctx)


# --------------------------------------------------------------------------- #
# Anonymous read probes
# --------------------------------------------------------------------------- #
def test_anonymous_list_success_is_high(monkeypatch) -> None:
    bus, ctx = _ctx()
    _run(monkeypatch, ctx, FakeS3(contents=[{"Key": "secret.txt"}]))
    assert _by_id(bus, "bucket.anon-list")[0].severity is Severity.HIGH


def test_anonymous_read_via_head_is_high(monkeypatch) -> None:
    bus, ctx = _ctx()
    _run(monkeypatch, ctx, FakeS3(contents=[{"Key": "secret.txt"}]))
    read = _by_id(bus, "bucket.anon-read")
    assert read and read[0].severity is Severity.HIGH
    # Verdict rolls both capabilities up.
    verdict = _by_id(bus, "bucket.effective-access")[0]
    assert verdict.evidence["capabilities"] == ["list", "read"]


def test_list_denied_means_no_access(monkeypatch) -> None:
    bus, ctx = _ctx()
    _run(monkeypatch, ctx, FakeS3(list_error=_client_error("AccessDenied")))
    assert _by_id(bus, "bucket.anon-list") == []
    verdict = _by_id(bus, "bucket.effective-access")[0]
    assert verdict.evidence["capabilities"] == []
    assert "No anonymous access" in verdict.title


def test_listable_but_object_read_denied(monkeypatch) -> None:
    bus, ctx = _ctx()
    fake = FakeS3(contents=[{"Key": "k"}], head_error=_client_error("AccessDenied"))
    _run(monkeypatch, ctx, fake)
    assert _by_id(bus, "bucket.anon-list")  # listable
    assert _by_id(bus, "bucket.anon-read") == []  # but not readable
    assert _by_id(bus, "bucket.effective-access")[0].evidence["capabilities"] == ["list"]


# --------------------------------------------------------------------------- #
# Write probe (gated by --active) and the never-delete invariant
# --------------------------------------------------------------------------- #
def test_write_probe_skipped_without_active(monkeypatch) -> None:
    bus, ctx = _ctx()  # active defaults to False
    write = FakeS3()
    _run(monkeypatch, ctx, FakeS3(list_error=_client_error("AccessDenied")), write)
    assert write.put_calls == []  # never attempted
    assert _by_id(bus, "bucket.anon-write") == []


def test_anonymous_write_success_is_critical_and_not_deleted(monkeypatch) -> None:
    bus, ctx = _ctx(active=True)  # anonymous (signed defaults False)
    write = FakeS3()
    _run(monkeypatch, ctx, FakeS3(list_error=_client_error("AccessDenied")), write)

    finding = _by_id(bus, "bucket.anon-write")[0]
    assert finding.severity is Severity.CRITICAL
    assert finding.evidence["canary_key"].startswith("s3mbura-canary-")
    # The invariant: s3mbura never deletes -- not even its own canary.
    assert write.deleted == []
    assert len(write.put_calls) == 1


def test_write_denied_emits_nothing(monkeypatch) -> None:
    bus, ctx = _ctx(active=True)
    write = FakeS3(put_error=_client_error("AccessDenied"))
    _run(monkeypatch, ctx, FakeS3(list_error=_client_error("AccessDenied")), write)
    assert _by_id(bus, "bucket.anon-write") == []
    assert write.deleted == []


def test_signed_write_is_info_not_critical(monkeypatch) -> None:
    bus, ctx = _ctx(active=True, signed=True)
    write = FakeS3()
    _run(monkeypatch, ctx, FakeS3(list_error=_client_error("AccessDenied")), write)
    finding = _by_id(bus, "bucket.auth-write")[0]
    assert finding.severity is Severity.INFO
    assert _by_id(bus, "bucket.anon-write") == []


# --------------------------------------------------------------------------- #
# Config-vs-reality reconciliation
# --------------------------------------------------------------------------- #
def test_bpa_overrides_public_config(monkeypatch) -> None:
    bus, ctx = _ctx()
    ctx.shared["access_signals"] = {"bpa": "full", "policy_status_public": True}
    _run(monkeypatch, ctx, FakeS3(list_error=_client_error("AccessDenied")))
    notes = _by_id(bus, "bucket.effective-access")[0].evidence["config_notes"]
    assert any("overrides" in n for n in notes)


def test_conditional_policy_note_present(monkeypatch) -> None:
    bus, ctx = _ctx()
    ctx.shared["access_signals"] = {"policy_public": "conditional"}
    _run(monkeypatch, ctx, FakeS3(list_error=_client_error("AccessDenied")))
    notes = _by_id(bus, "bucket.effective-access")[0].evidence["config_notes"]
    assert any("condition-aware" in n for n in notes)


def test_skips_when_bucket_absent(monkeypatch) -> None:
    bus, ctx = _ctx()
    ctx.shared["exists"] = False
    called = {"n": 0}
    monkeypatch.setattr(ea, "_anonymous_client", lambda region: called.__setitem__("n", 1))
    EffectiveAccessCheck().run(ctx)
    assert called["n"] == 0 and len(bus) == 0


# --------------------------------------------------------------------------- #
# Run order is explicit, not import-order dependent
# --------------------------------------------------------------------------- #
def test_checks_run_in_declared_order() -> None:
    from s3mbura.registry import load_builtin_checks

    load_builtin_checks()
    ids = [c.id for c in all_checks()]
    assert ids.index("target.resolved") < ids.index("bucket.existence")
    assert ids.index("bucket.existence") < ids.index("bucket.subresources")
    assert ids.index("bucket.subresources") < ids.index("bucket.effective-access")
