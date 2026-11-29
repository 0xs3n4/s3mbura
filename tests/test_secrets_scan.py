"""Unit tests for the secret-detection engine (no network)."""
from __future__ import annotations

from s3mbura.models import Severity
from s3mbura.secrets_scan import (
    find_aws_pairs,
    redact,
    scan_text,
    shannon_entropy,
)

AKIA = "AKIAIOSFODNN7EXAMPLE"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def _rules(text: str) -> set[str]:
    return {m.rule for m in scan_text(text, "src")}


def test_detects_aws_access_key() -> None:
    assert "aws-access-key-id" in _rules(f"key = {AKIA}")


def test_detects_private_key_block() -> None:
    assert "private-key-block" in _rules("-----BEGIN RSA PRIVATE KEY-----\n...")


def test_detects_github_token() -> None:
    assert "github-token" in _rules("ghp_" + "a" * 36)


def test_detects_password_and_connection_string() -> None:
    rules = _rules("password: hunter2secret\nurl=postgres://u:p@db.example.com/x")
    assert "generic-password" in rules
    assert "db-connection-string" in rules


def test_high_entropy_token_flagged() -> None:
    token = "Zx9Qw3eR7tY1uI0pA2sD4fG6hJ8kL5nMbVcXzQwErTy"  # 40+ random chars
    assert "high-entropy-token" in _rules(token)


def test_low_entropy_token_not_flagged() -> None:
    assert "high-entropy-token" not in _rules("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")


def test_severity_mapping() -> None:
    (m,) = [x for x in scan_text(f"x={AKIA}", "s") if x.rule == "aws-access-key-id"]
    assert m.severity is Severity.HIGH


def test_redact_hides_middle() -> None:
    r = redact(SECRET)
    assert SECRET[4:-4] not in r and r.startswith("wJal")


def test_find_aws_pairs() -> None:
    text = f"id={AKIA}\naws_secret_access_key={SECRET}"
    pairs = find_aws_pairs(text)
    assert (AKIA, SECRET) in pairs


def test_entropy_ordering() -> None:
    assert shannon_entropy("aaaa") < shannon_entropy("ab1Z@xQ7")
