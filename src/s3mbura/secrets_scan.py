"""Secret detection with optional live verification.

A focused scanner, not a trufflehog replacement: a curated set of high-signal
rules, Shannon entropy for generic tokens, and -- the differentiator -- live
verification of the highest-value finding (an AWS key pair, checked with
``sts:GetCallerIdentity``). A verified credential is a fact, not a guess, so it
is reported as CRITICAL while unverified matches stay lower to avoid alert noise.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass

from .models import Severity


# --- high-signal rules ------------------------------------------------------ #
@dataclass(frozen=True, slots=True)
class SecretRule:
    name: str
    pattern: re.Pattern[str]
    severity: Severity
    group: int = 0  # capture group holding the sensitive value


SECRET_RULES: list[SecretRule] = [
    SecretRule("aws-access-key-id", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), Severity.HIGH, 1),
    SecretRule("aws-secret-access-key",
               re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*[\"']?([A-Za-z0-9/+=]{40})"),
               Severity.HIGH, 1),
    SecretRule("private-key-block",
               re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
               Severity.HIGH),
    SecretRule("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), Severity.HIGH, 1),
    SecretRule("slack-token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), Severity.HIGH, 1),
    SecretRule("stripe-secret-key", re.compile(r"\b(sk_live_[0-9A-Za-z]{20,})\b"), Severity.HIGH, 1),
    SecretRule("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), Severity.MEDIUM, 1),
    SecretRule("slack-webhook",
               re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]+)"), Severity.MEDIUM, 1),
    SecretRule("jwt",
               re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
               Severity.LOW, 1),
    SecretRule("db-connection-string",
               re.compile(r"(?i)((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis)://[^\s\"']+:[^\s\"']+@[^\s\"']+)"),
               Severity.HIGH, 1),
    SecretRule("generic-password",
               re.compile(r"(?i)(?:password|passwd|pwd)\s*[=:]\s*[\"']?([^\"'\s]{6,})"),
               Severity.MEDIUM, 1),
]

# Generic high-entropy token: only reported if its entropy clears the threshold.
_GENERIC_TOKEN = re.compile(r"\b([A-Za-z0-9/+=_\-]{32,64})\b")
_ENTROPY_THRESHOLD = 4.2

# Matches the standalone 40-char AWS secret, for pairing with an access key.
_AWS_SECRET = re.compile(r"\b([A-Za-z0-9/+=]{40})\b")
_AWS_ACCESS = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")


@dataclass(slots=True)
class SecretMatch:
    rule: str
    value: str
    severity: Severity
    source: str
    verified: bool = False
    detail: str = ""

    @property
    def redacted(self) -> str:
        return redact(self.value)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def redact(value: str) -> str:
    """Show just enough to recognise a secret without printing it."""
    if len(value) <= 8:
        return value[0] + "*" * (len(value) - 1) if value else ""
    return f"{value[:4]}…{value[-4:]} ({len(value)} chars)"


def scan_text(text: str, source: str) -> list[SecretMatch]:
    """Return secret matches in ``text`` (rules first, then high-entropy tokens)."""
    matches: list[SecretMatch] = []
    seen: set[tuple[str, str]] = set()

    for rule in SECRET_RULES:
        for m in rule.pattern.finditer(text):
            value = m.group(rule.group) if rule.group else m.group(0)
            dedup = (rule.name, value)
            if dedup in seen:
                continue
            seen.add(dedup)
            matches.append(SecretMatch(rule.name, value, rule.severity, source))

    for m in _GENERIC_TOKEN.finditer(text):
        token = m.group(1)
        if any(token == v for _, v in seen):
            continue
        if shannon_entropy(token) >= _ENTROPY_THRESHOLD:
            seen.add(("high-entropy-token", token))
            matches.append(SecretMatch("high-entropy-token", token, Severity.LOW, source))

    return matches


def find_aws_pairs(text: str) -> list[tuple[str, str]]:
    """Every (access_key_id, secret) combination present in the text."""
    access = _AWS_ACCESS.findall(text)
    secrets = [s for s in _AWS_SECRET.findall(text) if not s.startswith(("AKIA", "ASIA"))]
    return [(a, s) for a in dict.fromkeys(access) for s in dict.fromkeys(secrets)]


def verify_aws_credentials(access_key: str, secret_key: str) -> dict | None:
    """Live-verify an AWS key pair via ``sts:GetCallerIdentity``.

    Returns the caller identity (arn/account) on success, ``None`` otherwise.
    This sends the *found* credential to AWS STS -- inherent to verification --
    and nothing about the user.
    """
    try:
        import boto3
        from botocore.config import Config

        sts = boto3.Session(
            aws_access_key_id=access_key, aws_secret_access_key=secret_key,
        ).client("sts", config=Config(retries={"max_attempts": 2, "mode": "standard"}))
        ident = sts.get_caller_identity()
        return {"arn": ident.get("Arn"), "account": ident.get("Account")}
    except Exception:  # noqa: BLE001 - any failure means "not verified"
        return None
