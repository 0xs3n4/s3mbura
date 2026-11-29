"""Reporters: turn the stream of Findings into output.

Two reporters ship in Phase 0:

  * ConsoleReporter -- prints each finding live as it is emitted (streaming).
  * json_summary    -- serialises the full result set at the end.

Both subscribe to / read from the FindingBus, so they stay decoupled from the
checks that produce the data. Richer output (colour, SARIF) arrives in a later
phase.
"""
from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .findings import FindingBus
from .models import Finding, Severity

_REPO_URL = "https://github.com/0xs3n4/s3mbura"

# Plain ASCII tags keep output portable across terminals (no ANSI assumptions).
_TAG = {
    Severity.INFO: "[INFO]",
    Severity.LOW: "[LOW ]",
    Severity.MEDIUM: "[MED ]",
    Severity.HIGH: "[HIGH]",
    Severity.CRITICAL: "[CRIT]",
}


class ConsoleReporter:
    """Prints findings to a stream the moment they are emitted."""

    def __init__(self, stream: TextIO | None = None, *, verbose: bool = False) -> None:
        self.stream = stream or sys.stdout
        self.verbose = verbose

    def __call__(self, finding: Finding) -> None:
        tag = _TAG.get(finding.severity, "[????]")
        print(f"{tag} {finding.resource}  {finding.title}", file=self.stream)
        if self.verbose and finding.evidence:
            for key, value in finding.evidence.items():
                print(f"        {key}: {value}", file=self.stream)
        # Actionable findings carry their fix even without -v.
        if finding.remediation and (self.verbose or finding.severity.rank >= 2):
            print(f"        fix: {finding.remediation}", file=self.stream)

    def attach(self, bus: FindingBus) -> None:
        bus.subscribe(self)


# --- End-of-run summary ------------------------------------------------------ #
# The streamed lines say *what* was found; the summary shows the loot itself
# (region, folders, files, versions, secrets) without needing -v or JSON.

_MAX_TREE_LINES = 200


def _last(bus: FindingBus, check_id: str, key: str) -> Any:
    """Most recent evidence value ``key`` emitted by ``check_id``, or None."""
    value = None
    for f in bus:
        if f.check_id == check_id and key in f.evidence:
            value = f.evidence[key]
    return value


def _tree_lines(keys: list[str], denied: list[str]) -> list[str]:
    """Render object keys as an indented folder tree."""
    root: dict[str, Any] = {}
    for key in keys:
        node = root
        parts = key.split("/")
        for part in parts[:-1]:
            node = node.setdefault(part + "/", {})
        if parts[-1]:
            node.setdefault(parts[-1], None)
    for prefix in denied:
        node = root
        parts = prefix.rstrip("/").split("/")
        for part in parts[:-1]:
            node = node.setdefault(part + "/", {})
        leaf = parts[-1] + "/"
        if leaf not in node:
            node[leaf] = "denied"

    lines: list[str] = []

    def walk(node: dict[str, Any], depth: int) -> None:
        # Folders first, then files, each alphabetical.
        for name in sorted(node, key=lambda n: (not n.endswith("/"), n)):
            child = node[name]
            label = f"{name}  (access denied)" if child == "denied" else name
            lines.append("  " * depth + label)
            if isinstance(child, dict):
                walk(child, depth + 1)

    walk(root, 0)
    return lines


def print_summary(ctx: Any, bus: FindingBus, stream: TextIO | None = None) -> None:
    """Print a human summary of everything the run recovered about the bucket."""
    out = stream or sys.stdout
    shared = ctx.shared
    rows: list[tuple[str, str]] = []

    exists = shared.get("exists")
    status = _last(bus, "bucket.existence", "http_status")
    if exists is False:
        rows.append(("Status", "does not exist (HTTP 404)"))
    elif exists:
        access = {200: "HeadBucket allowed", 403: "access denied"}.get(
            status, "redirected to its region")
        rows.append(("Status", f"exists, {access} (HTTP {status})"))

    region = shared.get("region")
    if region:
        detail = [_last(bus, "bucket.existence", "region_source") or "target URL"]
        dns = _last(bus, "bucket.existence", "region_dns") or {}
        trusted = {s: d["region"] for s, d in dns.items() if not d.get("ambiguous")}
        if trusted:
            agree = all(r == region for r in trusted.values())
            detail.append(f"DNS {'/'.join(trusted)} {'agrees' if agree else 'DISAGREES'}")
        rows.append(("Region", f"{region} ({'; '.join(detail)})"))
    elif exists is not False:
        rows.append(("Region", "unknown"))

    if shared.get("owner_account_id"):
        rows.append(("Owner account", shared["owner_account_id"]))
    if shared.get("versioning"):
        rows.append(("Versioning", str(shared["versioning"])))

    caps = _last(bus, "bucket.effective-access", "capabilities")
    if caps:
        rows.append(("Anonymous can", ", ".join(caps)))

    keys: list[str] = shared.get("keys") or []
    denied: list[str] = _last(bus, "bucket.listing", "denied_prefixes") or []
    shape = _last(bus, "bucket.listing", "required_request_shape")
    if "keys" in shared:
        files = [k for k in keys if not k.endswith("/")]
        folders = {
            "/".join(k.split("/")[: i + 1]) + "/"
            for k in keys for i in range(k.count("/"))
        }
        how = ""
        if isinstance(shape, dict) and shape:
            how = " via " + ", ".join(f"{k.lower()}={v!r}" for k, v in shape.items())
        rows.append(("Listing", f"{len(files)} file(s) in {len(folders)} folder(s){how}"))
        if _last(bus, "bucket.listing", "truncated"):
            rows.append(("", "listing truncated; more objects exist"))
    if denied:
        rows.append(("Denied prefixes", ", ".join(denied)))

    recoverable = shared.get("recoverable_versions") or []
    if recoverable:
        rows.append(("Deleted, recoverable", f"{len(recoverable)} object version(s)"))

    secrets = [f for f in bus if f.check_id.startswith("object.") and f.severity.rank >= 2]

    counts = {s: 0 for s in Severity}
    for f in bus:
        counts[f.severity] += 1
    rows.append(("Findings", ", ".join(
        f"{n} {s.value.upper()}" for s, n in sorted(counts.items(), key=lambda i: -i[0].rank)
        if n) or "none"))

    print(f"\n=== {ctx.target.bucket} ===", file=out)
    width = max(len(label) for label, _ in rows) + 2
    for label, value in rows:
        print(f"  {label:<{width}}{value}", file=out)

    tree = _tree_lines(keys, denied) if (keys or denied) else []
    if tree:
        print("\n  Objects:", file=out)
        for line in tree[:_MAX_TREE_LINES]:
            print(f"    {line}", file=out)
        if len(tree) > _MAX_TREE_LINES:
            print(f"    ... {len(tree) - _MAX_TREE_LINES} more line(s); "
                  "use --json for the full list", file=out)

    if recoverable:
        print("\n  Recoverable deleted versions:", file=out)
        for key, version_id in recoverable[:20]:
            print(f"    {key}  (version {version_id})", file=out)
        if len(recoverable) > 20:
            print(f"    ... {len(recoverable) - 20} more", file=out)

    if secrets:
        print("\n  Secrets / sensitive content:", file=out)
        for f in secrets:
            where = f.evidence.get("source", "")
            print(f"    [{f.severity.value.upper()}] {f.title}"
                  + (f"  ({where})" if where else ""), file=out)


def json_summary(bus: FindingBus) -> dict[str, Any]:
    """Build the final structured result object."""
    counts: dict[str, int] = {s.value: 0 for s in Severity}
    for finding in bus:
        counts[finding.severity.value] += 1
    max_sev = bus.max_severity()
    return {
        "tool": "s3mbura",
        "version": __version__,
        "summary": {
            "total": len(bus),
            "by_severity": counts,
            "max_severity": max_sev.value if max_sev else None,
        },
        "findings": [f.to_dict() for f in bus],
    }


def write_json(bus: FindingBus, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(json_summary(bus), fh, indent=2)


# --- SARIF 2.1.0 ------------------------------------------------------------ #
# Lets findings flow into GitHub code scanning, DefectDojo, etc. The numeric
# "security-severity" is what those tools use to bucket results.
_SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}
_SARIF_SCORE = {
    Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0", Severity.INFO: "0.0",
}


def sarif_report(bus: FindingBus) -> dict[str, Any]:
    """Serialise findings as a SARIF 2.1.0 document."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in bus:
        if f.check_id not in rules:
            rules[f.check_id] = {
                "id": f.check_id,
                "name": f.check_id.replace(".", "-"),
                "shortDescription": {"text": f.title},
                "helpUri": _REPO_URL,
                "properties": {
                    "security-severity": _SARIF_SCORE[f.severity],
                    "tags": ["security", "s3", *f.references],
                },
            }
        text = f.title
        if f.remediation:
            text += f"  Remediation: {f.remediation}"
        results.append({
            "ruleId": f.check_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": text},
            "properties": {"severity": f.severity.value, "evidence": f.evidence},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f"s3://{f.resource}"}}
            }],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "s3mbura",
                "version": __version__,
                "informationUri": _REPO_URL,
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


def write_sarif(bus: FindingBus, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sarif_report(bus), fh, indent=2)
