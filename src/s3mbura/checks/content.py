"""Phase 6 check: content & verified secrets.

Fetches reachable objects (only under ``--download``), scans them for secrets,
and -- the differentiator -- live-verifies AWS key pairs so a confirmed
credential is reported as CRITICAL while unverified matches stay lower. Scans
plain text objects and text entries inside ZIP archives (bounded, in memory,
zip-bomb-guarded), and also scans content recovered from delete markers
(Phase 5). Nothing is written to disk.
"""
from __future__ import annotations

import io
import logging
import zipfile

from botocore.exceptions import ClientError

from ..models import Finding, Severity
from ..registry import CheckContext, register
from ..secrets_scan import (
    SecretMatch,
    find_aws_pairs,
    scan_text,
    verify_aws_credentials,
)

log = logging.getLogger("s3mbura")

TEXT_EXTS = {
    ".txt", ".env", ".json", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".config",
    ".properties", ".xml", ".js", ".ts", ".py", ".rb", ".php", ".sh", ".bash",
    ".bak", ".log", ".csv", ".md", ".pem", ".key", ".sql", ".tf", ".tfvars",
    ".toml", ".html", ".htm", "",
}
ARCHIVE_EXTS = {".zip"}

_MAX_TEXT_BYTES = 1_000_000     # per text object
_MAX_ZIP_BYTES = 20_000_000     # per archive download
_MAX_ZIP_ENTRY = 5_000_000      # per archive entry (uncompressed)
_MAX_ZIP_TOTAL = 60_000_000     # total uncompressed per archive (zip-bomb guard)
_MAX_OBJECTS = 500              # objects scanned per run
_MAX_VERIFY = 10               # AWS pairs verified per run


def _ext(key: str) -> str:
    base = key.rsplit("/", 1)[-1]
    return base[base.rfind("."):].lower() if "." in base else ""


def _emit(ctx, check_id, title, severity, **kw):
    ctx.bus.emit(Finding(check_id=check_id, title=title, severity=severity,
                         resource=ctx.target.bucket, **kw))


class ContentSecretsCheck:
    id = "object.secrets"
    order = 70

    def run(self, ctx: CheckContext) -> None:
        if ctx.shared.get("exists") is False:
            return

        keys = ctx.shared.get("keys", [])
        recoverable = ctx.shared.get("recoverable_versions", [])
        if not keys and not recoverable:
            return

        if not ctx.options.download:
            _emit(ctx, self.id,
                  "Content/secret scanning is off (pass --download to fetch and scan objects)",
                  Severity.INFO,
                  evidence={"reachable_objects": len(keys),
                            "recoverable_objects": len(recoverable)})
            return

        region = ctx.shared.get("region") or ctx.target.region
        try:
            client = ctx.s3_client(region)
        except Exception as exc:  # noqa: BLE001
            log.warning("content: could not build client: %s", exc)
            return

        texts: list[tuple[str, str]] = []  # (source, text)
        scanned = 0

        candidates = [(k, None) for k in keys] + [(k, v) for k, v in recoverable]
        for key, version_id in candidates:
            if scanned >= _MAX_OBJECTS:
                break
            ext = _ext(key)
            if ext in ARCHIVE_EXTS:
                texts.extend(self._read_zip(client, ctx.target.bucket, key, version_id))
                scanned += 1
            elif ext in TEXT_EXTS:
                blob = self._fetch(client, ctx.target.bucket, key, _MAX_TEXT_BYTES, version_id)
                if blob is not None:
                    src = key if version_id is None else f"{key}@{version_id[:8]}"
                    texts.append((src, blob.decode("utf-8", "replace")))
                scanned += 1

        self._report(ctx, texts)

    # -- fetching ---------------------------------------------------------- #
    def _fetch(self, client, bucket, key, max_bytes, version_id=None) -> bytes | None:
        kwargs = {"Bucket": bucket, "Key": key, "Range": f"bytes=0-{max_bytes - 1}"}
        if version_id:
            kwargs["VersionId"] = version_id
        try:
            resp = client.get_object(**kwargs)
            return resp["Body"].read(max_bytes)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "InvalidRange":  # object smaller than the range; grab it whole
                kwargs.pop("Range")
                try:
                    return client.get_object(**kwargs)["Body"].read(max_bytes)
                except ClientError:
                    return None
            return None
        except Exception as exc:  # noqa: BLE001
            log.debug("fetch %s failed: %s", key, exc)
            return None

    def _read_zip(self, client, bucket, key, version_id) -> list[tuple[str, str]]:
        blob = self._fetch(client, bucket, key, _MAX_ZIP_BYTES, version_id)
        if not blob:
            return []
        out: list[tuple[str, str]] = []
        total = 0
        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                for info in zf.infolist():
                    if info.is_dir() or _ext(info.filename) not in TEXT_EXTS:
                        continue
                    if info.file_size > _MAX_ZIP_ENTRY or total + info.file_size > _MAX_ZIP_TOTAL:
                        continue
                    try:
                        data = zf.read(info)  # size already bounded above
                    except Exception as exc:  # noqa: BLE001 - skip unreadable/encrypted entry
                        log.debug("skip zip entry %s: %s", info.filename, exc)
                        continue
                    total += len(data)
                    out.append((f"{key}!{info.filename}", data.decode("utf-8", "replace")))
        except zipfile.BadZipFile:
            log.debug("not a valid zip: %s", key)
        return out

    # -- scanning & reporting ---------------------------------------------- #
    def _report(self, ctx: CheckContext, texts: list[tuple[str, str]]) -> None:
        matches: list[SecretMatch] = []
        pairs: dict[tuple[str, str], str] = {}  # (ak, sk) -> source
        for source, text in texts:
            matches.extend(scan_text(text, source))
            for ak, sk in find_aws_pairs(text):
                pairs.setdefault((ak, sk), source)

        # Live-verify AWS key pairs; a confirmed pair is CRITICAL.
        verified_any = False
        for (ak, sk), source in list(pairs.items())[:_MAX_VERIFY]:
            identity = verify_aws_credentials(ak, sk)
            if identity:
                verified_any = True
                _emit(
                    ctx, "object.secrets.aws-verified",
                    "Verified LIVE AWS credentials recovered from object content",
                    Severity.CRITICAL,
                    evidence={"source": source, "access_key_id": ak,
                              "caller_arn": identity.get("arn"),
                              "account": identity.get("account")},
                    remediation="Immediately deactivate/rotate this access key and audit its use.",
                    references=["AWS FSBP IAM.4"],
                )

        for m in matches:
            _emit(
                ctx, f"object.secrets.{m.rule}",
                f"Potential secret in object content ({m.rule})",
                m.severity,
                evidence={"source": m.source, "match": m.redacted, "rule": m.rule},
                remediation="Rotate the exposed secret and remove it from the object.",
            )

        if not matches and not verified_any:
            _emit(ctx, self.id, "No secrets found in scanned object content",
                  Severity.INFO, evidence={"objects_scanned": len(texts)})


register(ContentSecretsCheck())
