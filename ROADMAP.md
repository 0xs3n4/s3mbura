# 🦀 S3mburá (s3mbura) — Design & Roadmap

A focused, AWS-native auditor for Amazon S3 that unifies the best of the existing
tools (S3Scanner's permission model, BucketLoot's content scanning) and adds the
pieces none of them do well. Built as a learning project — each module maps to a
concrete piece of the S3 API.

## Architecture: check registry + finding model

The tool is a **registry of independent checks**, not a rigid pipeline. Each check
declares an id, may read data a previous check stashed in `ctx.shared`, and emits
`Finding` objects onto a streaming `FindingBus`. Reporters (console, JSON, later
SARIF) subscribe to the bus and react immediately.

```
  target string
       |
  Target resolver  (4 addressing styles -> bucket + region + website?)
       |
  Check registry   (each check: run(ctx) -> emits Findings)
       |
  FindingBus       (streaming; severity; CIS / AWS FSBP mapping)
       |
  Reporters        (console live  +  JSON / SARIF)
```

A `Finding` is standardised: `check_id, title, severity, resource, evidence,
remediation, references, timestamp`.

## The four real differentiators

1. **Full sub-resource sweep** — enumerate every readable bucket configuration,
   not just the ACL. The most complete S3 config audit.
2. **Versioned-object recovery** — if `ListBucketVersions` is reachable, recover
   old / deleted objects via `GetObjectVersion` (recovers "deleted" secrets).
3. **Condition-aware listing** — when listing is denied, probe the matrix of
   policy condition keys (`delimiter`, `prefix`, `max-keys`), recurse into
   `CommonPrefixes`, and **report the inferred policy shape** as a finding.
   (Note: this is not a "bypass" — it sends the request shape the policy already
   requires; `aws s3 ls` sends `delimiter=/` by default for the same reason.)
4. **Verified secret findings** — regex + entropy, then live-verify high-value
   candidates (e.g. an AWS key via `sts:GetCallerIdentity`) to kill false
   positives. A focused scanner, not a trufflehog replacement.

## Stack & key learning levers

- **Python 3.11+ / boto3 + botocore** — closest mapping between code and the S3 API.
- **Deliberate mix of boto3 and raw HTTP** — boto3 for structured calls; raw
  `requests` where we need precise control over query params (condition-aware
  listing). **Signing one SigV4 request by hand** (Phase 1) is the single most
  valuable AWS learning exercise.
- **Anonymous (UNSIGNED) vs signed (SigV4)** — both implemented.
- **Adaptive retry / backoff and streaming are foundational**, not polish: S3
  returns `503 SlowDown`, and buckets can hold millions of objects, so key lists
  are streamed via generators, never buffered whole.

## Phased build

- **Phase 0 — Foundation** ✅
  Project layout, CLI, target resolver (4 styles), `Finding` model + streaming
  `FindingBus`, check registry, boto3 adaptive-retry client factory, console/JSON
  reporters, tests.
- **Phase 1 — Existence & region** ✅ *(current)*
  Raw-HTTP `HEAD /<bucket>` to the path-style global endpoint; reads
  `x-amz-bucket-region` even on 403/404; classifies 200/403/301/404. *Learning
  lever delivered:* a from-scratch SigV4 signer (`sigv4.py`), verified byte-for-byte
  against botocore, used to sign the probe in `--signed` mode. boto3 takes over for
  the typed sub-resource APIs from Phase 2.
- **Phase 2 — Sub-resource sweep** (the "complete" part) ✅ *(current)*
  ACL, policy, `GetBucketPolicyStatus`, PublicAccessBlock, CORS, website,
  versioning, logging, encryption, lifecycle, tagging, replication, notifications,
  ownership controls, request-payment. Each readable one = a finding, mapped to
  CIS AWS Benchmark / AWS FSBP. *Delivered:* `checks/subresources.py` — 15
  independent probes behind a shared `_call` classifier (readable /
  not-configured / access-denied); public ACL -> HIGH/CRITICAL, conditional
  public policy -> MEDIUM (the lab's shape), missing BPA / logging -> MEDIUM, etc.
  Access-denied results collapse into one summary finding instead of noise.
  Tested with a deterministic `FakeS3` (every error-code branch) plus a moto
  smoke test. 52 tests total.
- **Phase 3 — Effective permissions** ✅ *(current)*
  Combine ACL + policy + BPA into *effective* access. Anonymous read probe. Write
  probe only under `--active` (random-key canary, **never delete**).
  *Delivered:* `checks/effective_access.py` — empirical anonymous `list` + object
  `read` (via HeadObject, no download) proving real access, reconciled with the
  Phase 2 config signals honouring the **BPA-overrides-public** precedence rule;
  `--active` canary PutObject (anonymous write → CRITICAL, signed → INFO) that is
  never deleted and whose key is reported. Run order is now **explicit**
  (`order` attribute, sorted in the registry) instead of import-order dependent.
  64 tests total, ruff clean.
- **Phase 4 — Condition-aware listing** ✅ *(current)*
  Paginated `ListObjectsV2` (streamed). On 403, probe the condition matrix, recurse
  into `CommonPrefixes`, report the inferred policy shape. *Delivered:* `listing.py`
  (streaming `stream_pages`/`iter_keys`, `probe_condition`, `walk_tree` with
  per-prefix denial handling) + `checks/listing.py`. **Cracks the lab live**: plain
  list denied, but `{delimiter:'/', prefix:''}` permitted → recovered 7 keys
  including `shared/hl_migration_project.zip`, correctly flagging `admin/` and
  `migration-files/` as denied. Confirmed the lab needs BOTH s3:delimiter AND
  s3:prefix. Tested with moto (pagination/recursion) + fakes (condition logic).
- **Phase 5 — Versioning & recovery** ✅ *(current)*
  `ListBucketVersions`, delete markers, recover versions via `GetObjectVersion`.
  *Delivered:* `versions.py` (streamed `collect_versions`, `recoverable_deleted`
  = keys whose latest version is a delete marker but with readable content
  underneath, `version_stats`) + `checks/versioning.py`, which confirms
  recoverability with HeadObject on the old VersionId (no download) and stashes
  `recoverable_versions` for Phase 6. Tested end-to-end on moto (versioning,
  delete markers, GetObjectVersion) + a denied-path fake.
- **Phase 6 — Content & verified secrets** ✅ *(current)*
  Streamed `GetObject` under `--download`, extension filter, regex + entropy, live
  verification of high-value candidates. *Delivered:* `secrets_scan.py` (curated
  high-signal rules, Shannon entropy, `redact`, `find_aws_pairs`,
  `verify_aws_credentials` via sts:GetCallerIdentity) + `checks/content.py`
  (range-capped fetch, text + in-memory ZIP scanning with zip-bomb guards, scans
  Phase-5 recovered versions too; nothing written to disk). Verified AWS key →
  CRITICAL, unverified matches lower. Live: anonymous GetObject on the lab works;
  pipeline fetches+scans end to end. Tests: detection unit + moto content/zip
  with monkeypatched verification.
- **Phase 7 — Output & credibility** ✅ *(current)*
  JSON + console + **SARIF**; severities anchored to CIS / AWS FSBP, remediation
  per finding. *Delivered:* `sarif_report`/`write_sarif` (SARIF 2.1.0 with one
  rule per check_id, numeric `security-severity` for GitHub code scanning,
  remediation in the message, `s3://` artifact location) and `--sarif FILE`;
  json_summary now uses the package version. Validated live on the lab.
- **Phase 8 — Optional** ✅ *(current)*
  Controlled concurrency, S3-only wordlist discovery, account-ID enumeration,
  packaging / Docker. *Delivered:* concurrent sub-resource sweep
  (`ThreadPoolExecutor`, 8 workers, thread-safe `FindingBus` lock, pre-initialised
  shared containers); `discovery.py` + `--discover` (name-permutation recon via
  HEAD, bounded/concurrency-limited — found `huge-logistics.com` and
  `dev.huge-logistics.com` live); `Dockerfile` (multi-stage, non-root).
  *Account-ID enumeration:* `account_id.py` + `checks/account_id.py` + `--account-id`
  — recovers the owner AWS account ID via the `s3:ResourceAccount` StringLike
  brute force (Ben Bridts, 2021): assumes a user-supplied role with an inline
  session policy per candidate digit, HeadObject-probes a readable key, and
  reconstructs all 12 digits (~120 requests). Opt-in, needs `--signed` +
  `--account-id-role`; STS/S3 seams are injected so the digit search is fully
  unit-tested.

## Testing strategy

- **Unit:** `moto` for the happy path (existence, simple ACL, unconditioned listing).
- **Condition-aware listing** cannot be validated with `moto` (it does not evaluate
  policy conditions) — use **LocalStack** or a real self-owned bucket with a
  conditional `s3:delimiter` policy that reproduces the lab.
- **Integration:** self-owned buckets in each config (public, versioned, CORS `*`, ...).

## Ethics & scope

Authorised targets only. Passive by default; content download (`--download`) and
write-probes (`--active`) are opt-in, write-probes never delete, and all scanning
is rate-limited to avoid impacting the target.
