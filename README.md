# 🦀 S3mburá

> *Everything the bucket holds, in one basket.*

**s3mbura** is a focused security auditor for **Amazon S3**. The *samburá* is the
basket a mangrove catcher carries to hold everything pulled from the mud — and
that is exactly what this tool does to a bucket: it reaches in and brings back
everything knowable about it, in one place.

One tool that combines the three things the ecosystem spreads across separate
projects:

| Layer | What it does |
|-------|--------------|
| **Permissions** | public ACL, policy status, Public Access Block, effective access |
| **Configuration sweep** | every readable bucket sub-resource (CORS, encryption, logging, website, versioning, ...) |
| **Listing** | condition-aware listing that adapts to restrictive bucket policies |
| **Content** | verified secret / PII scanning of reachable objects |

S3-only by design: no multi-cloud, no bloat. See [`ROADMAP.md`](ROADMAP.md) for the
full design and build plan.

### The four differentiators, in mangue terms

| Differentiator | Mangue metaphor |
|----------------|-----------------|
| Full sub-resource sweep | **Bracear** — reach your whole arm into the burrow, checking every sub-resource |
| Versioned-object recovery | **Lama** — what was "deleted" sank into the mud, but it's still down there |
| Condition-aware listing | **Siri** — the crab walks sideways, sending the request shape the policy already accepts |
| Verified secrets | **Samburá** — only the real crabs go in the basket; no false positives |

> **Status:** early development (Phase 0 — foundation). The CLI runs and resolves
> targets; the auditing checks are being built phase by phase.

## Install (dev)

```bash
python -m venv .venv
. .venv/Scripts/activate        # Windows:  .venv\Scripts\activate
pip install -e ".[dev]"
```

## Usage

```bash
s3mbura dev.huge-logistics.com
s3mbura https://s3.amazonaws.com/dev.huge-logistics.com --json report.json
python -m s3mbura dev.huge-logistics.com -v
```

Accepts every S3 addressing style: bare name, virtual-hosted URL, path-style URL,
and website endpoint.

> Planned to also ship as a module of **manguescan** (`manguescan s3`), keeping
> *S3mburá* as the module's identity in the banner and docs.

## Authorised use only

This is an offensive-security tool. Use it **only** against buckets you own or are
explicitly authorised to test (your own labs, CTFs, or in-scope engagements).

- **Passive by default.** Metadata and permission checks are read-only.
- `--download` is required before any object content is fetched.
- `--active` is required before any write-probe, and the tool **never deletes**.

## License

MIT © 0xs3n4
