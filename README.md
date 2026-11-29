# s3audit

A focused security auditor for **Amazon S3** buckets. One tool that combines the
three things the ecosystem spreads across separate projects:

| Layer | What it does |
|-------|--------------|
| **Permissions** | public ACL, policy status, Public Access Block, effective access |
| **Configuration sweep** | every readable bucket sub-resource (CORS, encryption, logging, website, versioning, ...) |
| **Listing** | condition-aware listing that adapts to restrictive bucket policies |
| **Content** | verified secret / PII scanning of reachable objects |

S3-only by design: no multi-cloud, no bloat. See [`ROADMAP.md`](ROADMAP.md) for the
full design and build plan.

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
s3audit dev.huge-logistics.com
s3audit https://s3.amazonaws.com/dev.huge-logistics.com --json report.json
python -m s3audit dev.huge-logistics.com -v
```

Accepts every S3 addressing style: bare name, virtual-hosted URL, path-style URL,
and website endpoint.

## Authorised use only

This is a security tool. Use it **only** against buckets you own or are explicitly
authorised to test (your own labs, CTFs, or in-scope engagements).

- **Passive by default.** Metadata and permission checks are read-only.
- `--download` is required before any object content is fetched.
- `--active` is required before any write-probe, and the tool **never deletes**.

## License

MIT © 0xs3n4
