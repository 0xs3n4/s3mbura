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

> **Status:** all 8 roadmap phases implemented — existence/region, full
> sub-resource sweep, effective-access probes, condition-aware listing,
> versioned-object recovery, verified-secret content scanning, JSON/SARIF
> output, and concurrency + namespace discovery. See [`ROADMAP.md`](ROADMAP.md).

## Install

Requires **Python 3.11+**.

### Via pip

> Not on PyPI yet — install straight from the repository:

```bash
pip install git+https://github.com/0xs3n4/s3mbura.git
```

Once published, this becomes simply `pip install s3mbura`.

### Via git clone (for development)

Clone and install in editable mode, so your changes take effect without reinstalling:

```bash
git clone https://github.com/0xs3n4/s3mbura.git
cd s3mbura

python -m venv .venv
source .venv/bin/activate        # Windows PowerShell:  .venv\Scripts\Activate.ps1

pip install -e ".[dev]"          # editable install + test/lint tooling
```

Either way you get the `s3mbura` command on your `PATH`. Verify with:

```bash
s3mbura --help
```

## Usage

```bash
# Audit a single bucket (passive, anonymous by default)
s3mbura dev.huge-logistics.com -v

# Any S3 addressing style works
s3mbura https://s3.amazonaws.com/dev.huge-logistics.com

# Authenticated (SigV4) audit with a named profile
s3mbura my-bucket --signed --profile prod

# Reports
s3mbura my-bucket --json report.json        # full JSON
s3mbura my-bucket --sarif report.sarif       # SARIF 2.1.0 (GitHub code scanning)
s3mbura my-bucket --json-stdout              # JSON to stdout

# Intrusive, opt-in (authorised targets only)
s3mbura my-bucket --download                 # fetch + scan object content for secrets
s3mbura my-bucket --active                   # write-probe (canary PutObject, never deletes)

# Namespace discovery: enumerate likely bucket names from a keyword
s3mbura acme --discover

# Recover the owner AWS account ID (noisy; needs your creds + a role to assume)
s3mbura my-bucket --signed --account-id --account-id-role arn:aws:iam::<you>:role/probe
```

Accepts every S3 addressing style: bare name, virtual-hosted URL, path-style URL,
and website endpoint. Exit code is non-zero when a finding of MEDIUM severity or
higher is reported.

### Docker

```bash
docker build -t s3mbura .
docker run --rm s3mbura dev.huge-logistics.com -v
```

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
