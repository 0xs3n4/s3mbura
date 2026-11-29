"""Command-line entry point.

Phase 0 wiring: parse args -> resolve target -> build context -> run the check
registry -> report. Intrusive flags (--scan, --active) exist already so the
safety contract is visible from day one, even though the checks that honour
them arrive in later phases.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys

from . import __version__
from .findings import FindingBus
from .registry import CheckContext, RunOptions, load_builtin_checks, run_all
from .report import ConsoleReporter, json_summary, print_summary, write_json, write_sarif
from .target import TargetParseError, resolve_target

DESCRIPTION = f"""\
S3mbura {__version__} - everything the bucket holds, in one basket.

Focused security auditor for Amazon S3 buckets: permissions, full
sub-resource sweep, condition-aware listing, versioned-object recovery
and verified secret scanning. Passive and anonymous by default."""

EPILOG = """\
examples:
  s3mbura my-bucket                         passive, anonymous audit
  s3mbura my-bucket -v                      show evidence and remediation
  s3mbura https://my-bucket.s3.amazonaws.com
                                            any S3 addressing style works
  s3mbura my-bucket --signed --profile prod authenticated (SigV4) audit
  s3mbura my-bucket --json report.json      write the full JSON report
  s3mbura my-bucket --sarif report.sarif    SARIF 2.1.0 for code scanning
  s3mbura my-bucket --scan                  scan object contents for secrets
  s3mbura my-bucket --get path/to/file.zip  download one object to disk
  s3mbura acme --discover                   enumerate buckets from a keyword

target formats:
  bucket name           my-bucket
  virtual-hosted URL    https://my-bucket.s3.us-east-1.amazonaws.com
  path-style URL        https://s3.amazonaws.com/my-bucket
  website endpoint      my-bucket.s3-website-us-east-1.amazonaws.com

exit codes:
  0  clean, or only LOW/INFO findings (discovery: no bucket found)
  1  at least one MEDIUM+ finding (discovery: buckets found)
  2  invalid arguments or unparseable target

Use only against buckets you own or are authorised to test.
--scan and --active are opt-in; s3mbura never deletes anything.
Docs: https://github.com/0xs3n4/s3mbura"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="s3mbura",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", help="bucket name, domain, or S3 URL (any style); "
                                   "with --discover, a keyword to enumerate")
    p.add_argument("-V", "--version", action="version",
                   version=f"s3mbura {__version__}")

    disco = p.add_argument_group("discovery")
    disco.add_argument("--discover", action="store_true",
                       help="treat TARGET as a keyword: generate and probe candidate "
                            "bucket names instead of auditing a single bucket")

    auth = p.add_argument_group("authentication")
    auth.add_argument("--signed", action="store_true",
                      help="send authenticated (SigV4) requests instead of anonymous")
    auth.add_argument("--profile", metavar="NAME",
                      help="AWS profile to use with --signed")

    intrusive = p.add_argument_group("intrusive (require authorisation)")
    intrusive.add_argument("--scan", action="store_true",
                           help="fetch object contents and scan them for secrets "
                                "(in memory; nothing is written to disk)")
    intrusive.add_argument("--get", metavar="KEY", action="append", dest="get",
                           help="download the object KEY to disk and exit (repeatable); "
                                "naming the exact object is self-authorising")
    intrusive.add_argument("--out", metavar="DIR", default=".",
                           help="directory to save --get downloads into (default: .)")
    intrusive.add_argument("--active", action="store_true",
                           help="allow write-probes (canary PutObject, never Delete)")
    intrusive.add_argument("--account-id", action="store_true",
                           help="recover the owner AWS account ID (noisy; ~120 requests). "
                                "Needs --signed and --account-id-role")
    intrusive.add_argument("--account-id-role", metavar="ROLE_ARN",
                           help="role in your account to assume for --account-id")
    intrusive.add_argument("--account-id-key", metavar="KEY",
                           help="readable object key to probe for --account-id "
                                "(default: first key found by listing)")

    out = p.add_argument_group("output")
    out.add_argument("--json", metavar="FILE",
                     help="write full JSON report to FILE")
    out.add_argument("--json-stdout", action="store_true",
                     help="print the JSON report to stdout instead of the table")
    out.add_argument("--sarif", metavar="FILE",
                     help="write a SARIF 2.1.0 report to FILE (GitHub code scanning, etc.)")
    out.add_argument("-v", "--verbose", action="store_true",
                     help="show evidence and remediation inline")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        # Bare `s3mbura` shows the full help menu instead of a terse usage error.
        parser.print_help()
        return 0
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    # -v turns on s3mbura's own debug logs only; botocore/urllib3 at DEBUG would
    # bury the report under thousands of lines on stderr.
    if args.verbose:
        logging.getLogger("s3mbura").setLevel(logging.DEBUG)

    if args.discover:
        return _run_discovery(args)

    try:
        target = resolve_target(args.target)
    except TargetParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.get:
        return _run_download(args, target)

    bus = FindingBus()
    if not args.json_stdout:
        ConsoleReporter(verbose=args.verbose).attach(bus)

    options = RunOptions(
        signed=args.signed,
        profile=args.profile,
        scan=args.scan,
        active=args.active,
        account_id=args.account_id,
        account_id_role=args.account_id_role,
        account_id_key=args.account_id_key,
    )
    ctx = CheckContext(target=target, bus=bus, options=options)

    load_builtin_checks()
    run_all(ctx)

    if not args.json_stdout:
        print_summary(ctx, bus)

    if args.json:
        write_json(bus, args.json)
    if args.sarif:
        write_sarif(bus, args.sarif)
    if args.json_stdout:
        json.dump(json_summary(bus), sys.stdout, indent=2)
        print()

    # Exit code reflects worst severity: 0 clean/info, 1 something notable.
    worst = bus.max_severity()
    if worst is not None and worst.rank >= 2:  # MEDIUM+
        return 1
    return 0


def _run_download(args: argparse.Namespace, target) -> int:
    """Download the objects named by --get to disk, then exit."""
    from .download import download_keys

    region, results = download_keys(
        target.bucket, args.get, args.out,
        signed=args.signed, profile=args.profile, region=target.region,
    )

    saved = 0
    for r in results:
        if r.ok:
            saved += 1
            print(f"[saved] {r.key} -> {r.path} ({r.size} bytes)")
        else:
            print(f"[fail ] {r.key}: {r.error}", file=sys.stderr)

    loc = f"{target.bucket} ({region})" if region else target.bucket
    print(f"\n{saved}/{len(results)} object(s) downloaded from {loc}.", file=sys.stderr)
    return 0 if saved == len(results) else 1


def _run_discovery(args: argparse.Namespace) -> int:
    """Namespace enumeration: generate candidate bucket names and probe them."""
    from .discovery import candidate_names, discover

    keyword = args.target
    total = len(candidate_names([keyword]))
    print(f"Probing {total} candidate bucket name(s) for keyword {keyword!r}...",
          file=sys.stderr)

    found = sorted(discover([keyword]), key=lambda d: d.bucket)
    for d in found:
        label = "OPEN  " if d.access == "open" else "exists"
        region = d.region or "?"
        print(f"[{label}] {d.bucket}  (HTTP {d.status}, region {region})")

    print(f"\n{len(found)} existing bucket(s) found.", file=sys.stderr)
    return 0 if not found else 1


if __name__ == "__main__":
    raise SystemExit(main())
