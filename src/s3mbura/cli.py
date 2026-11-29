"""Command-line entry point.

Phase 0 wiring: parse args -> resolve target -> build context -> run the check
registry -> report. Intrusive flags (--download, --active) exist already so the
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
from .report import ConsoleReporter, json_summary, write_json, write_sarif
from .target import TargetParseError, resolve_target


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="s3mbura",
        description="Focused security auditor for Amazon S3 buckets.",
        epilog="Use only against buckets you are authorised to test.",
    )
    p.add_argument("target", help="bucket name, domain, or S3 URL (any style)")
    p.add_argument("--version", action="version", version=f"s3mbura {__version__}")

    auth = p.add_argument_group("authentication")
    auth.add_argument("--signed", action="store_true",
                      help="send authenticated (SigV4) requests instead of anonymous")
    auth.add_argument("--profile", metavar="NAME",
                      help="AWS profile to use with --signed")

    intrusive = p.add_argument_group("intrusive (require authorisation)")
    intrusive.add_argument("--download", action="store_true",
                           help="allow downloading object contents (content scan)")
    intrusive.add_argument("--active", action="store_true",
                           help="allow write-probes (canary PutObject, never Delete)")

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
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    try:
        target = resolve_target(args.target)
    except TargetParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    bus = FindingBus()
    if not args.json_stdout:
        ConsoleReporter(verbose=args.verbose).attach(bus)

    options = RunOptions(
        signed=args.signed,
        profile=args.profile,
        download=args.download,
        active=args.active,
    )
    ctx = CheckContext(target=target, bus=bus, options=options)

    load_builtin_checks()
    run_all(ctx)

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


if __name__ == "__main__":
    raise SystemExit(main())
