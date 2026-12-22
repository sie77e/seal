from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

from seal import __version__
from seal.config import ConfigError, FailOn, ScanConfig
from seal.core.discovery import discover
from seal.core.models import Finding, Severity


def exit_code_for_findings(findings: Iterable[Finding], fail_on: FailOn) -> int:
    if fail_on == "none":
        return 0
    threshold = Severity[fail_on.upper()]
    return int(any(finding.severity >= threshold for finding in findings))


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        return _scan(args)
    except (ConfigError, OSError) as exc:
        print(f"seal: error: {exc}", file=sys.stderr)
    except Exception as exc:  # top-level boundary: report, never dump a traceback
        print(f"seal: error: unexpected {type(exc).__name__}: {exc}", file=sys.stderr)
    return 2


def _build_parser() -> argparse.ArgumentParser:
    version = argparse.ArgumentParser(add_help=False)
    version.add_argument("--version", action="version", version=f"seal {__version__}")

    parser = argparse.ArgumentParser(
        prog="seal",
        description="Offline pre-push repository and Dockerfile security auditor.",
        parents=[version],
    )
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan a directory", parents=[version])
    scan.add_argument("path", type=Path)
    scan.add_argument("--format", dest="output_format", help="terminal, json, or markdown")
    scan.add_argument("--fail-on", help="low, medium, high, critical, or none")
    scan.add_argument("--max-file-bytes", help="skip files larger than this")
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    return parser


def _scan(args: argparse.Namespace) -> int:
    config = ScanConfig.from_sources(
        args.path,
        output_format=args.output_format,
        fail_on=args.fail_on,
        max_file_bytes=args.max_file_bytes,
        exclude_globs=args.exclude,
    )
    if not config.root.is_dir():
        raise ConfigError(f"path does not exist or is not a directory: {config.root}")

    result = discover(config)
    discovered, skipped = len(result.scanned_files), len(result.skipped_files)
    if config.output_format == "json":
        print(json.dumps({"discovered": discovered, "skipped": skipped}))
    else:
        print(f"Discovered: {discovered}\nSkipped: {skipped}")
    return exit_code_for_findings(result.findings, config.fail_on)


if __name__ == "__main__":
    sys.exit(main())
