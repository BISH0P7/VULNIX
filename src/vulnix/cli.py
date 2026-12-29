"""Command-line interface for VULNIX."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vulnix import __version__
from vulnix.secrets import scan_directory


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnix",
        description="Read-only security scanner for modern software projects.",
    )
    parser.add_argument("--version", action="version", version=f"vulnix {__version__}")
    subparsers = parser.add_subparsers(dest="command")
    scan_parser = subparsers.add_parser("scan", help="Scan a repository for exposed secrets.")
    scan_parser.add_argument(
        "target", nargs="?", default=".",
        help="Repository directory (default: current directory).",
    )
    scan_parser.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format."
    )
    return parser


def _print_text(findings: list) -> None:
    if not findings:
        print("VULNIX: no secrets detected by the enabled rules.")
        return
    print(f"VULNIX: {len(findings)} potential secret finding(s)\n")
    for item in findings:
        print(f"[{item.severity.upper()}] {item.title} ({item.rule_id})")
        print(f"  {item.path}:{item.line}  confidence: {item.confidence}")
        print(f"  {item.evidence}")
        print(f"  Fix: {item.remediation}\n")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_help()
        return 0

    target = Path(args.target).expanduser()
    if not target.exists():
        print(f"vulnix: target does not exist: {target}", file=sys.stderr)
        return 2
    if not target.is_dir():
        print(f"vulnix: target is not a directory: {target}", file=sys.stderr)
        return 2

    try:
        findings = scan_directory(target)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"vulnix: scan failed: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps({
            "scanner": "vulnix",
            "version": __version__,
            "findings_count": len(findings),
            "findings": [item.to_dict() for item in findings],
        }, indent=2))
    else:
        _print_text(findings)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
