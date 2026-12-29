"""Command-line interface for VULNIX."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vulnix import __version__
from vulnix.dependencies import check_osv, collect_dependencies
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

    deps_parser = subparsers.add_parser(
        "deps", help="Inventory pinned dependencies and optionally check OSV advisories."
    )
    deps_parser.add_argument(
        "target", nargs="?", default=".",
        help="Repository directory (default: current directory).",
    )
    deps_parser.add_argument(
        "--online", action="store_true",
        help="Send package names, versions and ecosystems to OSV for known vulnerability checks.",
    )
    deps_parser.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format."
    )
    return parser


def _print_secret_findings(findings: list) -> None:
    if not findings:
        print("VULNIX: no secrets detected by the enabled rules.")
        return
    print(f"VULNIX: {len(findings)} potential secret finding(s)\n")
    for item in findings:
        print(f"[{item.severity.upper()}] {item.title} ({item.rule_id})")
        print(f"  {item.path}:{item.line}  confidence: {item.confidence}")
        print(f"  {item.evidence}")
        print(f"  Fix: {item.remediation}\n")


def _run_deps(target: Path, online: bool, output_format: str) -> int:
    dependencies = collect_dependencies(target)
    findings = check_osv(dependencies) if online else []
    if output_format == "json":
        print(json.dumps({
            "scanner": "vulnix",
            "version": __version__,
            "online_check": online,
            "dependency_count": len(dependencies),
            "dependencies": [
                {
                    "name": item.name,
                    "version": item.version,
                    "ecosystem": item.ecosystem,
                    "source": item.source,
                }
                for item in dependencies
            ],
            "vulnerabilities_count": len(findings),
            "vulnerabilities": [item.to_dict() for item in findings],
        }, indent=2))
    else:
        print(f"VULNIX: inventoried {len(dependencies)} pinned dependencies.")
        for item in dependencies:
            print(f"  {item.ecosystem}: {item.name}@{item.version} ({item.source})")
        if not online:
            print("\nNo network requests made. Use --online to check known OSV advisories.")
        elif findings:
            print(f"\n{len(findings)} known vulnerability advisory match(es):")
            for item in findings:
                aliases = f" ({', '.join(item.aliases)})" if item.aliases else ""
                print(
                    f"  [VULNERABLE] {item.package}@{item.version}: "
                    f"{item.advisory_id}{aliases}\n    {item.summary}"
                )
        else:
            print("\nNo matching OSV advisories returned for the inventoried versions.")
    return 1 if findings else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command not in {"scan", "deps"}:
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
        if args.command == "deps":
            return _run_deps(target, args.online, args.format)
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
        _print_secret_findings(findings)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
