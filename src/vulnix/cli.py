"""Command-line interface for VULNIX."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vulnix import __version__
from vulnix.configuration import scan_configurations
from vulnix.dependencies import check_osv, collect_dependencies
from vulnix.secrets import scan_directory


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnix",
        description="Read-only security scanner for modern software projects.",
    )
    parser.add_argument("--version", action="version", version=f"vulnix {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    for command, help_text in (
        ("scan", "Scan a repository for exposed secrets and risky configurations."),
        ("audit", "Run all local scanners and produce one combined report."),
    ):
        child = subparsers.add_parser(command, help=help_text)
        child.add_argument("target", nargs="?", default=".",
                           help="Repository directory (default: current directory).")
        child.add_argument("--format", choices=("text", "json", "sarif"), default="text",
                           help="Output format.")

    deps = subparsers.add_parser(
        "deps", help="Inventory pinned dependencies and optionally check OSV advisories."
    )
    deps.add_argument("target", nargs="?", default=".")
    deps.add_argument("--online", action="store_true",
                      help="Send package names, versions and ecosystems to OSV.")
    deps.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def _sarif(results: list[dict[str, object]]) -> dict[str, object]:
    rules = {}
    sarif_results = []
    for item in results:
        rule_id = str(item["rule_id"])
        rules[rule_id] = {"id": rule_id, "shortDescription": {"text": str(item["title"])}}
        sarif_results.append({
            "ruleId": rule_id,
            "level": {"critical": "error", "high": "error", "medium": "warning",
                      "low": "note"}.get(str(item.get("severity", "medium")), "warning"),
            "message": {"text": str(item["title"])},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(item["path"])},
                    "region": {"startLine": int(item["line"])},
                }
            }],
            "properties": {"severity": item.get("severity", "medium"),
                           "evidence": item.get("evidence", "")},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "VULNIX", "version": __version__,
                                "rules": list(rules.values())}},
            "results": sarif_results,
        }],
    }


def _print_findings(findings: list[dict[str, object]]) -> None:
    if not findings:
        print("VULNIX: no findings from the enabled local scanners.")
        return
    print(f"VULNIX: {len(findings)} finding(s)\n")
    for item in findings:
        print(f"[{str(item.get('severity', 'medium')).upper()}] "
              f"{item['title']} ({item['rule_id']})")
        print(f"  {item['path']}:{item['line']}")
        if item.get("evidence"):
            print(f"  {item['evidence']}")
        print(f"  Fix: {item.get('remediation', 'Review the finding.') }\n")


def _run_deps(target: Path, online: bool, output_format: str) -> int:
    dependencies = collect_dependencies(target)
    findings = check_osv(dependencies) if online else []
    report = {
        "scanner": "vulnix", "version": __version__, "online_check": online,
        "dependency_count": len(dependencies),
        "dependencies": [{"name": item.name, "version": item.version,
                          "ecosystem": item.ecosystem, "source": item.source}
                         for item in dependencies],
        "vulnerabilities_count": len(findings),
        "vulnerabilities": [item.to_dict() for item in findings],
    }
    if output_format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(f"VULNIX: inventoried {len(dependencies)} pinned dependencies.")
        for item in dependencies:
            print(f"  {item.ecosystem}: {item.name}@{item.version} ({item.source})")
        if not online:
            print("\nNo network requests made. Use --online to check known OSV advisories.")
        elif findings:
            print(f"\n{len(findings)} known vulnerability advisory match(es):")
            for item in findings:
                print(f"  [VULNERABLE] {item.package}@{item.version}: "
                      f"{item.advisory_id} — {item.summary}")
        else:
            print("\nNo matching OSV advisories returned for the inventoried versions.")
    return 1 if findings else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command not in {"scan", "audit", "deps"}:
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
        findings: list[dict[str, object]] = [
            item.to_dict() for item in scan_directory(target)
        ]
        if args.command == "audit":
            findings.extend(item.to_dict() for item in scan_configurations(target))
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"vulnix: scan failed: {exc}", file=sys.stderr)
        return 2

    findings.sort(key=lambda item: (str(item["path"]), int(item["line"]),
                                    str(item["rule_id"])))
    if args.format == "json":
        print(json.dumps({"scanner": "vulnix", "version": __version__,
                          "findings_count": len(findings), "findings": findings}, indent=2))
    elif args.format == "sarif":
        print(json.dumps(_sarif(findings), indent=2))
    else:
        _print_findings(findings)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
