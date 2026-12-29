"""Command-line entry point for VULNIX."""

from __future__ import annotations

import argparse


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="vulnix",
        description="Security scanner for modern software projects.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="vulnix 0.1.0 (early development)",
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Path to a repository to scan (scanning is not implemented yet).",
    )
    return parser


def main() -> int:
    """Run the VULNIX command-line interface."""
    parser = build_parser()
    args = parser.parse_args()

    if args.target:
        parser.error(
            "scanning is not implemented yet; see the README for the development roadmap"
        )

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
