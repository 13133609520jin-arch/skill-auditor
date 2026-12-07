"""Command-line interface.

Usage:
    python -m skill_auditor <path-or-github-url> [--format md|json]
                            [--report FILE] [--json FILE]

Exit codes: 0 = verified OK, 1 = issues found, 2 = could not verify.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .report import to_json, to_markdown
from .scanner import audit_target

EXIT_CODES = {"verified_ok": 0, "issues_found": 1, "unverifiable": 2}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="skill-auditor",
        description="Static security audit for AI agent skills, before you install them.",
    )
    parser.add_argument("target", help="Local skill directory path, or a GitHub repository URL")
    parser.add_argument("--format", choices=("md", "json"), default="md",
                        help="What to print to stdout (default: md)")
    parser.add_argument("--report", metavar="FILE", help="Also write the Markdown report to FILE")
    parser.add_argument("--json", metavar="FILE", help="Also write the JSON report to FILE")
    args = parser.parse_args(argv)

    result = audit_target(args.target)

    if args.report:
        Path(args.report).write_text(to_markdown(result), encoding="utf-8")
    if args.json:
        Path(args.json).write_text(to_json(result), encoding="utf-8")

    print(to_json(result) if args.format == "json" else to_markdown(result))
    return EXIT_CODES[result.verdict]


if __name__ == "__main__":
    sys.exit(main())
