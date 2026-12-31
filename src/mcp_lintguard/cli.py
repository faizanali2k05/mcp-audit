"""Command-line interface for mcp-lintguard."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .linter import LintConfig, Report, lint_paths, rule_table
from .models import Severity
from .sarif import to_sarif

_COLORS = {
    Severity.ERROR: "\033[31m",  # red
    Severity.WARNING: "\033[33m",  # yellow
    Severity.INFO: "\033[36m",  # cyan
}
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RESET = "\033[0m"


def _split_codes(value: str | None) -> frozenset[str]:
    if not value:
        return frozenset()
    return frozenset(c.strip() for c in value.split(",") if c.strip())


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-lintguard",
        description="Static linter and security scanner for MCP (Model Context Protocol) servers.",
    )
    p.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="files or directories to check (default: current directory).",
    )
    p.add_argument(
        "--select",
        metavar="CODES",
        help="only run these rules (comma-separated codes/prefixes, or 'security'/'quality').",
    )
    p.add_argument(
        "--ignore",
        metavar="CODES",
        help="skip these rules (comma-separated codes/prefixes, or 'security'/'quality').",
    )
    p.add_argument(
        "--strict", action="store_true", help="exit non-zero on any finding, not just errors."
    )
    p.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="output format (default: text).",
    )
    p.add_argument(
        "--min-description-length",
        type=int,
        default=20,
        metavar="N",
        help="minimum tool description length before MCP002 fires (default: 20).",
    )
    p.add_argument(
        "--max-tools",
        type=int,
        default=25,
        metavar="N",
        help="tool count per file before MCP007 fires (default: 25).",
    )
    p.add_argument("--no-color", action="store_true", help="disable coloured output.")
    p.add_argument("--list-rules", action="store_true", help="print all rules and exit.")
    p.add_argument("--version", action="version", version=f"mcp-lintguard {__version__}")
    return p


def _print_text(report: Report, use_color: bool) -> None:
    def paint(text: str, sev: Severity) -> str:
        return f"{_COLORS[sev]}{text}{_RESET}" if use_color else text

    for d in report.diagnostics:
        loc = f"{d.path}:{d.line}:{d.col}"
        code = paint(d.code, d.severity)
        if use_color:
            loc = f"{_DIM}{loc}{_RESET}"
        print(f"{loc}: {code} {d.message}")

    c = report.counts()
    total = sum(c.values())
    if total == 0:
        msg = (
            f"All good — no issues in {report.files_checked} file(s), "
            f"{report.tools_checked} tool(s) checked."
        )
        print(f"\n{_BOLD}{msg}{_RESET}" if use_color else f"\n{msg}")
    else:
        summary = (
            f"{c['error']} error(s), {c['warning']} warning(s), {c['info']} info "
            f"across {report.files_checked} file(s), {report.tools_checked} tool(s)."
        )
        print(f"\n{_BOLD}{summary}{_RESET}" if use_color else f"\n{summary}")


def _print_json(report: Report) -> None:
    payload = {
        "files_checked": report.files_checked,
        "tools_checked": report.tools_checked,
        "summary": report.counts(),
        "diagnostics": [d.to_dict() for d in report.diagnostics],
    }
    print(json.dumps(payload, indent=2))


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.list_rules:
        for line in rule_table():
            print(line)
        return 0

    config = LintConfig(
        min_description_length=args.min_description_length,
        max_tools=args.max_tools,
        select=_split_codes(args.select),
        ignore=_split_codes(args.ignore),
    )

    report = lint_paths(args.paths, config)

    use_color = (not args.no_color) and sys.stdout.isatty()
    if args.format == "json":
        _print_json(report)
    elif args.format == "sarif":
        print(json.dumps(to_sarif(report), indent=2))
    else:
        _print_text(report, use_color)

    counts = report.counts()
    if counts["error"] > 0:
        return 1
    if args.strict and (counts["warning"] > 0 or counts["info"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
