"""SARIF 2.1.0 output for code scanning and CI integrations."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import quote

from . import __version__
from .linter import Report
from .models import RULES, Severity

_LEVEL = {Severity.ERROR: "error", Severity.WARNING: "warning", Severity.INFO: "note"}


def _uri(path: str) -> str:
    local = Path(path)
    if local.is_absolute():
        try:
            local = local.relative_to(Path.cwd())
        except ValueError:
            return local.as_uri()
    return quote(local.as_posix(), safe="/")


def to_sarif(report: Report) -> dict[str, object]:
    """Render findings without embedding target source code or file contents."""
    rules = [
        {
            "id": rule.code,
            "name": rule.name,
            "shortDescription": {"text": rule.summary},
            "defaultConfiguration": {"level": _LEVEL[rule.severity]},
            "properties": {"category": rule.category},
        }
        for rule in RULES.values()
    ]
    results = [
        {
            "ruleId": diagnostic.code,
            "level": _LEVEL[diagnostic.severity],
            "message": {"text": diagnostic.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _uri(diagnostic.path)},
                        "region": {"startLine": max(1, diagnostic.line)},
                    }
                }
            ],
        }
        for diagnostic in report.diagnostics
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-lintguard",
                        "version": __version__,
                        "informationUri": "https://github.com/faizanali2k05/mcp-audit",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
