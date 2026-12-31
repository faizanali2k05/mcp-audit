"""mcp-lintguard: a static linter and security scanner for MCP servers."""

from __future__ import annotations

__version__ = "0.1.0"

from .detection import Endpoint, Module, find_endpoints
from .linter import LintConfig, Report, lint_paths, lint_source
from .models import RULES, Diagnostic, Rule, Severity

__all__ = [
    "RULES",
    "Diagnostic",
    "Endpoint",
    "LintConfig",
    "Module",
    "Report",
    "Rule",
    "Severity",
    "__version__",
    "find_endpoints",
    "lint_paths",
    "lint_source",
]
